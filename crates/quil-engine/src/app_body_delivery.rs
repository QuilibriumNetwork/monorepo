//! What an operator needs to tell why finalized app frames wait on a worker.
//!
//! A frame body goes out once by gossip. A worker that misses it holds back
//! later finalizations until the body arrives or archive replay passes the
//! frame, and its seat signs little meanwhile. One such wait is ordinary: this
//! module counts them, per shard, into one bounded summary line that separates
//! a thin mesh, loss on the link, a wait inside this node and one silent
//! sender, and warns only when they take a real share of the worker's time,
//! naming the reason this worker refused proposals most in the same hour.
//!
//! A body's wait inside this node runs from when its last byte was read off
//! its connection to when the engine takes it from its queue. A master that
//! hands it to a standalone worker sends the wait so far, so the call between
//! the two is not counted; one that sends none leaves the wait unknown.

use quil_cw_consensus::adapters::{
    Liveness, BLOCK_AFTER_VIEW, BODY_WAIT, BRIEF_CALL, BRIEF_SLOT_WAIT, CALL_OUTLASTED_VIEW,
    NO_CALL_SLOT, REACHED_TOO_LATE,
};
use quil_cw_consensus::handoff::automaton::{
    BLOCK_NOT_DELIVERED, CHECKPOINT_PROOF_WORKER_FAILED, PARENT_EXECUTION_LIMITED,
    PARENT_FAILS_CHECKS, PARENT_PROOF_WORKER_FAILED, PARENT_STORE_FAULT,
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

/// One summary line per shard per this interval: at most 12 per shard per hour.
const SUMMARY_EVERY: Duration = Duration::from_secs(300);
/// How often the running engine's mesh size is read from the p2p layer.
const MESH_SAMPLE_EVERY: Duration = Duration::from_secs(60);
/// The window of [`BodyDelivery::share_signal`].
const SHARE_WINDOW: Duration = Duration::from_secs(3600);
/// 1% of [`SHARE_WINDOW`].
const SHARE_WARN: Duration = Duration::from_secs(36);
/// How often the warning repeats while the share stays high.
const SHARE_REPEAT: Duration = Duration::from_secs(1800);
/// A stall starting this soon after a consensus host starts is its catch-up,
/// which brings most stalls on a healthy node: it takes no part in the share.
const HOST_START_GRACE: Duration = Duration::from_secs(1800);
/// Waits kept per interval for the typical one; far above a shard's bodies in
/// [`SUMMARY_EVERY`].
const MAX_WAITS: usize = 1024;
/// Views of the latest bodies kept ([`BodyDelivery::bodies_in`]).
const MAX_BODY_VIEWS: usize = 64;

const LINK_ACTION: &str = "frame bodies are not reaching this worker: check that this node's line \
    can carry its shard traffic and that its p2p port is forwarded, or run fewer workers; \
    'app shard body delivery summary' lines tell a thin mesh (mesh_peers under 3) from loss on \
    the link (mesh_peers 6 or more with body_never high), from bodies this node held too long \
    itself (arrived_late_held near arrived_late) and from one sender (top_leader_missing \
    dominant)";
const HOST_ACTION: &str =
    "frame bodies reach this node but wait inside it longer than a vote waits \
    for them (arrived_late_held of arrived_late), so its line is not the cause: check this \
    machine's load (CPU, memory pressure, other programs) and run fewer workers if it has too many \
    for its cores; body_wait_max_ms in 'app shard body delivery summary' lines shows it recover";
const GLOBAL_ACTION: &str = "this worker refuses proposals mostly because this node's GLOBAL \
    view lacks what they build on (their parent's state or GLOBAL anchor), usually while a GLOBAL \
    state sync from an archive installs its chunks: check that no 'archive connection still \
    failing' warning repeats and that prover tree sync lines end in 'converged'; 'committee \
    session parent unavailable; abstaining' lines name each error";
const DISK_ACTION: &str = "this worker refuses proposals mostly because it has not applied their \
    parent frame yet, so it applies frames late: check this node's disk (fsync latency, free \
    space) and CPU; 'refused' in 'this worker refused some proposals' lines names the reasons";
const RECORDS_ACTION: &str =
    "this worker refuses proposals mostly because it does not hold its own \
    record of an earlier frame (refused_mostly names which), so it cannot check what they declare; \
    it makes these records as it applies frames: if this line repeats, report it with its shard to \
    the maintainer";
const PROOF_WORKER_ACTION: &str = "this worker refuses proposals mostly because this node's proof \
    worker crashed or could not run on what they build on: check the kernel log for an \
    out-of-memory kill, then this node's free memory and its proofWorker settings; if neither \
    explains it, report this line with its shard to the maintainer";
const STORE_ACTION: &str =
    "this worker refuses proposals mostly because it cannot read their parent, their GLOBAL \
    anchor or its own records from its store: check the disk for errors, its free space and the \
    store's file permissions; if all are in order, report this line with its shard to the \
    maintainer";
const LIMIT_ACTION: &str = "this worker refuses proposals mostly because its private execution of \
    their parent stops at a limit this node sets on it, or gives up its view of the store, at its \
    age limit or for want of free space; neither a store error nor the proposals are the cause: \
    check this node's free memory, CPU and the volume's free space, or run fewer workers; if none \
    explains it, report this line with its shard to the maintainer";
const PARENT_CHECKS_ACTION: &str = "this worker refuses proposals mostly because their parent, as \
    this node holds it, fails this node's own checks: check that this node runs the current \
    release, then report this line with its shard to the maintainer";
const SLOW_CALLS_ACTION: &str = "this worker refuses proposals mostly because their views end \
    1 s or more after it asked for its own checks of them, which had not started or returned: its \
    checks or builds, which share its call slots, run too slowly: check this machine's CPU load and its seats per \
    core (run fewer workers if it has too many), then its disk (fsync latency, free space); 'this \
    worker refused' lines of this shard name the call that held a slot longest";
const LATE_ACTION: &str = "this worker refuses proposals mostly because their views had ended, or \
    ended within 1 s, when it came to them; its own checks are not the cause: check this node's \
    line (latency, loss) and CPU load; a worker catching up with its committee does this until it \
    has; if neither explains it, report this line with its shard to the maintainer";
const OTHER_ACTION: &str = "refused_mostly names a reason other than a missing body, this node's \
    GLOBAL view or a frame not applied yet: if it repeats, report this line with its shard to the \
    maintainer";
const NO_REFUSAL_ACTION: &str = "this worker refused no proposals in the window, so no refusal \
    names the cause: 'reason' in 'waiting for a pending finalization' lines names what held the \
    frames; for 'frame body not held by this worker', 'app shard body delivery summary' lines tell \
    this node's link from its load (arrived_late_held near arrived_late)";

/// What a refusal reason points this node's operator at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Cause {
    /// A body that did not arrive in time: the link, or a wait in this node
    /// ([`LateBodies::held_here`]).
    Link,
    /// A parent or GLOBAL anchor this node's GLOBAL view lacks.
    GlobalView,
    /// A parent frame this worker has not applied yet: disk and CPU.
    Apply,
    /// This worker's own record of an earlier frame, which it does not hold.
    Records,
    /// A proof worker that crashed or could not run.
    ProofWorker,
    /// A parent, anchor or own record this node's store cannot give.
    Store,
    /// A private execution of the parent stopped at this node's limit.
    Limit,
    /// A notarized parent that fails this node's checks.
    ParentChecks,
    /// This node's own proposal checks or builds, which outlast their views
    /// by being slow (`adapters::LONG_CALL`).
    SlowCalls,
    /// Views that were over, or nearly, when this node came to them.
    Late,
    /// The proposal's contents or the session.
    Other,
}

fn cause(reason: &str) -> Cause {
    match reason {
        BLOCK_NOT_DELIVERED | BLOCK_AFTER_VIEW => Cause::Link,
        crate::app_stall::PARENT_UNAVAILABLE
        | "anchored GLOBAL frame missing"
        | "anchored GLOBAL frame not here yet" => Cause::GlobalView,
        "not at the parent frame"
        | quil_cw_consensus::handoff::automaton::PARENT_EXECUTING
        | "covered shard data not staged"
        | "no state to check proposals against" => Cause::Apply,
        PARENT_PROOF_WORKER_FAILED | CHECKPOINT_PROOF_WORKER_FAILED => Cause::ProofWorker,
        PARENT_STORE_FAULT => Cause::Store,
        PARENT_EXECUTION_LIMITED => Cause::Limit,
        reason if crate::cw_app_seams::is_store_fault(reason) => Cause::Store,
        PARENT_FAILS_CHECKS => Cause::ParentChecks,
        NO_CALL_SLOT | CALL_OUTLASTED_VIEW => Cause::SlowCalls,
        BRIEF_SLOT_WAIT | BRIEF_CALL | REACHED_TOO_LATE => Cause::Late,
        reason if crate::cw_app_seams::is_record_not_held(reason) => Cause::Records,
        _ => Cause::Other,
    }
}

/// This worker's refusals of one window, by reason.
pub(crate) type Refusals = BTreeMap<&'static str, u64>;

/// `reasons` counted by what they point at, every refusal once. Reasons of one
/// cause need the same advice, however the count splits between them, except
/// those of [`Cause::Other`], which share none: see [`leading_cause`].
fn by_cause<'a>(
    reasons: impl IntoIterator<Item = (&'a &'static str, &'a u64)>,
) -> BTreeMap<Cause, u64> {
    let mut sums = BTreeMap::new();
    for (reason, n) in reasons {
        *sums.entry(cause(reason)).or_default() += n;
    }
    sums
}

/// The cause of the most refusals, where [`Cause::Other`] weighs only as much
/// as its commonest reason: its reasons are unrelated, so together they must not
/// outvote a cause that has its own advice. A tie goes to the cause with the
/// commonest reason, then to the first reason by name.
fn leading_cause(refused: &Refusals) -> Option<Cause> {
    let sums = by_cause(refused);
    refused
        .iter()
        .map(|(reason, n)| {
            let weight = match cause(reason) {
                Cause::Other => *n,
                cause => sums[&cause],
            };
            (weight, *n, std::cmp::Reverse(*reason))
        })
        .max()
        .map(|(_, _, reason)| cause(reason.0))
}

/// Whether any of `reasons` is a view that ended while this node's own call
/// ran or waited for its slot, long or not.
pub(crate) fn names_calls<'a>(
    reasons: impl IntoIterator<Item = (&'a &'static str, &'a u64)>,
) -> bool {
    let calls = [
        NO_CALL_SLOT,
        CALL_OUTLASTED_VIEW,
        BRIEF_SLOT_WAIT,
        BRIEF_CALL,
    ];
    reasons
        .into_iter()
        .any(|(reason, n)| *n > 0 && calls.contains(reason))
}

/// Whether more than half of all counted in `reasons` have one of `causes`:
/// the lines that ask this otherwise give advice covering several causes.
fn mostly<'a>(
    reasons: impl IntoIterator<Item = (&'a &'static str, &'a u64)>,
    causes: &[Cause],
) -> bool {
    let sums = by_cause(reasons);
    let named: u64 = causes.iter().filter_map(|cause| sums.get(cause)).sum();
    named * 2 > sums.values().sum::<u64>()
}

/// Whether most of `reasons` are that this node's own calls were too slow.
pub(crate) fn mostly_slow_calls<'a>(
    reasons: impl IntoIterator<Item = (&'a &'static str, &'a u64)>,
) -> bool {
    mostly(reasons, &[Cause::SlowCalls])
}

/// Whether most of `reasons` are views this node came to too late.
pub(crate) fn mostly_late<'a>(
    reasons: impl IntoIterator<Item = (&'a &'static str, &'a u64)>,
) -> bool {
    mostly(reasons, &[Cause::Late])
}

/// Whether most of `reasons` are state this worker has not applied or its
/// GLOBAL view lacks yet.
pub(crate) fn mostly_behind<'a>(
    reasons: impl IntoIterator<Item = (&'a &'static str, &'a u64)>,
) -> bool {
    mostly(reasons, &[Cause::Apply, Cause::GlobalView])
}

/// Bodies that arrived after this worker's vote gave up on them or after
/// their finalization, each counted once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LateBodies {
    pub arrived: u64,
    /// Those whose wait inside this node is known.
    pub timed: u64,
    /// Those that waited inside this node for [`BODY_WAIT`] or longer.
    pub held: u64,
}

impl LateBodies {
    fn add(&mut self, waited: Option<Duration>) {
        self.arrived += 1;
        if let Some(waited) = waited {
            self.timed += 1;
            self.held += u64::from(waited >= BODY_WAIT);
        }
    }

    /// `held` for the operator: `unknown` when no late body's wait is known.
    fn held_shown(&self) -> String {
        if self.arrived > 0 && self.timed == 0 {
            return "unknown".to_string();
        }
        self.held.to_string()
    }

    /// Whether waits inside this node explain most of the late bodies and of
    /// the `not_delivered` refusals, which count those that never came too.
    fn held_here(&self, not_delivered: u64) -> bool {
        self.held * 2 > self.arrived.max(not_delivered)
    }
}

/// The waits inside this node of an interval's bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BodyWaits {
    pub longest: Duration,
    /// The median.
    pub typical: Duration,
}

/// A wait in milliseconds, or `unknown`.
fn wait_shown(wait: Option<Duration>) -> String {
    wait.map_or_else(
        || "unknown".to_string(),
        |wait| wait.as_millis().to_string(),
    )
}

#[derive(Default)]
struct Inner {
    since: Option<Instant>,
    finalized: u64,
    body_late: u64,
    body_never: u64,
    block_bytes_in: u64,
    /// The interval's first [`MAX_WAITS`] known waits, and its longest.
    waits: Vec<Duration>,
    longest_wait: Duration,
    /// The interval's late bodies.
    late: LateBodies,
    /// Late bodies within [`SHARE_WINDOW`] with their waits, oldest first.
    late_window: VecDeque<(Instant, Option<Duration>)>,
    /// Views the running host's latest bodies name, oldest first.
    body_views: VecDeque<u64>,
    missing_by_leader: BTreeMap<u32, u64>,
    host_started: Option<Instant>,
    /// The noted stall still open, by when it began.
    open: Option<Instant>,
    /// Noted stalls ended within [`SHARE_WINDOW`], oldest first.
    closed: VecDeque<(Instant, Instant)>,
    warned: Option<Instant>,
    /// The consensus host whose refusal counts were read last; held weakly,
    /// so its address names it until another host is read.
    refusal_host: Weak<Liveness>,
    /// That host's refusal counts as last read.
    refusals_seen: Refusals,
    /// Refusals read within [`SHARE_WINDOW`], by when they were read, oldest
    /// first.
    refusals: VecDeque<(Instant, &'static str, u64)>,
}

impl Inner {
    /// The interval's waits, `None` when none is known.
    fn take_waits(&mut self) -> Option<BodyWaits> {
        let mut waits = std::mem::take(&mut self.waits);
        let longest = std::mem::take(&mut self.longest_wait);
        waits.sort_unstable();
        let typical = *waits.get(waits.len() / 2)?;
        Some(BodyWaits { longest, typical })
    }

    /// Forget the refusals read before the window ending `now`.
    fn forget_refusals(&mut self, now: Instant) {
        let Some(start) = now.checked_sub(SHARE_WINDOW) else {
            return;
        };
        while self.refusals.front().is_some_and(|(at, ..)| *at <= start) {
            self.refusals.pop_front();
        }
    }

    /// Forget the late bodies of before the window ending `now`.
    fn forget_late(&mut self, now: Instant) {
        let Some(start) = now.checked_sub(SHARE_WINDOW) else {
            return;
        };
        while self.late_window.front().is_some_and(|(at, _)| *at <= start) {
            self.late_window.pop_front();
        }
    }

    /// Stalled time within the window ending `now`, and how many stalls.
    fn stalled(&mut self, now: Instant) -> (Duration, usize) {
        let start = now.checked_sub(SHARE_WINDOW);
        while self
            .closed
            .front()
            .is_some_and(|(_, end)| start.is_some_and(|start| *end <= start))
        {
            self.closed.pop_front();
        }
        let within = |from: Instant, to: Instant| {
            let from = start.map_or(from, |start| from.max(start));
            to.saturating_duration_since(from)
        };
        let mut stalled = self
            .closed
            .iter()
            .map(|(from, to)| within(*from, *to))
            .sum::<Duration>();
        if let Some(open) = self.open {
            stalled += within(open, now);
        }
        (
            stalled,
            self.closed.len() + usize::from(self.open.is_some()),
        )
    }
}

/// One shard interval's counts; see [`log_summary`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct BodySummary {
    pub secs: u64,
    pub finalized: u64,
    pub body_late: u64,
    pub body_never: u64,
    pub top_leader: Option<(u32, u64)>,
    pub block_bytes_in: u64,
    pub waits: Option<BodyWaits>,
    pub late: LateBodies,
}

impl BodySummary {
    fn is_quiet(&self) -> bool {
        self.finalized == 0 && self.block_bytes_in == 0 && self.body_never == 0
    }
}

/// What [`BodyDelivery::share_signal`] tells the operator.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ShareSignal {
    /// Stalled time reached the share.
    High { stalled: Duration, stalls: usize },
    /// A warned share fell back below it.
    Ended { stalled: Duration },
}

/// A worker's body delivery counts. Consensus hosts come and go with their
/// sessions; this stays with the engine, so the hour spans them.
#[derive(Default)]
pub struct BodyDelivery(Mutex<Inner>);

impl BodyDelivery {
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A consensus host starts: a stall its predecessor left open ended.
    pub(crate) fn host_started(&self, now: Instant) {
        self.stall_ended(now);
        let mut inner = self.inner();
        inner.host_started = Some(now);
        inner.body_views.clear();
    }

    pub(crate) fn finalized(&self) {
        self.inner().finalized += 1;
    }

    /// A finalized frame's body is not held; `leader` proposed it, if known.
    pub(crate) fn body_missing(&self, leader: Option<u32>) {
        if let Some(leader) = leader {
            *self.inner().missing_by_leader.entry(leader).or_default() += 1;
        }
    }

    /// A body missing at its finalization arrived later.
    pub(crate) fn body_late(&self) {
        self.inner().body_late += 1;
    }

    /// Finalizations dropped as materialized: their bodies never came.
    pub(crate) fn body_never(&self, dropped: u64) {
        self.inner().body_never += dropped;
    }

    /// A block message of `bytes` reached the engine after `waited` inside
    /// this node, if known.
    pub(crate) fn block_in(&self, bytes: usize, waited: Option<Duration>) {
        let mut inner = self.inner();
        inner.block_bytes_in += bytes as u64;
        if let Some(waited) = waited {
            inner.longest_wait = inner.longest_wait.max(waited);
            if inner.waits.len() < MAX_WAITS {
                inner.waits.push(waited);
            }
        }
    }

    /// The first body of a proposal of `view` arrived at `now`, after
    /// `waited` inside this node, if known; `late` when a vote had given up on
    /// it or its frame had finalized. Called once per proposal.
    pub(crate) fn body_arrived(
        &self,
        now: Instant,
        view: u64,
        late: bool,
        waited: Option<Duration>,
    ) {
        let mut inner = self.inner();
        if inner.body_views.len() == MAX_BODY_VIEWS {
            inner.body_views.pop_front();
        }
        inner.body_views.push_back(view);
        if late {
            inner.late.add(waited);
            inner.late_window.push_back((now, waited));
        }
    }

    /// Those of `views` a body arrived for from a peer, by the view its
    /// header names, since the running host started.
    pub(crate) fn bodies_in(
        &self,
        views: std::ops::RangeInclusive<u64>,
    ) -> std::collections::BTreeSet<u64> {
        self.inner()
            .body_views
            .iter()
            .filter(|view| views.contains(*view))
            .copied()
            .collect()
    }

    /// The late bodies of the window ending `now`.
    pub(crate) fn late_within(&self, now: Instant) -> LateBodies {
        let mut inner = self.inner();
        inner.forget_late(now);
        let mut late = LateBodies::default();
        for (_, waited) in &inner.late_window {
            late.add(*waited);
        }
        late
    }

    /// A stall that began at `since` lasted long enough to be logged.
    pub(crate) fn stall_noted(&self, since: Instant) {
        let mut inner = self.inner();
        let catching_up = inner
            .host_started
            .is_some_and(|started| since.saturating_duration_since(started) < HOST_START_GRACE);
        if !catching_up {
            inner.open = Some(since);
        }
    }

    pub(crate) fn stall_ended(&self, now: Instant) {
        let mut inner = self.inner();
        if let Some(since) = inner.open.take() {
            inner.closed.push_back((since, now));
        }
    }

    /// This interval's counts once [`SUMMARY_EVERY`] has passed, restarting
    /// the interval. The first call starts the first interval.
    pub(crate) fn take_summary(&self, now: Instant) -> Option<BodySummary> {
        let mut inner = self.inner();
        let since = *inner.since.get_or_insert(now);
        let secs = now.saturating_duration_since(since);
        if secs < SUMMARY_EVERY {
            return None;
        }
        inner.since = Some(now);
        inner.forget_late(now);
        let top_leader = std::mem::take(&mut inner.missing_by_leader)
            .into_iter()
            .max_by_key(|(leader, missing)| (*missing, std::cmp::Reverse(*leader)));
        Some(BodySummary {
            secs: secs.as_secs(),
            finalized: std::mem::take(&mut inner.finalized),
            body_late: std::mem::take(&mut inner.body_late),
            body_never: std::mem::take(&mut inner.body_never),
            top_leader,
            block_bytes_in: std::mem::take(&mut inner.block_bytes_in),
            waits: inner.take_waits(),
            late: std::mem::take(&mut inner.late),
        })
    }

    /// Say when stalled time reaches [`SHARE_WARN`] of the last hour, again
    /// every [`SHARE_REPEAT`], and when it falls back below it.
    pub(crate) fn share_signal(&self, now: Instant) -> Option<ShareSignal> {
        let mut inner = self.inner();
        let (stalled, stalls) = inner.stalled(now);
        if stalled < SHARE_WARN {
            return inner.warned.take().map(|_| ShareSignal::Ended { stalled });
        }
        if inner
            .warned
            .is_some_and(|warned| now.saturating_duration_since(warned) < SHARE_REPEAT)
        {
            return None;
        }
        inner.warned = Some(now);
        Some(ShareSignal::High { stalled, stalls })
    }

    /// Read the running consensus host's refusal counts, `host`, at `now`:
    /// what it refused since the last read joins the window. A new host
    /// counts from zero; the refusals of the hosts before it stay.
    pub(crate) fn read_refusals(&self, now: Instant, host: Option<&Arc<Liveness>>) {
        let Some(host) = host else { return };
        let refused = host.decisions().refused;
        let mut inner = self.inner();
        let inner = &mut *inner;
        if !std::ptr::eq(inner.refusal_host.as_ptr(), Arc::as_ptr(host)) {
            inner.refusal_host = Arc::downgrade(host);
            inner.refusals_seen.clear();
        }
        for (reason, count) in &refused {
            let seen = inner.refusals_seen.get(reason).copied().unwrap_or(0);
            let new = count.saturating_sub(seen);
            if new > 0 {
                inner.refusals.push_back((now, *reason, new));
            }
        }
        inner.refusals_seen = refused;
        inner.forget_refusals(now);
    }

    /// This worker's refusals read within the window ending `now`, by
    /// reason: those [`ShareSignal::High`] at `now` is weighed against.
    pub(crate) fn refused_within(&self, now: Instant) -> Refusals {
        let mut inner = self.inner();
        inner.forget_refusals(now);
        let mut refused = Refusals::new();
        for (_, reason, n) in &inner.refusals {
            *refused.entry(*reason).or_default() += n;
        }
        refused
    }
}

/// What a consensus host reports through, kept by its owner across hosts.
#[derive(Default)]
pub struct HostReporting {
    pub delivery: Arc<BodyDelivery>,
    /// Tags the host's threads, so their lines carry the worker's `coreId`.
    pub thread_tag: Option<quil_cw_consensus::engine_host::ThreadTag>,
}

/// The running engine's mesh size on its consensus topic, as last sampled.
#[derive(Default)]
pub(crate) struct MeshPeers(Arc<AtomicUsize>);

impl MeshPeers {
    /// For the sampler; it stops once the engine is gone.
    pub(crate) fn sampler(&self) -> MeshPeerSampler {
        MeshPeerSampler(Arc::downgrade(&self.0))
    }

    /// What the summary line shows: never sampled reads `unknown`.
    pub(crate) fn shown(&self) -> String {
        match self.0.load(Ordering::Relaxed) {
            0 => "unknown".to_string(),
            sampled => (sampled - 1).to_string(),
        }
    }
}

/// Keeps an engine's [`MeshPeers`] current from wherever its p2p handle is.
#[derive(Clone, Debug, Default)]
pub struct MeshPeerSampler(Weak<AtomicUsize>);

impl MeshPeerSampler {
    /// Sample `count` until the engine is gone or the p2p layer stops.
    pub async fn run<C, F>(self, mut count: C)
    where
        C: FnMut() -> F,
        F: std::future::Future<Output = quil_types::error::Result<usize>>,
    {
        while self.0.strong_count() > 0 {
            let Ok(peers) = count().await else { return };
            if let Some(cell) = self.0.upgrade() {
                cell.store(peers.saturating_add(1), Ordering::Relaxed);
            }
            tokio::time::sleep(MESH_SAMPLE_EVERY).await;
        }
    }
}

/// One shard's interval, bounded by [`SUMMARY_EVERY`]. `mesh_peers` under 3 is
/// a thin mesh; 6 or more with `body_never` high is loss on the link or a full
/// queue; `top_leader_missing` dominant is one sender. `body_wait_max_ms` and
/// `body_wait_typical_ms` (the median) are the waits inside this node;
/// `arrived_late_held` near `arrived_late` means this node held the late bodies
/// too long itself, near 0 that they came late from the network. What no
/// sender process timed reads `unknown`. A quiet shard logs nothing.
pub(crate) fn log_summary(
    filter: &[u8],
    summary: &BodySummary,
    mesh_peers: &str,
    refused_block_not_delivered: u64,
) {
    if summary.is_quiet() && refused_block_not_delivered == 0 {
        return;
    }
    let (top_leader, top_leader_missing) = summary
        .top_leader
        .map_or_else(|| ("none".to_string(), 0), |(l, n)| (l.to_string(), n));
    tracing::info!(filter = %hex::encode(filter), secs = summary.secs, mesh_peers = %mesh_peers,
        finalized = summary.finalized, body_late = summary.body_late,
        body_never = summary.body_never, refused_block_not_delivered, top_leader = %top_leader,
        top_leader_missing, block_bytes_in = summary.block_bytes_in,
        body_wait_max_ms = %wait_shown(summary.waits.map(|waits| waits.longest)),
        body_wait_typical_ms = %wait_shown(summary.waits.map(|waits| waits.typical)),
        arrived_late = summary.late.arrived, arrived_late_timed = summary.late.timed,
        arrived_late_held = %summary.late.held_shown(),
        "app shard body delivery summary");
}

/// Which of this node's parts to check, by the [`leading_cause`] of this worker's
/// refusals in the window, `refused`, and by where the window's `late` bodies waited.
fn share_action(refused: &Refusals, late: &LateBodies) -> &'static str {
    let not_delivered = refused.get(BLOCK_NOT_DELIVERED).copied().unwrap_or(0);
    match leading_cause(refused) {
        None | Some(Cause::Link) if late.held_here(not_delivered) => HOST_ACTION,
        None => NO_REFUSAL_ACTION,
        Some(Cause::Link) => LINK_ACTION,
        Some(Cause::GlobalView) => GLOBAL_ACTION,
        Some(Cause::Apply) => DISK_ACTION,
        Some(Cause::Records) => RECORDS_ACTION,
        Some(Cause::ProofWorker) => PROOF_WORKER_ACTION,
        Some(Cause::Store) => STORE_ACTION,
        Some(Cause::Limit) => LIMIT_ACTION,
        Some(Cause::ParentChecks) => PARENT_CHECKS_ACTION,
        Some(Cause::SlowCalls) => SLOW_CALLS_ACTION,
        Some(Cause::Late) => LATE_ACTION,
        Some(Cause::Other) => OTHER_ACTION,
    }
}

/// `<reason> <count> of <all refusals>`, or `none`: each reason of the cause
/// [`share_action`] advises on, the commonest first.
fn refused_mostly(refused: &Refusals) -> String {
    let Some(leading) = leading_cause(refused) else {
        return "none".to_string();
    };
    let mut reasons: Vec<_> = refused
        .iter()
        .filter(|(reason, _)| cause(reason) == leading)
        .collect();
    reasons.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
    let reasons: Vec<_> = reasons
        .iter()
        .map(|(reason, n)| format!("{reason} {n}"))
        .collect();
    let all = refused.values().sum::<u64>();
    format!("{} of {all}", reasons.join(", "))
}

/// `refused` counts this worker's refusals in the same window as `signal`, and
/// `late` its late bodies.
pub(crate) fn log_share(
    filter: &[u8],
    signal: &ShareSignal,
    refused: &Refusals,
    late: &LateBodies,
) {
    match signal {
        ShareSignal::High { stalled, stalls } => {
            let block_not_delivered = refused.get(BLOCK_NOT_DELIVERED).copied().unwrap_or(0);
            tracing::warn!(
                filter = %hex::encode(filter), stalled_secs = stalled.as_secs(),
                window_secs = SHARE_WINDOW.as_secs(), stalls,
                refused_mostly = %refused_mostly(refused),
                refused_block_not_delivered = block_not_delivered,
                refused_other = refused.values().sum::<u64>() - block_not_delivered,
                arrived_late = late.arrived, arrived_late_timed = late.timed,
                arrived_late_held = %late.held_shown(),
                scope = "this node", action = share_action(refused, late),
                "finalized app frames stalled on this worker for over 1% of the last hour; \
                 its seat signs little during a stall"
            )
        }
        ShareSignal::Ended { stalled } => tracing::info!(
            filter = %hex::encode(filter), stalled_secs = stalled.as_secs(),
            window_secs = SHARE_WINDOW.as_secs(),
            "finalized app frames stalled on this worker for under 1% of the last hour again"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outage::test_logs::CapturedLogs;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn stall(delivery: &BodyDelivery, from: Instant, for_secs: u64) {
        delivery.stall_noted(from);
        delivery.stall_ended(from + secs(for_secs));
    }

    /// At most 12 lines per shard per hour however busy the shard, each
    /// reporting only its own interval.
    #[test]
    fn the_summary_is_bounded_per_shard_interval_and_reports_each_interval_once() {
        let delivery = BodyDelivery::default();
        let start = Instant::now();
        assert_eq!(delivery.take_summary(start), None);
        let mut lines = 0;
        for tick in 1..=3600 {
            delivery.finalized();
            delivery.block_in(1000, None);
            if let Some(summary) = delivery.take_summary(start + secs(tick)) {
                lines += 1;
                assert_eq!(summary.finalized, 300, "{tick}");
                assert_eq!(summary.block_bytes_in, 300_000, "{tick}");
                assert_eq!(summary.secs, 300);
            }
        }
        assert_eq!(lines, 12, "lines per shard per hour");
    }

    #[test]
    fn the_summary_names_the_leader_with_the_most_missing_bodies() {
        let delivery = BodyDelivery::default();
        let start = Instant::now();
        delivery.take_summary(start);
        for leader in [Some(3), Some(5), Some(5), None] {
            delivery.body_missing(leader);
        }
        delivery.body_late();
        delivery.body_never(2);
        let summary = delivery.take_summary(start + SUMMARY_EVERY).unwrap();
        assert_eq!(summary.top_leader, Some((5, 2)));
        assert_eq!((summary.body_late, summary.body_never), (1, 2));
        let next = delivery.take_summary(start + SUMMARY_EVERY * 2).unwrap();
        assert_eq!(next.top_leader, None, "an interval starts empty");
        assert_eq!((next.body_late, next.body_never), (0, 0));
    }

    #[test]
    fn the_summary_line_carries_every_field_and_a_quiet_shard_logs_none() {
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        log_summary(&[0xab], &BodySummary::default(), "7", 0);
        assert!(logs.lines_with("body delivery summary").is_empty());
        let summary = BodySummary {
            secs: 300,
            finalized: 30,
            body_late: 2,
            body_never: 1,
            top_leader: Some((4, 3)),
            block_bytes_in: 9000,
            waits: Some(BodyWaits {
                longest: secs(8),
                typical: Duration::from_millis(40),
            }),
            late: LateBodies {
                arrived: 3,
                timed: 2,
                held: 1,
            },
        };
        log_summary(&[0xab], &summary, "7", 5);
        let line = logs.lines_with("app shard body delivery summary");
        assert_eq!(line.len(), 1, "{line:?}");
        for field in [
            "INFO",
            "filter=ab",
            "secs=300",
            "mesh_peers=7",
            "finalized=30",
            "body_late=2",
            "body_never=1",
            "refused_block_not_delivered=5",
            "top_leader=4",
            "top_leader_missing=3",
            "block_bytes_in=9000",
            "body_wait_max_ms=8000",
            "body_wait_typical_ms=40",
            "arrived_late=3",
            "arrived_late_timed=2",
            "arrived_late_held=1",
        ] {
            assert!(line[0].contains(field), "{field}: {}", line[0]);
        }
    }

    /// 1% of the hour warns, a little less does not, and it ends as time
    /// passes: an anomaly's start, bounded repeats and its end.
    #[test]
    fn the_share_warns_at_one_percent_of_the_hour_repeats_bounded_and_ends() {
        let delivery = BodyDelivery::default();
        let start = Instant::now();
        let at = |s| start + secs(s);
        stall(&delivery, at(10), 35);
        assert_eq!(delivery.share_signal(at(100)), None, "35 s is under 1%");
        stall(&delivery, at(200), 1);
        assert_eq!(
            delivery.share_signal(at(300)),
            Some(ShareSignal::High {
                stalled: secs(36),
                stalls: 2
            })
        );
        assert_eq!(delivery.share_signal(at(301)), None);
        stall(&delivery, at(1000), 40);
        assert_eq!(delivery.share_signal(at(1800)), None, "within the repeat");
        assert_eq!(
            delivery.share_signal(at(2100)),
            Some(ShareSignal::High {
                stalled: secs(76),
                stalls: 3
            })
        );
        // The first stall has left the hour; the rest are still over 1%.
        assert_eq!(delivery.share_signal(at(3800)), None);
        assert_eq!(
            delivery.share_signal(at(4700)),
            Some(ShareSignal::Ended { stalled: secs(0) })
        );
        assert_eq!(delivery.share_signal(at(4701)), None);
    }

    #[test]
    fn a_stall_still_open_counts_and_one_leaving_the_hour_counts_in_part() {
        let delivery = BodyDelivery::default();
        let start = Instant::now();
        delivery.stall_noted(start + secs(10));
        assert_eq!(delivery.share_signal(start + secs(30)), None);
        assert!(matches!(
            delivery.share_signal(start + secs(46)),
            Some(ShareSignal::High { .. })
        ));
        delivery.stall_ended(start + secs(70));
        // 60 s long; 25 s of it is left in the hour ending at 3645 s.
        let (stalled, stalls) = delivery.inner().stalled(start + secs(3645));
        assert_eq!((stalled, stalls), (secs(25), 1));
    }

    /// Restarts and session starts bring most stalls on healthy nodes: they
    /// do not count, and a stall the old host left open ends with it.
    #[test]
    fn a_stall_in_a_hosts_catch_up_takes_no_share() {
        let delivery = BodyDelivery::default();
        let start = Instant::now();
        delivery.host_started(start);
        stall(&delivery, start + secs(60), 400);
        assert_eq!(delivery.share_signal(start + secs(500)), None);
        stall(&delivery, start + HOST_START_GRACE, 40);
        assert!(delivery
            .share_signal(start + HOST_START_GRACE + secs(50))
            .is_some());

        let delivery = BodyDelivery::default();
        delivery.stall_noted(start);
        delivery.host_started(start + secs(40));
        assert_eq!(
            delivery.inner().stalled(start + secs(100)),
            (secs(40), 1),
            "closed when the host stopped"
        );
    }

    /// The advice follows the reason refused most in the window: a missing
    /// body the link, an unreadable parent or GLOBAL anchor this node's
    /// GLOBAL view, a parent frame not applied yet the disk, any other reason
    /// by its name.
    #[test]
    fn the_share_warning_routes_its_advice_by_the_hours_commonest_refusal() {
        use crate::app_stall::PARENT_UNAVAILABLE;
        let mix = |counts: &[(&'static str, u64)]| counts.iter().copied().collect::<Refusals>();
        let none = LateBodies::default();
        assert_eq!(share_action(&mix(&[]), &none), NO_REFUSAL_ACTION);
        assert_eq!(
            share_action(
                &mix(&[(BLOCK_NOT_DELIVERED, 3), ("not at the parent frame", 2)]),
                &none
            ),
            LINK_ACTION
        );
        for reason in [
            PARENT_UNAVAILABLE,
            "anchored GLOBAL frame missing",
            "anchored GLOBAL frame not here yet",
        ] {
            assert_eq!(
                share_action(&mix(&[(reason, 3), (BLOCK_NOT_DELIVERED, 2)]), &none),
                GLOBAL_ACTION,
                "{reason}"
            );
        }
        for reason in [
            "not at the parent frame",
            "covered shard data not staged",
            "no state to check proposals against",
        ] {
            assert!(
                share_action(&mix(&[(reason, 3), (BLOCK_NOT_DELIVERED, 2)]), &none) == DISK_ACTION,
                "an unapplied parent frame points at the disk: {reason}"
            );
        }
        // A lasting fault of this node, or a record it lacks. Control:
        // `QUIL_MUTATION_SHARE_NAMES_NO_FAULT`.
        for (reason, action) in [
            (PARENT_PROOF_WORKER_FAILED, PROOF_WORKER_ACTION),
            (CHECKPOINT_PROOF_WORKER_FAILED, PROOF_WORKER_ACTION),
            (PARENT_STORE_FAULT, STORE_ACTION),
            (crate::cw_app_seams::RECORDS_UNREADABLE, STORE_ACTION),
            (crate::cw_app_seams::ANCHOR_UNREADABLE, STORE_ACTION),
            (PARENT_EXECUTION_LIMITED, LIMIT_ACTION),
            (PARENT_FAILS_CHECKS, PARENT_CHECKS_ACTION),
            (crate::cw_app_seams::FEE_TOTAL_NOT_HELD, RECORDS_ACTION),
            (crate::cw_app_seams::SETTLEMENTS_NOT_HELD, RECORDS_ACTION),
            (crate::cw_app_seams::ACCUMULATOR_NOT_HELD, RECORDS_ACTION),
            (crate::cw_app_seams::SPENDS_NOT_HELD, RECORDS_ACTION),
        ] {
            assert_eq!(
                share_action(&mix(&[(reason, 3), (BLOCK_NOT_DELIVERED, 2)]), &none),
                action,
                "{reason}"
            );
        }
        for reason in [NO_CALL_SLOT, CALL_OUTLASTED_VIEW] {
            assert!(
                share_action(&mix(&[(reason, 3), (BLOCK_NOT_DELIVERED, 2)]), &none)
                    == SLOW_CALLS_ACTION,
                "share_slow_calls_unnamed: {reason}"
            );
        }
        // Views this node came to too late blame no call of its own.
        for reason in [BRIEF_SLOT_WAIT, BRIEF_CALL, REACHED_TOO_LATE] {
            assert!(
                share_action(&mix(&[(reason, 3), (BLOCK_NOT_DELIVERED, 2)]), &none) == LATE_ACTION,
                "share_late_views_unnamed: {reason}"
            );
        }
        let bodies = mix(&[
            (BLOCK_AFTER_VIEW, 2),
            (BLOCK_NOT_DELIVERED, 1),
            (NO_CALL_SLOT, 2),
        ]);
        assert_eq!(share_action(&bodies, &none), LINK_ACTION);
        assert_eq!(
            share_action(
                &mix(&[("digest mismatch", 3), (BLOCK_NOT_DELIVERED, 2)]),
                &none
            ),
            OTHER_ACTION
        );
        assert_eq!(
            refused_mostly(&mix(&[(PARENT_UNAVAILABLE, 2), (BLOCK_NOT_DELIVERED, 2)])),
            "block not delivered 2 of 4",
            "a tie goes to the first by name"
        );
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let high = ShareSignal::High {
            stalled: secs(40),
            stalls: 2,
        };
        log_share(
            &[1],
            &high,
            &mix(&[(PARENT_UNAVAILABLE, 10), (BLOCK_NOT_DELIVERED, 2)]),
            &none,
        );
        let warned = logs.lines_with("over 1% of the last hour");
        assert_eq!(warned.len(), 1);
        for field in [
            "WARN",
            "stalled_secs=40",
            "refused_mostly=parent unavailable 10 of 12",
            "refused_block_not_delivered=2",
            "refused_other=10",
            "archive connection still failing",
        ] {
            assert!(warned[0].contains(field), "{field}: {}", warned[0]);
        }
        log_share(&[1], &high, &mix(&[]), &none);
        let warned = logs.lines_with("over 1% of the last hour");
        assert!(warned[1].contains("refused_mostly=none"), "{}", warned[1]);
        assert!(warned[1].contains("refused_other=0"), "{}", warned[1]);
        log_share(
            &[1],
            &ShareSignal::Ended { stalled: secs(1) },
            &mix(&[]),
            &none,
        );
        assert!(logs.lines_with("under 1% of the last hour")[0].contains("INFO"));
    }

    /// Two reasons of one cause lead together over a commoner single reason,
    /// in the advice and in the reasons named; half of all is not most.
    #[test]
    fn refusals_are_weighed_by_cause_not_by_the_commonest_reason() {
        let none = LateBodies::default();
        let slow = |n, other| {
            Refusals::from([
                (NO_CALL_SLOT, n),
                (CALL_OUTLASTED_VIEW, 3),
                ("digest mismatch", other),
            ])
        };
        let split = slow(3, 4);
        assert!(
            share_action(&split, &none) == SLOW_CALLS_ACTION,
            "share_advice_by_one_reason"
        );
        assert_eq!(
            refused_mostly(&split),
            "view ended waiting for a call slot 3, view ended while the call ran 3 of 10"
        );
        assert!(mostly_slow_calls(&split));
        let half = slow(3, 6);
        assert!(!mostly_slow_calls(&half), "half_is_not_most");
        assert_eq!(share_action(&half, &none), OTHER_ACTION);
        assert!(!mostly_slow_calls(&Refusals::new()));
        assert!(names_calls(&slow(0, 9)));
        assert!(names_calls(&Refusals::from([(BRIEF_CALL, 1)])));
        let others = Refusals::from([("digest mismatch", 9), (REACHED_TOO_LATE, 9)]);
        assert!(!names_calls(&others));
        // Another cause's reasons are summed the same way.
        let apply = Refusals::from([
            ("not at the parent frame", 3),
            ("covered shard data not staged", 2),
            (BLOCK_NOT_DELIVERED, 4),
        ]);
        assert_eq!(share_action(&apply, &none), DISK_ACTION);
    }

    /// Unrelated reasons do not add up against a cause with its own advice, but
    /// each still counts where the share of all refusals is asked.
    #[test]
    fn unrelated_reasons_lead_only_by_the_commonest_of_them() {
        let none = LateBodies::default();
        let split = Refusals::from([
            ("digest mismatch", 2),
            ("fee vote out of range", 2),
            (BLOCK_NOT_DELIVERED, 3),
        ]);
        assert!(
            share_action(&split, &none) == LINK_ACTION,
            "unrelated_reasons_outvote_the_link"
        );
        assert_eq!(refused_mostly(&split), "block not delivered 3 of 7");
        let one = Refusals::from([("digest mismatch", 4), (BLOCK_NOT_DELIVERED, 3)]);
        assert!(
            share_action(&one, &none) == OTHER_ACTION,
            "the_commonest_reason_does_not_lead"
        );
        assert_eq!(refused_mostly(&one), "digest mismatch 4 of 7");
        // 3 of 7 is not most, whether the other 4 are one reason or two.
        for others in [
            vec![("digest mismatch", 4)],
            vec![("digest mismatch", 2), ("fee vote out of range", 2)],
        ] {
            let mut refused = Refusals::from([(NO_CALL_SLOT, 3)]);
            refused.extend(others);
            assert!(
                !mostly_slow_calls(&refused),
                "the_total_lost_refusals: {refused:?}"
            );
        }
    }

    /// Each host's refusals join the window once, a new host counting from
    /// zero, and leave it with the hour.
    #[test]
    fn refusals_join_the_window_once_per_host_and_leave_it_with_the_hour() {
        use quil_cw_consensus::adapters::Step;
        let delivery = BodyDelivery::default();
        let start = Instant::now();
        let at = |s| start + secs(s);
        let refuse = |host: &Liveness, view, reason| {
            host.note(Step::Verify, view, reason, "");
            host.settle(Step::Verify, view, false);
        };
        delivery.read_refusals(at(0), None);
        assert!(delivery.refused_within(at(0)).is_empty());
        let first = Arc::new(Liveness::default());
        refuse(&first, 1, "not at the parent frame");
        refuse(&first, 2, "not at the parent frame");
        delivery.read_refusals(at(10), Some(&first));
        delivery.read_refusals(at(20), Some(&first));
        assert_eq!(
            delivery.refused_within(at(20)),
            Refusals::from([("not at the parent frame", 2)]),
            "read once"
        );
        let second = Arc::new(Liveness::default());
        refuse(&second, 1, "not at the parent frame");
        refuse(&second, 2, BLOCK_NOT_DELIVERED);
        drop(first);
        delivery.read_refusals(at(1000), Some(&second));
        assert_eq!(
            delivery.refused_within(at(1000)),
            Refusals::from([("not at the parent frame", 3), (BLOCK_NOT_DELIVERED, 1)]),
            "a new host counts from zero"
        );
        assert_eq!(
            delivery.refused_within(at(3610)),
            Refusals::from([("not at the parent frame", 1), (BLOCK_NOT_DELIVERED, 1)]),
            "the first host's refusals left the hour"
        );
        assert!(delivery.refused_within(at(4600)).is_empty());
    }

    /// The one summary of what `arrive` counts.
    fn summary_of(arrive: impl Fn(&BodyDelivery, Instant)) -> (BodySummary, String) {
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let delivery = BodyDelivery::default();
        let start = Instant::now();
        delivery.take_summary(start);
        arrive(&delivery, start);
        let summary = delivery.take_summary(start + SUMMARY_EVERY).unwrap();
        log_summary(&[1], &summary, "7", 0);
        let line = logs.lines_with("app shard body delivery summary").remove(0);
        (summary, line)
    }

    #[test]
    fn a_late_body_held_inside_this_node_is_counted_as_held() {
        let (summary, line) = summary_of(|delivery, now| {
            for waited in [Duration::from_millis(20), Duration::from_millis(30)] {
                delivery.block_in(10, Some(waited));
                delivery.body_arrived(now, 1, false, Some(waited));
            }
            delivery.block_in(10, Some(BODY_WAIT));
            delivery.body_arrived(now, 2, true, Some(BODY_WAIT));
        });
        assert_eq!(summary.late.held, 1, "a late body held inside is counted");
        for field in [
            "body_wait_max_ms=6000",
            "body_wait_typical_ms=30",
            "arrived_late=1",
            "arrived_late_held=1",
        ] {
            assert!(line.contains(field), "{field}: {line}");
        }
    }

    #[test]
    fn a_body_late_from_the_network_is_not_counted_as_held() {
        let quick = Some(Duration::from_millis(20));
        let (summary, line) = summary_of(|delivery, now| {
            delivery.block_in(10, quick);
            delivery.body_arrived(now, 1, true, quick);
        });
        assert_eq!(
            (summary.late.arrived, summary.late.timed),
            (1, 1),
            "it came late"
        );
        assert_eq!(summary.late.held, 0, "a body late on the link is not held");
        assert!(line.contains("arrived_late_held=0"), "{line}");
    }

    #[test]
    fn a_body_from_a_process_that_sends_no_stamp_reads_unknown() {
        let (_, line) = summary_of(|delivery, now| {
            delivery.block_in(10, None);
            delivery.body_arrived(now, 1, true, None);
        });
        for field in [
            "body_wait_max_ms=unknown",
            "body_wait_typical_ms=unknown",
            "arrived_late=1",
            "arrived_late_timed=0",
            "arrived_late_held=unknown",
        ] {
            assert!(line.contains(field), "no stamp is unknown, {field}: {line}");
        }
    }

    /// Waits inside this node point at its load only when they explain most
    /// of the late bodies; else, and with no stamps, the advice stays with
    /// the link. Another commonest refusal keeps its own advice.
    #[test]
    fn the_share_warning_blames_the_host_only_for_bodies_it_held() {
        let refused = Refusals::from([(BLOCK_NOT_DELIVERED, 4)]);
        let late = |waits: &[Option<Duration>]| {
            let delivery = BodyDelivery::default();
            let now = Instant::now();
            for waited in waits {
                delivery.body_arrived(now, 1, true, *waited);
            }
            assert_eq!(
                delivery.late_within(now + SHARE_WINDOW),
                LateBodies::default(),
                "late bodies leave the window with the hour"
            );
            let delivery = BodyDelivery::default();
            for waited in waits {
                delivery.body_arrived(now, 1, true, *waited);
            }
            delivery.late_within(now)
        };
        let (held, quick) = (Some(secs(9)), Some(secs(1)));
        let held_three = late(&[held, held, held, quick]);
        assert!(
            share_action(&refused, &held_three) == HOST_ACTION,
            "held bodies point at the host"
        );
        assert!(share_action(&Refusals::new(), &held_three) == HOST_ACTION);
        for (waits, why) in [
            (vec![quick; 4], "late on the link"),
            (vec![held, held], "half never came or came late"),
            (vec![None; 4], "waits not known"),
        ] {
            assert!(
                share_action(&refused, &late(&waits)) == LINK_ACTION,
                "the link keeps its advice: {why}"
            );
        }
        let other = Refusals::from([("digest mismatch", 9), (BLOCK_NOT_DELIVERED, 2)]);
        assert_eq!(share_action(&other, &held_three), OTHER_ACTION);

        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let high = ShareSignal::High {
            stalled: secs(40),
            stalls: 2,
        };
        log_share(&[1], &high, &refused, &held_three);
        let warned = logs.lines_with("over 1% of the last hour").remove(0);
        for field in ["arrived_late=4", "arrived_late_held=3", "machine's load"] {
            assert!(warned.contains(field), "{field}: {warned}");
        }
    }

    /// Each view counts once, only the asked ones do, and a new host starts
    /// from none.
    #[test]
    fn the_views_bodies_arrived_for_are_counted_once_each() {
        let delivery = BodyDelivery::default();
        let now = Instant::now();
        for view in [3, 5, 5, 6, 40] {
            delivery.body_arrived(now, view, false, None);
        }
        assert_eq!(delivery.bodies_in(5..=20), [5, 6].into());
        delivery.host_started(now);
        assert!(delivery.bodies_in(0..=100).is_empty());
        for view in 0..1000 {
            delivery.body_arrived(now, view, false, None);
        }
        assert_eq!(delivery.bodies_in(0..=1000).len(), MAX_BODY_VIEWS);
    }

    #[tokio::test(start_paused = true)]
    async fn the_mesh_sampler_keeps_the_count_and_stops_with_the_engine() {
        let mesh = MeshPeers::default();
        assert_eq!(mesh.shown(), "unknown");
        let calls = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(mesh.sampler().run({
            let calls = calls.clone();
            move || {
                let calls = calls.clone();
                async move { Ok(calls.fetch_add(1, Ordering::SeqCst)) }
            }
        }));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(mesh.shown(), "0", "a sampled empty mesh is not unknown");
        tokio::time::sleep(MESH_SAMPLE_EVERY).await;
        assert_eq!(mesh.shown(), "1");
        drop(mesh);
        tokio::time::sleep(MESH_SAMPLE_EVERY * 2).await;
        task.await.unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the engine's end stops the sampling"
        );

        let failing = MeshPeers::default();
        failing
            .sampler()
            .run(|| async { Err::<usize, _>(quil_types::error::QuilError::P2p("stopped".into())) })
            .await;
        assert_eq!(failing.shown(), "unknown", "a stopped p2p layer ends it");
    }
}
