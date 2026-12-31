//! Private execution of one selected application parent.
//!
//! Simplex may select a parent that is notarized but not finalized, and so not
//! yet materialized anywhere; every later leader must extend it. The canonical
//! engine executes a frame only after finalization, so without this a shard
//! stalls on such a parent. This executes exactly one parent, a validated child
//! of the materialized tip, in a private branch over the member's stores, and
//! lets the leader build and voters check its child against that branch. It
//! never publishes: finalization still executes the parent canonically.
use super::*;
use crate::cw_app_seams::{
    app_frame_digest, decode_app_frame, AppReadinessCheck, AppRequestsRootCheck,
};
use crate::cw_app_seams::{PRE_STATE_DIFFERS, RECORDS_UNREADABLE};
use quil_cw_consensus::adapters::{digest_from_identity, BlockStore, Digest};
use quil_cw_consensus::handoff::automaton::{parent_fault, PARENT_EXECUTION_LIMITED};
use quil_types::proto::global::AppShardFrame;

use crate::private_wide::{HostSlot, WideSlots};
use quil_execution::verification_scope::{VerdictPin, VerificationScope};
use quil_forest::{execution_clock, ExecutionView};

#[path = "app_parent_reaper.rs"]
mod reaper;

/// Unfinalized frames above the materialized tip one private execution may
/// cover.
const MAX_PRIVATE_CHAIN: usize = 8;

/// [`AppParentExecutor::extendable`] verdicts kept, by view, parent and
/// materialized height. A leader asks about a few views per turn.
const EXTENDABLE_VERDICTS: usize = 32;

/// A selected parent whose stored ancestry does not reach the materialized
/// tip within [`MAX_PRIVATE_CHAIN`] frames, so no member can build on it, or
/// (judged as a nullified parent) reaches it only at that limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Refused {
    /// The parent's height above the materialized tip.
    depth: u64,
}

/// One validated unfinalized frame: `(digest, frame number, exact bytes)`.
pub(crate) type ChainBody = (Digest, u64, Vec<u8>);

/// Bodies one walk down an unfinalized chain tries at most, alternates
/// included: a block store keeps a body per sending member under a digest
/// ([`BlockStore::candidates`]), and bodies sharing a digest could otherwise
/// branch the walk at every frame.
const MAX_WALKED_BODIES: usize = 64;

/// What a body must pass before a walk takes it, besides its place in the
/// chain: given the frame and whether it is the materialized tip's child.
type BodyCheck<'a> = &'a dyn Fn(&AppShardFrame, bool) -> Result<()>;

/// One walk down an unfinalized chain ([`AppParentExecutor::walk_chain`]).
struct ChainWalk<'a> {
    blocks: &'a BlockStore,
    tip: &'a Tip,
    parent_view: u64,
    check: BodyCheck<'a>,
    /// The frames taken so far, the selected parent first.
    chain: Vec<AppShardFrame>,
    bodies: Vec<ChainBody>,
    /// The selected parent's height above the tip, once a body showed it.
    depth: Option<u64>,
    /// Bodies the walk may still try.
    budget: usize,
}

/// Proposal validation (output, committee, storage attestation, structure).
pub(crate) type ProposalValidation = Arc<dyn Fn(&AppShardFrame) -> Result<bool> + Send + Sync>;

/// Pending-message copy bounds for a private leader (as for GLOBAL proposals).
pub(super) const PRIVATE_PARENT_MESSAGE_BYTES: usize = 8 << 20;
pub(super) const PRIVATE_PARENT_MESSAGE_ITEMS: usize = 100_000;

fn unavailable(message: impl Into<String>) -> QuilError {
    QuilError::ExecutionUnavailable(message.into())
}

/// [`unavailable`] only until canonical execution under way ends.
fn executing(message: impl Into<String>) -> QuilError {
    QuilError::ParentExecuting(message.into())
}

/// The error of a selected parent whose body, as held here, is no parent.
fn invalid_parent(message: impl Into<String>) -> QuilError {
    QuilError::SelectedParentInvalid(message.into())
}

/// The reasons of a frame's checks that say what this node lacks, not that the
/// frame fails them: its parent frame, its GLOBAL anchor, its own state, or its
/// own record of a recent frame.
const CHECK_WAITS: [&str; 9] = [
    "not at the parent frame",
    "anchored GLOBAL frame missing",
    "anchored GLOBAL frame not here yet",
    "requests root not computable",
    crate::cw_app_seams::FEE_TOTAL_NOT_HELD,
    crate::cw_app_seams::SETTLEMENTS_NOT_HELD,
    crate::cw_app_seams::ACCUMULATOR_NOT_HELD,
    crate::cw_app_seams::SPENDS_NOT_HELD,
    RECORDS_UNREADABLE,
];

/// The error of a selected parent whose check failed for `reason`: a wait for
/// what this node lacks ([`CHECK_WAITS`]), a limit its branch stopped at
/// ([`names_limit`]), else a parent that fails it.
fn parent_check_failed(reason: &str, detail: &str) -> QuilError {
    let why = format!("selected parent fails proposal validation: {reason} ({detail})");
    if CHECK_WAITS.contains(&reason) {
        unavailable(why)
    } else if reason == PARENT_EXECUTION_LIMITED {
        QuilError::ExecutionLimited(why)
    } else {
        invalid_parent(why)
    }
}

/// `error` of a private execution in the branch of `overlay`, or of a read of
/// its result, as [`QuilError::ExecutionLimited`] where it names a limit the
/// branch stopped at, which reaches here as an error of the store.
fn limited(overlay: &quil_forest::ExecutionOverlay, error: QuilError) -> QuilError {
    match error {
        QuilError::Store(why) | QuilError::ExecutionUnavailable(why)
            if overlay.refused_by_limit(&why) =>
        {
            QuilError::ExecutionLimited(why)
        }
        error => error,
    }
}

/// `check`, which reads the branch of `overlay`, naming the limit that the
/// branch stopped at where the refusal rests on its state or records: a root
/// computed over a failed read differs from any.
fn names_limit(
    check: AppRequestsRootCheck,
    overlay: Arc<quil_forest::ExecutionOverlay>,
) -> AppRequestsRootCheck {
    Arc::new(move |frame: &AppShardFrame| {
        check(frame).map_err(|(reason, detail)| {
            match overlay
                .limit_met()
                .filter(|_| [PRE_STATE_DIFFERS, RECORDS_UNREADABLE].contains(&reason))
            {
                Some(limit) => (
                    PARENT_EXECUTION_LIMITED,
                    format!("{reason}: {detail}; {limit}"),
                ),
                None => (reason, detail),
            }
        })
    })
}

impl PrivateAppParent {
    /// `error` of a read of this parent's branch, named by [`limited`].
    pub(crate) fn limited(&self, error: QuilError) -> QuilError {
        limited(self._branch.overlay(), error)
    }
}

/// The error of a private execution as [`QuilError::Store`] when it waits for
/// a record this node's store failed to give: no wait ends that. Every choice
/// between bodies is made before this, on the wait.
fn stored_fault(error: QuilError) -> QuilError {
    match error {
        QuilError::ExecutionUnavailable(why)
            if why.contains(crate::frame_validator::STORE_READ_FAILED) =>
        {
            QuilError::Store(why)
        }
        error => error,
    }
}

/// The error of a selected parent whose proposal validation ended in `error`.
/// The validator reports a GLOBAL frame this node does not hold, and a
/// timestamp ahead of its clock, as refusals. Its other callers rely on that;
/// for a selected parent they are waits ([`refuses_frame`]).
///
/// [`refuses_frame`]: crate::prover_tree_syncer::refuses_frame
fn parent_validation_failed(error: QuilError) -> QuilError {
    match error {
        QuilError::Crypto(_) | QuilError::InvalidArgument(_)
            if !crate::prover_tree_syncer::refuses_frame(&error) =>
        {
            unavailable(error.to_string())
        }
        error => error,
    }
}

/// The error to report of two bodies held under one digest: the first, but a
/// wait before a lasting fault, as the body that waits may yet be taken.
fn wait_before_fault(first: QuilError, next: QuilError) -> QuilError {
    if parent_fault(&first).is_some() && parent_fault(&next).is_none() {
        next
    } else {
        first
    }
}

/// What executing one coin delivery, and one frame, adds to a branch.
const DELIVERY_DELTA_BYTES: usize = 34_400;
const FRAME_DELTA_BYTES: usize = 480_000;
/// A chain expected to add more than this executes under [`wide_branch_limits`]:
/// half a single frame's limit, as the expectation counts deliveries only.
const NARROW_DELTA_BYTES: usize = 32 << 20;

/// Delta bytes a test bounds one frame by, and the expected delta above which
/// it has a chain execute under wide limits; 0 for the real ones. For tests
/// that run in a process of their own (nextest).
#[cfg(test)]
static TEST_FRAME_DELTA: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_NARROW_DELTA: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn narrow_delta_bytes() -> usize {
    #[cfg(test)]
    {
        let bytes = TEST_NARROW_DELTA.load(std::sync::atomic::Ordering::SeqCst);
        if bytes > 0 {
            return bytes;
        }
    }
    NARROW_DELTA_BYTES
}

/// Where a private execution stands, for the tests that act there.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// The chain is walked; its proofs are verified next.
    Proofs,
    /// The view is captured next.
    Capture,
    /// The chain's frame at this offset executes next.
    Frame(usize),
    /// The view is released; the operations left are verified next.
    Residual,
}

/// What a test does at each [`Step`].
#[cfg(test)]
type AtStep = Arc<dyn Fn(Step) + Send + Sync>;

/// How long proof verifications may hold a chain's view in all, for a node
/// without a proof worker to size it by.
const DEFAULT_HOLD_WINDOW: Duration = Duration::from_secs(3_600);

/// The limits of a branch that holds a host slot: [`MAX_PRIVATE_CHAIN`]
/// frames' work, which is what a slot is charged for, however few frames do
/// it. No frame of the chain is held to one frame's share: a quorum certified
/// each, canonical execution takes it without a limit, and one refused here
/// would leave its committee unable to vote on any child of it.
fn wide_branch_limits() -> quil_execution::ExecutionBranchLimits {
    let mut limits = private_branch_limits();
    let overlay = &mut limits.state.overlay;
    overlay.max_delta_bytes *= MAX_PRIVATE_CHAIN;
    overlay.max_delta_entries *= MAX_PRIVATE_CHAIN;
    overlay.max_read_bytes *= MAX_PRIVATE_CHAIN as u64;
    overlay.max_read_operations *= MAX_PRIVATE_CHAIN as u64;
    limits
}

pub(crate) fn private_branch_limits() -> quil_execution::ExecutionBranchLimits {
    #[allow(unused_mut)] // A test bounds it lower.
    let mut limits = quil_execution::ExecutionBranchLimits {
        state: quil_hypergraph::ExecutionForkLimits {
            overlay: quil_forest::OverlayLimits {
                max_delta_bytes: 64 << 20,
                max_delta_entries: 500_000,
                max_record_bytes: 16 << 20,
                max_read_bytes: 512 << 20,
                max_read_operations: 10_000_000,
                max_cursors: 128,
            },
            max_metadata_entries: 100_000,
            max_metadata_bytes: 64 << 20,
        },
        registry: quil_execution::RegistryLimits {
            max_vertices: 100_000,
            max_record_bytes: 4 << 20,
            max_input_bytes: 128 << 20,
            max_cache_entries: 1_000_000,
            max_cache_bytes: 128 << 20,
        },
        max_summary_rebuilds: 10_000,
    };
    #[cfg(test)]
    {
        let bytes = TEST_FRAME_DELTA.load(std::sync::atomic::Ordering::SeqCst);
        if bytes > 0 {
            limits.state.overlay.max_delta_bytes = bytes;
        }
    }
    limits
}

/// One executed, unpublished parent. Holding it pins the branch's read view;
/// the executor drops it once canonical materialization passes its base.
pub struct PrivateAppParent {
    pub(crate) frame: AppShardFrame,
    pub(crate) digest: Digest,
    pub(crate) view: u64,
    /// Materialized height the parent extends.
    pub(crate) base: u64,
    /// The parent's height, materialized in the branch.
    pub(crate) frame_number: u64,
    /// Whether each unfinalized frame between the base and the parent (oldest
    /// first) carried no requests: they count toward a session's drain.
    pub(crate) request_free_below: Vec<bool>,
    /// The bodies of the unfinalized frames above the base, the parent last,
    /// each validated as part of the chain: a leader building on them may
    /// re-send them (`AppSeamProposer::resend_parent_bodies`).
    pub(crate) chain_bodies: Vec<ChainBody>,
    pub(crate) clock: Arc<dyn ClockStore>,
    pub(crate) crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    pub(crate) manager: Arc<quil_execution::ExecutionEngineManager>,
    pub(crate) outflows: Arc<FrameOutflows>,
    /// Voter checks of a child against the parent's post-state.
    pub(crate) check: AppRequestsRootCheck,
    /// Whether this member can execute a child of this parent, against its
    /// post-state: asked by a vote on the child only.
    pub(crate) readiness: AppReadinessCheck,
    _branch: quil_execution::ExecutionBranch,
    /// The view `_branch` reads, for whoever decides how long it is kept.
    held_view: ExecutionView,
    /// The host slot of a branch executed under wide limits, until another
    /// execution of the same executor takes it over.
    host_slot: std::sync::Mutex<Option<HostSlot>>,
    installed: std::time::Instant,
    last_used: std::sync::Mutex<Option<std::time::Instant>>,
}

/// One call's private execution, over the rounds it takes.
struct Attempt {
    parent: Digest,
    view: u64,
    generation: u64,
    started: std::time::Instant,
    /// Verdicts of the chain's proofs, kept while it is prepared.
    pin: Arc<VerdictPin>,
    /// Why a branch under a single frame's limits refused the chain: it runs
    /// once more, under wide ones.
    refused: Option<QuilError>,
    slot_wait: Duration,
    spills: usize,
    spilled_operations: usize,
}

/// A chain read and checked, ready to execute.
struct Walked {
    tip: Tip,
    /// Oldest first, the selected parent last.
    chain: Vec<AppShardFrame>,
    bodies: Vec<ChainBody>,
    /// For each frame, whether its body passed the checks of a body. Nothing
    /// is spent on one that did not before its execution, which judges it on
    /// the branch.
    judged: Vec<bool>,
    /// The selected parent's header.
    header: quil_types::proto::global::FrameHeader,
    /// Of the judged bodies.
    deliveries: usize,
}

impl Walked {
    fn judged_frames(&self) -> impl Iterator<Item = &AppShardFrame> {
        let judged = self.chain.iter().zip(&self.judged);
        judged.filter_map(|(frame, judged)| judged.then_some(frame))
    }

    /// What executing the chain is expected to add to its branch.
    fn expected_delta(&self) -> usize {
        self.deliveries
            .saturating_mul(DELIVERY_DELTA_BYTES)
            .saturating_add(self.chain.len().saturating_mul(FRAME_DELTA_BYTES))
    }
}

/// How one execution of a chain ended.
enum Ran {
    Done(Arc<PrivateAppParent>),
    /// Verifications of proofs whose sources the chain itself creates did not
    /// fit in the time the view may be held. The view is released.
    Residual(Arc<VerificationScope>),
    /// Refused at a total the wide limits raise.
    OverTotal(QuilError),
}

/// The materialized tip a parent must extend.
#[derive(Clone)]
struct Tip {
    cursor: u64,
    digest: [u8; 32],
    view: u64,
}

pub struct AppParentExecutor {
    filter: Vec<u8>,
    app_address: Vec<u8>,
    exec: Arc<quil_execution::ExecutionEngineManager>,
    hypergraph: Arc<quil_hypergraph::HypergraphCrdt>,
    clock: Arc<dyn ClockStore>,
    global_anchor_store: Arc<dyn ClockStore>,
    frame_outflows: Arc<FrameOutflows>,
    inclusion_prover: Arc<dyn quil_types::crypto::InclusionProver>,
    validate: ProposalValidation,
    /// Canonical voter check: the parent must be a valid child of the tip.
    canonical_check: AppRequestsRootCheck,
    /// Canonical materialized height (the engine's mirror).
    materialized: Arc<std::sync::atomic::AtomicU64>,
    leader: Arc<AppLeaderProvider>,
    /// A committee session's virtual genesis: `(base frame, identity)`.
    session_base: Option<(u64, [u8; 32])>,
    blocks: std::sync::OnceLock<BlockStore>,
    /// The last executed parent, which serves the leader and every vote. Held
    /// only to look at it, empty it or install a result, never while
    /// executing.
    prepared: reaper::Prepared,
    /// The view the running execution holds, watched as `prepared` is.
    viewing: reaper::RunningNow,
    /// The host slots a test uses instead of the process's.
    #[cfg(test)]
    wide_slots: std::sync::Mutex<Option<Arc<WideSlots>>>,
    /// Whether a private execution runs: one at a time. Another parent asked
    /// for meanwhile is refused with [`QuilError::PrivateExecutionBusy`]
    /// instead of waiting.
    executing: std::sync::atomic::AtomicBool,
    /// What `executing` runs, for that refusal's text.
    running: std::sync::Mutex<Option<Running>>,
    /// Raised by [`Self::clear`], under `prepared`: an execution started
    /// before it stops and installs nothing.
    generation: std::sync::atomic::AtomicU64,
    /// Highest materialized height retired since the last [`Self::clear`],
    /// under `prepared`: a result based below it is not installed.
    retired: std::sync::atomic::AtomicU64,
    /// The consensus host's stop flag ([`Self::bind_stop`]).
    stop: std::sync::OnceLock<Arc<std::sync::atomic::AtomicBool>>,
    /// Run after a parent was found not prepared, before it is executed.
    #[cfg(test)]
    before_execution: std::sync::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Run at each [`Step`].
    #[cfg(test)]
    at_step: std::sync::Mutex<Option<AtStep>>,
    /// See [`Self::extendable`].
    verdicts: std::sync::Mutex<std::collections::VecDeque<((u64, Digest, u64), Option<Refused>)>>,
    /// The tip as last read by a proposal or vote; [`Self::extendable`] runs
    /// in the consensus loop and must not wait for the store's commit lock.
    tip_hint: std::sync::Mutex<Option<Tip>>,
    /// Runs once, right after the next read of the tip: what another thread
    /// may do then.
    #[cfg(test)]
    after_tip_read: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// The worker this executor serves, for its log lines: they run outside
    /// the worker's span.
    core_id: u32,
    /// This shard's pool, whose bundles a proposal may pause
    /// ([`LongHolds::pause`]).
    pool: Option<Arc<MessageCollector>>,
    /// This node's own master, which serves the GLOBAL frames a chain's
    /// reward citations name when this member lacks them, and the runtime
    /// that fetches them in the background ([`Self::with_cited_frame_source`]).
    cited_source: Option<(
        crate::global_anchor::GlobalAnchorSource,
        tokio::runtime::Handle,
    )>,
    cited_fetch: Arc<std::sync::Mutex<CitedParentFetch>>,
}

/// The private execution in progress.
struct Running {
    parent: Digest,
    view: u64,
    since: std::time::Instant,
}

impl std::fmt::Display for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "executing parent {} of view {} for {} s",
            hex::encode(&self.parent.0[..8]),
            self.view,
            self.since.elapsed().as_secs()
        )
    }
}

/// Holds [`AppParentExecutor::executing`] until dropped, by a panic too.
struct Executing<'a>(&'a AppParentExecutor);

impl Drop for Executing<'_> {
    fn drop(&mut self) {
        *self.0.running.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.0
            .executing
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

/// The background fetch of the GLOBAL frames a selected parent's chain cites.
#[derive(Debug, Default)]
struct CitedParentFetch {
    running: bool,
    /// After a fetch that left frames missing, the next waits until then.
    not_before: Option<std::time::Instant>,
}

/// The least time between two background fetches of cited GLOBAL frames for
/// private execution, as between canonical retries of a frame.
const CITED_PARENT_FETCH_RETRY: Duration = Duration::from_secs(10);

impl AppParentExecutor {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        filter: Vec<u8>,
        app_address: Vec<u8>,
        exec: Arc<quil_execution::ExecutionEngineManager>,
        hypergraph: Arc<quil_hypergraph::HypergraphCrdt>,
        clock: Arc<dyn ClockStore>,
        global_anchor_store: Arc<dyn ClockStore>,
        frame_outflows: Arc<FrameOutflows>,
        inclusion_prover: Arc<dyn quil_types::crypto::InclusionProver>,
        validate: ProposalValidation,
        canonical_check: AppRequestsRootCheck,
        materialized: Arc<std::sync::atomic::AtomicU64>,
        leader: Arc<AppLeaderProvider>,
        session_base: Option<(u64, [u8; 32])>,
    ) -> Self {
        Self {
            filter,
            app_address,
            exec,
            hypergraph,
            clock,
            global_anchor_store,
            frame_outflows,
            inclusion_prover,
            validate,
            canonical_check,
            materialized,
            leader,
            session_base,
            blocks: std::sync::OnceLock::new(),
            prepared: Arc::default(),
            viewing: Arc::default(),
            #[cfg(test)]
            wide_slots: std::sync::Mutex::new(None),
            executing: std::sync::atomic::AtomicBool::new(false),
            running: std::sync::Mutex::new(None),
            generation: std::sync::atomic::AtomicU64::new(0),
            retired: std::sync::atomic::AtomicU64::new(0),
            stop: std::sync::OnceLock::new(),
            #[cfg(test)]
            before_execution: std::sync::Mutex::new(None),
            #[cfg(test)]
            at_step: std::sync::Mutex::new(None),
            verdicts: std::sync::Mutex::new(std::collections::VecDeque::new()),
            tip_hint: std::sync::Mutex::new(None),
            #[cfg(test)]
            after_tip_read: std::sync::Mutex::new(None),
            core_id: 0,
            pool: None,
            cited_source: None,
            cited_fetch: Arc::new(std::sync::Mutex::new(CitedParentFetch::default())),
        }
    }

    /// Name the worker in this executor's lines ([`Self::core_id`]).
    pub(super) fn for_core(mut self, core_id: u32) -> Self {
        self.core_id = core_id;
        self
    }

    /// Votes on a child pause the bundles of it `pool` holds.
    pub(super) fn with_pool(mut self, pool: Arc<MessageCollector>) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Fetch the GLOBAL frames a selected parent's chain cites and this
    /// member lacks from `source` (this node's own master), on `runtime`.
    /// Without one, such a chain is refused until canonical execution has
    /// fetched them.
    pub(super) fn with_cited_frame_source(
        mut self,
        source: Option<crate::global_anchor::GlobalAnchorSource>,
        runtime: Option<tokio::runtime::Handle>,
    ) -> Self {
        self.cited_source = source.zip(runtime);
        self
    }

    /// The consensus host's body store, where selected parents' bytes arrive.
    pub(crate) fn bind_blocks(&self, blocks: BlockStore) {
        let _ = self.blocks.set(blocks);
    }

    /// The consensus host's stop flag: once set, a running execution ends
    /// within one of its steps, so the host's calls end and it can stop.
    pub(crate) fn bind_stop(&self, stop: Arc<std::sync::atomic::AtomicBool>) {
        let _ = self.stop.set(stop);
    }

    /// Whether a private execution runs now, so that another parent would be
    /// refused as busy. Never waits.
    pub(crate) fn is_executing(&self) -> bool {
        self.executing.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether a step on `parent` that waits would only wait again: a private
    /// execution runs, and canonical execution has neither made `parent` the
    /// tip nor moved past the tip as last read, either of which can answer
    /// the step whatever runs privately. Never waits.
    pub(crate) fn keeps_waiting(&self, parent: Digest) -> bool {
        let height = self.materialized.load(std::sync::atomic::Ordering::SeqCst);
        self.is_executing()
            && self
                .tip_hint
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|tip| tip.cursor == height && tip.digest != parent.0)
    }

    /// Drop any prepared parent and stop a running execution: the frame
    /// history it extends was discarded.
    pub(crate) fn clear(&self) {
        let mut prepared = self.prepared.lock().unwrap_or_else(|e| e.into_inner());
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.retired.store(0, std::sync::atomic::Ordering::Release);
        *prepared = None;
    }

    /// Release a prepared parent that canonical materialization has reached.
    pub(crate) fn retire_through(&self, materialized: u64) {
        let mut prepared = self.prepared.lock().unwrap_or_else(|e| e.into_inner());
        self.retired
            .fetch_max(materialized, std::sync::atomic::Ordering::AcqRel);
        if prepared.as_ref().is_some_and(|p| p.base < materialized) {
            *prepared = None;
        }
    }

    /// Whether an execution started at `generation` is no longer wanted: the
    /// host stops, or [`Self::clear`] ran since.
    fn stopped(&self, generation: u64) -> bool {
        self.generation.load(std::sync::atomic::Ordering::Acquire) != generation
            || self
                .stop
                .get()
                .is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Acquire))
    }

    fn ensure_wanted(&self, generation: u64) -> Result<()> {
        if self.stopped(generation) {
            return Err(QuilError::StorageWorkStopped(
                "executing an unfinalized app parent".into(),
            ));
        }
        Ok(())
    }

    /// The prepared result, if it is `parent` over the tip `tip`.
    fn held(&self, parent: Digest, parent_view: u64, tip: &Tip) -> Option<Arc<PrivateAppParent>> {
        let prepared = self.prepared.lock().unwrap_or_else(|e| e.into_inner());
        let held = prepared.as_ref().filter(|existing| {
            existing.digest == parent
                && existing.view == parent_view
                && existing.base == tip.cursor
                && existing._branch.overlay().ensure_readable().is_ok()
        })?;
        *held.last_used.lock().unwrap_or_else(|e| e.into_inner()) = Some(execution_clock());
        Some(held.clone())
    }

    /// Become the one private execution, or say which one runs.
    fn begin_execution(&self, parent: Digest, view: u64) -> Result<Executing<'_>> {
        use std::sync::atomic::Ordering;
        if self
            .executing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
            return Err(QuilError::PrivateExecutionBusy(
                running.as_ref().map_or_else(
                    || "another parent's execution starts or ends".into(),
                    Running::to_string,
                ),
            ));
        }
        let executing = Executing(self);
        *self.running.lock().unwrap_or_else(|e| e.into_inner()) = Some(Running {
            parent,
            view,
            since: std::time::Instant::now(),
        });
        Ok(executing)
    }

    fn tip(&self) -> Result<Tip> {
        let tip = self.read_tip()?;
        *self.tip_hint.lock().unwrap_or_else(|e| e.into_inner()) = Some(tip.clone());
        #[cfg(test)]
        if let Some(run) = self.after_tip_read.lock().unwrap().take() {
            run();
        }
        Ok(tip)
    }

    fn read_tip(&self) -> Result<Tip> {
        let shard = self.hypergraph.capture_committed_shard(&self.filter)?;
        let recorded = shard
            .records
            .read_record(&quil_store::encoding::consensus_materialized_cursor_key(
                &self.filter,
            ))?
            .map(|bytes| {
                bytes
                    .as_slice()
                    .try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| QuilError::Store("malformed materialized cursor".into()))
            })
            .transpose()?;
        let cursor = recorded.unwrap_or(0);
        if let Some((base, genesis)) = self.session_base {
            if cursor < base {
                return Err(unavailable(
                    "materialized state precedes the session genesis",
                ));
            }
            if cursor == base {
                return Ok(Tip {
                    cursor,
                    digest: genesis,
                    view: 0,
                });
            }
        }
        if cursor == 0 {
            // The implicit genesis extends the zero output.
            return Ok(Tip {
                cursor,
                digest: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32])?,
                view: 0,
            });
        }
        let header = self
            .clock
            .get_shard_clock_frame(&self.filter, cursor, false)?
            .header
            .ok_or_else(|| QuilError::Store("materialized frame has no header".into()))?;
        if header.frame_number != cursor || header.address != self.filter {
            return Err(QuilError::Store(
                "materialized frame record is inconsistent".into(),
            ));
        }
        Ok(Tip {
            cursor,
            digest: quil_crypto::poseidon::hash_bytes_to_32(&header.output)?,
            view: header.rank,
        })
    }

    /// True when the selected parent is the materialized tip: use the
    /// canonical leader and checks.
    pub(crate) fn is_canonical_parent(&self, parent: Digest) -> Result<bool> {
        Ok(self.materialized_height(parent)?.is_some())
    }

    /// The height of the selected parent when it is the materialized tip,
    /// whether or not this member ever verified it as a proposal: the cursor
    /// this shard's state was committed at, never a number a peer claimed
    /// ([`Self::read_tip`] checks the frame stored there against it). A voter
    /// takes the parent's number from this read: execution may move the
    /// cursor before another.
    pub(crate) fn materialized_height(&self, parent: Digest) -> Result<Option<u64>> {
        let tip = self.tip()?;
        Ok((tip.digest == parent.0).then_some(tip.cursor))
    }

    /// Whether any body is held under `parent`'s digest, checked or not.
    pub(crate) fn holds_body(&self, parent: Digest) -> bool {
        self.blocks
            .get()
            .is_some_and(|blocks| blocks.get(&parent).is_some())
    }

    /// Whether the engine's height has not passed the tip `number`. Execution
    /// commits the cursor first, so a canonical check that found another
    /// height below the tip passes once the engine's height reaches it.
    pub(crate) fn height_may_reach(&self, number: u64) -> bool {
        self.materialized.load(std::sync::atomic::Ordering::SeqCst) <= number
    }

    /// `error` from a private execution above `tip`: passing
    /// ([`QuilError::ParentExecuting`]) when canonical execution moved the
    /// tip meanwhile, since the checks then ran against another state. A
    /// stopped execution stays one.
    fn unless_tip_moved(&self, tip: &Tip, error: QuilError) -> QuilError {
        if !matches!(error, QuilError::StorageWorkStopped(_))
            && self.read_tip().is_ok_and(|now| now.cursor != tip.cursor)
        {
            return executing(format!(
                "canonical execution moved the materialized tip: {error}"
            ));
        }
        error
    }

    /// Whether a leader can build on `parent`, certified at `view` and also
    /// nullified, leaving room for the next leader: false when its stored
    /// ancestry does not reach the materialized tip within [`MAX_PRIVATE_CHAIN`]
    /// frames ([`Self::unfinalized_chain`]), or reaches it only at that limit,
    /// where a child would be the last frame anyone could extend. Judged from
    /// the bodies alone, without execution. Consensus asks this in its loop,
    /// so it reads the tip a proposal or vote last read rather than the store,
    /// and caches definitive verdicts by materialized height. Anything it
    /// cannot judge (no current tip, a missing, undecodable or seal body)
    /// answers true, leaving the leader's choice as it was.
    pub(crate) fn extendable(&self, parent: Digest, view: u64) -> bool {
        self.refusal(parent, view).is_none()
    }

    fn refusal(&self, parent: Digest, view: u64) -> Option<Refused> {
        let height = self.materialized.load(std::sync::atomic::Ordering::SeqCst);
        let key = (view, parent, height);
        let mut verdicts = self.verdicts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, verdict)) = verdicts.iter().find(|(cached, _)| *cached == key) {
            return *verdict;
        }
        let hint = self
            .tip_hint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        // A tip read at another height than the engine's is stale or ahead.
        let tip = hint.filter(|tip| tip.cursor == height)?;
        let verdict = if tip.digest == parent.0 {
            None
        } else {
            let bodies_only = |_: &AppShardFrame, _: bool| -> Result<()> { Ok(()) };
            match self.walk_chain(&tip, parent, view, &bodies_only) {
                Ok(Ok((chain, _))) if chain.len() >= MAX_PRIVATE_CHAIN => Some(Refused {
                    depth: chain.len() as u64,
                }),
                Ok(Ok(_)) => None,
                Ok(Err(refused)) => Some(refused),
                // A body may still arrive: judge again next time.
                Err(_) => return None,
            }
        };
        if verdicts.len() >= EXTENDABLE_VERDICTS {
            verdicts.pop_front();
        }
        verdicts.push_back((key, verdict));
        verdict
    }

    /// Execute the selected parent privately, or return the prepared result.
    /// The parent and its unfinalized ancestors down to the materialized tip
    /// ([`Self::unfinalized_chain`], at most [`MAX_PRIVATE_CHAIN`] frames)
    /// must link by parent selector, rise in view and pass the proposal
    /// checks: the first against canonical state, each later one against the
    /// private branch its predecessors built.
    ///
    /// Never waits for another execution: while one runs, a parent not
    /// prepared is refused with [`QuilError::PrivateExecutionBusy`].
    pub(crate) fn prepare(
        &self,
        parent: Digest,
        parent_view: u64,
    ) -> Result<Arc<PrivateAppParent>> {
        let generation = self.generation.load(std::sync::atomic::Ordering::Acquire);
        if let Some(held) = self.held(parent, parent_view, &self.tip()?) {
            return Ok(held);
        }
        #[cfg(test)]
        {
            let hook = self.before_execution.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        let _executing = self.begin_execution(parent, parent_view)?;
        let mut attempt = Attempt {
            parent,
            view: parent_view,
            generation,
            started: std::time::Instant::now(),
            pin: VerdictPin::new(),
            refused: None,
            slot_wait: Duration::ZERO,
            spills: 0,
            spilled_operations: 0,
        };
        // Another round follows only the tip's advance, new verdicts, or, once,
        // a refusal that wide limits lift.
        loop {
            if let Some(prepared) = self.execute_round(&mut attempt).map_err(stored_fault)? {
                return Ok(prepared);
            }
        }
    }

    /// Execute the attempt's chain as it stands above the tip now; `None`: it
    /// takes another round.
    fn execute_round(&self, attempt: &mut Attempt) -> Result<Option<Arc<PrivateAppParent>>> {
        // Another call may have executed this parent, and ended, since it was
        // found not prepared.
        let tip = self.tip()?;
        if let Some(held) = self.held(attempt.parent, attempt.view, &tip) {
            return Ok(Some(held));
        }
        self.ensure_wanted(attempt.generation)?;
        let walked = self
            .walk(attempt, tip.clone())
            .map_err(|error| self.unless_tip_moved(&tip, error))?;
        #[cfg(test)]
        self.step(Step::Proofs);
        self.verify_before_view(attempt, &walked);
        self.ensure_wanted(attempt.generation)?;
        let wide = attempt.refused.is_some() || walked.expected_delta() > narrow_delta_bytes();
        let slot = if wide { self.host_slot(attempt)? } else { None };
        // The proofs and the slot may have taken hours.
        if self.tip()?.cursor != walked.tip.cursor {
            return Ok(None);
        }
        // Drop any stale branch before capturing another, but only now: a
        // proposal on a parent that cannot be executed keeps the one in use.
        let stale = self
            .prepared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        drop(stale);
        let slot = slot.filter(|_| self.slots().is_some_and(|slots| slots.memory_admits()));
        if slot.is_none() {
            if let Some(refused) = attempt.refused.take() {
                return Err(refused);
            }
        }
        #[cfg(test)]
        self.step(Step::Capture);
        let ran = self
            .execute_chain(attempt, walked, wide, slot)
            .map_err(|error| self.unless_tip_moved(&tip, error))?;
        match ran {
            Ran::Done(prepared) => Ok(Some(prepared)),
            Ran::OverTotal(refused) => {
                attempt.refused = Some(refused);
                Ok(None)
            }
            Ran::Residual(scope) => {
                #[cfg(test)]
                self.step(Step::Residual);
                let generation = attempt.generation;
                let done = scope.verify_residual(&|| self.stopped(generation));
                attempt.spills += 1;
                attempt.spilled_operations += done.verified;
                self.ensure_wanted(generation)?;
                info!(
                    core_id = self.core_id,
                    filter = %hex::encode(&self.filter),
                    view = attempt.view,
                    operations = done.operations,
                    verified = done.verified,
                    "verified proofs of an unfinalized chain without holding its view"
                );
                if done.verified == 0 {
                    return Err(done.failure.unwrap_or_else(|| {
                        unavailable(quil_execution::token_intrinsic::PROOF_WORKER_BUSY)
                    }));
                }
                Ok(None)
            }
        }
    }

    #[cfg(test)]
    fn step(&self, step: Step) {
        let hook = self.at_step.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(step);
        }
    }

    fn slots(&self) -> Option<Arc<WideSlots>> {
        #[cfg(test)]
        {
            let slots = self.wide_slots.lock().unwrap().clone();
            if slots.is_some() {
                return slots;
            }
        }
        WideSlots::process()
    }

    /// A slot for a wide execution: the one of this executor's own kept
    /// branch, which this execution replaces, else a free one. An expired
    /// branch's slot goes back first, to whoever waits for one. `None` once
    /// none came free in time.
    fn host_slot(&self, attempt: &mut Attempt) -> Result<Option<HostSlot>> {
        let own = {
            let mut prepared = self.prepared.lock().unwrap_or_else(|e| e.into_inner());
            let slot = prepared.as_ref().and_then(|kept| {
                kept.host_slot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
            });
            slot.map(|slot| (slot, prepared.take()))
        };
        if let Some((slot, Some(replaced))) = own {
            if replaced._branch.overlay().ensure_readable().is_ok() {
                return Ok(Some(slot));
            }
        }
        let Some(slots) = self.slots() else {
            return Ok(None);
        };
        let generation = attempt.generation;
        let acquired = slots.acquire(&|| self.ensure_wanted(generation))?;
        attempt.slot_wait += acquired.waited;
        Ok(acquired.slot)
    }

    fn hold_window(&self) -> Duration {
        self.exec
            .token_wall_timeout()
            .map_or(DEFAULT_HOLD_WINDOW, |wall| wall * 2)
    }

    /// The bundles of `frame`, as execution verifies them.
    fn canonical_bundles(&self, frame: &AppShardFrame) -> Vec<(Vec<u8>, Vec<u8>)> {
        let address = self.app_address.get(..32).unwrap_or(&self.app_address);
        frame
            .requests
            .iter()
            .filter_map(|bundle| crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).ok())
            .map(|bytes| (address.to_vec(), bytes))
            .collect()
    }

    /// Verify the chain's proofs before any view of the store is captured:
    /// they may take hours. Left for execution are those of a body not judged
    /// yet, those whose source only the chain itself creates, and those the
    /// worker refused twice.
    fn verify_before_view(&self, attempt: &Attempt, walked: &Walked) {
        use quil_execution::ExecutionEngineManager as Manager;
        type Unverified = (u64, u64, Vec<(Vec<u8>, Vec<u8>)>);
        let mut frames: Vec<Unverified> = Vec::new();
        let mut operations = 0;
        for frame in walked.judged_frames() {
            let bundles = self.canonical_bundles(frame);
            let found = Manager::confidential_operation_sizes(&bundles).len();
            if let (Some(header), true) = (frame.header.as_ref(), found > 0) {
                operations += found;
                frames.push((header.frame_number, header.global_frame_number, bundles));
            }
        }
        if frames.is_empty() {
            return;
        }
        let number = walked.header.frame_number;
        let unwanted = || {
            self.stopped(attempt.generation)
                || self.materialized.load(std::sync::atomic::Ordering::SeqCst) >= number
        };
        let started = std::time::Instant::now();
        info!(
            core_id = self.core_id,
            filter = %hex::encode(&self.filter),
            frame = number,
            frames = walked.chain.len(),
            operations,
            "verifying an unfinalized chain's proofs before executing it"
        );
        let scope = VerificationScope::before_view(&attempt.pin);
        let _entered = scope.enter();
        for retry in [false, true] {
            frames.retain(|(at, anchor, bundles)| {
                if unwanted() {
                    return false;
                }
                let counts = self.exec.preverify_app_frame_bundles(
                    (*anchor != 0).then_some(*anchor),
                    bundles,
                    Some(&unwanted),
                );
                let left = counts.busy + counts.unavailable;
                if retry && left > 0 {
                    info!(
                        core_id = self.core_id,
                        filter = %hex::encode(&self.filter),
                        frame = at,
                        busy = counts.busy,
                        unavailable = counts.unavailable,
                        "proofs of an unfinalized frame are left for its execution"
                    );
                }
                left > 0
            });
        }
        info!(
            core_id = self.core_id,
            filter = %hex::encode(&self.filter),
            frame = number,
            operations,
            verified = scope.verified(),
            elapsed_ms = started.elapsed().as_millis() as u64,
            "verified an unfinalized chain's proofs before executing it"
        );
    }

    /// The selected parent and its unfinalized ancestors above `tip`, checked
    /// as far as they can be without executing them.
    fn walk(&self, attempt: &Attempt, tip: Tip) -> Result<Walked> {
        let (parent, parent_view, generation) = (attempt.parent, attempt.view, attempt.generation);
        if tip.digest == parent.0 {
            // It committed after the caller's read of the tip: asked again,
            // the caller finds it canonical.
            return Err(executing("selected parent is the materialized tip"));
        }
        tip.cursor
            .checked_add(1)
            .ok_or_else(|| unavailable("application frame number exhausted"))?;
        // A finalized frame is written to the clock before it executes; its
        // canonical execution is then in progress. A store that fails to say
        // does not show that none is.
        if self
            .clock
            .get_latest_shard_clock_frame_number(&self.filter)?
            .is_some_and(|latest| latest > tip.cursor)
        {
            return Err(executing(
                "canonical execution of the next frame is in progress",
            ));
        }
        if self.materialized.load(std::sync::atomic::Ordering::SeqCst) != tip.cursor {
            return Err(executing("canonical materialization is changing"));
        }
        // The selected parent and every unfinalized ancestor above the
        // materialized tip, oldest first. A restart can leave several frames
        // notarized but not finalized; executing only a child of the tip, every
        // member abstained from a parent two frames up and the shard stopped
        // (e.g. frames 5403 and 5404 above tip 5402).
        // Each frame's own checks, as the walk takes it, so that a body
        // failing them leaves the walk to another body held under its
        // digest; its roots are checked against the state it extends, which
        // for all but the first is the branch below.
        let check = |frame: &AppShardFrame, tip_child: bool| -> Result<()> {
            self.ensure_wanted(generation)?;
            self.validated(frame)?;
            if tip_child {
                if let Err((reason, detail)) = (self.canonical_check)(frame) {
                    return Err(parent_check_failed(reason, &detail));
                }
            }
            Ok(())
        };
        let walked = self.unfinalized_chain(&tip, parent, parent_view, &check);
        self.ensure_wanted(generation)?;
        let (mut chain, mut bodies) = walked?;
        // The walk judged the tip's child.
        let mut judged = vec![true];
        for (frame, body) in chain.iter_mut().zip(&mut bodies).skip(1) {
            self.ensure_wanted(generation)?;
            judged.push(self.judge_body(frame, body));
        }
        let header = chain
            .last()
            .and_then(|frame| frame.header.clone())
            .ok_or_else(|| invalid_parent("selected parent has no header"))?;
        // Every GLOBAL frame a frame's reward citations name is held before
        // it executes, as for canonical execution, but only once its requests
        // root passed: above the tip's child the walked body may be another
        // member's, whose citations would force fetches, or a refusal, before
        // the leader's body beside it is tried. The walk checked the tip's
        // child's root.
        self.hold_cited_frames(&chain[0], &header)?;
        let mut walked = Walked {
            tip,
            chain,
            bodies,
            judged,
            header,
            deliveries: 0,
        };
        walked.deliveries = walked
            .judged_frames()
            .map(|frame| {
                self.canonical_bundles(frame)
                    .iter()
                    .map(|(_, bytes)| crate::frame_bound::bundle_deliveries(bytes))
                    .sum::<usize>()
            })
            .sum();
        Ok(walked)
    }

    /// Whether a selected parent, or a body held beside it, passes proposal
    /// validation; else why not.
    fn validated(&self, frame: &AppShardFrame) -> Result<()> {
        match (self.validate)(frame) {
            Ok(true) => Ok(()),
            Ok(false) => Err(invalid_parent("selected parent fails proposal validation")),
            Err(error) => Err(parent_validation_failed(error)),
        }
    }

    /// Check a walked body above the tip's child as far as it can be without
    /// the branch below it: its requests root, proof cap and delivery cap. The walk may have
    /// taken another member's body, with the leader's header and other
    /// requests: a body held beside it that passes takes its place. `false`
    /// when none does, as when a frame below creates or changes the deployed
    /// application its requests are for.
    fn judge_body(&self, frame: &mut AppShardFrame, body: &mut ChainBody) -> bool {
        let check: AppRequestsRootCheck = {
            let (exec, incl) = (self.exec.clone(), self.inclusion_prover.clone());
            let use_forest = self.hypergraph.has_forest();
            let address = self.app_address.clone();
            let drain = self.leader.shard_drain.clone();
            Arc::new(move |frame: &AppShardFrame| {
                let (exec, incl) = (exec.as_ref(), incl.as_ref());
                check_requests_body(frame, exec, incl, use_forest, &address, drain.as_deref())
                    .map(|_| ())
            })
        };
        let Err((reason, detail)) = check(frame) else {
            return true;
        };
        if let Ok((alternate, bytes)) = self.alternate_body(frame, body, &check) {
            *frame = alternate;
            body.2 = bytes;
            return true;
        }
        info!(
            core_id = self.core_id,
            filter = %hex::encode(&self.filter),
            frame = frame.header.as_ref().map(|header| header.frame_number),
            reason,
            %detail,
            "no body held for an unfinalized frame passes its requests root yet: its execution \
             checks it before its proofs"
        );
        false
    }

    /// Execute `walked` in a new private branch and keep the result, under
    /// the limits `slot` admits. Every handle on the branch, and the slot, is
    /// released when this returns anything but the result.
    fn execute_chain(
        &self,
        attempt: &Attempt,
        walked: Walked,
        wide: bool,
        slot: Option<HostSlot>,
    ) -> Result<Ran> {
        let generation = attempt.generation;
        let expected_delta = walked.expected_delta();
        let Walked {
            tip,
            mut chain,
            bodies: mut chain_bodies,
            judged: _,
            header,
            deliveries,
        } = walked;
        let (first, number) = (tip.cursor + 1, header.frame_number);
        let limits = if slot.is_some() {
            wide_branch_limits()
        } else {
            private_branch_limits()
        };
        // Why a chain that wants wide limits has a single frame's.
        let fallback = if wide && slot.is_none() {
            "base_limits"
        } else {
            "none"
        };
        if wide {
            info!(
                core_id = self.core_id,
                filter = %hex::encode(&self.filter),
                frame = number,
                frames = chain.len(),
                deliveries,
                expected_delta,
                slot_wait_ms = attempt.slot_wait.as_millis() as u64,
                fallback,
                "executing a long or large unfinalized chain privately"
            );
        }
        let executing = std::time::Instant::now();
        let branch = match (
            self.global_anchor_store.backing_store_identity(),
            self.exec.crdt().backing_store_identity(),
        ) {
            (Some(anchor), Some(own)) if anchor == own => {
                self.exec.capture_execution_branch(limits)?
            }
            _ => self.exec.capture_anchored_execution_branch(
                limits,
                self.global_anchor_store.clone(),
                header.global_frame_number,
            )?,
        };
        let clock: Arc<dyn ClockStore> = branch.clock_store().clone();
        let manager = branch.manager().clone();
        let copy = self
            .frame_outflows
            .lock()
            .map_err(|_| unavailable("frame outflows poisoned"))?
            .clone();
        let outflows: Arc<FrameOutflows> = Arc::new(std::sync::Mutex::new(copy));
        let overlay = branch.overlay().clone();
        let held_view = overlay
            .view()
            .ok_or_else(|| unavailable("the captured view was released"))?;
        let window = self.hold_window();
        let scope = VerificationScope::under_view(&attempt.pin, held_view.clone(), window);
        let progress = held_view.progress();
        let viewing = Arc::new(reaper::RunningView {
            view: held_view.clone(),
            scope: scope.clone(),
            frame: number,
            frames: chain.len(),
            executed: Default::default(),
            overran: Default::default(),
            long_held: Default::default(),
        });
        *self.viewing.lock().unwrap_or_else(|e| e.into_inner()) = Some(viewing.clone());
        let watched = reaper::WatchedView(self.viewing.clone());
        self.watch();
        let executed = {
            let _entered = scope.enter();
            self.execute_frames(
                generation,
                &mut chain,
                &mut chain_bodies,
                first,
                &header,
                &branch,
                &outflows,
                &viewing.executed,
            )
        };
        drop(watched);
        if scope.residual() > 0 {
            return Ok(Ran::Residual(scope));
        }
        let processed = match executed.map_err(|error| limited(&overlay, error)) {
            Ok(processed) => processed,
            Err(error) if !wide && overlay.over_total() => return Ok(Ran::OverTotal(error)),
            Err(error) => return Err(error),
        };
        end_cited_wait(self.core_id, &self.filter, number, CITED_PRIVATE_PARENT);
        let crdt = manager.crdt();
        let check = build_requests_root_check(
            manager.clone(),
            self.inclusion_prover.clone(),
            crdt.clone(),
            self.app_address.clone(),
            Arc::new(std::sync::atomic::AtomicU64::new(number)),
            outflows.clone(),
            clock.clone(),
            self.filter.clone(),
            self.leader.shard_drain.clone(),
            None,
        );
        let check = names_limit(check, overlay.clone());
        let readiness = build_readiness_check(
            manager.clone(),
            self.app_address.clone(),
            self.filter.clone(),
            self.pool.clone(),
        );
        info!(
            core_id = self.core_id,
            filter = %hex::encode(&self.filter),
            frame = number,
            view = attempt.view,
            base = tip.cursor,
            frames = chain.len(),
            processed,
            deliveries,
            expected_delta,
            delta = overlay.stats().delta_bytes,
            wide = slot.is_some(),
            fallback,
            slot_wait_ms = attempt.slot_wait.as_millis() as u64,
            spills = attempt.spills,
            spill_ops = attempt.spilled_operations,
            window_used_s = window
                .saturating_sub(held_view.hold_window_left(window))
                .as_secs(),
            exec_ms = executing.elapsed().as_millis() as u64,
            elapsed_ms = attempt.started.elapsed().as_millis() as u64,
            "executed unfinalized selected app parent privately"
        );
        let frame = chain
            .last()
            .expect("a chain holds the selected parent")
            .clone();
        let result = Arc::new(PrivateAppParent {
            frame,
            digest: attempt.parent,
            view: attempt.view,
            base: tip.cursor,
            frame_number: number,
            request_free_below: chain[..chain.len() - 1]
                .iter()
                .map(|frame| frame.requests.is_empty())
                .collect(),
            chain_bodies,
            clock,
            crdt,
            manager,
            outflows,
            check,
            readiness,
            _branch: branch,
            held_view,
            host_slot: std::sync::Mutex::new(slot),
            installed: execution_clock(),
            last_used: std::sync::Mutex::new(None),
        });
        // From here the branch ages: its votes' reads do not renew it.
        drop(progress);
        // Under the lock `clear` and `retire_through` take, so neither can
        // pass between the checks and the install.
        let mut prepared = self.prepared.lock().unwrap_or_else(|e| e.into_inner());
        self.ensure_wanted(generation)?;
        if result.base >= self.retired.load(std::sync::atomic::Ordering::Acquire) {
            *prepared = Some(result.clone());
        }
        drop(prepared);
        self.watch();
        Ok(Ran::Done(result))
    }

    /// Have the views this executor holds looked at from now on.
    fn watch(&self) {
        reaper::watch(
            &self.prepared,
            &self.viewing,
            self.slots(),
            self.core_id,
            &self.filter,
        );
    }

    /// Execute the chain's frames in `branch`, oldest first; how many bundles
    /// they processed.
    #[allow(clippy::too_many_arguments)] // One loop's state, borrowed by its one caller.
    fn execute_frames(
        &self,
        generation: u64,
        chain: &mut [AppShardFrame],
        chain_bodies: &mut [ChainBody],
        first: u64,
        parent: &quil_types::proto::global::FrameHeader,
        branch: &quil_execution::ExecutionBranch,
        outflows: &Arc<FrameOutflows>,
        executed: &std::sync::atomic::AtomicUsize,
    ) -> Result<usize> {
        let clock: Arc<dyn ClockStore> = branch.clock_store().clone();
        let manager = branch.manager().clone();
        let mut processed = 0;
        for offset in 0..chain.len() {
            let at = first + offset as u64;
            #[cfg(test)]
            self.step(Step::Frame(offset));
            self.ensure_wanted(generation)?;
            if offset > 0 {
                let check = build_requests_root_check(
                    manager.clone(),
                    self.inclusion_prover.clone(),
                    manager.crdt(),
                    self.app_address.clone(),
                    Arc::new(std::sync::atomic::AtomicU64::new(at - 1)),
                    outflows.clone(),
                    clock.clone(),
                    self.filter.clone(),
                    self.leader.shard_drain.clone(),
                    None,
                );
                let check = names_limit(check, branch.overlay().clone());
                if let Err((reason, detail)) = check(&chain[offset]) {
                    // The walk may have found no body to pass without this
                    // branch: take a body held beside it that does.
                    let (alternate, bytes) = self
                        .alternate_body(&chain[offset], &chain_bodies[offset], &check)
                        .map_err(|wait| {
                            let refused = parent_check_failed(reason, &detail);
                            match wait {
                                Some(wait) => wait_before_fault(refused, wait),
                                None => refused,
                            }
                        })?;
                    chain[offset] = alternate;
                    chain_bodies[offset].2 = bytes;
                }
                self.hold_cited_frames(&chain[offset], parent)?;
            }
            let frame = &chain[offset];
            let header = frame.header.as_ref().expect("checked above");
            let selector = quil_crypto::poseidon::hash_bytes_to_32(&header.output)?.to_vec();
            let txn = clock.new_transaction(false)?;
            clock.stage_shard_clock_frame(&selector, frame, txn.as_ref())?;
            txn.commit()?;
            let txn = clock.new_transaction(false)?;
            clock.commit_shard_clock_frame(&self.filter, at, &selector, txn.as_ref(), false)?;
            txn.commit()?;
            let world_size = certified_world_size(
                self.global_anchor_store.as_ref(),
                header.global_frame_number,
            )?;
            let materialized = materialize_app_shard_requests_until(
                manager.as_ref(),
                &frame.requests,
                at,
                header.difficulty,
                world_size,
                header.fee_multiplier_vote,
                &self.app_address,
                header.global_frame_number,
                &|| self.stopped(generation),
            )?;
            processed += materialized.processed;
            let digest = quil_execution::token_intrinsic::accumulator_header::report_digest(
                &materialized.accumulator_report,
            );
            update_outflow(outflows, at, |outflow| {
                outflow.fee_total = Some(materialized.fee_total);
                outflow.settlements = Some(materialized.settlements);
                outflow.spends = Some(materialized.spends);
                outflow.accumulator = Some(digest);
            });
            executed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(processed)
    }

    /// Whether this member holds every GLOBAL frame the reward citations of
    /// `frame`, in the chain of the selected parent `parent`, name. If not,
    /// they are fetched from its master in the background, at most one fetch
    /// at a time and [`CITED_PARENT_FETCH_RETRY`] after one that left frames
    /// missing, and the chain is refused until they are here: executed
    /// without them, it would fail part-way on every member lacking them, and
    /// a parent that can only finalize through a child would never execute
    /// anywhere. The wait ends ([`end_cited_wait`]) once the whole chain
    /// executed.
    fn hold_cited_frames(
        &self,
        frame: &AppShardFrame,
        parent: &quil_types::proto::global::FrameHeader,
    ) -> Result<()> {
        let (number, anchor) = (parent.frame_number, parent.global_frame_number);
        let Some(header) = frame.header.as_ref() else {
            return Ok(());
        };
        let frames = cited_frames_not_held(
            self.exec.as_ref(),
            self.global_anchor_store.as_ref(),
            &self.app_address,
            &frame.requests,
            header.global_frame_number,
        );
        let (Some(&first), Some(&last)) = (frames.first(), frames.last()) else {
            return Ok(());
        };
        match self.cited_source.clone() {
            Some((source, runtime)) => {
                self.fetch_cited_frames(source, runtime, number, anchor, &frames)
            }
            None => note_cited_wait(
                self.core_id,
                &self.filter,
                number,
                anchor,
                &crate::global_anchor::CitedFetch::unfetchable(&frames, NO_CITED_FRAME_SOURCE),
                0,
                CITED_PRIVATE_PARENT,
            ),
        }
        Err(unavailable(format!(
            "{CITED_FRAMES_UNFETCHED}: frame {} of the selected parent's chain cites {} not \
             held, {first} to {last}",
            header.frame_number,
            frames.len()
        )))
    }

    /// Fetch `frames` for selected parent `number` in the background, unless
    /// a fetch runs or one left frames missing less than
    /// [`CITED_PARENT_FETCH_RETRY`] ago.
    fn fetch_cited_frames(
        &self,
        source: crate::global_anchor::GlobalAnchorSource,
        runtime: tokio::runtime::Handle,
        number: u64,
        anchor: u64,
        frames: &[u64],
    ) {
        {
            let mut fetch = self.cited_fetch.lock().unwrap_or_else(|e| e.into_inner());
            let now = std::time::Instant::now();
            if fetch.running || fetch.not_before.is_some_and(|at| now < at) {
                return;
            }
            fetch.running = true;
            fetch.not_before = None;
        }
        if !cited_wait_known(&self.filter, number) {
            info!(
                core_id = self.core_id,
                filter = %hex::encode(&self.filter),
                frame = number,
                anchor,
                cited = frames.len(),
                first = frames[0],
                last = frames[frames.len() - 1],
                "fetching the GLOBAL frames a selected parent's reward citations name from this \
                 node's master before executing it privately"
            );
        }
        let store = self.global_anchor_store.clone();
        let state = self.cited_fetch.clone();
        let filter = self.filter.clone();
        let core_id = self.core_id;
        let frames = frames.to_vec();
        runtime.spawn(quil_types::thread_probe::probed(
            quil_types::thread_probe::Section::GlobalAnchorRecovery,
            async move {
                let started = std::time::Instant::now();
                let outcome = crate::global_anchor::fetch_cited_frames(
                    store.as_ref(),
                    &source,
                    &frames,
                    CITED_FRAME_FETCH_BUDGET,
                )
                .await;
                let millis = started.elapsed().as_millis() as u64;
                if outcome.missing.is_empty() {
                    info!(
                        core_id,
                        filter = %hex::encode(&filter),
                        frame = number,
                        fetched = outcome.held.len(),
                        millis,
                        "fetched the GLOBAL frames a selected parent's reward citations name"
                    );
                } else {
                    note_cited_wait(
                        core_id,
                        &filter,
                        number,
                        anchor,
                        &outcome,
                        millis,
                        CITED_PRIVATE_PARENT,
                    );
                }
                let mut fetch = state.lock().unwrap_or_else(|e| e.into_inner());
                fetch.running = false;
                fetch.not_before = (!outcome.missing.is_empty())
                    .then(|| std::time::Instant::now() + CITED_PARENT_FETCH_RETRY);
            },
        ));
    }

    /// A re-seal's checkpoint view names a seal, not necessarily its data
    /// frame. Recover the data view from its body, then use the ordinary
    /// bounded, validated private execution path. Roots are checked by the
    /// handoff automaton against the state this execution actually derives.
    pub(crate) fn prepare_checkpoint(
        &self,
        checkpoint: &quil_cw_consensus::handoff::Checkpoint,
    ) -> Result<Arc<PrivateAppParent>> {
        let digest = digest_from_identity(checkpoint.digest);
        let blocks = self
            .blocks
            .get()
            .ok_or_else(|| unavailable("seal checkpoint body is not available"))?;
        // The first body held under the digest that is the checkpoint's data
        // frame ([`BlockStore::candidates`]) and, with several, passes
        // validation, else why the first is not.
        let mut refusal = None;
        let candidates = blocks.candidates(&digest);
        let several = candidates.len() > 1;
        for bytes in candidates {
            // The digest covers only the output, so another member's body
            // under it may name another view: with several held, only a body
            // passing proposal validation (which binds the header to the
            // output) names the data frame's view. A lone body is validated
            // by the walk.
            let validated = |view| {
                (!several
                    || decode_app_frame(&bytes)
                        .is_some_and(|frame| (self.validate)(&frame).unwrap_or(false)))
                .then_some(view)
                .ok_or_else(|| unavailable("seal checkpoint body fails proposal validation"))
            };
            match checkpoint_view(&bytes, checkpoint.frame, digest).and_then(validated) {
                Ok(view) => return self.prepare(digest, view),
                Err(error) => {
                    if refusal.is_none() {
                        refusal = Some(error);
                    }
                }
            }
        }
        Err(refusal.unwrap_or_else(|| unavailable("seal checkpoint body is not available")))
    }

    /// Another body held under `walked`'s digest ([`BlockStore::candidates`])
    /// that carries the same header, passes proposal validation and passes
    /// `check`, with its bytes; at most [`MAX_WALKED_BODIES`] are tried. A
    /// body under a digest passing validation carries the leader's header (the
    /// output binds it), so only the requests and what else the header does
    /// not cover can differ. Without one, the first wait that kept such a
    /// body from being taken, if any did.
    fn alternate_body(
        &self,
        walked: &AppShardFrame,
        (digest, _, refused): &ChainBody,
        check: &AppRequestsRootCheck,
    ) -> std::result::Result<(AppShardFrame, Vec<u8>), Option<QuilError>> {
        let blocks = self.blocks.get().ok_or(None::<QuilError>)?;
        let mut wait = None;
        for bytes in blocks
            .candidates(digest)
            .into_iter()
            .filter(|bytes| bytes != refused)
            .take(MAX_WALKED_BODIES)
        {
            if quil_cw_consensus::handoff::Seal::is_encoding(&bytes) {
                continue;
            }
            let Some(frame) =
                decode_app_frame(&bytes).filter(|frame| frame.header == walked.header)
            else {
                continue;
            };
            let checked = self.validated(&frame).and_then(|()| {
                check(&frame).map_err(|(reason, detail)| parent_check_failed(reason, &detail))
            });
            match checked {
                Ok(()) => return Ok((frame, bytes)),
                Err(error) if wait.is_none() && parent_fault(&error).is_none() => {
                    wait = Some(error);
                }
                Err(_) => {}
            }
        }
        Err(wait)
    }

    /// The selected parent and its unfinalized ancestors down to the child of
    /// the materialized tip, oldest first, from the stored bodies. Each frame
    /// names the one below as its parent, numbers rise by one from the tip,
    /// views rise strictly above the tip's, the selected parent carries the
    /// selected view, and each passes `check`. At most [`MAX_PRIVATE_CHAIN`]
    /// frames, with the bytes each was decoded from.
    fn unfinalized_chain(
        &self,
        tip: &Tip,
        parent: Digest,
        parent_view: u64,
        check: BodyCheck<'_>,
    ) -> Result<(Vec<AppShardFrame>, Vec<ChainBody>)> {
        self.walk_chain(tip, parent, parent_view, check)?
            .map_err(|_| unavailable("selected parent does not extend the materialized tip"))
    }

    /// [`Self::unfinalized_chain`], telling the bodies' definitive refusal
    /// apart from what this member cannot read (a missing, undecodable or
    /// seal body) or check.
    fn walk_chain(
        &self,
        tip: &Tip,
        parent: Digest,
        parent_view: u64,
        check: BodyCheck<'_>,
    ) -> Result<std::result::Result<(Vec<AppShardFrame>, Vec<ChainBody>), Refused>> {
        let blocks = self
            .blocks
            .get()
            .ok_or_else(|| unavailable("selected parent body is not available"))?;
        let mut walk = ChainWalk {
            blocks,
            tip,
            parent_view,
            check,
            chain: Vec::new(),
            bodies: Vec::new(),
            depth: None,
            budget: MAX_WALKED_BODIES,
        };
        if let Err(refused) = self.walk_from(&mut walk, parent)? {
            return Ok(Err(refused));
        }
        let ChainWalk {
            mut chain,
            mut bodies,
            ..
        } = walk;
        chain.reverse();
        bodies.reverse();
        Ok(Ok((chain, bodies)))
    }

    /// Walk down from `digest`, trying the bodies held under it in arrival
    /// order and taking the first that leads to the tip. A peer may deliver
    /// a different body first under a frame's digest, which does not cover
    /// the body. When none leads there, what the walk could not read or
    /// check goes before a definitive refusal: another body may yet arrive.
    /// Of several such errors a wait goes before a lasting fault
    /// ([`wait_before_fault`]).
    fn walk_from(
        &self,
        walk: &mut ChainWalk<'_>,
        digest: Digest,
    ) -> Result<std::result::Result<(), Refused>> {
        let held = walk.blocks.candidates(&digest);
        if held.is_empty() {
            return Err(unavailable("selected parent body is not available"));
        }
        let mut unjudged: Option<QuilError> = None;
        let mut refused = None;
        for bytes in held {
            if walk.budget == 0 {
                return Err(unavailable(
                    "selected parent ancestry holds too many alternate bodies",
                ));
            }
            walk.budget -= 1;
            match self.walk_body(walk, digest, bytes) {
                Ok(Ok(())) => return Ok(Ok(())),
                Ok(Err(refusal)) => {
                    if refused.is_none() {
                        refused = Some(refusal);
                    }
                }
                Err(error) => {
                    unjudged = Some(match unjudged {
                        Some(first) => wait_before_fault(first, error),
                        None => error,
                    });
                }
            }
        }
        match (unjudged, refused) {
            (Some(error), _) => Err(error),
            (None, Some(refusal)) => Ok(Err(refusal)),
            (None, None) => Err(unavailable("selected parent body is not available")),
        }
    }

    /// `bytes`, held under `digest`, as the next frame down the walk, and
    /// the walk below it.
    fn walk_body(
        &self,
        walk: &mut ChainWalk<'_>,
        digest: Digest,
        bytes: Vec<u8>,
    ) -> Result<std::result::Result<(), Refused>> {
        if quil_cw_consensus::handoff::Seal::is_encoding(&bytes) {
            return Err(unavailable("selected parent body is a terminal seal"));
        }
        let frame = decode_app_frame(&bytes)
            .ok_or_else(|| invalid_parent("undecodable selected parent"))?;
        let header = frame
            .header
            .as_ref()
            .ok_or_else(|| invalid_parent("selected parent has no header"))?;
        let tip = walk.tip;
        let refused = Refused {
            depth: *walk
                .depth
                .get_or_insert(header.frame_number.saturating_sub(tip.cursor)),
        };
        if app_frame_digest(&frame) != Some(digest)
            || header.address != self.filter
            || header.rank <= tip.view
        {
            return Ok(Err(refused));
        }
        match walk.chain.last().and_then(|above| above.header.as_ref()) {
            Some(above)
                if above.frame_number != header.frame_number + 1 || above.rank <= header.rank =>
            {
                return Ok(Err(refused));
            }
            None if header.rank != walk.parent_view => return Ok(Err(refused)),
            _ => {}
        }
        let tip_child = header.parent_selector == digest_from_identity(tip.digest).as_ref();
        let number = header.frame_number;
        let below = if tip_child {
            if number != tip.cursor + 1 {
                return Ok(Err(refused));
            }
            None
        } else {
            if walk.chain.len() + 1 >= MAX_PRIVATE_CHAIN || number <= tip.cursor + 1 {
                return Ok(Err(refused));
            }
            let Ok(identity) = <[u8; 32]>::try_from(header.parent_selector.as_slice()) else {
                return Ok(Err(refused));
            };
            Some(digest_from_identity(identity))
        };
        (walk.check)(&frame, tip_child)?;
        walk.chain.push(frame);
        walk.bodies.push((digest, number, bytes));
        let Some(below) = below else {
            return Ok(Ok(()));
        };
        let outcome = self.walk_from(walk, below);
        if !matches!(outcome, Ok(Ok(()))) {
            walk.chain.pop();
            walk.bodies.pop();
        }
        outcome
    }

    /// The canonical leader rebound to a prepared parent for `rank`.
    pub(crate) fn leader_for(
        &self,
        parent: &PrivateAppParent,
        rank: u64,
    ) -> Result<Arc<dyn quil_consensus::leader_provider::LeaderProvider<AppShardState>>> {
        Ok(Arc::new(self.leader.for_parent(parent, rank)?))
    }
}

/// The view of a seal checkpoint's data frame `frame_number`, held as
/// `bytes` under `digest`.
fn checkpoint_view(bytes: &[u8], frame_number: u64, digest: Digest) -> Result<u64> {
    if quil_cw_consensus::handoff::Seal::is_encoding(bytes) {
        return Err(unavailable("seal checkpoint body is a terminal seal"));
    }
    let frame = decode_app_frame(bytes)
        .ok_or_else(|| unavailable("seal checkpoint body is not a data frame"))?;
    let header = frame
        .header
        .as_ref()
        .ok_or_else(|| unavailable("seal checkpoint has no header"))?;
    if header.frame_number != frame_number || app_frame_digest(&frame) != Some(digest) {
        return Err(unavailable(
            "seal checkpoint body differs from its frame or digest",
        ));
    }
    Ok(header.rank)
}

/// A leader skips notarized parents that were nullified (they can never
/// finalize) and that no member can extend, for an older certified parent.
impl quil_cw_consensus::engine_host::ParentFallback for AppParentExecutor {
    fn extendable(&self, view: u64, payload: Digest) -> bool {
        AppParentExecutor::extendable(self, payload, view)
    }

    fn fell_back(&self, view: u64, parent: u64, skipped: &[u64]) {
        // The newest skipped parent's height above the tip, as last judged.
        let depth = skipped.first().and_then(|newest| {
            let verdicts = self.verdicts.lock().unwrap_or_else(|e| e.into_inner());
            verdicts
                .iter()
                .rev()
                .find(|((cached, _, _), _)| cached == newest)
                .and_then(|(_, verdict)| verdict.map(|refused| refused.depth))
        });
        info!(
            core_id = self.core_id,
            filter = %hex::encode(&self.filter),
            view,
            parent_view = parent,
            skipped = ?skipped,
            // Views from the parent through the newest skipped one, whose
            // nullifications simplex forwards (a bounded number per turn).
            nullification_gap = skipped.first().map_or(0, |newest| newest.saturating_sub(parent)),
            depth = ?depth,
            max_depth = MAX_PRIVATE_CHAIN,
            materialized = self.materialized.load(std::sync::atomic::Ordering::SeqCst),
            "app leader builds on an older certified parent: newer notarized parents were nullified and lie max_depth or more frames above the materialized tip"
        );
    }
}

#[cfg(test)]
#[path = "app_parent_tests.rs"]
mod tests;
