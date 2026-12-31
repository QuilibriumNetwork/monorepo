//! Early refreshes of a regular node's committed GLOBAL view.
//!
//! A node that does not execute GLOBAL frames reads committee handoff state
//! (closing requests, seals, successor activations) from the prover shard it
//! pulls from an archive, pinned to a finalized header's prover root. The
//! periodic pull runs every few minutes, so at an epoch boundary this node's
//! in-process workers saw the boundary's closing requests minutes after
//! leaders whose view was fresher, refused their seals, and started their
//! successors a pull later still.
//!
//! [`ViewRefresh`] lets the sync task pull early: when the GLOBAL head has
//! passed an epoch boundary the committed view has not, when a seal arrives
//! whose closing request the view lacks, while a sealed session awaits its
//! successor, also for a worker the closing session does not seat and the
//! successor does (the `successor_wait` module), and while a hash storage
//! proof record this node waits for is not in its view: its shard's
//! snapshot, which a renewal encodes, its own registration, which it seals,
//! the frames a settlement proves (all recorded by its window's start), or
//! a seal or settlement it sent (its proposals commit roots only
//! once it sees its seal), and after this node's operator sends a prover
//! operation, whose outcome the node and its operator read from this view. Early
//! pulls are capped per epoch, with sub-caps for seals and successors; they
//! start [`MIN_GAP`] after the previous pull ended, except once for each frame
//! a waiting seal needs.
//!
//! A request the head can serve is not held back by later ones it cannot
//! serve yet: up to [`EARLIER_PER_EPOCH`] pulls an epoch go for it at once.
//!
//! GLOBAL seats the successor of a membership change only at a session pass,
//! every [`SESSION_PASS_FRAMES`]. Such a wait names its pass
//! ([`ViewRefresh::request_pass`]), and a storage or periodic pull that would
//! end just short of it waits for it ([`ViewRefresh::holds`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use quil_execution::global_intrinsic::handoff::schedule::SESSION_PASS_FRAMES;

/// Idle time between the end of a pull and the start of an early one. A seal
/// waiting for its vote skips it once for each frame it needs, whichever
/// reason the pull is for.
pub const MIN_GAP: Duration = Duration::from_secs(20);

/// Early pulls per epoch (of the frame the pull reaches), not counting the
/// up to [`EARLIER_PER_EPOCH`] earlier pulls, which return before this check:
/// at most `MAX_PER_EPOCH + EARLIER_PER_EPOCH` in all. The periodic pull
/// continues after them.
pub const MAX_PER_EPOCH: u32 = 16;

/// Of [`MAX_PER_EPOCH`], the pulls sealed sessions awaiting their successors
/// may use: one a minute covers a twelve-minute wait for a slow frame, and
/// the rest stays for seals and the boundary.
pub const SUCCESSOR_PER_EPOCH: u32 = 12;

/// Of [`MAX_PER_EPOCH`], the pulls waiting seals may use, so a leader whose
/// seals no closing request ever authorizes cannot spend the pulls of the
/// epoch's boundary and successors.
pub const SEAL_PER_EPOCH: u32 = 8;

/// Shortest time between two requests of sealed sessions awaiting successors
/// that activate in the seal's own frame (they ask on every start retry).
pub const SUCCESSOR_INTERVAL: Duration = Duration::from_secs(60);

/// Of [`MAX_PER_EPOCH`], the pulls hash storage proof records may use: a
/// shard's snapshot, this node's registration, and the seals and settlements
/// it sent, each recorded once per epoch. A request names the frame the view
/// must reach; requests add up, and [`MIN_GAP`] spaces the pulls.
pub const STORAGE_PER_EPOCH: u32 = 12;

/// Of [`MAX_PER_EPOCH`], the pulls an operator's prover operations may use, so
/// a script sending many cannot spend the pulls of the epoch's handoffs. Each
/// is one more read from an archive.
pub const OPERATOR_PER_EPOCH: u32 = 4;

/// Pulls per epoch for a frame the head can serve while a later request of
/// the same reason waits for a later head. They count against no other budget:
/// charged to [`STORAGE_PER_EPOCH`], the requests of twenty seats spend it by
/// the middle of a 720-frame epoch and later ones wait for the periodic pull.
/// Once these are spent, such a frame waits for the latest one. Each is one
/// more read from an archive.
pub const EARLIER_PER_EPOCH: u32 = 4;

/// The successors' place in [`State::reported`].
const SUCCESSORS_SPENT: usize = 1;

/// Frames one reason keeps waiting at most; past them, the highest two become
/// one.
const MAX_WAITING: usize = 64;

/// How often the sync task checks whether an early pull is due.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// A pull usually ends within this. A storage or periodic pull that would
/// start short of a waited session pass by less would still run when the pass
/// can be pulled, so it waits for the pass instead ([`ViewRefresh::holds`]).
pub const USUAL_PULL: Duration = Duration::from_secs(40);

/// Longest a pull waits for one session pass, however slow GLOBAL's frames
/// are; the pull that reaches the pass serves it too. No storage deadline is
/// that near: a record may settle over most of the next epoch, its senders
/// repeat what they miss for minutes, and all of them already bear the
/// periodic pull's interval.
pub const HOLD_LIMIT: Duration = Duration::from_secs(60);

/// GLOBAL heads and pulls kept for the start line of a successor session
/// ([`ViewRefresh::reached`]).
const KEPT_HEADS: usize = 64;
const KEPT_PULLS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    EpochBoundary,
    SealBeforeClosingRequest,
    SealedSessionAwaitsSuccessor,
    StorageRecordAwaited,
    OperatorOpSent,
}

/// The frame this node's view must reach to show the outcome of an operator's
/// prover operation sent at head `frame`, if `inner_type` is one: every node
/// refuses one landing later than the freshness window. Read too late, a reject
/// that landed still reads as a leave at the epoch boundary: the node releases
/// the seat's worker, the seat misses its renewal and the node leaves it again.
pub fn operator_op_view_frame(inner_type: u32, frame: u64) -> Option<u64> {
    use quil_execution::global_intrinsic::prover_filter_ops::{
        TYPE_PROVER_LEAVE, TYPE_PROVER_PAUSE, TYPE_PROVER_RESUME,
    };
    use quil_execution::global_intrinsic::prover_ops::{TYPE_PROVER_CONFIRM, TYPE_PROVER_REJECT};
    matches!(
        inner_type,
        TYPE_PROVER_LEAVE
            | TYPE_PROVER_PAUSE
            | TYPE_PROVER_RESUME
            | TYPE_PROVER_CONFIRM
            | TYPE_PROVER_REJECT
    )
    .then(|| frame + quil_execution::global_intrinsic::verify::PROVER_OP_FRESHNESS_WINDOW + 1)
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EpochBoundary => "epoch boundary",
            Self::SealBeforeClosingRequest => "seal before its closing request",
            Self::SealedSessionAwaitsSuccessor => "sealed session awaits its successor",
            Self::StorageRecordAwaited => {
                "storage snapshot, seal or settlement not in the view yet"
            }
            Self::OperatorOpSent => "an operator's prover operation sent",
        }
    }
}

/// The first session pass at or after `landing` that a view at `view` does
/// not hold.
pub fn next_pass(view: u64, landing: u64) -> u64 {
    landing
        .max(view.saturating_add(1))
        .next_multiple_of(SESSION_PASS_FRAMES)
}

/// An early pull: why, and the GLOBAL frame the committed view must reach
/// (the state after executing it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EarlyPull {
    pub reason: Reason,
    pub through: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Nothing newer is needed, or the last pull ended too recently.
    Idle,
    Pull(EarlyPull),
    /// A pull is wanted but its budget for this epoch is spent; reported once
    /// per epoch.
    Exhausted {
        epoch: u64,
        wanted: EarlyPull,
        max: u32,
    },
}

/// The frames one reason's requests wait for.
#[derive(Debug, Default)]
struct Waiting(BTreeSet<u64>);

impl Waiting {
    fn ask(&mut self, through: u64) {
        self.0.insert(through);
        if self.0.len() > MAX_WAITING {
            let highest = self.0.pop_last();
            self.0.pop_last();
            self.0.extend(highest);
        }
    }

    fn highest(&self) -> Option<u64> {
        self.0.last().copied()
    }

    /// Drop the frames a view at `view` holds.
    fn settle(&mut self, view: u64) {
        self.0.retain(|through| *through > view);
    }

    /// The highest frame past `view` that a pull reaching `reach` serves, and
    /// whether a later one keeps waiting. With `earlier` unset, none is due
    /// while a later one waits.
    fn due(&self, view: u64, reach: u64, earlier: bool) -> Option<(u64, bool)> {
        let later = self.highest()? > reach;
        if later && !earlier {
            return None;
        }
        let served = self.0.iter().rev().find(|through| **through <= reach)?;
        (*served > view).then_some((*served, later))
    }
}

/// A pull of the GLOBAL view, for the start line of a successor session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PullRecord {
    /// The GLOBAL frame it reaches.
    pub reach: u64,
    /// Why it ran early; `None` for the periodic pull.
    pub reason: Option<Reason>,
    pub started: Instant,
    /// `None` while it runs.
    pub ended: Option<Instant>,
    /// Whether the committed view reached its frame.
    pub held: bool,
}

/// How the committed view came to hold a GLOBAL frame
/// ([`ViewRefresh::reached`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reached {
    /// When this node saw the header after that frame, whose prover root binds
    /// the state a pull must reach.
    pub header: Option<Instant>,
    pub pull: Option<PullRecord>,
}

#[derive(Debug, Default)]
struct State {
    /// Set once this process's sync task honours requests.
    epoch_length: Option<u64>,
    /// The highest frame a seal asked for: each asks for the frame below the
    /// head, which a pull reaches at once, so none waits behind a later one.
    seal: Option<u64>,
    successor: Waiting,
    successor_asked: Option<Instant>,
    /// The session pass each shard's sealed session waits for, by the shard.
    passes: BTreeMap<Vec<u8>, u64>,
    /// The pass storage and periodic pulls last waited for, and since when.
    hold: Option<(u64, Instant)>,
    /// When this node first saw each recent GLOBAL head.
    heads: BTreeMap<u64, Instant>,
    /// The latest pulls, oldest first.
    pulls: VecDeque<PullRecord>,
    storage: Waiting,
    operator: Waiting,
    /// The frame the pull in progress reaches.
    running: Option<u64>,
    last_end: Option<Instant>,
    epoch: u64,
    used: u32,
    successor_used: u32,
    seal_used: u32,
    storage_used: u32,
    operator_used: u32,
    earlier_used: u32,
    /// The highest seal frame a pull already skipped the gap for.
    seal_skipped: Option<u64>,
    /// Spent budgets reported this epoch: all early pulls, the successors',
    /// the seals', the storage records', the operator's.
    reported: [bool; 5],
    /// The GLOBAL frame whose state this process's prover registry reflects
    /// ([`ViewRefresh::note_registry_view`]).
    registry_view: Option<u64>,
    /// Whether this process's prover registry is pulled from archives
    /// ([`ViewRefresh::note_registry_pulled`]).
    registry_pulled: bool,
    /// The highest committed view seen ([`ViewRefresh::committed_view`]).
    committed: Option<u64>,
}

impl State {
    fn note_head(&mut self, frame: u64, now: Instant) {
        self.heads.entry(frame).or_insert(now);
        if self.heads.len() > KEPT_HEADS {
            self.heads.pop_first();
        }
    }

    /// The highest waited pass past `view` that a pull reaching `reach` serves.
    fn pass_due(&self, view: u64, reach: u64) -> Option<u64> {
        self.passes
            .values()
            .copied()
            .filter(|pass| *pass > view && *pass <= reach)
            .max()
    }

    /// Whether a pull reaching `reach` waits for the next waited pass
    /// ([`USUAL_PULL`]), for [`HOLD_LIMIT`] from the first pull that asks.
    /// Passes are further apart than a hold reaches back, so each is waited
    /// for once.
    fn holds(&mut self, reach: u64, now: Instant) -> bool {
        let next = self.passes.values().copied().filter(|p| *p > reach).min();
        let Some(pass) = next else {
            return false;
        };
        let short = Duration::from_millis(
            quil_types::consensus::ideal_frame_time_ms().saturating_mul(pass - reach),
        );
        if short >= USUAL_PULL {
            return false;
        }
        let since = match self.hold {
            Some((held, since)) if held == pass => since,
            _ => {
                self.hold = Some((pass, now));
                now
            }
        };
        now.saturating_duration_since(since) < HOLD_LIMIT
    }
}

/// The sync task's early-pull state, shared with the sessions that ask.
#[derive(Debug, Default)]
pub struct ViewRefresh {
    state: Mutex<State>,
}

static SHARED: LazyLock<Arc<ViewRefresh>> = LazyLock::new(Default::default);

/// This process's instance: its sync task and in-process workers share it.
pub fn shared() -> Arc<ViewRefresh> {
    SHARED.clone()
}

/// Marks a pull as running until dropped.
pub struct PullGuard(Arc<ViewRefresh>);

impl Drop for PullGuard {
    fn drop(&mut self) {
        self.0.end(Instant::now());
    }
}

impl ViewRefresh {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether this process's sync task honours requests.
    pub fn enabled(&self) -> bool {
        self.lock().epoch_length.is_some()
    }

    /// The sync task of this process pulls early on request: a regular node
    /// with committee sessions. Elsewhere requests are not honoured.
    pub fn enable(&self, epoch_length: u64) {
        self.lock().epoch_length = Some(epoch_length.max(1));
    }

    /// Ask for a pull whose committed view reaches `through`. Returns whether
    /// one is expected within moments: the pull in progress reaches it, or
    /// none runs and the epoch's budget allows one. A sealed session's
    /// request inside [`SUCCESSOR_INTERVAL`] of the last is dropped. Any other
    /// request for a frame the committed view holds ([`Self::committed_view`])
    /// is dropped too: it names the frame its record lands by, which that view
    /// shows. A sealed session's names only the earliest frame that can show
    /// its successor, which activates later, so it repeats each interval.
    pub fn request(&self, reason: Reason, through: u64, now: Instant) -> bool {
        let mut guard = self.lock();
        let state = &mut *guard;
        let Some(length) = state.epoch_length else {
            return false;
        };
        if reason != Reason::SealedSessionAwaitsSuccessor
            && state.committed.is_some_and(|view| through <= view)
        {
            return false;
        }
        match reason {
            Reason::EpochBoundary => return false,
            Reason::SealBeforeClosingRequest => {
                state.seal = Some(state.seal.map_or(through, |frame| frame.max(through)));
            }
            Reason::SealedSessionAwaitsSuccessor => {
                if state
                    .successor_asked
                    .is_some_and(|at| now.saturating_duration_since(at) < SUCCESSOR_INTERVAL)
                {
                    return false;
                }
                state.successor_asked = Some(now);
                state.successor.ask(through);
            }
            Reason::StorageRecordAwaited => state.storage.ask(through),
            Reason::OperatorOpSent => state.operator.ask(through),
        }
        if let Some(reach) = state.running {
            return reach >= through;
        }
        if state.epoch != through / length {
            // The epoch's budgets reset at the next decision.
            return true;
        }
        let gap_over = state
            .last_end
            .map_or(true, |end| now.saturating_duration_since(end) >= MIN_GAP);
        state.used < MAX_PER_EPOCH
            && (reason != Reason::StorageRecordAwaited || state.storage_used < STORAGE_PER_EPOCH)
            && (reason != Reason::OperatorOpSent || state.operator_used < OPERATOR_PER_EPOCH)
            && (reason != Reason::SealBeforeClosingRequest
                || (state.seal_used < SEAL_PER_EPOCH
                    && (gap_over || state.seal > state.seal_skipped)))
    }

    /// Ask for a pull whose committed view holds the session pass at which
    /// GLOBAL can seat the successor of `shard`'s sealed session: the first at
    /// or after `landing`, the frame the seal lands by, that `view`, the
    /// committed view the asker read, does not hold. The shard's earlier ask
    /// stands until a view holds its pass; a view that does without the
    /// successor then leads to the next pass. Returns whether the ask is new.
    pub fn request_pass(&self, shard: &[u8], view: u64, landing: u64) -> bool {
        let pass = next_pass(view, landing);
        let mut state = self.lock();
        let held = state.committed.map_or(view, |seen| seen.max(view));
        if state.epoch_length.is_none()
            || pass <= held
            || state.passes.get(shard).is_some_and(|asked| *asked > held)
        {
            // A view newer than the asker's holds the pass: its next look
            // shows whether the successor is there.
            return false;
        }
        state.passes.insert(shard.to_vec(), pass);
        true
    }

    /// `shard`'s successor started: it waits for no pass any more.
    pub fn forget_pass(&self, shard: &[u8]) {
        self.lock().passes.remove(shard);
    }

    /// Whether a storage or periodic pull at `now`, with GLOBAL at `head`,
    /// waits for the pass a sealed session waits for, because it would end
    /// just short of it: at most [`HOLD_LIMIT`] once a pass.
    pub fn holds(&self, head: u64, now: Instant) -> bool {
        self.lock().holds(head.saturating_sub(1), now)
    }

    /// This node saw GLOBAL's header `frame` at `now`.
    pub fn note_head(&self, frame: u64, now: Instant) {
        self.lock().note_head(frame, now);
    }

    /// How the committed view came to hold GLOBAL `frame`: the first pull that
    /// reached it, else the one now running for it.
    pub fn reached(&self, frame: u64) -> Reached {
        let state = self.lock();
        let reaching = |held: bool| {
            let mut pulls = state.pulls.iter().copied();
            pulls.find(|pull| pull.reach >= frame && (pull.held || !held))
        };
        Reached {
            header: state.heads.get(&frame.saturating_add(1)).copied(),
            pull: reaching(true).or_else(|| reaching(false)),
        }
    }

    /// This process's prover registry now reflects the state after GLOBAL
    /// `frame`: the cursor a verified pull recorded, noted once the registry
    /// was refreshed from that pull. Never moves back.
    pub fn note_registry_view(&self, frame: u64) {
        let mut state = self.lock();
        state.registry_view = Some(state.registry_view.map_or(frame, |view| view.max(frame)));
    }

    /// The GLOBAL frame whose state this process's prover registry reflects
    /// ([`Self::note_registry_view`]): `None` before the first verified pull
    /// refreshed it, and where none is pulled.
    pub fn registry_view(&self) -> Option<u64> {
        self.lock().registry_view
    }

    /// This process's prover registry is pulled from archives (a regular
    /// node, whose in-process workers read it): noted before its workers
    /// start, so a view not yet pulled ([`Self::registry_view`] `None`) is
    /// known as such from the start, not only once the first pull ends.
    pub fn note_registry_pulled(&self) {
        self.lock().registry_pulled = true;
    }

    /// Whether this process's prover registry is pulled from archives
    /// ([`Self::note_registry_pulled`]).
    pub fn registry_pulled(&self) -> bool {
        self.lock().registry_pulled
    }

    /// The highest committed view [`Self::settle`] or [`Self::decide`] saw:
    /// the frame the last pull's cursor reached, which the registry reflects
    /// only once refreshed from it ([`Self::registry_view`]).
    pub fn committed_view(&self) -> Option<u64> {
        self.lock().committed
    }

    /// The highest frame `reason`'s pending requests wait for, if any.
    pub fn requested(&self, reason: Reason) -> Option<u64> {
        let state = self.lock();
        match reason {
            Reason::EpochBoundary => None,
            Reason::SealBeforeClosingRequest => state.seal,
            Reason::SealedSessionAwaitsSuccessor => {
                let pass = state.passes.values().copied().max();
                state.successor.highest().max(pass)
            }
            Reason::StorageRecordAwaited => state.storage.highest(),
            Reason::OperatorOpSent => state.operator.highest(),
        }
    }

    /// Every frame `reason`'s pending requests wait for, lowest first.
    pub fn waiting(&self, reason: Reason) -> Vec<u64> {
        let state = self.lock();
        let waiting = match reason {
            Reason::EpochBoundary => return Vec::new(),
            Reason::SealBeforeClosingRequest => return state.seal.into_iter().collect(),
            Reason::SealedSessionAwaitsSuccessor => {
                let mut all = state.successor.0.clone();
                all.extend(state.passes.values());
                return all.into_iter().collect();
            }
            Reason::StorageRecordAwaited => &state.storage,
            Reason::OperatorOpSent => &state.operator,
        };
        waiting.0.iter().copied().collect()
    }

    /// Drop the requests a committed view at `view` satisfies.
    pub fn settle(&self, view: u64) {
        let mut guard = self.lock();
        let state = &mut *guard;
        state.committed = Some(state.committed.map_or(view, |seen| seen.max(view)));
        state.seal = state.seal.filter(|through| *through > view);
        state.successor.settle(view);
        state.passes.retain(|_, pass| *pass > view);
        if let Some(pull) = state.pulls.back_mut() {
            pull.held |= pull.reach <= view;
        }
        state.storage.settle(view);
        state.operator.settle(view);
    }

    /// A pull reaching `reach` started (periodic or early).
    pub fn begin(&self, reach: u64) {
        self.lock().running = Some(reach);
    }

    /// The pull in progress ended at `now`.
    pub fn end(&self, now: Instant) {
        let mut state = self.lock();
        state.running = None;
        state.last_end = Some(now);
        if let Some(pull) = state.pulls.back_mut() {
            pull.ended.get_or_insert(now);
        }
    }

    /// [`Self::begin`] a pull for `reason` (`None`: the periodic one), ended
    /// when the guard drops.
    pub fn pull(self: &Arc<Self>, reach: u64, reason: Option<Reason>) -> PullGuard {
        self.begin(reach);
        self.record_pull(reach, reason, Instant::now());
        PullGuard(self.clone())
    }

    /// A pull reaching `reach` started at `now`, for [`Self::reached`].
    fn record_pull(&self, reach: u64, reason: Option<Reason>, now: Instant) {
        let mut state = self.lock();
        if state.pulls.len() == KEPT_PULLS {
            state.pulls.pop_front();
        }
        state.pulls.push_back(PullRecord {
            reach,
            reason,
            started: now,
            ended: None,
            held: false,
        });
    }

    /// Whether an early pull should start now. `view` is the committed view's
    /// frame, `head` the latest finalized GLOBAL header (whose prover root
    /// binds the state before it, so a pull now reaches `head - 1`). Counts a
    /// returned pull against the budget.
    pub fn decide(&self, view: Option<u64>, head: Option<u64>, now: Instant) -> Decision {
        let mut guard = self.lock();
        let state = &mut *guard;
        let Some(length) = state.epoch_length else {
            return Decision::Idle;
        };
        // Without a committed view the periodic pull establishes one.
        let (Some(view), Some(head)) = (view, head) else {
            return Decision::Idle;
        };
        state.committed = Some(state.committed.map_or(view, |seen| seen.max(view)));
        state.note_head(head, now);
        let reach = head.saturating_sub(1);
        if state.running.is_some() || reach <= view {
            return Decision::Idle;
        }
        let epoch = reach / length;
        if epoch != state.epoch {
            state.epoch = epoch;
            state.used = 0;
            state.successor_used = 0;
            state.seal_used = 0;
            state.storage_used = 0;
            state.operator_used = 0;
            state.earlier_used = 0;
            state.reported = [false; 5];
        }
        let boundary = epoch * length;
        let gap_over = state
            .last_end
            .is_none_or(|end| now.saturating_duration_since(end) >= MIN_GAP);
        // A spent budget is reported once; then the epoch's other pulls go on.
        let pass_due = state.pass_due(view, reach).filter(|_| {
            state.successor_used < SUCCESSOR_PER_EPOCH || !state.reported[SUCCESSORS_SPENT]
        });
        let pending =
            |slot: Option<u64>| slot.filter(|through| *through > view && *through <= reach);
        let earlier_left = state.earlier_used < EARLIER_PER_EPOCH;
        let due = |waiting: &Waiting| waiting.due(view, reach, earlier_left);
        // Whether a later request of the same reason keeps waiting.
        let mut earlier = false;
        let wanted = if view < boundary {
            EarlyPull {
                reason: Reason::EpochBoundary,
                through: boundary,
            }
        } else if let Some(through) = pending(state.seal) {
            EarlyPull {
                reason: Reason::SealBeforeClosingRequest,
                through,
            }
        } else if let Some(through) = pass_due {
            EarlyPull {
                reason: Reason::SealedSessionAwaitsSuccessor,
                through,
            }
        } else if let Some((through, later)) = due(&state.successor) {
            earlier = later;
            EarlyPull {
                reason: Reason::SealedSessionAwaitsSuccessor,
                through,
            }
        } else if let Some((through, later)) =
            due(&state.storage).filter(|_| !gap_over || !state.holds(reach, now))
        {
            earlier = later;
            EarlyPull {
                reason: Reason::StorageRecordAwaited,
                through,
            }
        } else if let Some((through, later)) = due(&state.operator) {
            earlier = later;
            EarlyPull {
                reason: Reason::OperatorOpSent,
                through,
            }
        } else {
            return Decision::Idle;
        };
        // A waiting seal skips the gap once for each frame it needs, while its
        // budget lasts, whichever reason the pull is for: any pull reaches it.
        let seal_skip = pending(state.seal).filter(|through| {
            state.seal_used < SEAL_PER_EPOCH
                && state
                    .seal_skipped
                    .map_or(true, |skipped| *through > skipped)
        });
        if !gap_over && seal_skip.is_none() {
            return Decision::Idle;
        }
        if earlier {
            state.earlier_used += 1;
            return Decision::Pull(wanted);
        }
        let successor = wanted.reason == Reason::SealedSessionAwaitsSuccessor;
        let seal = wanted.reason == Reason::SealBeforeClosingRequest;
        let storage = wanted.reason == Reason::StorageRecordAwaited;
        let operator = wanted.reason == Reason::OperatorOpSent;
        // A sub-budget that is spent drops its request, so it does not wait
        // ahead of the epoch's other handoffs.
        let spent = if state.used >= MAX_PER_EPOCH {
            Some((0, MAX_PER_EPOCH))
        } else if successor && state.successor_used >= SUCCESSOR_PER_EPOCH {
            state.successor = Waiting::default();
            Some((SUCCESSORS_SPENT, SUCCESSOR_PER_EPOCH))
        } else if seal && state.seal_used >= SEAL_PER_EPOCH {
            state.seal = None;
            Some((2, SEAL_PER_EPOCH))
        } else if storage && state.storage_used >= STORAGE_PER_EPOCH {
            state.storage = Waiting::default();
            Some((3, STORAGE_PER_EPOCH))
        } else if operator && state.operator_used >= OPERATOR_PER_EPOCH {
            state.operator = Waiting::default();
            Some((4, OPERATOR_PER_EPOCH))
        } else {
            None
        };
        if let Some((budget, max)) = spent {
            if std::mem::replace(&mut state.reported[budget], true) {
                return Decision::Idle;
            }
            return Decision::Exhausted { epoch, wanted, max };
        }
        state.used += 1;
        if successor {
            state.successor_used += 1;
        }
        if seal {
            state.seal_used += 1;
        }
        if storage {
            state.storage_used += 1;
        }
        if operator {
            state.operator_used += 1;
        }
        if !gap_over {
            state.seal_skipped = seal_skip;
        }
        Decision::Pull(wanted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPOCH: u64 = 720;
    const SEAL: Reason = Reason::SealBeforeClosingRequest;
    const SUCCESSOR: Reason = Reason::SealedSessionAwaitsSuccessor;

    fn enabled() -> ViewRefresh {
        let refresh = ViewRefresh::default();
        refresh.enable(EPOCH);
        refresh
    }

    fn pull(reason: Reason, through: u64) -> Decision {
        Decision::Pull(EarlyPull { reason, through })
    }

    #[test]
    fn a_head_past_an_epoch_boundary_pulls_once_the_boundary_frame_is_bindable() {
        let refresh = enabled();
        let now = Instant::now();
        // The boundary frame 922320's own header binds the state before it.
        assert_eq!(
            refresh.decide(Some(922315), Some(922320), now),
            Decision::Idle
        );
        assert_eq!(
            refresh.decide(Some(922315), Some(922321), now),
            pull(Reason::EpochBoundary, 922320)
        );
        refresh.begin(922320);
        assert_eq!(
            refresh.decide(Some(922315), Some(922322), now),
            Decision::Idle,
            "one pull at a time"
        );
        refresh.end(now);
        // Once the view holds the boundary, the head moving on is periodic work.
        assert_eq!(
            refresh.decide(Some(922320), Some(922330), now + MIN_GAP * 2),
            Decision::Idle
        );
    }

    /// A storage record this node waits for (a renewal's snapshot, its
    /// registration, a seal it sent) pulls early once the view can reach the
    /// frame asked for, [`MIN_GAP`] after the last pull and at most
    /// [`STORAGE_PER_EPOCH`] times an epoch; a view holding that frame drops
    /// the request.
    /// An operator's prover operation brings the view past the last frame it
    /// can land in, without waiting for the periodic pull; other messages ask
    /// for nothing.
    #[test]
    fn an_operators_prover_op_names_the_frame_its_outcome_needs() {
        use quil_execution::global_intrinsic::prover_filter_ops::{
            TYPE_PROVER_LEAVE, TYPE_PROVER_PAUSE, TYPE_PROVER_RESUME,
        };
        use quil_execution::global_intrinsic::prover_ops::{
            TYPE_PROVER_CONFIRM, TYPE_PROVER_REJECT, TYPE_PROVER_UPDATE,
        };
        for op in [
            TYPE_PROVER_LEAVE,
            TYPE_PROVER_PAUSE,
            TYPE_PROVER_RESUME,
            TYPE_PROVER_CONFIRM,
            TYPE_PROVER_REJECT,
        ] {
            assert_eq!(operator_op_view_frame(op, 100), Some(111));
        }
        assert_eq!(operator_op_view_frame(TYPE_PROVER_UPDATE, 100), None);
    }

    /// The pull comes once the frame is bindable, within its own budget: a
    /// budget spent drops the request and leaves the epoch's others untouched,
    /// and the next epoch has its own.
    #[test]
    fn an_operators_prover_op_pulls_early_within_its_budget() {
        const OP: Reason = Reason::OperatorOpSent;
        let refresh = enabled();
        let mut now = Instant::now();
        let base = 922330;
        assert!(refresh.request(OP, base + 11, now));
        assert_eq!(
            refresh.decide(Some(base), Some(base + 11), now),
            Decision::Idle,
            "not bindable yet"
        );
        assert_eq!(
            refresh.decide(Some(base), Some(base + 12), now),
            pull(OP, base + 11)
        );
        refresh.begin(base + 11);
        refresh.end(now);
        refresh.settle(base + 11);
        assert_eq!(refresh.requested(OP), None, "the view reached it");
        for pulls in 1..OPERATOR_PER_EPOCH {
            now += MIN_GAP;
            let through = base + 11 + u64::from(pulls);
            refresh.request(OP, through, now);
            assert_eq!(
                refresh.decide(Some(through - 1), Some(through + 1), now),
                pull(OP, through)
            );
            refresh.begin(through);
            refresh.end(now);
            refresh.settle(through);
        }
        now += MIN_GAP;
        let through = base + 11 + u64::from(OPERATOR_PER_EPOCH);
        assert!(!refresh.request(OP, through, now), "its budget is spent");
        assert!(matches!(
            refresh.decide(Some(through - 1), Some(through + 1), now),
            Decision::Exhausted {
                max: OPERATOR_PER_EPOCH,
                ..
            }
        ));
        assert_eq!(refresh.requested(OP), None, "the request is dropped");
        assert!(
            refresh.request(SUCCESSOR, through, now),
            "the epoch's other pulls remain"
        );
    }

    #[test]
    fn an_awaited_storage_record_pulls_early_within_its_budget() {
        const SNAPSHOT: Reason = Reason::StorageRecordAwaited;
        let refresh = enabled();
        let mut now = Instant::now();
        let view = 922330;
        assert!(refresh.request(SNAPSHOT, 922340, now));
        assert_eq!(refresh.requested(SNAPSHOT), Some(922340));
        assert_eq!(
            refresh.decide(Some(view), Some(922340), now),
            Decision::Idle,
            "not bindable yet"
        );
        assert_eq!(
            refresh.decide(Some(view), Some(922341), now),
            pull(SNAPSHOT, 922340)
        );
        refresh.begin(922340);
        refresh.end(now);
        refresh.settle(922340);
        assert_eq!(refresh.requested(SNAPSHOT), None, "the view reached it");
        assert!(refresh.request(SNAPSHOT, 922341, now));
        assert_eq!(
            refresh.decide(Some(922340), Some(922342), now),
            Decision::Idle,
            "a pull just ended"
        );
        assert_eq!(
            refresh.decide(Some(922340), Some(922342), now + MIN_GAP),
            pull(SNAPSHOT, 922341)
        );
        for pulls in 2..STORAGE_PER_EPOCH {
            now += MIN_GAP;
            let through = 922340 + u64::from(pulls);
            assert!(refresh.request(SNAPSHOT, through, now));
            assert_eq!(
                refresh.decide(Some(view), Some(through + 1), now + MIN_GAP),
                pull(SNAPSHOT, through)
            );
        }
        now += MIN_GAP;
        assert!(
            !refresh.request(SNAPSHOT, 922360, now),
            "the epoch's storage pulls are spent"
        );
        assert!(matches!(
            refresh.decide(Some(view), Some(922361), now + MIN_GAP),
            Decision::Exhausted {
                max: STORAGE_PER_EPOCH,
                ..
            }
        ));
        assert_eq!(
            refresh.requested(SNAPSHOT),
            None,
            "a spent budget drops its request"
        );
    }

    /// A record awaited on every frame (a renewal waiting for its snapshot)
    /// asks for the frame before the head each time: a pull reaches it, so
    /// pulls repeat [`MIN_GAP`] apart, where asking for the head itself
    /// stayed one frame out of reach.
    #[test]
    fn a_record_awaited_every_frame_pulls_every_gap() {
        const STORAGE: Reason = Reason::StorageRecordAwaited;
        let refresh = enabled();
        let mut now = Instant::now();
        let (mut view, mut pulls) = (922330u64, 0);
        for head in 922331..922350u64 {
            refresh.request(STORAGE, head - 1, now);
            if let Decision::Pull(EarlyPull { through, .. }) =
                refresh.decide(Some(view), Some(head), now)
            {
                assert_eq!(through, head - 1);
                pulls += 1;
                refresh.begin(head - 1);
                refresh.end(now);
                view = head - 1;
                refresh.settle(view);
            }
            now += MIN_GAP / 2;
        }
        assert_eq!(
            pulls, 9,
            "one pull per gap (every other frame here) while the record is awaited"
        );
    }

    /// The times of a regular node on a 60-frame test network: the view at
    /// 993, a record that frame 997 shows, and another seat that sends its
    /// seal again every four frames and asks for the frame four past it. The
    /// head can always serve 997 and never the latest request.
    #[test]
    fn reproduces_an_earlier_record_held_back_by_later_requests() {
        const STORAGE: Reason = Reason::StorageRecordAwaited;
        let refresh = ViewRefresh::default();
        refresh.enable(60);
        let start = Instant::now();
        let view = 993u64;
        refresh.begin(view);
        refresh.end(start);
        refresh.settle(view);
        refresh.request(STORAGE, 997, start);
        let mut pulled = None;
        for head in 994..=1020u64 {
            let now = start + Duration::from_millis(2_600) * (head - view) as u32;
            let sent = view + (head - view - 1) / 4 * 4;
            refresh.request(STORAGE, sent + 4, now);
            if let Decision::Pull(pull) = refresh.decide(Some(view), Some(head), now) {
                pulled = Some((head, pull));
                break;
            }
        }
        let Some((head, pull)) = pulled else {
            panic!("STARVED: no pull for frame 997 before its window closed at 1020");
        };
        assert_eq!(head, 1001, "the first frame past the gap");
        assert_eq!(pull.reason, STORAGE);
        assert!((997..head).contains(&pull.through), "{pull:?}");
    }

    /// A view that holds the earlier frame leaves the later request waiting.
    #[test]
    fn a_later_request_keeps_waiting_once_the_view_holds_an_earlier_one() {
        const STORAGE: Reason = Reason::StorageRecordAwaited;
        let refresh = enabled();
        let now = Instant::now();
        let view = 922330;
        for through in [922340, 922334, 922337] {
            refresh.request(STORAGE, through, now);
        }
        assert_eq!(refresh.waiting(STORAGE), [922334, 922337, 922340]);
        assert_eq!(
            refresh.decide(Some(view), Some(922336), now),
            pull(STORAGE, 922334)
        );
        refresh.begin(922335);
        refresh.end(now);
        refresh.settle(922335);
        assert_eq!(
            refresh.waiting(STORAGE),
            [922337, 922340],
            "LATER-DROPPED: the view does not hold them"
        );
        assert_eq!(
            refresh.decide(Some(922335), Some(922341), now + MIN_GAP / 2),
            Decision::Idle,
            "the gap spaces these pulls too"
        );
        assert_eq!(
            refresh.decide(Some(922335), Some(922341), now + MIN_GAP),
            pull(STORAGE, 922340),
            "one pull serves every frame it reaches"
        );
    }

    /// A request for a frame the committed view holds waits for nothing: it
    /// is not kept, and no pull is promised for it.
    #[test]
    fn a_request_the_committed_view_holds_is_not_kept() {
        const STORAGE: Reason = Reason::StorageRecordAwaited;
        let refresh = enabled();
        let now = Instant::now();
        refresh.settle(922335);
        for through in [922330, 922335] {
            assert!(
                !refresh.request(STORAGE, through, now),
                "PROMISED: the view at 922335 holds {through}"
            );
        }
        assert!(refresh.request(STORAGE, 922336, now));
        assert_eq!(
            refresh.waiting(STORAGE),
            [922336],
            "KEPT: only the frame past the view waits"
        );
        assert_eq!(
            refresh.decide(Some(922335), Some(922337), now),
            pull(STORAGE, 922336)
        );
    }

    /// An earlier pull whose view did not move (the archive served nothing
    /// newer) is tried again each gap, within [`EARLIER_PER_EPOCH`]; then
    /// the frame waits for the latest request's pull.
    #[test]
    fn an_earlier_pull_repeats_with_the_view_unmoved_within_its_share() {
        const STORAGE: Reason = Reason::StorageRecordAwaited;
        let refresh = enabled();
        let mut now = Instant::now();
        let view = 922330;
        refresh.request(STORAGE, 922334, now);
        refresh.request(STORAGE, 922340, now);
        for attempt in 0..EARLIER_PER_EPOCH {
            assert_eq!(
                refresh.decide(Some(view), Some(922336), now),
                pull(STORAGE, 922334),
                "NOT-RETRIED: attempt {attempt}"
            );
            refresh.begin(922335);
            refresh.end(now);
            refresh.settle(view);
            assert_eq!(
                refresh.waiting(STORAGE),
                [922334, 922340],
                "DROPPED: the view does not hold 922334 yet"
            );
            assert_eq!(
                refresh.decide(Some(view), Some(922336), now + MIN_GAP / 2),
                Decision::Idle,
                "the gap spaces the retries"
            );
            now += MIN_GAP;
        }
        assert_eq!(
            refresh.decide(Some(view), Some(922336), now),
            Decision::Idle,
            "UNBOUNDED: the earlier share is spent"
        );
        assert_eq!(
            refresh.decide(Some(view), Some(922341), now),
            pull(STORAGE, 922340),
            "the latest request keeps its pull"
        );
    }

    /// Operator operations sent one after the other, and sealed sessions
    /// asking each minute while GLOBAL frames take longer than that, hold
    /// back no earlier request either.
    #[test]
    fn earlier_operator_and_successor_requests_are_not_held_back() {
        for reason in [Reason::OperatorOpSent, SUCCESSOR] {
            let refresh = enabled();
            let now = Instant::now();
            refresh.request(reason, 922334, now);
            refresh.request(reason, 922340, now + SUCCESSOR_INTERVAL);
            assert_eq!(
                refresh.decide(Some(922330), Some(922335), now + SUCCESSOR_INTERVAL),
                pull(reason, 922334),
                "HELD-BACK: {}",
                reason.as_str()
            );
        }
    }

    /// Twenty seats on a 720-frame epoch send their seals two or three
    /// ten-second frames apart, each asking for the frame four past its own:
    /// a later request always waits. The first are served at once, within
    /// [`EARLIER_PER_EPOCH`]; then requests share the latest one's pull, as
    /// without earlier pulls, and the storage budget is whole for the rest
    /// of the epoch.
    #[test]
    fn many_seats_pull_earlier_within_a_share_that_leaves_the_storage_budget_whole() {
        const STORAGE: Reason = Reason::StorageRecordAwaited;
        let refresh = enabled();
        let start = Instant::now();
        let base = 922330u64;
        let at = |head: u64| start + Duration::from_secs(10) * (head - base) as u32;
        let sends: Vec<u64> = (0..20).map(|seat| base + seat * 12 / 5).collect();
        let last = sends[19] + 4;
        let (mut view, mut earlier, mut shared) = (base, Vec::new(), Vec::new());
        for head in base + 1..=last + 1 {
            for sent in sends.iter().filter(|sent| **sent < head) {
                if sent + 4 > view {
                    refresh.request(STORAGE, sent + 4, at(head));
                }
            }
            if let Decision::Pull(pull) = refresh.decide(Some(view), Some(head), at(head)) {
                if refresh.requested(STORAGE) >= Some(head) {
                    earlier.push(pull.through);
                } else {
                    shared.push(pull.through);
                }
                view = head - 1;
                refresh.begin(view);
                refresh.end(at(head));
                refresh.settle(view);
            }
        }
        assert_eq!(earlier.first(), Some(&(base + 4)));
        assert_eq!(
            earlier.len() as u32,
            EARLIER_PER_EPOCH,
            "SHARE: earlier pulls {earlier:?}"
        );
        assert_eq!(shared, [last], "the rest share the latest one's pull");
        // One storage pull is spent; the others remain.
        let mut head = last + 1;
        for n in 1..STORAGE_PER_EPOCH {
            head += 10;
            refresh.request(STORAGE, head - 1, at(head));
            assert_eq!(
                refresh.decide(Some(view), Some(head), at(head)),
                pull(STORAGE, head - 1),
                "CHARGED: storage pull {} of {STORAGE_PER_EPOCH}",
                n + 1
            );
            view = head - 1;
            refresh.settle(view);
        }
        head += 10;
        refresh.request(STORAGE, head - 1, at(head));
        assert!(matches!(
            refresh.decide(Some(view), Some(head), at(head)),
            Decision::Exhausted {
                max: STORAGE_PER_EPOCH,
                ..
            }
        ));
    }

    /// With the earlier pulls spent, a frame the head can serve waits for the
    /// latest one, which still pulls; the next epoch has its own.
    #[test]
    fn earlier_pulls_spent_leave_the_latest_request_its_pull() {
        const STORAGE: Reason = Reason::StorageRecordAwaited;
        let refresh = enabled();
        let mut now = Instant::now();
        let mut view = 922330;
        let ask = |view: u64, now: Instant| {
            refresh.request(STORAGE, view + 1, now);
            refresh.request(STORAGE, view + 9, now);
            refresh.decide(Some(view), Some(view + 2), now)
        };
        for _ in 0..EARLIER_PER_EPOCH {
            assert_eq!(ask(view, now), pull(STORAGE, view + 1));
            view += 1;
            now += MIN_GAP;
        }
        assert_eq!(
            ask(view, now),
            Decision::Idle,
            "UNBOUNDED: the share is spent"
        );
        assert_eq!(
            refresh.decide(Some(view), Some(view + 10), now),
            pull(STORAGE, view + 9)
        );
        let next = (922320 / EPOCH + 1) * EPOCH;
        assert_eq!(
            ask(next, now),
            pull(STORAGE, next + 1),
            "NOT-RESET: a new epoch has its own share"
        );
    }

    #[test]
    fn waiting_frames_are_bounded_and_keep_the_lowest_and_the_highest() {
        const STORAGE: Reason = Reason::StorageRecordAwaited;
        let refresh = enabled();
        let now = Instant::now();
        let first = 922330;
        for through in first..first + 200 {
            refresh.request(STORAGE, through, now);
        }
        let waiting = refresh.waiting(STORAGE);
        assert_eq!(waiting.len(), MAX_WAITING, "UNBOUNDED-FRAMES");
        assert_eq!(waiting[0], first);
        assert_eq!(refresh.requested(STORAGE), Some(first + 199));
    }

    #[test]
    fn a_node_that_does_not_honour_requests_never_pulls_early_or_waits() {
        let refresh = ViewRefresh::default();
        let now = Instant::now();
        assert!(!refresh.request(SEAL, 922330, now));
        assert_eq!(refresh.requested(SEAL), None);
        assert_eq!(
            refresh.decide(Some(922315), Some(922331), now),
            Decision::Idle
        );
    }

    #[test]
    fn the_gap_runs_from_the_end_of_a_long_pull() {
        let refresh = enabled();
        let start = Instant::now();
        // A 35 s pull that did not converge: the view is still before the boundary.
        refresh.begin(922320);
        refresh.end(start + Duration::from_secs(35));
        let ended = start + Duration::from_secs(35);
        assert_eq!(
            refresh.decide(Some(922315), Some(922322), start + MIN_GAP),
            Decision::Idle
        );
        assert_eq!(
            refresh.decide(Some(922315), Some(922322), ended + MIN_GAP / 2),
            Decision::Idle
        );
        assert_eq!(
            refresh.decide(Some(922315), Some(922322), ended + MIN_GAP),
            pull(Reason::EpochBoundary, 922320)
        );
    }

    #[test]
    fn a_seal_request_pulls_without_the_gap_once_the_head_can_reach_it() {
        let refresh = enabled();
        let now = Instant::now();
        refresh.end(now);
        assert!(refresh.request(SEAL, 922330, now));
        assert_eq!(
            refresh.decide(Some(922325), Some(922330), now),
            Decision::Idle,
            "frame 922330 not bindable yet"
        );
        assert_eq!(
            refresh.decide(Some(922325), Some(922331), now),
            pull(SEAL, 922330)
        );
        // A view that already holds the frame needs nothing.
        refresh.settle(922330);
        assert_eq!(refresh.requested(SEAL), None);
        assert_eq!(
            refresh.decide(Some(922330), Some(922340), now + MIN_GAP),
            Decision::Idle
        );
    }

    #[test]
    fn a_request_says_whether_a_pull_will_reach_it_soon() {
        let refresh = enabled();
        let now = Instant::now();
        refresh.begin(922330);
        assert!(
            refresh.request(SEAL, 922330, now),
            "the running pull reaches it"
        );
        assert!(
            !refresh.request(SEAL, 922331, now),
            "the next pull starts only after this one"
        );
        refresh.end(now);
        assert!(refresh.request(SEAL, 922331, now));
        assert_eq!(
            refresh.requested(SEAL),
            Some(922331),
            "the highest frame is kept"
        );
    }

    #[test]
    fn a_sealed_session_asks_at_most_once_a_minute_within_its_own_budget() {
        let refresh = enabled();
        let mut now = Instant::now();
        refresh.request(SUCCESSOR, 922330, now);
        refresh.request(SUCCESSOR, 922340, now + SUCCESSOR_INTERVAL / 2);
        assert_eq!(
            refresh.requested(SUCCESSOR),
            Some(922330),
            "a retry inside the interval is dropped"
        );
        let mut view = 922325;
        for _ in 0..SUCCESSOR_PER_EPOCH {
            refresh.request(SUCCESSOR, view + 5, now);
            assert_eq!(
                refresh.decide(Some(view), Some(view + 6), now),
                pull(SUCCESSOR, view + 5)
            );
            refresh.end(now);
            view += 5;
            refresh.settle(view);
            now += SUCCESSOR_INTERVAL;
        }
        refresh.request(SUCCESSOR, view + 5, now);
        let spent = Decision::Exhausted {
            epoch: 922320 / EPOCH,
            wanted: EarlyPull {
                reason: SUCCESSOR,
                through: view + 5,
            },
            max: SUCCESSOR_PER_EPOCH,
        };
        assert_eq!(refresh.decide(Some(view), Some(view + 6), now), spent);
        // The epoch's other handoffs keep their pulls.
        refresh.request(SEAL, view + 5, now);
        assert_eq!(
            refresh.decide(Some(view), Some(view + 6), now),
            pull(SEAL, view + 5)
        );
    }

    #[test]
    fn successor_waits_pull_a_minute_apart_for_twelve_minutes_within_the_total() {
        let refresh = enabled();
        let mut now = Instant::now();
        let mut view = 922325;
        for n in 0..12 {
            refresh.request(SUCCESSOR, view + 5, now);
            assert_eq!(
                refresh.decide(Some(view), Some(view + 6), now),
                pull(SUCCESSOR, view + 5),
                "successor pull {}",
                n + 1
            );
            refresh.end(now);
            view += 5;
            now += SUCCESSOR_INTERVAL;
        }
        refresh.request(SUCCESSOR, view + 5, now);
        let spent = Decision::Exhausted {
            epoch: 922320 / EPOCH,
            wanted: EarlyPull {
                reason: SUCCESSOR,
                through: view + 5,
            },
            max: 12,
        };
        assert_eq!(refresh.decide(Some(view), Some(view + 6), now), spent);
        // Seals keep the rest of the total, and the total still stops.
        for _ in 0..4 {
            refresh.request(SEAL, view + 1, now);
            assert_eq!(
                refresh.decide(Some(view), Some(view + 2), now),
                pull(SEAL, view + 1)
            );
            refresh.end(now);
            view += 1;
            now += MIN_GAP;
        }
        refresh.request(SEAL, view + 1, now);
        let all = Decision::Exhausted {
            epoch: 922320 / EPOCH,
            wanted: EarlyPull {
                reason: SEAL,
                through: view + 1,
            },
            max: 16,
        };
        assert_eq!(refresh.decide(Some(view), Some(view + 2), now), all);
    }

    #[test]
    fn early_pulls_stop_at_the_epoch_budget_and_resume_next_epoch() {
        let refresh = enabled();
        let mut now = Instant::now();
        let boundary = 1281 * EPOCH;
        // Boundary pulls that do not converge, then seals.
        for head in boundary + 1..boundary + 1 + 8 {
            assert_eq!(
                refresh.decide(Some(boundary - 5), Some(head), now),
                pull(Reason::EpochBoundary, boundary)
            );
            refresh.end(now);
            now += MIN_GAP;
        }
        let mut view = boundary;
        for _ in 0..SEAL_PER_EPOCH {
            refresh.request(SEAL, view + 1, now);
            assert_eq!(
                refresh.decide(Some(view), Some(view + 2), now),
                pull(SEAL, view + 1)
            );
            refresh.end(now);
            view += 1;
            now += MIN_GAP;
        }
        assert!(
            !refresh.request(SUCCESSOR, view + 1, now),
            "no pull is coming this epoch"
        );
        assert_eq!(
            refresh.decide(Some(view), Some(view + 2), now),
            Decision::Exhausted {
                epoch: boundary / EPOCH,
                wanted: EarlyPull {
                    reason: SUCCESSOR,
                    through: view + 1
                },
                max: MAX_PER_EPOCH,
            },
        );
        assert_eq!(
            refresh.decide(Some(view), Some(view + 2), now + MIN_GAP),
            Decision::Idle
        );
        // The next boundary pulls despite the spent budget.
        assert_eq!(
            refresh.decide(Some(view), Some(923041), now + MIN_GAP * 2),
            pull(Reason::EpochBoundary, 923040)
        );
    }

    #[test]
    fn a_waiting_seal_skips_the_gap_once_for_each_frame_it_needs() {
        let refresh = enabled();
        let now = Instant::now();
        refresh.end(now);
        assert!(refresh.request(SEAL, 922330, now));
        assert_eq!(
            refresh.decide(Some(922325), Some(922331), now),
            pull(SEAL, 922330)
        );
        // That pull did not converge: the same frame waits out the gap.
        refresh.end(now + Duration::from_secs(1));
        assert!(!refresh.request(SEAL, 922330, now + Duration::from_secs(2)));
        assert_eq!(
            refresh.decide(Some(922325), Some(922331), now + Duration::from_secs(2)),
            Decision::Idle
        );
        assert_eq!(
            refresh.decide(
                Some(922325),
                Some(922331),
                now + Duration::from_secs(1) + MIN_GAP
            ),
            pull(SEAL, 922330)
        );
        // A later frame skips it again.
        refresh.end(now + Duration::from_secs(22));
        assert!(refresh.request(SEAL, 922331, now + Duration::from_secs(23)));
        assert_eq!(
            refresh.decide(Some(922325), Some(922332), now + Duration::from_secs(23)),
            pull(SEAL, 922331)
        );
    }

    #[test]
    fn unauthorized_seals_cannot_spend_the_pulls_of_other_handoffs() {
        let refresh = enabled();
        let mut now = Instant::now();
        let mut view = 922330;
        // A leader proposing seals no request authorizes, every turn, while
        // GLOBAL advances: each new frame skips the gap, up to the seals' budget.
        for _ in 0..SEAL_PER_EPOCH {
            assert!(refresh.request(SEAL, view + 1, now));
            assert_eq!(
                refresh.decide(Some(view), Some(view + 2), now),
                pull(SEAL, view + 1)
            );
            view += 1;
            refresh.end(now);
            refresh.settle(view);
            now += Duration::from_secs(1);
        }
        assert!(
            !refresh.request(SEAL, view + 1, now),
            "the seals' budget is spent"
        );
        assert_eq!(
            refresh.decide(Some(view), Some(view + 2), now + MIN_GAP),
            Decision::Exhausted {
                epoch: 922320 / EPOCH,
                wanted: EarlyPull {
                    reason: SEAL,
                    through: view + 1
                },
                max: SEAL_PER_EPOCH,
            }
        );
        // A successor still pulls, after the gap.
        refresh.request(SUCCESSOR, view + 1, now + MIN_GAP);
        assert_eq!(
            refresh.decide(Some(view), Some(view + 2), now + MIN_GAP),
            pull(SUCCESSOR, view + 1)
        );
    }

    #[test]
    fn a_seal_waiting_behind_an_unconverged_boundary_pull_does_not_wait_out_the_gap() {
        let refresh = enabled();
        let now = Instant::now();
        assert_eq!(
            refresh.decide(Some(922315), Some(922321), now),
            pull(Reason::EpochBoundary, 922320)
        );
        let ended = now + Duration::from_secs(35);
        refresh.end(ended);
        // The view is still behind the boundary; a seal needs frame 922321.
        assert!(refresh.request(SEAL, 922321, ended + Duration::from_secs(1)));
        assert_eq!(
            refresh.decide(Some(922315), Some(922322), ended + Duration::from_secs(1)),
            pull(Reason::EpochBoundary, 922320),
        );
    }

    const STORAGE: Reason = Reason::StorageRecordAwaited;

    /// A pull for a storage record that would end just short of a session pass
    /// a sealed session waits for waits for the pass, and one pull serves both.
    #[test]
    fn a_storage_pull_waits_for_a_session_pass_it_would_end_just_short_of() {
        let refresh = enabled();
        let now = Instant::now();
        assert!(refresh.request_pass(b"shard", 1000, 0));
        assert!(refresh.request(STORAGE, 1003, now));
        assert_eq!(
            refresh.decide(Some(1000), Some(1007), now),
            Decision::Idle,
            "two frames short of the pass"
        );
        assert!(refresh.holds(1008, now), "the periodic pull waits as well");
        assert!(!refresh.holds(1009, now), "a pull now reaches the pass");
        assert_eq!(
            refresh.decide(Some(1000), Some(1009), now + Duration::from_secs(22)),
            pull(SUCCESSOR, 1008)
        );
        refresh.settle(1008);
        assert_eq!(refresh.requested(STORAGE), None);
    }

    /// A pull that can end before the pass is pullable goes at once.
    #[test]
    fn a_storage_pull_far_short_of_a_waited_pass_runs() {
        let refresh = enabled();
        let now = Instant::now();
        assert!(refresh.request_pass(b"shard", 1000, 0));
        assert!(refresh.request(STORAGE, 1003, now));
        assert_eq!(
            refresh.decide(Some(1000), Some(1004), now),
            pull(STORAGE, 1003)
        );
    }

    #[test]
    fn a_storage_pull_runs_at_once_when_no_session_waits_for_a_pass() {
        let refresh = enabled();
        let now = Instant::now();
        assert!(refresh.request(STORAGE, 1003, now));
        assert!(refresh.request_pass(b"shard", 1000, 0));
        refresh.forget_pass(b"shard");
        assert!(!refresh.holds(1007, now));
        assert_eq!(
            refresh.decide(Some(1000), Some(1007), now),
            pull(STORAGE, 1003),
            "nothing waits for the pass"
        );
    }

    /// With GLOBAL's frames stopped short of the pass, the pull runs once its
    /// hold ends, and that pass holds no other.
    #[test]
    fn a_storage_pull_held_for_a_pass_runs_when_its_hold_ends() {
        let refresh = enabled();
        let now = Instant::now();
        assert!(refresh.request_pass(b"shard", 1000, 0));
        assert!(refresh.request(STORAGE, 1003, now));
        let decide = |now| refresh.decide(Some(1000), Some(1007), now);
        assert_eq!(decide(now), Decision::Idle);
        assert_eq!(
            decide(now + HOLD_LIMIT - Duration::from_secs(1)),
            Decision::Idle
        );
        assert_eq!(
            decide(now + HOLD_LIMIT),
            pull(STORAGE, 1003),
            "the hold is over"
        );
        assert!(!refresh.holds(1008, now + HOLD_LIMIT));
    }

    /// A view that holds the pass without the successor leads to one ask for
    /// the next pass, however often the session asks.
    #[test]
    fn a_pass_without_the_successor_leads_to_the_next_pass_once() {
        let refresh = enabled();
        let now = Instant::now();
        assert!(refresh.request_pass(b"shard", 1000, 1003));
        assert!(!refresh.request_pass(b"shard", 1000, 1003));
        assert_eq!(refresh.requested(SUCCESSOR), Some(1008));
        assert_eq!(
            refresh.decide(Some(1000), Some(1009), now),
            pull(SUCCESSOR, 1008)
        );
        refresh.settle(1008);
        refresh.end(now);
        assert!(
            !refresh.request_pass(b"shard", 1000, 1003),
            "an asker that has not read the new view yet"
        );
        assert_eq!(refresh.requested(SUCCESSOR), None);
        assert!(refresh.request_pass(b"shard", 1008, 0));
        assert!(!refresh.request_pass(b"shard", 1008, 0));
        assert_eq!(refresh.requested(SUCCESSOR), Some(1016), "the next pass");
        assert_eq!(
            refresh.decide(Some(1008), Some(1010), now + MIN_GAP),
            Decision::Idle,
            "nothing to pull before it"
        );
    }

    /// Passes use the successors' pulls; past those, the epoch's other pulls
    /// go on.
    #[test]
    fn waited_passes_stay_within_the_successors_pulls() {
        let refresh = enabled();
        let mut now = Instant::now();
        let mut view = 1000;
        for _ in 0..SUCCESSOR_PER_EPOCH {
            assert!(refresh.request_pass(b"shard", view, 0));
            assert_eq!(
                refresh.decide(Some(view), Some(view + 9), now),
                pull(SUCCESSOR, view + 8)
            );
            view += 8;
            refresh.settle(view);
            refresh.end(now);
            now += MIN_GAP;
        }
        assert!(refresh.request_pass(b"shard", view, 0));
        assert!(refresh.request(STORAGE, view + 1, now));
        assert!(matches!(
            refresh.decide(Some(view), Some(view + 9), now),
            Decision::Exhausted {
                max: SUCCESSOR_PER_EPOCH,
                ..
            }
        ));
        assert_eq!(
            refresh.decide(Some(view), Some(view + 9), now),
            pull(STORAGE, view + 1),
            "the epoch's other pulls go on"
        );
    }

    /// The start line of a successor names the first pull whose view reached
    /// its pass, and when the header after the pass was first seen.
    #[test]
    fn a_reached_frame_names_the_pull_that_brought_it() {
        let refresh = enabled();
        let now = Instant::now();
        let at = |secs| now + Duration::from_secs(secs);
        refresh.note_head(1009, at(1));
        refresh.note_head(1009, at(5));
        for (reach, reason, start) in [(1007, None, 0), (1008, Some(SUCCESSOR), 40)] {
            refresh.record_pull(reach, reason, at(start));
            refresh.settle(reach);
            refresh.end(at(start + 20));
        }
        refresh.record_pull(1015, None, at(80));
        assert_eq!(
            refresh.reached(1008),
            Reached {
                header: Some(at(1)),
                pull: Some(PullRecord {
                    reach: 1008,
                    reason: Some(SUCCESSOR),
                    started: at(40),
                    ended: Some(at(60)),
                    held: true,
                }),
            },
            "the header's first sight and the first pull to reach it"
        );
        assert_eq!(refresh.reached(1020).pull, None);
    }
}
