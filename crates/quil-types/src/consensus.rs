use crate::error::Result;
use crate::proto;
use crate::store;
use num_bigint::BigInt;
use std::collections::HashMap;

mod persistent_storage;
pub use persistent_storage::*;

// ---------------------------------------------------------------------------
// Engine state
// ---------------------------------------------------------------------------

/// Consensus engine states (matches Go's EngineState enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EngineState {
    Stopped = 0,
    Starting = 1,
    Loading = 2,
    Collecting = 3,
    LivenessCheck = 4,
    Proving = 5,
    Publishing = 6,
    Voting = 7,
    Finalizing = 8,
    Verifying = 9,
    Stopping = 10,
}

impl EngineState {
    /// Return the lowercase string name.
    pub fn as_str(&self) -> &'static str {
        match self {
            EngineState::Stopped => "stopped",
            EngineState::Starting => "starting",
            EngineState::Loading => "loading",
            EngineState::Collecting => "collecting",
            EngineState::LivenessCheck => "liveness_check",
            EngineState::Proving => "proving",
            EngineState::Publishing => "publishing",
            EngineState::Voting => "voting",
            EngineState::Finalizing => "finalizing",
            EngineState::Verifying => "verifying",
            EngineState::Stopping => "stopping",
        }
    }
}

impl std::fmt::Display for EngineState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Event system
// ---------------------------------------------------------------------------

/// Control event types distributed across consensus components.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ControlEventType {
    Start = 0,
    Stop = 1,
    Halt = 2,
    Resume = 3,
    GlobalNewHead = 4,
    GlobalFork = 5,
    GlobalEquivocation = 6,
    AppNewHead = 7,
    AppFork = 8,
    AppEquivocation = 9,
    CoverageHalt = 10,
    CoverageWarn = 11,
    CoverageResume = 12,
    ShardMergeEligible = 13,
    ShardSplitEligible = 14,
}

/// A control event carrying typed data.
#[derive(Debug, Clone)]
pub struct ControlEvent {
    pub event_type: ControlEventType,
    pub data: ControlEventData,
}

/// Typed event data payloads.
#[derive(Debug, Clone)]
pub enum ControlEventData {
    None,
    NewFrame {
        frame_number: u64,
        selector: Vec<u8>,
    },
    StateChange {
        old_state: EngineState,
        new_state: EngineState,
    },
    Error {
        message: String,
    },
    Coverage {
        filter: Vec<u8>,
        duration: u64,
    },
    ShardMerge {
        filters: Vec<Vec<u8>>,
        parent: Vec<u8>,
    },
    ShardSplit {
        filter: Vec<u8>,
        proposed: Vec<Vec<u8>>,
    },
    Alert {
        message: String,
    },
}

/// Distributes control events to subscribers.
pub trait EventDistributor: Send + Sync {
    fn subscribe(&self, id: &str) -> tokio::sync::mpsc::Receiver<ControlEvent>;
    fn publish(&self, event: ControlEvent);
    fn unsubscribe(&self, id: &str);
}

// ---------------------------------------------------------------------------
// Prover registry
// ---------------------------------------------------------------------------

/// Prover status in the registry. Matches Go's
/// `types/consensus/prover_registry.go::ProverStatus` 1:1 by name.
///
/// IMPORTANT: `Leaving` means **in flight, awaiting Confirm/Reject**
/// (trie byte 3) — it is NOT a terminal state. The terminal
/// "leave-confirmed" / evicted state is `Kicked` (trie byte 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ProverStatus {
    Unknown = 0,
    Joining = 1,
    Active = 2,
    Paused = 3,
    Leaving = 4,
    Rejected = 5,
    Kicked = 6,
    /// Superseded by a reassignment — the prover was moved OFF this filter onto
    /// another shard, but the allocation slot is retained (not deleted) so it can
    /// be flipped back to Active if the shard is ever re-formed (split→lose
    /// coverage→merge back). A hard delete tombstones the `allocation_address`
    /// permanently (see `HypergraphCrdt::get_vertex_data` — the removes-phase
    /// tombstone gates the read and no `add_vertex` clears it), making the slot
    /// unrepresentable forever; `Historic` is the reversible representation of
    /// "not on this shard right now." Excluded from committees; NOT terminal.
    /// Allocation trie byte 6 (bytes 4=Rejected, 5=Kicked already taken).
    Historic = 7,
}

/// Allocation info for a prover on a specific shard. Mirrors
/// `types/consensus/prover_registry.go::ProverAllocationInfo`.
#[derive(Debug, Clone)]
pub struct ProverAllocationInfo {
    pub status: ProverStatus,
    pub confirmation_filter: Vec<u8>,
    pub rejection_filter: Vec<u8>,
    pub join_frame_number: u64,
    pub leave_frame_number: u64,
    pub pause_frame_number: u64,
    pub resume_frame_number: u64,
    pub kick_frame_number: u64,
    pub join_confirm_frame_number: u64,
    pub join_reject_frame_number: u64,
    pub leave_confirm_frame_number: u64,
    pub leave_reject_frame_number: u64,
    pub last_active_frame_number: u64,
    /// The last GLOBAL frame that included an app frame this allocation
    /// signed. Unlike `last_active_frame_number`, confirms do not advance it.
    /// `0` when never recorded, including every frame before
    /// [`signed_frame_activation_frame`].
    pub last_signed_frame_number: u64,
    /// The storage epoch this allocation was last confirmed for. A data-shard
    /// (non-empty filter) Active allocation whose `epoch` is older than the
    /// current epoch is read as [`EffectiveStatus::ExpiredEpoch`]. `0` is the
    /// genesis/grandfather sentinel.
    pub epoch: u64,
    /// The reward-ring index this allocation is LOCKED into, computed at
    /// confirmation (and recomputed only on a membership change — a higher prover
    /// leaving/evicting shifts survivors up). Read during materialization instead
    /// of re-sorting by live seniority, which is what keeps the prover-tree root
    /// deterministic across nodes.
    pub ring: u8,
    /// The 32-byte vertex address (last 32 bytes of the 64-byte
    /// hypergraph key).
    pub vertex_address: Vec<u8>,
}

/// What the worker view reports as a worker's reason when this node withholds
/// its seat's renewal because the worker sent no vote for an epoch, for the
/// manager's notice.
pub const SILENT_RENEWAL_BLOCKER: &str = "renewal withheld: no vote sent";

/// Number of frames an allocation has to be Confirmed or Rejected
/// before the protocol implicitly treats it as expired. Joining
/// allocations past `join_frame_number + GRACE` are effectively
/// rejected; Leaving allocations past `leave_frame_number + GRACE`
/// are effectively left. Mirrors Go's
/// `worker_allocator.go::PENDING_FILTER_GRACE_FRAMES`.
pub const ALLOCATION_GRACE_FRAMES: u64 = 720;

/// Frames per storage epoch. At each epoch boundary a data-shard prover must
/// re-encode its replicas and re-confirm its allocation (carrying fresh leaf
/// roots). An Active data-shard allocation whose recorded `epoch` is older than
/// the current epoch stops counting for coverage/reward (read-side expiry, hard
/// boundary). Aligned with the 360..720 confirm window and the 720-frame grace.
pub const EPOCH_LENGTH_FRAMES: u64 = 720;

/// Test/testnet override for the epoch length. `0` = use the
/// `EPOCH_LENGTH_FRAMES` mainnet default. Mirrors the
/// `set_confirm_window_frames` testnet pattern — production never sets it, so
/// all mainnet nodes agree on 720. Lets e2e/integration harnesses exercise the
/// full epoch-aligned join→confirm→activate pipeline in a handful of frames
/// instead of 720+.
static EPOCH_LENGTH_OVERRIDE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Override the epoch length (frames per storage epoch) for tests/testnet.
/// `0` restores the mainnet `EPOCH_LENGTH_FRAMES` default. CONSENSUS PARAMETER —
/// only call this in test/testnet bootstrap, never on mainnet.
pub fn set_epoch_length_frames(frames: u64) {
    EPOCH_LENGTH_OVERRIDE.store(frames, std::sync::atomic::Ordering::Relaxed);
}

/// The effective epoch length (override if set, else the mainnet default).
#[inline]
pub fn epoch_length_frames() -> u64 {
    let o = EPOCH_LENGTH_OVERRIDE.load(std::sync::atomic::Ordering::Relaxed);
    if o == 0 {
        EPOCH_LENGTH_FRAMES
    } else {
        o
    }
}

/// The GLOBAL frame interval in milliseconds: a leader stamps each header
/// this far past its production instant and paces the next proposal to it.
pub const IDEAL_FRAME_TIME_MS: u64 = 10_000;

/// Hours a node keeps a submission it took while its shards were halted, from
/// its arrival; then it drops it. In memory only: a restart forgets it.
pub const HALTED_SUBMISSION_HOURS: u64 = 6;

/// What a node reports as its count of halted shards while a GLOBAL alert
/// stops all of them until it is restarted (`NodeInfoResponse.halted_shards`).
pub const ALERT_HALTED_SHARDS: u32 = u32::MAX;

/// Local-network schedule of GLOBAL frame intervals: `(first frame,
/// interval ms)` entries in ascending frame order, the first from frame 0.
/// Empty = the `IDEAL_FRAME_TIME_MS` mainnet default throughout. The node
/// sets it once at startup from `QUIL_FRAME_TIME_MS` on networks other than
/// mainnet, so a localnet can run frames at the pace of its VDF instead of
/// every ten seconds, and change pace between phases of one run. Keyed by
/// frame so every node gives the same frame the same interval.
static FRAME_TIME_SCHEDULE: std::sync::RwLock<Vec<(u64, u64)>> = std::sync::RwLock::new(Vec::new());

/// Whether [`FRAME_TIME_SCHEDULE`] holds entries: mainnet reads the default
/// without taking the lock.
static FRAME_TIME_SCHEDULED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The latest GLOBAL frame this process noted ([`note_frame_time_head`]),
/// for the interval of callers with no frame at hand.
static FRAME_TIME_HEAD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Set the GLOBAL frame-interval schedule of a local network: `(first frame,
/// interval ms)` entries, ascending, the first from frame 0. An empty
/// schedule restores the mainnet `IDEAL_FRAME_TIME_MS` default. Only call
/// this in node startup or tests, never with entries on mainnet.
pub fn set_frame_time_schedule(schedule: Vec<(u64, u64)>) {
    let scheduled = !schedule.is_empty();
    *FRAME_TIME_SCHEDULE
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = schedule;
    FRAME_TIME_SCHEDULED.store(scheduled, std::sync::atomic::Ordering::Release);
}

/// The GLOBAL frame interval in milliseconds for frame `frame`: the last
/// schedule entry starting at or before it, else the mainnet default. The
/// ASERT difficulty adjuster keeps its own constant.
pub fn ideal_frame_time_ms_at(frame: u64) -> u64 {
    if !FRAME_TIME_SCHEDULED.load(std::sync::atomic::Ordering::Acquire) {
        return IDEAL_FRAME_TIME_MS;
    }
    FRAME_TIME_SCHEDULE
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .take_while(|(from, _)| *from <= frame)
        .last()
        .map_or(IDEAL_FRAME_TIME_MS, |(_, millis)| *millis)
}

/// Note that this process saw GLOBAL frame `frame` (the GLOBAL materializer
/// and every app shard's engine do); [`ideal_frame_time_ms`] reads the
/// interval at the latest noted frame.
pub fn note_frame_time_head(frame: u64) {
    FRAME_TIME_HEAD.fetch_max(frame, std::sync::atomic::Ordering::Relaxed);
}

/// The GLOBAL frame interval in milliseconds at the latest GLOBAL frame this
/// process noted ([`note_frame_time_head`]); before it noted one, the
/// interval at frame 0. For callers with no frame at hand; a span converted
/// with it takes the interval at its start throughout, even when a schedule
/// changes pace inside it.
pub fn ideal_frame_time_ms() -> u64 {
    ideal_frame_time_ms_at(frame_time_head())
}

/// The latest GLOBAL frame this process noted ([`note_frame_time_head`]); 0
/// before it noted one.
pub fn frame_time_head() -> u64 {
    FRAME_TIME_HEAD.load(std::sync::atomic::Ordering::Relaxed)
}

/// Epoch length for testnet/devnet (`network != 0`): a short epoch so the
/// epoch-aligned join→confirm(E+1)→activate(E+2) lifecycle plays out in
/// minutes instead of hours. The whole pipeline (`epoch_for_frame`,
/// `validate_confirm_timing`, lifecycle confirm/leave emission, materialize,
/// `effective_status`) reads `epoch_length_frames()`, so setting this once at
/// startup auto-scales every timing rule consistently.
pub const TESTNET_EPOCH_LENGTH_FRAMES: u64 = 60;

/// Pin the process-global epoch length from the network id at node startup.
/// Mainnet (`network == 0`) keeps the 720-frame default; every other network
/// uses the short testnet epoch. CONSENSUS PARAMETER — all nodes on a network
/// share the network id, so they all derive the SAME epoch length (fork-proof).
/// Must be called by BOTH the master and each worker process before any frame
/// is evaluated.
pub fn init_epoch_length_for_network(network: u8) {
    if network == 0 {
        set_epoch_length_frames(0); // mainnet default 720
    } else {
        set_epoch_length_frames(TESTNET_EPOCH_LENGTH_FRAMES);
    }
}

/// Network policy for globally authorized app-committee sessions (committee
/// handoff). `None` keeps the legacy registry-derived committees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitteeHandoffPolicy {
    /// First global frame whose maintenance pass authorizes sessions.
    pub activation_frame: u64,
    /// Bound into every session ID, and through it every signing namespace.
    pub chain_id: [u8; 32],
    /// How shards with legacy-certified history enter sessions.
    pub legacy_history: LegacyHistory,
    /// From this GLOBAL frame, a session's membership successor is scheduled
    /// only at an epoch boundary (the first session pass of an epoch): the
    /// eligible set changes mid-epoch (late re-confirms, leave rejects) wait
    /// for the next boundary, as the epoch-aligned lifecycle intends.
    pub membership_boundary_frame: u64,
    /// From this GLOBAL frame a shard's FIRST session is also authorized only
    /// at the first session pass of an epoch, so a mid-epoch pass decides
    /// nothing and skips its prover scan.
    pub first_session_boundary_frame: u64,
}

/// What a network with legacy app history does with it at activation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyHistory {
    /// Generation zero: GLOBAL records legacy tips from `LEGACY_TIP_LEAD`
    /// frames before activation, and each legacy committee seals its shard
    /// into its first session in place.
    Migrate,
    /// Flag day: at activation every node discards the legacy app frame
    /// chains (members and archives alike) and keeps the application state;
    /// every shard's first session starts at frame 0 over that state. No tips
    /// are recorded and no legacy frame is accepted from activation on.
    Discard,
}

/// Mainnet's committee-handoff activation: the GLOBAL frame whose maintenance
/// pass authorizes the first sessions, an epoch boundary (1197 × 720).
/// Decided 2026-10-05: a flag day that discards legacy app history.
pub const MAINNET_COMMITTEE_HANDOFF_FRAME: u64 = 861_840;

/// Mainnet's first frame of epoch-boundary membership successors (epoch
/// 1198). Decided 2026-10-06: after activation, every eligible-set
/// change re-sealed every shard its prover sat on, every 8 frames, so no
/// first session produced a frame.
pub const MAINNET_MEMBERSHIP_BOUNDARY_FRAME: u64 = 862_560;

/// Mainnet's first frame of epoch-boundary first sessions (epoch 1200).
/// Decided 2026-10-06: with membership frozen mid-epoch, a pass still
/// scanned the whole prover shard every 8 frames only to learn whether a
/// shard without a session had gained members.
pub const MAINNET_FIRST_SESSION_BOUNDARY_FRAME: u64 = 864_000;

static COMMITTEE_HANDOFF_POLICY: std::sync::RwLock<Option<CommitteeHandoffPolicy>> =
    std::sync::RwLock::new(None);

/// CONSENSUS PARAMETER — every node materializing global frames must install
/// the same value before evaluating any frame. Tests and network bootstrap only.
pub fn set_committee_handoff_policy(policy: Option<CommitteeHandoffPolicy>) {
    *COMMITTEE_HANDOFF_POLICY
        .write()
        .unwrap_or_else(|e| e.into_inner()) = policy;
}

pub fn committee_handoff_policy() -> Option<CommitteeHandoffPolicy> {
    *COMMITTEE_HANDOFF_POLICY
        .read()
        .unwrap_or_else(|e| e.into_inner())
}

/// Whether committee sessions govern GLOBAL frame `frame`: a policy is
/// installed and `frame` is at or past its activation. Before activation a
/// network with a policy still runs its legacy committees.
pub fn committee_handoff_active(frame: u64) -> bool {
    committee_handoff_policy().is_some_and(|policy| frame >= policy.activation_frame)
}

/// Chain identifier sessions bind on `network`: a fixed label and the network id.
pub fn committee_handoff_chain_id(network: u8) -> [u8; 32] {
    let mut id = [0u8; 32];
    let label = b"quil/app-handoff/chain/v1";
    id[..label.len()].copy_from_slice(label);
    id[31] = network;
    id
}

/// Pin the committee-handoff policy from the network id at node startup, like
/// [`init_epoch_length_for_network`]. Mainnet (`network == 0`) activates at
/// [`MAINNET_COMMITTEE_HANDOFF_FRAME`] and discards its legacy app history
/// there; the environment cannot change either. Other networks opt in with
/// `QUIL_COMMITTEE_HANDOFF_FRAME` (the activation frame, `0` for a network
/// started from an empty genesis), env-gated like
/// `QUIL_UNIFIED_TREE_CUTOVER_FRAME`: every node of that network must set the
/// same value. A network with legacy app history migrates it in place through
/// generation zero, and must set a frame at least `LEGACY_TIP_LEAD` after its
/// nodes adopt this release, so every live shard has a recorded tip first;
/// `QUIL_COMMITTEE_HANDOFF_DISCARD_LEGACY=1` selects mainnet's flag day
/// instead.
pub fn init_committee_handoff_for_network(network: u8) {
    set_committee_handoff_policy(committee_handoff_policy_for_network(network, |name| {
        std::env::var(name).ok()
    }));
}

fn committee_handoff_policy_for_network(
    network: u8,
    env: impl Fn(&str) -> Option<String>,
) -> Option<CommitteeHandoffPolicy> {
    if network == 0 {
        return Some(CommitteeHandoffPolicy {
            activation_frame: MAINNET_COMMITTEE_HANDOFF_FRAME,
            chain_id: committee_handoff_chain_id(network),
            legacy_history: LegacyHistory::Discard,
            membership_boundary_frame: MAINNET_MEMBERSHIP_BOUNDARY_FRAME,
            first_session_boundary_frame: MAINNET_FIRST_SESSION_BOUNDARY_FRAME,
        });
    }
    let activation_frame = env("QUIL_COMMITTEE_HANDOFF_FRAME")?.parse::<u64>().ok()?;
    let discard = env("QUIL_COMMITTEE_HANDOFF_DISCARD_LEGACY").is_some_and(|value| value == "1");
    let membership_boundary_frame = env("QUIL_COMMITTEE_MEMBERSHIP_BOUNDARY_FRAME")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(activation_frame);
    let first_session_boundary_frame = env("QUIL_COMMITTEE_FIRST_SESSION_BOUNDARY_FRAME")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(u64::MAX);
    Some(CommitteeHandoffPolicy {
        activation_frame,
        chain_id: committee_handoff_chain_id(network),
        legacy_history: if discard {
            LegacyHistory::Discard
        } else {
            LegacyHistory::Migrate
        },
        membership_boundary_frame,
        first_session_boundary_frame,
    })
}

/// The storage epoch a frame belongs to.
#[inline]
pub fn epoch_for_frame(frame_number: u64) -> u64 {
    frame_number / epoch_length_frames()
}

/// The epoch from which signed prover operations cannot be replayed:
/// `ProverPause`, `ProverResume`, `ProverLeave`, `ProverReject` and
/// `ProverUpdate` must be signed at most ten frames before, and in the epoch
/// of, the GLOBAL frame that includes them (a `ProverUpdate` then signs its
/// frame too), a pause or resume must be signed no earlier than the
/// allocation's last resume or pause, and a `ProverSeniorityMerge` is refused
/// when a merge or join earlier in the same frame consumed one of its
/// targets. Consensus-affecting: every archive and prover must run a build
/// with it before then. Mainnet epoch 1311 (frame 943,920);
/// `QUIL_PROVER_OP_REPLAY_GUARD_EPOCH` elsewhere, never by default.
pub const MAINNET_PROVER_OP_REPLAY_GUARD_EPOCH: Option<u64> = Some(1311);

static PROVER_OP_REPLAY_GUARD_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static PROVER_OP_REPLAY_GUARD_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn prover_op_replay_guard_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_PROVER_OP_REPLAY_GUARD_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's prover operation replay guard epoch from its network,
/// and return it. Called at startup before any frame is processed; the first
/// call decides.
pub fn init_prover_op_replay_guard_epoch(network: u8) -> u64 {
    *PROVER_OP_REPLAY_GUARD_EPOCH.get_or_init(|| {
        prover_op_replay_guard_epoch_for(
            network,
            std::env::var("QUIL_PROVER_OP_REPLAY_GUARD_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The epoch fixed by [`init_prover_op_replay_guard_epoch`]; the mainnet
/// epoch in a process that never called it, so the setting cannot reach
/// mainnet. `u64::MAX` when the network has none.
pub fn prover_op_replay_guard_epoch() -> u64 {
    if let Some(epoch) = PROVER_OP_REPLAY_GUARD_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *PROVER_OP_REPLAY_GUARD_EPOCH.get_or_init(|| prover_op_replay_guard_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` applies the prover operation replay guard.
pub fn prover_op_replay_guard_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= prover_op_replay_guard_epoch()
}

/// Set the prover operation replay guard epoch for the calling thread only
/// (tests). `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_prover_op_replay_guard_epoch_for_thread(epoch: Option<u64>) {
    PROVER_OP_REPLAY_GUARD_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from which a `ShardSplit` or `ShardMerge` signs what GLOBAL
/// executes: its signature covers the frame, the parent and every child in
/// order, under a new domain, so a signature over only the frame and parent
/// no longer verifies; the op must be signed at most ten frames before, and
/// in the epoch of, the GLOBAL frame that includes it; its children must be
/// the two bit-path children of one branch (a merge's: of its parent); and a
/// due merge whose children are not live in the grid, or whose parent's
/// range holds another live shard, is consumed without changing the grid.
/// Consensus-affecting: every archive and GLOBAL prover must run a build with
/// it before then, or they disagree on which splits and merges execute; a
/// prover on an older build signs ops that are refused, with a warning.
/// Mainnet epoch 1477 (frame 1,063,440), which GLOBAL cannot reach before
/// 2026-11-11 14:00 UTC even at ten seconds a frame: only archives execute
/// these ops and adopt a release within hours, and it is the one flag day
/// this release's other GLOBAL gates share.
/// `QUIL_SHARD_OP_BINDING_EPOCH` elsewhere, never by default.
pub const MAINNET_SHARD_OP_BINDING_EPOCH: Option<u64> = Some(1477);

static SHARD_OP_BINDING_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static SHARD_OP_BINDING_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn shard_op_binding_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_SHARD_OP_BINDING_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's shard op binding epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_shard_op_binding_epoch(network: u8) -> u64 {
    *SHARD_OP_BINDING_EPOCH.get_or_init(|| {
        shard_op_binding_epoch_for(
            network,
            std::env::var("QUIL_SHARD_OP_BINDING_EPOCH").ok().as_deref(),
        )
    })
}

/// The epoch fixed by [`init_shard_op_binding_epoch`]; the mainnet epoch in
/// a process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX` when the network has none.
pub fn shard_op_binding_epoch() -> u64 {
    if let Some(epoch) = SHARD_OP_BINDING_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *SHARD_OP_BINDING_EPOCH.get_or_init(|| shard_op_binding_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` applies the shard op binding
/// ([`MAINNET_SHARD_OP_BINDING_EPOCH`]).
pub fn shard_op_binding_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= shard_op_binding_epoch()
}

/// Set the shard op binding epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_shard_op_binding_epoch_for_thread(epoch: Option<u64>) {
    SHARD_OP_BINDING_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from which a `ProverSeniorityMerge` follows the seniority
/// succession rules: an Ed448 node key whose spent markers name another,
/// idle prover can move that prover's seniority to the prover submitting
/// the merge, a merge must raise the submitter's seniority, a merge may
/// name targets the submitter itself consumed, and a rejoin keeps the
/// prover's `LastSeniorityFrameNumber`. Consensus-affecting: every archive
/// and prover must run a build with it before then. On mainnet it is the
/// hash storage proof epoch, so one constant schedules both cutovers.
/// `QUIL_SENIORITY_SUCCESSION_EPOCH` elsewhere, never by default.
pub const MAINNET_SENIORITY_SUCCESSION_EPOCH: Option<u64> = MAINNET_HASH_STORAGE_PROOF_EPOCH;

/// Frames a predecessor must stay without any recorded activity before a
/// succession can move its seniority, on mainnet: two epochs. After one
/// epoch every allocation missed a re-confirm and reads as `ExpiredEpoch`;
/// the second lets `ALLOCATION_GRACE_FRAMES` lapse for a joining or leaving
/// allocation, and gives whoever holds the predecessor's prover key a full
/// epoch to contest the move by participating, which moves its last
/// activity. A proposal, like the activation epoch.
pub const SENIORITY_SUCCESSION_QUIET_FRAMES: u64 = 2 * EPOCH_LENGTH_FRAMES;

/// The quiet period in frames on this network: two epochs of its length
/// ([`SENIORITY_SUCCESSION_QUIET_FRAMES`] on mainnet).
pub fn seniority_succession_quiet_frames() -> u64 {
    2 * epoch_length_frames()
}

static SENIORITY_SUCCESSION_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static SENIORITY_SUCCESSION_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn seniority_succession_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_SENIORITY_SUCCESSION_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's seniority succession epoch from its network, and
/// return it. Called at startup before any frame is processed; the first
/// call decides.
pub fn init_seniority_succession_epoch(network: u8) -> u64 {
    *SENIORITY_SUCCESSION_EPOCH.get_or_init(|| {
        seniority_succession_epoch_for(
            network,
            std::env::var("QUIL_SENIORITY_SUCCESSION_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The epoch fixed by [`init_seniority_succession_epoch`]; the mainnet epoch
/// in a process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX` when the network has none.
pub fn seniority_succession_epoch() -> u64 {
    if let Some(epoch) = SENIORITY_SUCCESSION_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *SENIORITY_SUCCESSION_EPOCH.get_or_init(|| seniority_succession_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` applies the seniority succession rules.
pub fn seniority_succession_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= seniority_succession_epoch()
}

/// Set the seniority succession epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_seniority_succession_epoch_for_thread(epoch: Option<u64>) {
    SENIORITY_SUCCESSION_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from which a `ProverKick` counts as equivocation evidence only
/// when its two conflicting frames carry votes for the same signed slot:
/// the same shard address and the same non-zero rank, over different signed
/// frame identities (`Poseidon(output)`). A legacy vote signs
/// `address ‖ Poseidon(output) ‖ rank`, not the frame number, so before this
/// epoch two votes from different ranks, or one vote with a re-encoded
/// output, pass for an equivocation. Consensus-affecting: every archive must
/// run a build with it before then. Mainnet epoch 1311 (frame 943,920);
/// `QUIL_KICK_SIGNED_SLOT_EPOCH` elsewhere, never by default.
pub const MAINNET_KICK_SIGNED_SLOT_EPOCH: Option<u64> = Some(1311);

static KICK_SIGNED_SLOT_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static KICK_SIGNED_SLOT_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn kick_signed_slot_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_KICK_SIGNED_SLOT_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's signed-slot kick epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_kick_signed_slot_epoch(network: u8) -> u64 {
    *KICK_SIGNED_SLOT_EPOCH.get_or_init(|| {
        kick_signed_slot_epoch_for(
            network,
            std::env::var("QUIL_KICK_SIGNED_SLOT_EPOCH").ok().as_deref(),
        )
    })
}

/// The epoch fixed by [`init_kick_signed_slot_epoch`]; the mainnet epoch in a
/// process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX` when the network has none.
pub fn kick_signed_slot_epoch() -> u64 {
    if let Some(epoch) = KICK_SIGNED_SLOT_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *KICK_SIGNED_SLOT_EPOCH.get_or_init(|| kick_signed_slot_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` checks `ProverKick` evidence by signed slot.
pub fn kick_signed_slot_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= kick_signed_slot_epoch()
}

/// Set the signed-slot kick epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_kick_signed_slot_epoch_for_thread(epoch: Option<u64>) {
    KICK_SIGNED_SLOT_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from which a shard frame must name its GLOBAL anchor
/// (`global_frame_number > 0`): GLOBAL refuses a header without one, a
/// GLOBAL leader carries none, and app voters whose latest GLOBAL frame is
/// in or past the epoch refuse to vote for one. The lockstep window, the
/// storage seat and the proof-of-storage gate are all keyed on the anchor.
/// Consensus-affecting: every node that executes GLOBAL frames must run a
/// build with it before then. Mainnet epoch 1311 (frame 943,920);
/// `QUIL_REQUIRED_ANCHOR_EPOCH` elsewhere, never by default.
pub const MAINNET_REQUIRED_ANCHOR_EPOCH: Option<u64> = Some(1311);

static REQUIRED_ANCHOR_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static REQUIRED_ANCHOR_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn required_anchor_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_REQUIRED_ANCHOR_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's required-anchor epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_required_anchor_epoch(network: u8) -> u64 {
    *REQUIRED_ANCHOR_EPOCH.get_or_init(|| {
        required_anchor_epoch_for(
            network,
            std::env::var("QUIL_REQUIRED_ANCHOR_EPOCH").ok().as_deref(),
        )
    })
}

/// The epoch fixed by [`init_required_anchor_epoch`]; the mainnet epoch in a
/// process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX` when the network has none.
pub fn required_anchor_epoch() -> u64 {
    if let Some(epoch) = REQUIRED_ANCHOR_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *REQUIRED_ANCHOR_EPOCH.get_or_init(|| required_anchor_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` requires shard frames to name their GLOBAL
/// anchor ([`MAINNET_REQUIRED_ANCHOR_EPOCH`]).
pub fn required_anchor_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= required_anchor_epoch()
}

/// Set the required-anchor epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_required_anchor_epoch_for_thread(epoch: Option<u64>) {
    REQUIRED_ANCHOR_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from which execution refuses four inputs no honest node
/// makes: a hypergraph vertex write or removal at an application's
/// metadata address (only its owner's update changes that vertex), a
/// shard split leaving an empty spine shard that output addresses reach
/// (no committee would deliver an output there), a shard frame header
/// whose fee total is neither empty nor 16 bytes (its output binds only
/// the decoded value), and one whose state roots are not four of 32 bytes
/// (it never becomes its session's executed tip, so each GLOBAL frame that
/// carried it credited it again). Consensus-affecting: every node that executes
/// GLOBAL or application frames must run a build with it before the epoch;
/// an older build applies what the others refuse and its roots diverge.
/// An application frame is judged by its certified GLOBAL anchor. Mainnet:
/// none yet, set after a devnet crossing at measured adoption;
/// `QUIL_STRICT_VALIDATION_EPOCH` elsewhere, never by default.
pub const MAINNET_STRICT_VALIDATION_EPOCH: Option<u64> = None;

static STRICT_VALIDATION_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static STRICT_VALIDATION_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn strict_validation_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_STRICT_VALIDATION_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's strict validation epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_strict_validation_epoch(network: u8) -> u64 {
    *STRICT_VALIDATION_EPOCH.get_or_init(|| {
        strict_validation_epoch_for(
            network,
            std::env::var("QUIL_STRICT_VALIDATION_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The epoch fixed by [`init_strict_validation_epoch`]; the mainnet epoch
/// in a process that never called it. `u64::MAX` when the network has
/// none.
pub fn strict_validation_epoch() -> u64 {
    if let Some(epoch) = STRICT_VALIDATION_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *STRICT_VALIDATION_EPOCH.get_or_init(|| strict_validation_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` refuses the inputs
/// [`MAINNET_STRICT_VALIDATION_EPOCH`] names.
pub fn strict_validation_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= strict_validation_epoch()
}

/// Set the strict validation epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_strict_validation_epoch_for_thread(epoch: Option<u64>) {
    STRICT_VALIDATION_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from which applying a prover operation in a GLOBAL frame
/// repeats, on the state the frame has built so far, checks its validation
/// made on the state published before: a reject repeats the confirm timing
/// check, and a shard split or merge reads its signer's status there. A
/// leave also clears the confirm frame of an earlier leave.
/// Consensus-affecting: every node that applies prover operations must run
/// a build with it before the epoch, archives first, as they hold the
/// GLOBAL state the others sync; an older build applies what the others
/// refuse and its roots diverge. It must be active no later than
/// [`MAINNET_SENIORITY_PENALTY_EPOCH`], which reads the same records.
/// Mainnet: none yet, set after a devnet crossing at measured adoption;
/// `QUIL_STAGED_STATE_RECHECK_EPOCH` elsewhere, never by default.
pub const MAINNET_STAGED_STATE_RECHECK_EPOCH: Option<u64> = None;

static STAGED_STATE_RECHECK_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static STAGED_STATE_RECHECK_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn staged_state_recheck_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_STAGED_STATE_RECHECK_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's staged-state recheck epoch from its network, and
/// return it. Called at startup before any frame is processed; the first
/// call decides.
pub fn init_staged_state_recheck_epoch(network: u8) -> u64 {
    *STAGED_STATE_RECHECK_EPOCH.get_or_init(|| {
        staged_state_recheck_epoch_for(
            network,
            std::env::var("QUIL_STAGED_STATE_RECHECK_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The epoch fixed by [`init_staged_state_recheck_epoch`]; the mainnet
/// epoch in a process that never called it. `u64::MAX` when the network has
/// none.
pub fn staged_state_recheck_epoch() -> u64 {
    if let Some(epoch) = STAGED_STATE_RECHECK_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *STAGED_STATE_RECHECK_EPOCH.get_or_init(|| staged_state_recheck_epoch_for(0, None))
}

/// Whether applying GLOBAL frame `frame` follows the rules
/// [`MAINNET_STAGED_STATE_RECHECK_EPOCH`] names.
pub fn staged_state_recheck_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= staged_state_recheck_epoch()
}

/// Set the staged-state recheck epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_staged_state_recheck_epoch_for_thread(epoch: Option<u64>) {
    STAGED_STATE_RECHECK_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from which GLOBAL prices a shard header's issuance at the
/// difficulty of the GLOBAL frame it anchors to, read from GLOBAL's own clock
/// (a header without an anchor at its own difficulty, at least the first of
/// the square-root generation), instead of the difficulty the shard's leader
/// wrote into it, and credits a header of an authorized session only once:
/// one at or below the session's executed tip earns no issuance, fees or
/// activity. Consensus-affecting: every node that executes GLOBAL frames
/// must run a build carrying the epoch before it: on mainnet epoch 1311
/// (frame 943,920), so every archive switches at the same frame;
/// `QUIL_ANCHORED_ISSUANCE_EPOCH` elsewhere, never by default.
pub const MAINNET_ANCHORED_ISSUANCE_EPOCH: Option<u64> = Some(1311);

static ANCHORED_ISSUANCE_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static ANCHORED_ISSUANCE_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn anchored_issuance_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_ANCHORED_ISSUANCE_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's anchored issuance epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_anchored_issuance_epoch(network: u8) -> u64 {
    *ANCHORED_ISSUANCE_EPOCH.get_or_init(|| {
        anchored_issuance_epoch_for(
            network,
            std::env::var("QUIL_ANCHORED_ISSUANCE_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The epoch fixed by [`init_anchored_issuance_epoch`]; the mainnet epoch in
/// a process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX` when the network has none.
pub fn anchored_issuance_epoch() -> u64 {
    if let Some(epoch) = ANCHORED_ISSUANCE_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *ANCHORED_ISSUANCE_EPOCH.get_or_init(|| anchored_issuance_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` prices and credits shard headers by the
/// anchored issuance rules ([`MAINNET_ANCHORED_ISSUANCE_EPOCH`]).
pub fn anchored_issuance_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= anchored_issuance_epoch()
}

/// Set the anchored issuance epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_anchored_issuance_epoch_for_thread(epoch: Option<u64>) {
    ANCHORED_ISSUANCE_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from which issuance divides a shard's reward by the number of
/// byte chunks it holds (`max(1, sqrt(K x S / W))`, [`ShardRewardDivisor`])
/// instead of the square root of its data-object count, which falls as
/// shards fill. Compared with the epoch of the GLOBAL frame a shard header
/// anchors to. Consensus-affecting: every node that executes GLOBAL frames
/// must run a build carrying the epoch before it; each change of the chunk
/// count is a new epoch. None on mainnet until archives and workers adopt
/// it; `QUIL_SHARE_DIVISOR_EPOCH` elsewhere, never by default.
pub const MAINNET_SHARE_DIVISOR_EPOCH: Option<u64> = None;

/// A header without an anchor takes the divisor of epoch 0, so its leader
/// could choose the old rule by leaving the anchor out. GLOBAL refuses such
/// headers from [`MAINNET_REQUIRED_ANCHOR_EPOCH`], so the share divisor
/// epoch (`share`) is safe only at or after it (`anchor`).
const fn share_divisor_epoch_needs_no_anchorless_header(
    share: Option<u64>,
    anchor: Option<u64>,
) -> bool {
    match (share, anchor) {
        (None, _) => true,
        (Some(share), Some(anchor)) => share >= anchor,
        (Some(_), None) => false,
    }
}

const _: () = assert!(
    share_divisor_epoch_needs_no_anchorless_header(
        MAINNET_SHARE_DIVISOR_EPOCH,
        MAINNET_REQUIRED_ANCHOR_EPOCH,
    ),
    "MAINNET_SHARE_DIVISOR_EPOCH precedes MAINNET_REQUIRED_ANCHOR_EPOCH: \
     a header without an anchor could choose its reward divisor",
);

static SHARE_DIVISOR_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static SHARE_DIVISOR_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn share_divisor_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_SHARE_DIVISOR_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's share divisor epoch from its network, and return it.
/// Called at startup before any frame is processed; the first call decides.
pub fn init_share_divisor_epoch(network: u8) -> u64 {
    *SHARE_DIVISOR_EPOCH.get_or_init(|| {
        share_divisor_epoch_for(
            network,
            std::env::var("QUIL_SHARE_DIVISOR_EPOCH").ok().as_deref(),
        )
    })
}

/// The epoch fixed by [`init_share_divisor_epoch`]; the mainnet epoch in a
/// process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX` when the network has none.
pub fn share_divisor_epoch() -> u64 {
    if let Some(epoch) = SHARE_DIVISOR_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *SHARE_DIVISOR_EPOCH.get_or_init(|| share_divisor_epoch_for(0, None))
}

/// Set the share divisor epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_share_divisor_epoch_for_thread(epoch: Option<u64>) {
    SHARE_DIVISOR_OVERRIDE.with(|cell| cell.set(epoch));
}

/// What issuance divides a shard's reward by, besides its ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardRewardDivisor {
    /// The square root of the shard's data-object count: the rule before
    /// [`MAINNET_SHARE_DIVISOR_EPOCH`], kept bit-for-bit for replay.
    DataObjects,
    /// The square root of the shard's byte chunks, at least one.
    ByteChunks,
}

impl ShardRewardDivisor {
    /// The divisor of a shard header anchored to a GLOBAL frame of `epoch`.
    pub fn at_epoch(epoch: u64) -> Self {
        if epoch >= share_divisor_epoch() {
            Self::ByteChunks
        } else {
            Self::DataObjects
        }
    }

    /// The divisor at the latest GLOBAL frame this process noted
    /// ([`note_frame_time_head`]), for reward estimates with no frame at hand.
    pub fn at_head() -> Self {
        Self::at_epoch(epoch_for_frame(frame_time_head()))
    }
}

/// The epoch from which GLOBAL also credits a header of an authorized session
/// that it executes after the frame's successor, once: the anchored issuance
/// rules credit nothing at or below the session's executed tip, so a frame
/// GLOBAL executed one GLOBAL frame after its successor earned its signers
/// nothing and its root was never chained. From this epoch GLOBAL records
/// which frames below the tip it executed and credits one it never did.
/// Consensus-affecting for archives only (credit is archive state): every
/// archive must run a build carrying the epoch before it, so archives upgrade
/// together. Mainnet epoch 1496 (frame 1,077,120), which GLOBAL cannot reach
/// before 2026-11-13 13:00 UTC even at ten seconds a frame: more than two
/// days after a release published by 2026-11-11 12:00 UTC.
/// `QUIL_LATE_HEADER_CREDIT_EPOCH` elsewhere, never by default.
pub const MAINNET_LATE_HEADER_CREDIT_EPOCH: Option<u64> = Some(1496);

static LATE_HEADER_CREDIT_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static LATE_HEADER_CREDIT_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn late_header_credit_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_LATE_HEADER_CREDIT_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's late header credit epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_late_header_credit_epoch(network: u8) -> u64 {
    *LATE_HEADER_CREDIT_EPOCH.get_or_init(|| {
        let setting = std::env::var("QUIL_LATE_HEADER_CREDIT_EPOCH").ok();
        late_header_credit_epoch_for(network, setting.as_deref())
    })
}

/// The epoch fixed by [`init_late_header_credit_epoch`]; the mainnet epoch
/// in a process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX`: never.
pub fn late_header_credit_epoch() -> u64 {
    if let Some(epoch) = LATE_HEADER_CREDIT_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *LATE_HEADER_CREDIT_EPOCH.get_or_init(|| late_header_credit_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` credits a session's header executed after its
/// successor ([`MAINNET_LATE_HEADER_CREDIT_EPOCH`]).
pub fn late_header_credit_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= late_header_credit_epoch()
}

/// Set the late header credit epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_late_header_credit_epoch_for_thread(epoch: Option<u64>) {
    LATE_HEADER_CREDIT_OVERRIDE.with(|cell| cell.set(epoch));
}

#[cfg(test)]
mod late_header_credit_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_late_header_credit_setting() {
        assert_eq!(super::MAINNET_LATE_HEADER_CREDIT_EPOCH, Some(1496));
        assert_eq!(1496 * super::EPOCH_LENGTH_FRAMES, 1_077_120);
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(super::late_header_credit_epoch_for(0, setting), 1496);
        }
        assert_eq!(super::late_header_credit_epoch_for(1, Some("4")), 4);
        assert_eq!(super::late_header_credit_epoch_for(1, Some("x")), u64::MAX);
        assert_eq!(super::late_header_credit_epoch_for(1, None), u64::MAX);
        let length = super::epoch_length_frames();
        super::set_late_header_credit_epoch_for_thread(Some(7));
        assert!(!super::late_header_credit_active(7 * length - 1));
        assert!(super::late_header_credit_active(7 * length));
        super::set_late_header_credit_epoch_for_thread(Some(u64::MAX));
        assert!(!super::late_header_credit_active(u64::MAX));
        super::set_late_header_credit_epoch_for_thread(None);
    }
}

/// The epoch from which a frame's storage root answers for one beacon, fixed
/// by its parent: the parent's anchor plus
/// `storage_seat::STORAGE_BEACON_LEAD`, the first GLOBAL head at which a
/// successor may be proposed. GLOBAL then records each session's executed
/// headers and their anchors, and chains a root only at that beacon, or, for
/// a parent it has no record of, at one a possible parent fixes. A proposer
/// names it, or commits no root when it is before the frame's anchor, and
/// voters holding the parent refuse a frame whose root names another. Before
/// it, a root may name any beacon from its frame's anchor on.
///
/// Precondition: measure each shard's pace before setting it. A shard whose
/// next frame is proposed at a GLOBAL head 10 or more frames after its
/// parent's anchor anchors past the named beacon, so it commits no root, and
/// a shard that keeps that pace loses its roots and the rewards held for them.
///
/// Consensus-affecting for archives (seats and the record are archive state)
/// and for shard committees: every archive and every regular node must run a
/// build carrying the epoch before it. A proposer on an older build loses its
/// view unless its GLOBAL head is that beacon, and a committee whose quorum
/// runs older builds signs other beacons, which GLOBAL does not chain. Not
/// scheduled on mainnet; `QUIL_NAMED_STORAGE_BEACON_EPOCH` elsewhere, never
/// by default.
pub const MAINNET_NAMED_STORAGE_BEACON_EPOCH: Option<u64> = None;

static NAMED_STORAGE_BEACON_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static NAMED_STORAGE_BEACON_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn named_storage_beacon_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_NAMED_STORAGE_BEACON_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's named storage beacon epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_named_storage_beacon_epoch(network: u8) -> u64 {
    *NAMED_STORAGE_BEACON_EPOCH.get_or_init(|| {
        let setting = std::env::var("QUIL_NAMED_STORAGE_BEACON_EPOCH").ok();
        named_storage_beacon_epoch_for(network, setting.as_deref())
    })
}

/// The epoch fixed by [`init_named_storage_beacon_epoch`]; the mainnet epoch
/// in a process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX`: never.
pub fn named_storage_beacon_epoch() -> u64 {
    if let Some(epoch) = NAMED_STORAGE_BEACON_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *NAMED_STORAGE_BEACON_EPOCH.get_or_init(|| named_storage_beacon_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` is in or after the named storage beacon epoch
/// ([`MAINNET_NAMED_STORAGE_BEACON_EPOCH`]): asked of the executing frame for
/// the record, of the header's anchor for the beacon its root must name.
pub fn named_storage_beacon_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= named_storage_beacon_epoch()
}

/// Set the named storage beacon epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_named_storage_beacon_epoch_for_thread(epoch: Option<u64>) {
    NAMED_STORAGE_BEACON_OVERRIDE.with(|cell| cell.set(epoch));
}

#[cfg(test)]
mod named_storage_beacon_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_named_storage_beacon_setting() {
        assert_eq!(super::MAINNET_NAMED_STORAGE_BEACON_EPOCH, None);
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(super::named_storage_beacon_epoch_for(0, setting), u64::MAX);
        }
        assert_eq!(super::named_storage_beacon_epoch_for(1, Some("4")), 4);
        assert_eq!(
            super::named_storage_beacon_epoch_for(1, Some("x")),
            u64::MAX
        );
        assert_eq!(super::named_storage_beacon_epoch_for(1, None), u64::MAX);
        let length = super::epoch_length_frames();
        super::set_named_storage_beacon_epoch_for_thread(Some(7));
        assert!(!super::named_storage_beacon_active(7 * length - 1));
        assert!(super::named_storage_beacon_active(7 * length));
        super::set_named_storage_beacon_epoch_for_thread(Some(u64::MAX));
        assert!(!super::named_storage_beacon_active(u64::MAX));
        super::set_named_storage_beacon_epoch_for_thread(None);
    }
}

/// The epoch from which nodes enforce strict GLOBAL_PEER_INFO validation:
/// a KeyRegistry must sign its timestamp, and the mesh penalises a peer
/// that forwards a PeerInfo, KeyRegistry or alert no release accepts.
/// Before it, such messages are dropped without penalty and KeyRegistry
/// records with an unsigned timestamp are accepted, because releases before
/// this rule publish the former and forward the latter. Not
/// consensus-affecting (frames and operations are unchanged), but it splits
/// gossip from nodes on older releases: mainnet epoch 1311 (frame 943,920),
/// with the other rules of that epoch, leaves nodes that have not upgraded by
/// then out of the mesh. `QUIL_STRICT_PEER_INFO_EPOCH` elsewhere, never by
/// default.
pub const MAINNET_STRICT_PEER_INFO_EPOCH: Option<u64> = Some(1311);

static STRICT_PEER_INFO_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static STRICT_PEER_INFO_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn strict_peer_info_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_STRICT_PEER_INFO_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's strict GLOBAL_PEER_INFO epoch from its network, and
/// return it. Called at startup; the first call decides.
pub fn init_strict_peer_info_epoch(network: u8) -> u64 {
    *STRICT_PEER_INFO_EPOCH.get_or_init(|| {
        strict_peer_info_epoch_for(
            network,
            std::env::var("QUIL_STRICT_PEER_INFO_EPOCH").ok().as_deref(),
        )
    })
}

/// The epoch fixed by [`init_strict_peer_info_epoch`]; the mainnet epoch in
/// a process that never called it. `u64::MAX` when the network has none.
pub fn strict_peer_info_epoch() -> u64 {
    if let Some(epoch) = STRICT_PEER_INFO_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *STRICT_PEER_INFO_EPOCH.get_or_init(|| strict_peer_info_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` falls in or after the strict
/// GLOBAL_PEER_INFO epoch.
pub fn strict_peer_info_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= strict_peer_info_epoch()
}

/// Set the strict GLOBAL_PEER_INFO epoch for the calling thread only
/// (tests). `Some(u64::MAX)` disables it; `None` restores the process
/// setting.
pub fn set_strict_peer_info_epoch_for_thread(epoch: Option<u64>) {
    STRICT_PEER_INFO_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from which nodes enforce strict shard gossip: the mesh
/// penalises a peer that forwards, on a shard's dispatch or submission topic,
/// a message no leader can propose (one that is not a well-formed message
/// bundle), and a shard CW topic's message ids cover their author. Before it
/// such messages are dropped without penalty, because releases before this
/// rule forward them, and every topic keeps the content id, because they
/// compute it. Not consensus-affecting, but it splits gossip from nodes on
/// older releases: from mainnet epoch 1483 (frame 1,067,760) a node that
/// has not upgraded and the upgraded nodes in its shard CW meshes break each
/// other's gossip promises and graylist each other.
/// `QUIL_STRICT_SHARD_GOSSIP_EPOCH` elsewhere, never by default.
pub const MAINNET_STRICT_SHARD_GOSSIP_EPOCH: Option<u64> = Some(1483);

static STRICT_SHARD_GOSSIP_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static STRICT_SHARD_GOSSIP_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn strict_shard_gossip_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_STRICT_SHARD_GOSSIP_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's strict shard gossip epoch from its network, and return
/// it. Called at startup; the first call decides.
pub fn init_strict_shard_gossip_epoch(network: u8) -> u64 {
    *STRICT_SHARD_GOSSIP_EPOCH.get_or_init(|| {
        strict_shard_gossip_epoch_for(
            network,
            std::env::var("QUIL_STRICT_SHARD_GOSSIP_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The epoch fixed by [`init_strict_shard_gossip_epoch`]; the mainnet epoch
/// in a process that never called it. `u64::MAX` when the network has none.
pub fn strict_shard_gossip_epoch() -> u64 {
    if let Some(epoch) = STRICT_SHARD_GOSSIP_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *STRICT_SHARD_GOSSIP_EPOCH.get_or_init(|| strict_shard_gossip_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` falls in or after the strict shard gossip
/// epoch.
pub fn strict_shard_gossip_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= strict_shard_gossip_epoch()
}

/// Set the strict shard gossip epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_strict_shard_gossip_epoch_for_thread(epoch: Option<u64>) {
    STRICT_SHARD_GOSSIP_OVERRIDE.with(|cell| cell.set(epoch));
}

/// PoRep block polynomial size (KZG evaluation-domain size per replica block).
/// Measured most efficient at 64 in testing; a power-of-two ≤ the ceremony
/// domain cap (`quil_crypto::sdr::BLOCK_POLY_SIZE = 256`). Consensus parameter —
/// the producer encodes and the verifier opens against this exact domain, so it
/// is a pinned consensus constant. The `SdrParams` (DRSample degree 6,
/// expander 8, 11 layers, 32-byte nodes) come from `SdrParams::default()`.
pub const STORAGE_BLOCK_POLY_SIZE: u64 = 64;

/// Per-frame storage-audit sample SIZE (absolute count, not a rate). The global
/// frame audits ≈ this many openings each frame, drawn unpredictably from the
/// beacon ρ_N: the caller sets the `is_audited` threshold to
/// `STORAGE_AUDIT_SAMPLE / T` where `T` is the frame's total auditable
/// population, so the expected audited count stays ≈ this constant regardless of
/// scale (cost ≈ 1024 · 0.56 ms ≈ 0.57 s/frame — independent of M·N). A fixed
/// RATE would instead grow with T and defeat the cost-decoupling. A junk-replica
/// cheater is caught within ≈ `T / STORAGE_AUDIT_SAMPLE` frames; the rate is the
/// security knob (seniority-only penalty ⇒ it must beat extract-before-catch).
/// 1024 is the low-safe end of the design's 1–2k range; raise toward 2048 at the
/// fork for more aggressive auditing.
pub const STORAGE_AUDIT_SAMPLE: u64 = 1024;

/// Number of independent ρ_N-derived block challenges a member opens per covered
/// leaf, per frame. Each query samples a distinct (block, point), so per-leaf
/// retrievability is ≈ `1 − (1−ε)^q`. 2 balances payload (each opening is
/// ~48 B proof + ~32 B value) against retrievability; a consensus parameter
/// pinned at the storage fork. Producer and verifier derive the same indices
/// from ρ_N, so this only affects how many openings are carried + audited.
pub const STORAGE_QUERIES_PER_LEAF: u32 = 2;

/// One epoch of a member's storage seat on a shard, as GLOBAL recorded it
/// (hash storage proofs; `quil_execution::global_intrinsic::storage_seat`):
/// the leaves it registered, whether its epoch proof sealed them, and the
/// roots its proposals committed ([`ProverRegistry::get_storage_seat_slot`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageSeatSlot {
    pub epoch: u64,
    /// Sorted: the order a commitment opens them in.
    pub leaves: Vec<Vec<u32>>,
    /// The GLOBAL frame that recorded the registration (the frame after it
    /// is the seal's beacon).
    pub registered_at: u64,
    pub sealed_at: Option<u64>,
    /// Roots committed, and their chain.
    pub frames: u64,
    pub accumulator: [u8; 32],
    /// The app frames chained, ascending, each with the GLOBAL frame it
    /// anchors to: what the member's epoch proof lists. GLOBAL never executes
    /// a header that missed its GLOBAL frame, so these can be fewer than the
    /// member's finalized frames. Empty once the epoch is closed.
    pub chained: Vec<(u64, u64)>,
    /// No epoch proof settled the epoch and its window has not closed.
    pub open: bool,
}

/// The certified state a shard's storage registrations for `epoch` commit to
/// (hash storage proofs; `quil_execution::global_intrinsic::storage_snapshot`):
/// the state roots of the first header of the shard GLOBAL executed at or
/// after [`storage_snapshot_frame`]`(epoch)`, one per phase, with that header's
/// app frame and anchor ([`ProverRegistry::get_storage_snapshot`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageSnapshotRoots {
    pub epoch: u64,
    pub frame: u64,
    pub anchor: u64,
    pub roots: [[u8; 32]; 4],
}

/// Challenges a seal proof answers (hash storage proofs): each opens one
/// node's labels on every layer and those of its parents, so a replica that
/// is not the member's encoding on a fraction ε of its nodes escapes with
/// probability (1−ε)^64 — about 4% at ε = 5% and 0.1% at ε = 10%. Decided
/// 2026-10-20.
pub const STORAGE_SEAL_CHALLENGES: usize = 64;

/// Serialized bytes one storage epoch proof takes at most; provers size each
/// against it, and one is about 0.5–0.75 MB. GLOBAL verifies every one
/// (decided 2026-10-20); they cluster once the epoch's registrations land.
/// Until 2026-11-15 it was also what a GLOBAL proposal carried of them at
/// most, and a leader of an older build still carries this much a frame; a
/// current leader carries up to quil-engine's `SEAL_BYTES_PER_PROPOSAL`.
pub const STORAGE_SEAL_BYTES_PER_FRAME: usize = 4 << 20;

/// The epoch whose registrations, openings and audits use the hash storage
/// proofs (`quil_crypto::storage_proof`: SHA3-256 Merkle commitments and seal
/// proofs) instead of KZG over BLS48-581, which is not post-quantum. Members
/// register for an epoch during the one before it, so the first hash
/// registrations land in the epoch before this one. Consensus-affecting:
/// every archive and prover must run a build with it before then. Mainnet
/// epoch 1314 (frame 946,080; its snapshot at 945,376), after the other
/// epoch-1311 cutovers but seniority succession, which shares it (decided
/// 2026-10-26).
pub const MAINNET_HASH_STORAGE_PROOF_EPOCH: Option<u64> = Some(1314);

static HASH_STORAGE_PROOF_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static HASH_STORAGE_PROOF_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn hash_storage_proof_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_HASH_STORAGE_PROOF_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's hash storage proof epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call decides.
pub fn init_hash_storage_proof_epoch(network: u8) -> u64 {
    *HASH_STORAGE_PROOF_EPOCH.get_or_init(|| {
        hash_storage_proof_epoch_for(
            network,
            std::env::var("QUIL_HASH_STORAGE_PROOF_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The epoch fixed by [`init_hash_storage_proof_epoch`]; the mainnet epoch in
/// a process that never called it, so the setting cannot reach mainnet.
pub fn hash_storage_proof_epoch() -> u64 {
    if let Some(epoch) = HASH_STORAGE_PROOF_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *HASH_STORAGE_PROOF_EPOCH.get_or_init(|| hash_storage_proof_epoch_for(0, None))
}

/// Whether `epoch`'s storage registrations, openings and audits are hash-based.
pub fn hash_storage_proofs_at(epoch: u64) -> bool {
    epoch >= hash_storage_proof_epoch()
}

/// GLOBAL frames into an epoch at which leaf data is snapshotted for the next
/// epoch's hash registrations: after the epoch's first session pass (frames
/// 0–7 of an epoch hand committees over), well before renewals are needed.
pub const STORAGE_SNAPSHOT_OFFSET: u64 = 16;

/// The GLOBAL frame whose crossing snapshots leaf data for `target_epoch`'s
/// registrations (made during the epoch before it).
pub fn storage_snapshot_frame(target_epoch: u64) -> u64 {
    target_epoch
        .saturating_sub(1)
        .saturating_mul(epoch_length_frames())
        + STORAGE_SNAPSHOT_OFFSET
}

/// GLOBAL frames a renewal signed at its grace frame keeps for inclusion
/// before its epoch ends. GLOBAL refuses a confirm signed in one epoch and
/// included in the next (`validate_confirm_epoch`), which leaves its seat
/// expired.
pub const RENEWAL_INCLUSION_FRAMES: u64 = 8;

/// GLOBAL frames after an epoch's snapshot frame within which a renewal waits
/// for the member's snapshot of it to be encoded; past them a member without
/// one renews without a registration (its seat stays, its frames that epoch
/// are unattested). Four ninths of an epoch, 320 frames on mainnet: the most
/// that leaves a seat which labels its leaves at the snapshot as long again to
/// label them for its seal before the epoch begins (decided 2026-10-26). A
/// seat whose leaves were labelled ahead needs neither. In short epochs it
/// ends [`RENEWAL_INCLUSION_FRAMES`] frames before the epoch's last frame, so
/// a renewal made at it can still land.
pub fn storage_snapshot_grace() -> u64 {
    let length = epoch_length_frames();
    let reserve = STORAGE_SNAPSHOT_OFFSET + 1 + RENEWAL_INCLUSION_FRAMES;
    let latest = length.saturating_sub(reserve);
    (length * 4 / 9).min(latest)
}

/// The epoch whose registrations snapshot their leaf data at an app frame
/// anchored at `anchor` whose predecessor was anchored at `previous_anchor`:
/// the shard's state just before its first frame anchored at or after
/// [`storage_snapshot_frame`]. Every member and archive executes the same
/// certified chain, so all of them snapshot the same state. `None` when this
/// frame crosses no snapshot of a hash-proof epoch.
pub fn storage_snapshot_crossed(previous_anchor: u64, anchor: u64) -> Option<u64> {
    let target = epoch_for_frame(anchor) + 1;
    let at = storage_snapshot_frame(target);
    (hash_storage_proofs_at(target) && previous_anchor < at && at <= anchor).then_some(target)
}

/// Set the hash storage proof epoch for the calling thread only (tests).
pub fn set_hash_storage_proof_epoch_for_thread(epoch: Option<u64>) {
    HASH_STORAGE_PROOF_OVERRIDE.with(|cell| cell.set(epoch));
}

/// Mainnet epochs `[start, end)` whose app frames carry no storage
/// attestation and lose no reward for it. Build 2.1.0.25.105 made epoch 1311
/// the first hash-proof epoch; .106 moved it to 1314
/// ([`MAINNET_HASH_STORAGE_PROOF_EPOCH`]) and attests 1311–1313 with KZG. A
/// .105 member rejects every frame of those epochs that carries a KZG
/// attestation, and a .106 archive withholds the reward of every frame a .105
/// member leads without one, so mixed committees stall and lose rewards. In
/// this window proposers attach none (an empty root, which every build
/// accepts) and GLOBAL pays such frames, so both builds share committees
/// until the hash epoch. A KZG attestation a proposer still attaches is
/// verified and audited as before. The window ends at the hash epoch and
/// never covers a hash-proof epoch. Consensus-affecting (reward basis):
/// every archive must run a build with it before GLOBAL frame 943,920.
pub const MAINNET_STORAGE_ATTESTATION_PAUSE: Option<(u64, u64)> = Some((1311, 1314));

static STORAGE_ATTESTATION_PAUSE: std::sync::OnceLock<(u64, u64)> = std::sync::OnceLock::new();

thread_local! {
    static STORAGE_ATTESTATION_PAUSE_OVERRIDE: std::cell::Cell<Option<(u64, u64)>> = const { std::cell::Cell::new(None) };
}

fn storage_attestation_pause_for(network: u8, setting: Option<&str>) -> (u64, u64) {
    if network == 0 {
        return MAINNET_STORAGE_ATTESTATION_PAUSE.unwrap_or((u64::MAX, u64::MAX));
    }
    setting
        .and_then(|value| value.parse().ok())
        .map_or((u64::MAX, u64::MAX), |start| (start, u64::MAX))
}

/// Fix this process's storage attestation pause from its network, and return
/// it; the first call decides. A test network pauses from
/// `QUIL_STORAGE_ATTESTATION_PAUSE_EPOCH` up to its hash storage proof epoch.
pub fn init_storage_attestation_pause(network: u8) -> (u64, u64) {
    *STORAGE_ATTESTATION_PAUSE.get_or_init(|| {
        storage_attestation_pause_for(
            network,
            std::env::var("QUIL_STORAGE_ATTESTATION_PAUSE_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The window fixed by [`init_storage_attestation_pause`]; mainnet's in a
/// process that never called it.
pub fn storage_attestation_pause() -> (u64, u64) {
    if let Some(pause) = STORAGE_ATTESTATION_PAUSE_OVERRIDE.with(|cell| cell.get()) {
        return pause;
    }
    *STORAGE_ATTESTATION_PAUSE.get_or_init(|| storage_attestation_pause_for(0, None))
}

/// Whether `epoch` is a KZG epoch whose app frames carry no storage
/// attestation and lose no reward for it
/// ([`MAINNET_STORAGE_ATTESTATION_PAUSE`]). Never a hash-proof epoch.
pub fn storage_attestation_paused(epoch: u64) -> bool {
    let (start, end) = storage_attestation_pause();
    (start..end).contains(&epoch) && !hash_storage_proofs_at(epoch)
}

/// Set the storage attestation pause for the calling thread only (tests).
pub fn set_storage_attestation_pause_for_thread(pause: Option<(u64, u64)>) {
    STORAGE_ATTESTATION_PAUSE_OVERRIDE.with(|cell| cell.set(pause));
}

/// The epoch from which GLOBAL pays a participant's issuance share of a
/// hash-proof frame at once when the participant holds no sealed
/// registration for the shard and the frame's epoch, as before the hash
/// epoch, instead of issuing nothing. A member with a sealed registration
/// keeps its share held in its seat and settled by its epoch proof. From
/// [`MAINNET_HASH_STORAGE_PROOF_EPOCH`] almost no member seals: labelling a
/// seat's leaves takes far longer than an epoch on a regular node, so every
/// other participant's issuance went unissued. Read from the GLOBAL frame
/// executing the header. Consensus-affecting (reward state): every node that
/// executes GLOBAL frames must run a build carrying the epoch before it.
/// Mainnet epoch 1321 (GLOBAL frame 951,120; decided 2026-10-28);
/// `QUIL_UNSEALED_ISSUANCE_EPOCH` elsewhere, never by default.
pub const MAINNET_UNSEALED_ISSUANCE_EPOCH: Option<u64> = Some(1321);

static UNSEALED_ISSUANCE_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static UNSEALED_ISSUANCE_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn unsealed_issuance_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_UNSEALED_ISSUANCE_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's unsealed issuance epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_unsealed_issuance_epoch(network: u8) -> u64 {
    *UNSEALED_ISSUANCE_EPOCH.get_or_init(|| {
        unsealed_issuance_epoch_for(
            network,
            std::env::var("QUIL_UNSEALED_ISSUANCE_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The epoch fixed by [`init_unsealed_issuance_epoch`]; the mainnet epoch in
/// a process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX` when the network has none.
pub fn unsealed_issuance_epoch() -> u64 {
    if let Some(epoch) = UNSEALED_ISSUANCE_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *UNSEALED_ISSUANCE_EPOCH.get_or_init(|| unsealed_issuance_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` pays the issuance share of a participant
/// without a sealed registration at once
/// ([`MAINNET_UNSEALED_ISSUANCE_EPOCH`]).
pub fn unsealed_issuance_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= unsealed_issuance_epoch() && !sealed_storage_required_at(frame)
}

/// Set the unsealed issuance epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_unsealed_issuance_epoch_for_thread(epoch: Option<u64>) {
    UNSEALED_ISSUANCE_OVERRIDE.with(|cell| cell.set(epoch));
}

/// Mainnet epoch 1467 (GLOBAL frame 1,056,240): application committees and
/// rewarded participants must have a sealed registration for their epoch.
/// No empty-committee fallback may admit an unsealed member. Archives serving
/// GLOBAL use its separate membership protocol and have no shard storage seat.
/// Replica keys switch to persistent member/leaf keys at
/// [`MAINNET_STABLE_REPLICA_KEY_EPOCH`]; epoch freshness remains bound into
/// the registration, beacon challenges and STARK.
/// Equal to [`MAINNET_PERSISTENT_STORAGE_EPOCH`], whose capacity warmup
/// ([`PERSISTENT_STORAGE_WARMUP_EPOCHS`], 32) starts at epoch 1435 (frame
/// 1,033,200, [`persistent_storage_warmup_epoch`]): from then nodes publish
/// capacity precommits and GLOBAL applies them, and a GLOBAL executor
/// without the release skips them. Every GLOBAL executor (every archive, in
/// any order) must run the release before epoch 1435, or GLOBAL splits.
/// Provers should run it before epoch 1435 for the full capacity warmup, and
/// before epoch 1459 for the full eight-epoch label warmup of the first
/// sealed epoch (`storage_labels::ahead_epoch`).
pub const MAINNET_SEALED_STORAGE_EPOCH: Option<u64> = Some(1467);
static SEALED_STORAGE_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
thread_local! {
    static SEALED_STORAGE_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}
fn sealed_storage_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_SEALED_STORAGE_EPOCH.unwrap_or(u64::MAX);
    }
    setting.and_then(|s| s.parse().ok()).unwrap_or(u64::MAX)
}
pub fn init_sealed_storage_epoch(network: u8) -> u64 {
    *SEALED_STORAGE_EPOCH.get_or_init(|| {
        sealed_storage_epoch_for(
            network,
            std::env::var("QUIL_SEALED_STORAGE_EPOCH").ok().as_deref(),
        )
    })
}
pub fn sealed_storage_epoch() -> u64 {
    if let Some(epoch) = SEALED_STORAGE_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *SEALED_STORAGE_EPOCH.get_or_init(|| sealed_storage_epoch_for(0, None))
}
pub fn sealed_storage_required(epoch: u64) -> bool {
    let first = sealed_storage_epoch();
    persistent_storage_at(epoch) || (first != u64::MAX && epoch >= first)
}
pub fn sealed_storage_required_at(frame: u64) -> bool {
    sealed_storage_required(epoch_for_frame(frame))
}
/// Shared by committed scheduling, cached runtime membership and header admission.
pub fn storage_seat_eligible(filter: &[u8], frame: u64, slot: Option<&StorageSeatSlot>) -> bool {
    if filter.is_empty() || !sealed_storage_required_at(frame) {
        return true;
    }
    let epoch = epoch_for_frame(frame);
    slot.is_some_and(|slot| {
        slot.epoch == epoch
            && !slot.leaves.is_empty()
            && slot
                .sealed_at
                .is_some_and(|at| at < epoch_start_frame(epoch))
    })
}
pub fn set_sealed_storage_epoch_for_thread(epoch: Option<u64>) {
    SEALED_STORAGE_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from which a missing seal cannot stop a shard. From
/// [`MAINNET_SEALED_STORAGE_EPOCH`] GLOBAL refused a header any of whose
/// signers, or its prover, had no seat sealed before its anchor epoch, so
/// one unsealed signer of a certified header stopped its shard. And a
/// registration for epoch `X` commits to the snapshot GLOBAL records from
/// the first header of the shard it executes at or after
/// [`storage_snapshot_frame`]`(X)`: a shard whose headers were refused
/// through that window had no snapshot, so no member could seal, and its
/// committee seated no member in `X` or after. Five shards stopped for good
/// at epoch 1467, whose first headers anchored in it a committee formed
/// before it certified with unsealed signers.
///
/// From this epoch sealing gates rewards only
/// ([`seal_gate_rewards_only`]): GLOBAL admits a certified header whatever
/// its signers' and prover's seats, and a participant without a seat sealed
/// before the epoch earns no issuance share and chains no openings root.
/// Its fees are paid as before, it proposes and votes
/// ([`storage_participant_admitted`]), and it counts in its shard's
/// committee, leader order and committee scheduling
/// ([`storage_member_eligible`]). Counting only sealed members there left a
/// shard whose snapshot was recorded after its members' renewal grace with
/// every member seated and unsealed, no leader that would propose, and no
/// frame in the epoch.
///
/// Read from the header's anchor epoch. Consensus-affecting (header
/// admission, issuance and committee scheduling): every node that executes
/// GLOBAL frames must run a build carrying the epoch before it; an older
/// archive refuses the first header with an unsealed signer that GLOBAL
/// admits, and its state diverges from GLOBAL's.
/// Mainnet epoch 1484 (GLOBAL frame 1,068,480; proposed 2026-11-12);
/// `QUIL_SEAL_GATE_RECOVERY_EPOCH` elsewhere, never by default.
pub const MAINNET_SEAL_GATE_RECOVERY_EPOCH: Option<u64> = Some(1484);

static SEAL_GATE_RECOVERY_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static SEAL_GATE_RECOVERY_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn seal_gate_recovery_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_SEAL_GATE_RECOVERY_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's seal gate recovery epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_seal_gate_recovery_epoch(network: u8) -> u64 {
    *SEAL_GATE_RECOVERY_EPOCH.get_or_init(|| {
        seal_gate_recovery_epoch_for(
            network,
            std::env::var("QUIL_SEAL_GATE_RECOVERY_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The epoch fixed by [`init_seal_gate_recovery_epoch`]; the mainnet epoch
/// in a process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX` when the network has none.
pub fn seal_gate_recovery_epoch() -> u64 {
    if let Some(epoch) = SEAL_GATE_RECOVERY_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *SEAL_GATE_RECOVERY_EPOCH.get_or_init(|| seal_gate_recovery_epoch_for(0, None))
}

/// Set the seal gate recovery epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_seal_gate_recovery_epoch_for_thread(epoch: Option<u64>) {
    SEAL_GATE_RECOVERY_OVERRIDE.with(|cell| cell.set(epoch));
}

/// Whether sealing gates only the rewards of a participant in a frame
/// anchored in `epoch` ([`MAINNET_SEAL_GATE_RECOVERY_EPOCH`]): sealing is
/// required then, and it no longer refuses a header, a proposal or a vote.
pub fn seal_gate_rewards_only(epoch: u64) -> bool {
    epoch >= seal_gate_recovery_epoch() && sealed_storage_required(epoch)
}

/// Whether a member may propose or vote on a frame of shard `filter`
/// anchored at GLOBAL frame `frame`, as GLOBAL would admit its header: any
/// member before the sealed storage epoch or from the seal gate recovery
/// epoch ([`seal_gate_rewards_only`]), else one whose seat slot for the
/// anchor epoch, read by `slot` only then, is [`storage_seat_eligible`].
pub fn storage_participant_admitted<E>(
    filter: &[u8],
    frame: u64,
    slot: impl FnOnce(u64) -> std::result::Result<Option<StorageSeatSlot>, E>,
) -> std::result::Result<bool, E> {
    let epoch = epoch_for_frame(frame);
    if !sealed_storage_required_at(frame) || seal_gate_rewards_only(epoch) {
        return Ok(true);
    }
    Ok(storage_seat_eligible(filter, frame, slot(epoch)?.as_ref()))
}

/// Whether a member counts in shard `filter`'s committee and leader order at
/// GLOBAL frame `frame` (committee scheduling applies the same rule): any
/// member before the sealed storage epoch or from the seal gate recovery
/// epoch ([`seal_gate_rewards_only`]), else one whose seat slot for the
/// frame's epoch, read by `slot` only then, is [`storage_seat_eligible`].
pub fn storage_member_eligible<'a>(
    filter: &[u8],
    frame: u64,
    slot: impl FnOnce(u64) -> Option<&'a StorageSeatSlot>,
) -> bool {
    let epoch = epoch_for_frame(frame);
    if filter.is_empty() || !sealed_storage_required(epoch) || seal_gate_rewards_only(epoch) {
        return true;
    }
    storage_seat_eligible(filter, frame, slot(epoch))
}

/// The epoch from which a storage seat that closes an epoch with committed
/// openings roots its member never proved no longer kicks the member. The
/// seat's epoch still ends `Expired` and its held issuance shares are still
/// never paid, so the member loses that seat's epoch rewards and nothing
/// else: it stays a prover with its seniority and allocations. From
/// [`MAINNET_HASH_STORAGE_PROOF_EPOCH`] a missing epoch proof kicked the
/// whole prover for good (Status 4, Seniority 0, every allocation, no
/// rejoin), while a regular node often cannot seal or settle in time. From
/// this epoch a prover that rule kicked may rejoin too. Read from the GLOBAL
/// frame that closes the seat or executes the join. Consensus-affecting
/// (prover state): every node that executes GLOBAL frames must run a build
/// carrying the epoch before it. Mainnet epoch 1342 (GLOBAL frame 966,240;
/// decided 2026-10-30); `QUIL_STORAGE_KICK_SUSPENSION_EPOCH` elsewhere,
/// never by default.
pub const MAINNET_STORAGE_KICK_SUSPENSION_EPOCH: Option<u64> = Some(1342);

static STORAGE_KICK_SUSPENSION_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static STORAGE_KICK_SUSPENSION_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn storage_kick_suspension_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_STORAGE_KICK_SUSPENSION_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's storage kick suspension epoch from its network, and
/// return it. Called at startup before any frame is processed; the first
/// call decides.
pub fn init_storage_kick_suspension_epoch(network: u8) -> u64 {
    *STORAGE_KICK_SUSPENSION_EPOCH.get_or_init(|| {
        storage_kick_suspension_epoch_for(
            network,
            std::env::var("QUIL_STORAGE_KICK_SUSPENSION_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The epoch fixed by [`init_storage_kick_suspension_epoch`]; the mainnet
/// epoch in a process that never called it, so the setting cannot reach
/// mainnet. `u64::MAX` when the network has none.
pub fn storage_kick_suspension_epoch() -> u64 {
    if let Some(epoch) = STORAGE_KICK_SUSPENSION_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *STORAGE_KICK_SUSPENSION_EPOCH.get_or_init(|| storage_kick_suspension_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` closes an unproven storage seat without
/// kicking its member, and lets a member that rule kicked rejoin
/// ([`MAINNET_STORAGE_KICK_SUSPENSION_EPOCH`]).
pub fn storage_kicks_suspended(frame: u64) -> bool {
    epoch_for_frame(frame) >= storage_kick_suspension_epoch()
}

/// Set the storage kick suspension epoch for the calling thread only
/// (tests). `Some(u64::MAX)` disables it; `None` restores the process
/// setting.
pub fn set_storage_kick_suspension_epoch_for_thread(epoch: Option<u64>) {
    STORAGE_KICK_SUSPENSION_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from which a member's replica key no longer depends on the
/// epoch (`quil_crypto::sdr::replica_key`): a registration for this epoch or
/// a later one is labelled under a key of the member and the leaf alone, so
/// a leaf whose node count stays inside its padding band keeps its labels
/// across epochs and is relabelled only when its count or id changes
/// (issue #749: relabelling every leaf every epoch took about 18.6 h per
/// 2 h epoch on a 15-seat node). Each epoch's proofs stay bound to it: the
/// seal challenges, the opening indices and the epoch STARK's transcript
/// all hash the epoch and a beacon fixed after the registration. Labels for
/// this epoch are made ahead two epochs before it and sealed in the epoch
/// before it. Consensus-affecting (seal verification in every GLOBAL
/// execution): every node and archive must run a build carrying the epoch
/// before the epoch two before it begins, and every archive before the
/// epoch before it at the latest. Mainnet epoch 1429 (frame 1,028,880):
/// labelling from 1427 leaves the release carrying it about a day to
/// adopt, the slowest recent release's time to 95% of peers.
/// `QUIL_STABLE_REPLICA_KEY_EPOCH` elsewhere, never by default.
pub const MAINNET_STABLE_REPLICA_KEY_EPOCH: Option<u64> = Some(1429);

static STABLE_REPLICA_KEY_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static STABLE_REPLICA_KEY_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn stable_replica_key_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_STABLE_REPLICA_KEY_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// [`stable_replica_key_epoch_for`], never before the hash storage proof
/// epoch `hash_epoch`: before it registrations are KZG ones, which the
/// stable key was never meant for.
fn stable_replica_key_epoch_from(network: u8, setting: Option<&str>, hash_epoch: u64) -> u64 {
    match stable_replica_key_epoch_for(network, setting) {
        u64::MAX => u64::MAX,
        epoch => epoch.max(hash_epoch),
    }
}

/// Fix this process's stable replica key epoch from its network, and return
/// it: never before the hash storage proof epoch, so call it after
/// [`init_hash_storage_proof_epoch`]. Called at startup before any frame is
/// processed; the first call decides.
pub fn init_stable_replica_key_epoch(network: u8) -> u64 {
    init_stable_replica_key_epoch_from(
        network,
        std::env::var("QUIL_STABLE_REPLICA_KEY_EPOCH")
            .ok()
            .as_deref(),
    )
}

/// [`init_stable_replica_key_epoch`] from `setting` instead of the
/// environment. Mainnet ignores `setting`.
fn init_stable_replica_key_epoch_from(network: u8, setting: Option<&str>) -> u64 {
    *STABLE_REPLICA_KEY_EPOCH
        .get_or_init(|| stable_replica_key_epoch_from(network, setting, hash_storage_proof_epoch()))
}

/// The epoch fixed by [`init_stable_replica_key_epoch`]; `u64::MAX` when the
/// network has none. A read before it is the mainnet epoch, reported once on
/// standard error and not kept, so the later initialization still decides
/// and the setting cannot reach mainnet.
pub fn stable_replica_key_epoch() -> u64 {
    if let Some(epoch) = STABLE_REPLICA_KEY_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    if let Some(epoch) = STABLE_REPLICA_KEY_EPOCH.get() {
        return *epoch;
    }
    static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !REPORTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        eprintln!(
            "stable replica key epoch read before init_stable_replica_key_epoch: the mainnet \
             value until it is initialized"
        );
    }
    stable_replica_key_epoch_for(0, None)
}

/// Whether registrations for `epoch` use the stable replica key
/// ([`MAINNET_STABLE_REPLICA_KEY_EPOCH`]). Never without the epoch, not even
/// for epoch `u64::MAX`.
pub fn stable_replica_keys_at(epoch: u64) -> bool {
    let from = stable_replica_key_epoch();
    from != u64::MAX && epoch >= from
}

/// Set the stable replica key epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
/// Storage jobs pass it on to the threads they run work on
/// (`quil_engine::storage_jobs::for_each_parallel`).
pub fn set_stable_replica_key_epoch_for_thread(epoch: Option<u64>) {
    STABLE_REPLICA_KEY_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The calling thread's override ([`set_stable_replica_key_epoch_for_thread`]).
pub fn stable_replica_key_epoch_thread_override() -> Option<u64> {
    STABLE_REPLICA_KEY_OVERRIDE.with(|cell| cell.get())
}

/// The GLOBAL frame that gives back the seniority storage epoch proof kicks
/// took before [`MAINNET_STORAGE_KICK_SUSPENSION_EPOCH`]. Such a kick set the
/// prover's `Seniority` to 0, and a prover kicked more than once lost it at
/// its first kick; a forgiven rejoin keeps what the vertex holds. At this
/// frame each prover of [`kicked_seniority_restorations`] gains what it held
/// before its first kick less what its vertex held when it rejoined, so
/// seniority earned since the rejoin is kept, once. Consensus-affecting
/// (prover state): every node that executes GLOBAL frames must run a build
/// carrying the frame before it. Mainnet: 1,024,560, the first frame of epoch
/// 1423, which GLOBAL cannot reach before 2026-11-07 00:00 UTC even at ten
/// seconds a frame; `QUIL_KICKED_SENIORITY_RESTORATION_FRAME` elsewhere, never
/// by default.
pub const MAINNET_KICKED_SENIORITY_RESTORATION_FRAME: Option<u64> = Some(1_024_560);

/// A prover whose seniority [`MAINNET_KICKED_SENIORITY_RESTORATION_FRAME`]
/// restores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeniorityRestoration {
    /// The prover address, `poseidon(BLS public key)`.
    pub prover: [u8; 32],
    /// `Seniority` before the prover's first storage kick: the value under
    /// the prover tree root of the GLOBAL header of that kick's frame.
    pub before_kick: u64,
    /// `Seniority` its vertex held when it rejoined, before the rejoin's
    /// credit: what the kick left plus accrual after it.
    pub at_rejoin: u64,
}

const fn hex_nibble(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => panic!("a prover address is lowercase hex"),
    }
}

const fn restoration(prover: &str, before_kick: u64, at_rejoin: u64) -> SeniorityRestoration {
    let digits = prover.as_bytes();
    assert!(digits.len() == 64, "a prover address is 64 hex digits");
    let mut address = [0u8; 32];
    let mut index = 0;
    while index < 32 {
        address[index] = hex_nibble(digits[2 * index]) << 4 | hex_nibble(digits[2 * index + 1]);
        index += 1;
    }
    SeniorityRestoration {
        prover: address,
        before_kick,
        at_rejoin,
    }
}

/// The provers mainnet's storage epoch proof kicks took seniority from
/// (GLOBAL frames 947,520 to 962,654), with the frame of each one's first
/// kick. `before_kick` is the `Seniority` an archive read under the prover
/// tree root of that frame's GLOBAL header (the state before the kick;
/// Status active, no kick frame). `at_rejoin` is the vertex's `Seniority`
/// after its last accrual after the kick, which a forgiven rejoin keeps
/// and logs.
pub const MAINNET_KICKED_SENIORITY_RESTORATIONS: &[SeniorityRestoration] = &[
    // First kick 947,520.
    restoration(
        "1be38997d3b5ae8d626164c455061e2b0dccc3e684283f9ee0bb3017652862cb",
        1_162_677,
        5_100,
    ),
    // First kick 948,240.
    restoration(
        "11a909818f3a2e90684b2331b061a216d2de8ce940d9a84df04d1ef70591916e",
        28_844_392,
        5_980,
    ),
    // First kick 950,407.
    restoration(
        "25c9e7b56a1611b6ab8bf9112b8594e08a775370783505c9d03bd7ef3ec0a8d7",
        176_020,
        950,
    ),
    // First kick 954,729.
    restoration(
        "2115763118c4e978a14202afefa944b4bab18c56cbc201c4fb398eada30bf6ff",
        28_641_616,
        20,
    ),
    // First kick 959,763; kicked again at 960,492 and 960,494.
    restoration(
        "1686725b05014c4cbb10407b9c16a7db6935792b7b974a75bd940de46582fa1a",
        259_700,
        0,
    ),
    // First kick 961,920; kicked seven times more, last at 962,651.
    restoration(
        "0a50db2cd64c64a4bfa889a6b464f8a0939d64f3b97141aeb0b35121d77c3aa1",
        468_340,
        0,
    ),
    // First kick 962,645; kicked again at 962,647.
    restoration(
        "265e57dfed98a882e76836f0745e4080331a0ed594cc42df2f895e418c7c5a61",
        455_270,
        0,
    ),
    // First kick 962,654.
    restoration(
        "30593459e4d154de9b889250e3adead18dad2750402257a74181ece3242da812",
        15_440_933,
        1_840,
    ),
];

static KICKED_SENIORITY_RESTORATION: std::sync::OnceLock<(u64, Vec<SeniorityRestoration>)> =
    std::sync::OnceLock::new();

thread_local! {
    static KICKED_SENIORITY_RESTORATION_FRAME_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    static KICKED_SENIORITY_RESTORATIONS_OVERRIDE: std::cell::RefCell<Option<Vec<SeniorityRestoration>>> = const { std::cell::RefCell::new(None) };
}

/// `address:before_kick:at_rejoin`, comma-separated; `None` when any entry
/// is malformed.
fn parse_seniority_restorations(setting: &str) -> Option<Vec<SeniorityRestoration>> {
    setting
        .split(',')
        .map(|entry| {
            let mut parts = entry.trim().split(':');
            let (address, before_kick, at_rejoin) = (parts.next()?, parts.next()?, parts.next()?);
            if parts.next().is_some() || address.len() != 64 {
                return None;
            }
            let mut prover = [0u8; 32];
            for (index, byte) in prover.iter_mut().enumerate() {
                *byte = u8::from_str_radix(address.get(2 * index..2 * index + 2)?, 16).ok()?;
            }
            Some(SeniorityRestoration {
                prover,
                before_kick: before_kick.parse().ok()?,
                at_rejoin: at_rejoin.parse().ok()?,
            })
        })
        .collect()
}

fn kicked_seniority_restoration_for(
    network: u8,
    frame: Option<&str>,
    table: Option<&str>,
) -> (u64, Vec<SeniorityRestoration>) {
    if network == 0 {
        return (
            MAINNET_KICKED_SENIORITY_RESTORATION_FRAME.unwrap_or(u64::MAX),
            MAINNET_KICKED_SENIORITY_RESTORATIONS.to_vec(),
        );
    }
    (
        frame
            .and_then(|value| value.parse().ok())
            .unwrap_or(u64::MAX),
        table
            .and_then(parse_seniority_restorations)
            .unwrap_or_default(),
    )
}

/// Fix this process's kicked seniority restoration frame and table from its
/// network (off mainnet `QUIL_KICKED_SENIORITY_RESTORATION_FRAME` and
/// `QUIL_KICKED_SENIORITY_RESTORATIONS`, `address:before_kick:at_rejoin`
/// comma-separated), and return the frame and how many provers it restores.
/// Called at startup before any frame is processed; the first call decides.
pub fn init_kicked_seniority_restoration(network: u8) -> (u64, usize) {
    let (frame, table) = KICKED_SENIORITY_RESTORATION.get_or_init(|| {
        kicked_seniority_restoration_for(
            network,
            std::env::var("QUIL_KICKED_SENIORITY_RESTORATION_FRAME")
                .ok()
                .as_deref(),
            std::env::var("QUIL_KICKED_SENIORITY_RESTORATIONS")
                .ok()
                .as_deref(),
        )
    });
    (*frame, table.len())
}

fn kicked_seniority_restoration() -> &'static (u64, Vec<SeniorityRestoration>) {
    KICKED_SENIORITY_RESTORATION.get_or_init(|| kicked_seniority_restoration_for(0, None, None))
}

/// The frame fixed by [`init_kicked_seniority_restoration`]; mainnet's in a
/// process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX` when the network has none.
pub fn kicked_seniority_restoration_frame() -> u64 {
    if let Some(frame) = KICKED_SENIORITY_RESTORATION_FRAME_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    kicked_seniority_restoration().0
}

/// The provers [`kicked_seniority_restoration_frame`] restores.
pub fn kicked_seniority_restorations() -> Vec<SeniorityRestoration> {
    KICKED_SENIORITY_RESTORATIONS_OVERRIDE
        .with(|cell| cell.borrow().clone())
        .unwrap_or_else(|| kicked_seniority_restoration().1.clone())
}

/// Set the kicked seniority restoration frame for the calling thread only
/// (tests). `Some(u64::MAX)` disables it; `None` restores the process
/// setting.
pub fn set_kicked_seniority_restoration_frame_for_thread(frame: Option<u64>) {
    KICKED_SENIORITY_RESTORATION_FRAME_OVERRIDE.with(|cell| cell.set(frame));
}

/// Set the kicked seniority restoration table for the calling thread only
/// (tests). `None` restores the process setting.
pub fn set_kicked_seniority_restorations_for_thread(table: Option<Vec<SeniorityRestoration>>) {
    KICKED_SENIORITY_RESTORATIONS_OVERRIDE.with(|cell| *cell.borrow_mut() = table);
}

/// The epoch from which a vertex membership proof authenticates a field only
/// when the field's leaf commitment binds its value. A leaf carrying a
/// `hash_target` commits that target instead of its value, so its value is
/// not authenticated by the vertex commitment. From this epoch mint claims,
/// settlement claims, deliveries, reward mints and prover kicks reject a
/// proof whose bound field sits in such a leaf; the records they prove
/// never carry one. Consensus-affecting: every archive and prover must run a
/// build with it before then. `None` on mainnet until it is decided;
/// `QUIL_VERTEX_VALUE_BINDING_EPOCH` elsewhere, never by default.
pub const MAINNET_VERTEX_VALUE_BINDING_EPOCH: Option<u64> = Some(0);

static VERTEX_VALUE_BINDING_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static VERTEX_VALUE_BINDING_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn vertex_value_binding_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_VERTEX_VALUE_BINDING_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's vertex value binding epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_vertex_value_binding_epoch(network: u8) -> u64 {
    *VERTEX_VALUE_BINDING_EPOCH.get_or_init(|| {
        vertex_value_binding_epoch_for(
            network,
            std::env::var("QUIL_VERTEX_VALUE_BINDING_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The epoch fixed by [`init_vertex_value_binding_epoch`]; the mainnet epoch
/// in a process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX`: never.
pub fn vertex_value_binding_epoch() -> u64 {
    if let Some(epoch) = VERTEX_VALUE_BINDING_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *VERTEX_VALUE_BINDING_EPOCH.get_or_init(|| vertex_value_binding_epoch_for(0, None))
}

/// Whether a membership proof checked at GLOBAL frame `frame` (or in an app
/// frame anchored at it) must bind every proven field's value.
pub fn vertex_value_binding_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= vertex_value_binding_epoch()
}

/// Whether this network has an activation epoch for the binding at all.
/// Node-local checks of synced state, which carry no frame, follow it.
pub fn vertex_value_binding_scheduled() -> bool {
    vertex_value_binding_epoch() != u64::MAX
}

/// Set the vertex value binding epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_vertex_value_binding_epoch_for_thread(epoch: Option<u64>) {
    VERTEX_VALUE_BINDING_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from which a state size counts every committed leaf exactly
/// as the forest's size index sums it: an overwrite counts the change in
/// its leaf's size, and a removal subtracts the size its tombstone
/// records. Before it a node added an overwrite's full size, so nodes with
/// different restart and sync histories disagreed on the world size and
/// the reward basis. Every node rebuilds its sizes from its committed
/// state trees before it executes the epoch's first GLOBAL frame.
/// Consensus-affecting: every archive and prover must run a build with it
/// before then. `QUIL_EXACT_STATE_SIZE_EPOCH` elsewhere, never by default.
pub const MAINNET_EXACT_STATE_SIZE_EPOCH: Option<u64> = Some(1311);

static EXACT_STATE_SIZE_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static EXACT_STATE_SIZE_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn exact_state_size_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_EXACT_STATE_SIZE_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's exact state-size epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_exact_state_size_epoch(network: u8) -> u64 {
    *EXACT_STATE_SIZE_EPOCH.get_or_init(|| {
        let setting = std::env::var("QUIL_EXACT_STATE_SIZE_EPOCH").ok();
        exact_state_size_epoch_for(network, setting.as_deref())
    })
}

/// The epoch fixed by [`init_exact_state_size_epoch`]; the mainnet epoch in
/// a process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX`: never.
pub fn exact_state_size_epoch() -> u64 {
    if let Some(epoch) = EXACT_STATE_SIZE_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *EXACT_STATE_SIZE_EPOCH.get_or_init(|| exact_state_size_epoch_for(0, None))
}

/// Whether GLOBAL frame `frame` executes with exact state sizes.
pub fn exact_state_size_active(frame: u64) -> bool {
    epoch_for_frame(frame) >= exact_state_size_epoch()
}

/// Set the exact state-size epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_exact_state_size_epoch_for_thread(epoch: Option<u64>) {
    EXACT_STATE_SIZE_OVERRIDE.with(|cell| cell.set(epoch));
}

/// The epoch from whose seals a registration may pad its leaf's data only
/// with zero nodes: the seal's binding opens the first node past the
/// leaf's data and shows it and every node after it zero, and opens record
/// 0 and shows the values start at its offset 0, adding offsets checked.
/// Before it neither the padding nor a gap before the first value was ever
/// opened, so a member could fill either with the negated last labels,
/// making its replica zero there, and answer the frames' openings of those
/// nodes without keeping them. Keyed by the seal's epoch, in its
/// decoding too, so every build parses and checks a seal of an earlier
/// epoch alike. Consensus-affecting: every GLOBAL prover and archive must
/// run a build with it before its seals begin, the epoch before. Never
/// later than a scheduled [`MAINNET_LOCAL_VALUE_EPOCH`], asserted below it.
/// `QUIL_STORAGE_PADDING_BOUND_EPOCH` elsewhere, never by default.
pub const MAINNET_STORAGE_PADDING_BOUND_EPOCH: Option<u64> = None;

static STORAGE_PADDING_BOUND_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static STORAGE_PADDING_BOUND_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn storage_padding_bound_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_STORAGE_PADDING_BOUND_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's storage padding bound epoch from its network, and
/// return it. Called at startup before any frame is processed; the first
/// call decides.
pub fn init_storage_padding_bound_epoch(network: u8) -> u64 {
    *STORAGE_PADDING_BOUND_EPOCH.get_or_init(|| {
        let setting = std::env::var("QUIL_STORAGE_PADDING_BOUND_EPOCH").ok();
        storage_padding_bound_epoch_for(network, setting.as_deref())
    })
}

/// The epoch fixed by [`init_storage_padding_bound_epoch`]; the mainnet
/// epoch in a process that never called it, so the setting cannot reach
/// mainnet. `u64::MAX`: never.
pub fn storage_padding_bound_epoch() -> u64 {
    if let Some(epoch) = STORAGE_PADDING_BOUND_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *STORAGE_PADDING_BOUND_EPOCH.get_or_init(|| storage_padding_bound_epoch_for(0, None))
}

/// Whether a seal for `epoch` must show its registration's padding zero.
pub fn storage_padding_bound_at(epoch: u64) -> bool {
    epoch >= storage_padding_bound_epoch()
}

/// Set the storage padding bound epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_storage_padding_bound_epoch_for_thread(epoch: Option<u64>) {
    STORAGE_PADDING_BOUND_OVERRIDE.with(|cell| cell.set(epoch));
}

/// From this epoch a seal's binding carries no record values. A record
/// check carries the record's state value (`commitment ‖ size`), which the
/// state proof authenticates whole, and opens the value node without its
/// bytes; an archive compares those bytes with its own copy when it
/// proposes or votes, never in execution. Before it a check carried the
/// value, whose bytes the state value does not all bind, and a proof grew
/// with the values its samples hit. Keyed by the seal's epoch, in its
/// decoding too. Consensus-affecting: every GLOBAL prover and archive must
/// run a build with it before its seals begin; an older archive refuses
/// every seal from it. Scheduled only with
/// [`MAINNET_STORAGE_PADDING_BOUND_EPOCH`] no later than it, asserted below;
/// other networks warn at startup when their settings break that order.
/// `QUIL_LOCAL_VALUE_EPOCH` elsewhere, never by default.
pub const MAINNET_LOCAL_VALUE_EPOCH: Option<u64> = None;

// Seals without record values begin only once their padding and the start of
// their values are bound.
const _: () = assert!(match MAINNET_LOCAL_VALUE_EPOCH {
    Some(local) => match MAINNET_STORAGE_PADDING_BOUND_EPOCH {
        Some(bound) => bound <= local,
        None => false,
    },
    None => true,
});

static LOCAL_VALUE_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static LOCAL_VALUE_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn local_value_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_LOCAL_VALUE_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's local value epoch from its network, and return it.
/// Called at startup before any frame is processed; the first call decides.
pub fn init_local_value_epoch(network: u8) -> u64 {
    *LOCAL_VALUE_EPOCH.get_or_init(|| {
        let setting = std::env::var("QUIL_LOCAL_VALUE_EPOCH").ok();
        local_value_epoch_for(network, setting.as_deref())
    })
}

/// The epoch fixed by [`init_local_value_epoch`]; the mainnet epoch in a
/// process that never called it. `u64::MAX`: never.
pub fn local_value_epoch() -> u64 {
    if let Some(epoch) = LOCAL_VALUE_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *LOCAL_VALUE_EPOCH.get_or_init(|| local_value_epoch_for(0, None))
}

/// Whether a seal for `epoch` carries state values instead of record values.
pub fn local_value_at(epoch: u64) -> bool {
    epoch >= local_value_epoch()
}

/// Set the local value epoch for the calling thread only (tests). `None`
/// restores the process setting.
pub fn set_local_value_epoch_for_thread(epoch: Option<u64>) {
    LOCAL_VALUE_OVERRIDE.with(|cell| cell.set(epoch));
}

#[cfg(test)]
mod local_value_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_local_value_setting() {
        assert_eq!(super::MAINNET_LOCAL_VALUE_EPOCH, None);
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(super::local_value_epoch_for(0, setting), u64::MAX);
        }
        assert_eq!(super::local_value_epoch_for(1, Some("4")), 4);
        assert_eq!(super::local_value_epoch_for(1, None), u64::MAX);
    }
}

#[cfg(test)]
mod storage_padding_bound_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_storage_padding_bound_setting() {
        assert_eq!(super::MAINNET_STORAGE_PADDING_BOUND_EPOCH, None);
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(super::storage_padding_bound_epoch_for(0, setting), u64::MAX);
        }
        assert_eq!(super::storage_padding_bound_epoch_for(1, Some("4")), 4);
        assert_eq!(
            super::storage_padding_bound_epoch_for(1, Some("x")),
            u64::MAX
        );
        assert_eq!(super::storage_padding_bound_epoch_for(1, None), u64::MAX);
        super::set_storage_padding_bound_epoch_for_thread(Some(7));
        assert!(!super::storage_padding_bound_at(6));
        assert!(super::storage_padding_bound_at(7));
        super::set_storage_padding_bound_epoch_for_thread(None);
        assert!(!super::storage_padding_bound_at(u64::MAX - 1));
    }
}

#[cfg(test)]
mod exact_state_size_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_exact_state_size_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(super::exact_state_size_epoch_for(0, setting), 1311);
        }
        assert_eq!(super::exact_state_size_epoch_for(1, Some("4")), 4);
        assert_eq!(super::exact_state_size_epoch_for(1, Some("x")), u64::MAX);
        assert_eq!(super::exact_state_size_epoch_for(1, None), u64::MAX);
    }

    /// Mainnet restores at its own frame, the first of an epoch, whatever
    /// the settings say, and always from its own table; other networks
    /// take both settings, and nothing without them.
    #[test]
    fn only_a_test_network_reads_the_kicked_seniority_restoration_settings() {
        let address = "09b404433671157db1a6f606b4d27378c970021a9d806a48b52396bb7e1a0ecf";
        let table = format!("{address}:2420:0, {}:5:7", "ab".repeat(32));
        assert_eq!(
            super::MAINNET_KICKED_SENIORITY_RESTORATION_FRAME,
            Some(1423 * super::EPOCH_LENGTH_FRAMES)
        );
        let (frame, mainnet) =
            super::kicked_seniority_restoration_for(0, Some("700"), Some(&table));
        assert_eq!(frame, 1_024_560);
        assert_eq!(mainnet, super::MAINNET_KICKED_SENIORITY_RESTORATIONS);
        let (frame, devnet) = super::kicked_seniority_restoration_for(1, Some("700"), Some(&table));
        assert_eq!(frame, 700);
        assert_eq!(devnet.len(), 2);
        assert_eq!(devnet[0].prover[..2], [0x09, 0xb4]);
        assert_eq!(devnet[0].prover[30..], [0x0e, 0xcf]);
        assert_eq!((devnet[0].before_kick, devnet[0].at_rejoin), (2420, 0));
        assert_eq!(devnet[1].prover, [0xAB; 32]);
        assert_eq!((devnet[1].before_kick, devnet[1].at_rejoin), (5, 7));
        assert_eq!(
            super::kicked_seniority_restoration_for(1, None, None),
            (u64::MAX, Vec::new())
        );
        for bad in [
            String::new(),
            "09b4:1:2".to_string(),
            format!("{address}:1"),
            format!("{address}:1:2:3"),
            format!("{address}:x:2"),
            format!("{address}:1:2,zz"),
            format!("{}:1:2", "g".repeat(64)),
        ] {
            assert_eq!(
                super::kicked_seniority_restoration_for(1, Some("700"), Some(&bad)).1,
                Vec::new(),
                "{bad}"
            );
        }
        super::set_kicked_seniority_restoration_frame_for_thread(None);
        super::set_kicked_seniority_restorations_for_thread(None);
        assert_eq!(
            super::kicked_seniority_restoration_frame(),
            1_024_560,
            "without init, the mainnet frame"
        );
        assert_eq!(
            super::kicked_seniority_restorations(),
            super::MAINNET_KICKED_SENIORITY_RESTORATIONS
        );
    }

    /// The mainnet table names the eight provers storage kicks took
    /// seniority from, each once, and gives each back more than its rejoin
    /// kept.
    #[test]
    fn the_mainnet_restoration_table_names_the_eight_storage_kicked_provers() {
        let table = super::MAINNET_KICKED_SENIORITY_RESTORATIONS;
        let tails: Vec<[u8; 3]> = table
            .iter()
            .map(|entry| entry.prover[29..].try_into().unwrap())
            .collect();
        assert_eq!(
            tails,
            [
                [0x28, 0x62, 0xcb],
                [0x91, 0x91, 0x6e],
                [0xc0, 0xa8, 0xd7],
                [0x0b, 0xf6, 0xff],
                [0x82, 0xfa, 0x1a],
                [0x7c, 0x3a, 0xa1],
                [0x7c, 0x5a, 0x61],
                [0x2d, 0xa8, 0x12],
            ]
        );
        for (index, entry) in table.iter().enumerate() {
            assert!(entry.before_kick > entry.at_rejoin, "entry {index}");
            assert!(
                table[index + 1..]
                    .iter()
                    .all(|other| other.prover != entry.prover),
                "entry {index} is listed twice"
            );
        }
    }

    /// Mainnet stops storage epoch proof kicks from GLOBAL frame 966,240,
    /// the first frame of epoch 1342, whatever the setting says; other
    /// networks take the setting, and none without it.
    #[test]
    fn storage_kicks_are_suspended_from_the_first_frame_of_epoch_1342() {
        assert_eq!(super::MAINNET_STORAGE_KICK_SUSPENSION_EPOCH, Some(1342));
        assert_eq!(1342 * super::EPOCH_LENGTH_FRAMES, 966_240);
        assert_eq!(super::storage_kick_suspension_epoch_for(0, Some("5")), 1342);
        assert_eq!(super::storage_kick_suspension_epoch_for(0, None), 1342);
        assert_eq!(super::storage_kick_suspension_epoch_for(1, Some("5")), 5);
        assert_eq!(super::storage_kick_suspension_epoch_for(1, None), u64::MAX);
        super::set_storage_kick_suspension_epoch_for_thread(None);
        assert_eq!(super::storage_kick_suspension_epoch(), 1342);
        assert!(!super::storage_kicks_suspended(966_239));
        assert!(super::storage_kicks_suspended(966_240));
    }

    /// Mainnet's stable replica key epoch is 1429 (GLOBAL frame 1,028,880),
    /// whatever the setting says. Other networks take the setting, and none
    /// without it.
    #[test]
    fn mainnet_replica_keys_are_stable_from_epoch_1429() {
        assert_eq!(super::MAINNET_STABLE_REPLICA_KEY_EPOCH, Some(1429));
        assert_eq!(1429 * super::EPOCH_LENGTH_FRAMES, 1_028_880);
        assert_eq!(super::stable_replica_key_epoch_for(0, Some("5")), 1429);
        assert_eq!(super::stable_replica_key_epoch_for(0, None), 1429);
        assert_eq!(super::stable_replica_key_epoch_for(1, Some("5")), 5);
        assert_eq!(
            super::stable_replica_key_epoch_for(1, Some("bad")),
            u64::MAX
        );
        assert_eq!(super::stable_replica_key_epoch_for(1, None), u64::MAX);
        super::set_stable_replica_key_epoch_for_thread(None);
        assert_eq!(super::stable_replica_key_epoch(), 1429);
        assert!(!super::stable_replica_keys_at(0));
        assert!(!super::stable_replica_keys_at(1428));
        assert!(super::stable_replica_keys_at(1429));
        assert!(super::stable_replica_keys_at(u64::MAX));
        super::set_stable_replica_key_epoch_for_thread(Some(u64::MAX));
        assert!(!super::stable_replica_keys_at(0));
        assert!(!super::stable_replica_keys_at(u64::MAX - 1));
        assert!(!super::stable_replica_keys_at(u64::MAX));
        super::set_stable_replica_key_epoch_for_thread(Some(9));
        assert!(!super::stable_replica_keys_at(8));
        assert!(super::stable_replica_keys_at(9));
        assert_eq!(super::stable_replica_key_epoch_thread_override(), Some(9));
        super::set_stable_replica_key_epoch_for_thread(None);
        // Never before the hash storage proof epoch; mainnet's is not.
        assert_eq!(super::stable_replica_key_epoch_from(1, Some("5"), 3), 5);
        assert_eq!(super::stable_replica_key_epoch_from(1, Some("5"), 8), 8);
        assert_eq!(super::stable_replica_key_epoch_from(1, None, 8), u64::MAX);
        let stable = super::MAINNET_STABLE_REPLICA_KEY_EPOCH.unwrap();
        let hash = super::MAINNET_HASH_STORAGE_PROOF_EPOCH.unwrap();
        assert!(stable >= hash);
        assert_eq!(
            super::stable_replica_key_epoch_from(0, Some("5"), hash),
            stable
        );
    }

    /// A read before initialization is the mainnet epoch and does not fix
    /// it: the initialization after it still decides.
    #[test]
    fn a_stable_replica_key_epoch_read_before_init_does_not_fix_it() {
        if super::STABLE_REPLICA_KEY_EPOCH.get().is_some() {
            return; // another test in this process initialized it
        }
        assert_eq!(super::stable_replica_key_epoch(), 1429);
        assert!(
            super::STABLE_REPLICA_KEY_EPOCH.get().is_none(),
            "a read fixed it"
        );
    }

    /// Mainnet's rule starts at GLOBAL frame 943,920, with the other gates
    /// of the release; a thread override moves or disables it.
    #[test]
    fn exact_state_sizes_begin_at_the_first_frame_of_the_epoch() {
        let epoch = super::MAINNET_EXACT_STATE_SIZE_EPOCH.unwrap();
        assert_eq!(epoch * super::EPOCH_LENGTH_FRAMES, 943_920);
        super::set_exact_state_size_epoch_for_thread(Some(3));
        assert!(!super::exact_state_size_active(0));
        assert!(super::exact_state_size_active(1_000_000));
        super::set_exact_state_size_epoch_for_thread(Some(u64::MAX));
        assert!(!super::exact_state_size_active(u64::MAX));
        super::set_exact_state_size_epoch_for_thread(None);
    }
}

/// How many GLOBAL frames a cited global frame may trail the finalized
/// global anchor of the frame that executes the citation, from
/// [`MAINNET_GLOBAL_CITATION_WINDOW_EPOCH`]: eight epochs, about 16 hours at
/// the roughly 350 GLOBAL frames per hour (about 10.3 s per frame) mainnet
/// produced in November 2026.
/// It covers reward mints, mint and settlement claims and coin deliveries.
/// Honest witnesses cite the newest root their node retains, at most 1,440
/// frames before the anchor or the latest frame they see (the reward witness
/// lookback); the remaining 4,320 frames, about 12 hours at that rate, cover
/// inclusion delay. A claim that waits longer is refused and is rebuilt with
/// a fresh witness; the record it cites is not consumed.
pub const GLOBAL_CITATION_WINDOW_FRAMES: u64 = 5_760;

/// The epoch from which a citation of a global frame more than
/// [`GLOBAL_CITATION_WINDOW_FRAMES`] before the executing frame's anchor is
/// refused deterministically. Before it a node resolved a citation of any
/// earlier frame from its clock store, and a node without that frame (one
/// that started from a later snapshot) held the executing frame for retry
/// while the others applied it. Consensus-affecting: nodes on either side
/// disagree on an old citation they both hold, so every archive and prover
/// must run a build with it before then. Mainnet epoch 1488 (frame
/// 1,071,360), which GLOBAL cannot reach before 2026-11-12 13:00 UTC even at
/// ten seconds a frame: more than two days after a release published by
/// 2026-11-10 12:00 UTC. `QUIL_GLOBAL_CITATION_WINDOW_EPOCH` elsewhere, never
/// by default.
pub const MAINNET_GLOBAL_CITATION_WINDOW_EPOCH: Option<u64> = Some(1488);

static GLOBAL_CITATION_WINDOW_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static GLOBAL_CITATION_WINDOW_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn global_citation_window_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_GLOBAL_CITATION_WINDOW_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's global citation window epoch from its network, and
/// return it. Called at startup before any frame is processed; the first
/// call decides.
pub fn init_global_citation_window_epoch(network: u8) -> u64 {
    *GLOBAL_CITATION_WINDOW_EPOCH.get_or_init(|| {
        let setting = std::env::var("QUIL_GLOBAL_CITATION_WINDOW_EPOCH").ok();
        global_citation_window_epoch_for(network, setting.as_deref())
    })
}

/// The epoch fixed by [`init_global_citation_window_epoch`]; the mainnet
/// epoch in a process that never called it, so the setting cannot reach
/// mainnet. `u64::MAX`: never.
pub fn global_citation_window_epoch() -> u64 {
    if let Some(epoch) = GLOBAL_CITATION_WINDOW_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *GLOBAL_CITATION_WINDOW_EPOCH.get_or_init(|| global_citation_window_epoch_for(0, None))
}

/// Whether a citation executing under finalized global anchor `anchor` must
/// lie within [`GLOBAL_CITATION_WINDOW_FRAMES`] of it.
pub fn global_citation_window_active(anchor: u64) -> bool {
    epoch_for_frame(anchor) >= global_citation_window_epoch()
}

/// Set the global citation window epoch for the calling thread only (tests).
/// `Some(u64::MAX)` disables it; `None` restores the process setting.
pub fn set_global_citation_window_epoch_for_thread(epoch: Option<u64>) {
    GLOBAL_CITATION_WINDOW_OVERRIDE.with(|cell| cell.set(epoch));
}

#[cfg(test)]
mod global_citation_window_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_global_citation_window_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(super::global_citation_window_epoch_for(0, setting), 1488);
        }
        assert_eq!(super::global_citation_window_epoch_for(1, Some("4")), 4);
        assert_eq!(
            super::global_citation_window_epoch_for(1, Some("x")),
            u64::MAX
        );
        assert_eq!(super::global_citation_window_epoch_for(1, None), u64::MAX);
    }

    /// Mainnet epoch 1488; a thread override moves or disables it.
    #[test]
    fn the_global_citation_window_starts_at_the_first_frame_of_its_epoch() {
        assert_eq!(super::MAINNET_GLOBAL_CITATION_WINDOW_EPOCH, Some(1488));
        super::set_global_citation_window_epoch_for_thread(Some(3));
        let first = 3 * super::epoch_length_frames();
        assert!(!super::global_citation_window_active(first - 1));
        assert!(super::global_citation_window_active(first));
        super::set_global_citation_window_epoch_for_thread(Some(u64::MAX));
        assert!(!super::global_citation_window_active(u64::MAX));
        super::set_global_citation_window_epoch_for_thread(None);
    }
}

/// The effective state of an allocation at a given frame, with the
/// 720-frame grace window applied. Prefer this over reading
/// `alloc.status` directly anywhere the protocol's implicit
/// expiry semantics matter (TUI panels, server `is_allocated`
/// flags, halt-risk classification, lifecycle decisions). Open-
/// coding the grace check at each call site is a known regression
/// source — `EffectiveStatus` is the single source of truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveStatus {
    /// Status byte = Joining, still within the 720-frame grace.
    Joining,
    Active,
    Paused,
    /// Status byte = Leaving, still within the 720-frame grace.
    Leaving,
    /// Status byte = Joining but past `join_frame + 720`. Treated
    /// as implicitly rejected by the protocol.
    ExpiredJoining,
    /// Status byte = Leaving but past `leave_frame + 720`. Treated
    /// as implicitly left.
    ExpiredLeaving,
    /// Status byte = Active on a data shard, but the allocation's recorded
    /// `epoch` is older than the current epoch — the prover failed to re-confirm
    /// (re-register its leaf roots) for this epoch, so it no longer counts.
    ExpiredEpoch,
    Rejected,
    Kicked,
    /// Superseded by a reassignment (see [`ProverStatus::Historic`]). Excluded
    /// from committees, but NOT terminal — reversible back to Active if the shard
    /// is re-formed.
    Historic,
    Unknown,
}

impl EffectiveStatus {
    /// True when the prover currently OWNS this allocation slot —
    /// the user can't Join the same filter again because they
    /// already have an alloc. Used by TUI Available-panel filtering.
    pub fn is_live(self) -> bool {
        matches!(
            self,
            Self::Joining | Self::Active | Self::Paused | Self::Leaving
        )
    }

    /// True when the allocation should count toward "currently
    /// working on this shard" for IsAllocated flags and ring
    /// computation. Excludes Paused and Leaving (the user owns the
    /// slot but isn't producing).
    pub fn is_allocated(self) -> bool {
        matches!(self, Self::Joining | Self::Active)
    }

    /// True for allocations the protocol implicitly treats as expired without
    /// an on-chain status change: Joining/Leaving past their grace window, or an
    /// Active data-shard allocation that wasn't re-confirmed this epoch.
    pub fn is_expired(self) -> bool {
        matches!(
            self,
            Self::ExpiredJoining | Self::ExpiredLeaving | Self::ExpiredEpoch
        )
    }

    /// True for terminal end-states the registry will never
    /// transition out of.
    ///
    /// NOTE: `ExpiredEpoch` is deliberately NOT terminal — a stale-epoch
    /// allocation becomes live again the moment the prover re-confirms it for
    /// the current epoch (the raw status byte is still Active on chain).
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Rejected | Self::Kicked | Self::ExpiredJoining | Self::ExpiredLeaving
        )
    }
}

impl ProverAllocationInfo {
    /// Resolve `status` + frame-number fields into the protocol's
    /// effective state at `current_frame`. Applies the 720-frame
    /// grace window for Joining/Leaving.
    pub fn effective_status(&self, current_frame: u64) -> EffectiveStatus {
        let current_epoch = epoch_for_frame(current_frame);
        match self.status {
            ProverStatus::Joining => {
                // Epoch-aligned: a join proposed in epoch E must be confirmed in
                // EXACTLY epoch E+1 (the chain rejects confirms outside that
                // slot). The raw `Joining` byte means "proposed, not yet
                // confirmed" — once confirmed the byte flips to Active and the
                // deferred-activation logic below takes over. So a Joining byte
                // that has slipped past its confirm epoch (current_epoch >
                // join_epoch + 1) is implicitly rejected. `join_frame_number==0`
                // is the genesis/test sentinel (no expiry).
                if self.join_frame_number > 0
                    && current_epoch > epoch_for_frame(self.join_frame_number) + 1
                {
                    EffectiveStatus::ExpiredJoining
                } else {
                    EffectiveStatus::Joining
                }
            }
            ProverStatus::Active => {
                // The global/empty filter stores no shard data and is exempt
                // from epoch obligations entirely.
                if self.confirmation_filter.is_empty() {
                    return EffectiveStatus::Active;
                }
                // Deferred activation (epoch-aligned lifecycle): a fresh join
                // confirmed in epoch E+1 flips its byte to Active but does NOT
                // join the committee until the next epoch boundary E+2, so the
                // committee stays FROZEN for the duration of E+1. Until then the
                // allocation reads as `Joining` (Pending folded into Joining).
                // `ActivationEpoch = epoch_for_frame(JoinConfirmFrameNumber)+1`.
                // The `join_confirm > 0` guard keeps genesis / legacy / test
                // fixtures (which leave it zero) on the always-active path — they
                // have no deferred activation.
                if self.join_confirm_frame_number > 0 {
                    let activation_epoch = epoch_for_frame(self.join_confirm_frame_number) + 1;
                    if current_epoch < activation_epoch {
                        return EffectiveStatus::Joining;
                    }
                }
                // Epoch re-confirm obligation. `epoch` records the HIGHEST epoch
                // this allocation has registered leaf roots for (the `next`
                // slot of the two-slot registration). An Active prover re-confirms
                // each epoch X for X+1, so a current member always satisfies
                // `epoch >= current_epoch`. A stale recorded epoch means the
                // prover missed its re-confirm and stops counting until it renews
                // (recoverable, not terminal).
                if self.epoch >= current_epoch {
                    EffectiveStatus::Active
                } else {
                    EffectiveStatus::ExpiredEpoch
                }
            }
            ProverStatus::Paused => EffectiveStatus::Paused,
            ProverStatus::Leaving => {
                // Epoch-aligned departure. A leave proposed in epoch E is
                // confirmed in EXACTLY E+1; the prover keeps SERVING NOTICE
                // (still proving, still counted for coverage as `Leaving`)
                // through the rest of that epoch and departs at the E+2 boundary
                // — `DeactivationEpoch = epoch_for_frame(LeaveConfirmFrameNumber)+1`.
                // This keeps the committee frozen: a departing member stays in
                // it until the boundary. A leave that never confirmed in its E+1
                // slot is implicitly departed (ExpiredLeaving).
                if self.leave_confirm_frame_number > 0 {
                    let deactivation_epoch = epoch_for_frame(self.leave_confirm_frame_number) + 1;
                    if current_epoch < deactivation_epoch {
                        EffectiveStatus::Leaving
                    } else {
                        EffectiveStatus::ExpiredLeaving
                    }
                } else if self.leave_frame_number > 0
                    && current_epoch > epoch_for_frame(self.leave_frame_number) + 1
                {
                    EffectiveStatus::ExpiredLeaving
                } else {
                    EffectiveStatus::Leaving
                }
            }
            ProverStatus::Rejected => EffectiveStatus::Rejected,
            ProverStatus::Kicked => EffectiveStatus::Kicked,
            // Superseded by a reassignment — no grace/epoch semantics; the byte
            // maps straight through. Reversible (a later reassignment flips it
            // back to Active), so it is intentionally NOT in `is_terminal`.
            ProverStatus::Historic => EffectiveStatus::Historic,
            ProverStatus::Unknown => EffectiveStatus::Unknown,
        }
    }

    /// Shorthand: is this allocation in any "live" state (owned by
    /// the prover) at `current_frame`?
    pub fn is_live(&self, current_frame: u64) -> bool {
        self.effective_status(current_frame).is_live()
    }

    /// Shorthand: should this allocation flip `IsAllocated=true`
    /// in `GetShardInfo` responses at `current_frame`? True only
    /// for Active and non-expired Joining.
    pub fn is_allocated(&self, current_frame: u64) -> bool {
        self.effective_status(current_frame).is_allocated()
    }
}

/// Where an allocation stands at a frame, by effective status, with a
/// confirmed join or leave told apart from an undecided one: a confirmed join
/// is activating until the next boundary, a confirmed leave departing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocationPhase {
    Joining,
    Activating,
    Active,
    Paused,
    Leaving,
    Departing,
}

impl ProverAllocationInfo {
    /// The allocation's [`AllocationPhase`] at `frame`; `None` when it is
    /// expired, rejected, kicked, historic or unknown.
    pub fn phase(&self, frame: u64) -> Option<AllocationPhase> {
        Some(match self.effective_status(frame) {
            EffectiveStatus::Joining if self.join_confirm_frame_number > 0 => {
                AllocationPhase::Activating
            }
            EffectiveStatus::Joining => AllocationPhase::Joining,
            EffectiveStatus::Active => AllocationPhase::Active,
            EffectiveStatus::Paused => AllocationPhase::Paused,
            EffectiveStatus::Leaving if self.leave_confirm_frame_number > 0 => {
                AllocationPhase::Departing
            }
            EffectiveStatus::Leaving => AllocationPhase::Leaving,
            _ => return None,
        })
    }
}

/// The first frame of `epoch`.
pub fn epoch_start_frame(epoch: u64) -> u64 {
    epoch.saturating_mul(epoch_length_frames())
}

/// What a join of this prover waits for before its allocation joins the
/// committee: a join proposed in epoch E must be confirmed in epoch E+1 and
/// activates at the boundary after its confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinWait {
    /// Not confirmed yet: the confirm is due in `epoch`, which also sets the
    /// earliest activation.
    Confirmation { epoch: u64 },
    /// Confirmed: the allocation joins its committee at frame `frame`.
    Activation { frame: u64 },
}

impl JoinWait {
    /// The first frame the allocation can serve at: the activation frame
    /// once confirmed, else the boundary after the confirm epoch.
    pub fn activation_frame(self) -> u64 {
        match self {
            JoinWait::Confirmation { epoch } => epoch_start_frame(epoch + 1),
            JoinWait::Activation { frame } => frame,
        }
    }
}

impl ProverAllocationInfo {
    /// What the allocation's join waits for at `frame`, by its
    /// [`AllocationPhase`]; `None` unless it is joining or activating
    /// (or a genesis/test allocation without a join frame).
    pub fn join_wait(&self, frame: u64) -> Option<JoinWait> {
        match self.phase(frame)? {
            AllocationPhase::Joining if self.join_frame_number > 0 => {
                Some(JoinWait::Confirmation {
                    epoch: epoch_for_frame(self.join_frame_number) + 1,
                })
            }
            AllocationPhase::Activating => Some(JoinWait::Activation {
                frame: epoch_start_frame(epoch_for_frame(self.join_confirm_frame_number) + 1),
            }),
            _ => None,
        }
    }
}

/// A shard's provers counted by [`AllocationPhase`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PhaseCounts {
    pub joining: u32,
    pub activating: u32,
    pub active: u32,
    pub paused: u32,
    pub leaving: u32,
    pub departing: u32,
}

impl PhaseCounts {
    pub fn add(&mut self, phase: AllocationPhase) {
        let count = match phase {
            AllocationPhase::Joining => &mut self.joining,
            AllocationPhase::Activating => &mut self.activating,
            AllocationPhase::Active => &mut self.active,
            AllocationPhase::Paused => &mut self.paused,
            AllocationPhase::Leaving => &mut self.leaving,
            AllocationPhase::Departing => &mut self.departing,
        };
        *count += 1;
    }
}

/// Complete prover information.
#[derive(Debug, Clone)]
pub struct ProverInfo {
    pub public_key: Vec<u8>,
    pub address: Vec<u8>,
    pub status: ProverStatus,
    pub kick_frame_number: u64,
    pub allocations: Vec<ProverAllocationInfo>,
    pub available_storage: u64,
    pub seniority: u64,
    pub delegate_address: Vec<u8>,
}

/// Prover allocation for reward calculation. Mirror of
/// `types/consensus/issuance.go::ProverAllocation`. Note this is a
/// SEPARATE type from `ProverAllocationInfo` — Go uses two different
/// structs named ProverAllocation in `types/consensus`: one for the
/// reward issuer (this one), one for the registry (that's
/// `ProverAllocationInfo`).
#[derive(Debug, Clone, Copy)]
pub struct ProverAllocation {
    /// 2^(ring+1) is the shard's allocated divisor.
    pub ring: u8,
    /// Total number of shards the prover is allocated to.
    pub shards: u64,
    /// Prover's contribution to world state, in bytes.
    pub state_size: u64,
}

/// Summary of provers per shard.
#[derive(Debug, Clone)]
pub struct ProverShardSummary {
    pub filter: Vec<u8>,
    pub status_counts: HashMap<ProverStatus, u32>,
    /// Approximate state size in bytes for this shard (for reward scoring).
    /// If unknown, defaults to 0 — the proposer treats 0-size shards as
    /// equal weight.
    pub total_size: u64,
}

/// Frame at which the eviction inactivity/grace clock starts ticking.
/// The network is not considered "available for participation" before
/// this frame, so a prover accrues NO inactivity prior to it: effective
/// inactivity is measured from `max(last_active_frame_number,
/// EVICTION_INACTIVITY_START_FRAME)`. This keeps anyone from being
/// counted (or surfaced as eviction-pending) for downtime that predates
/// the network being live for eviction purposes. Shared by the consensus
/// eviction path (`find_eviction_candidates`) and the explorer
/// eviction-risk display so they agree exactly.
pub const EVICTION_INACTIVITY_START_FRAME: u64 = 674_000;

/// First mainnet GLOBAL frame finalized by the successor GLOBAL committee:
/// the four genesis archives still running after QmQfp3 was decommissioned
/// (2026-10-20), in consensus epoch 1, with a quorum of 3 of 4. Every earlier
/// frame is finalized by all five genesis archives (4 of 5) in epoch 0, and is
/// verified against them for good. The first frame of epoch 1,261; decided
/// 2026-10-20.
pub const MAINNET_GLOBAL_COMMITTEE_SUCCESSION_FRAME: u64 = 907_920;

static GLOBAL_COMMITTEE_SUCCESSION_FRAME: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);

/// Pin the GLOBAL committee succession from the network id at node startup,
/// like [`init_committee_handoff_for_network`]. Only mainnet has one, and its
/// frame cannot be changed.
pub fn init_global_committee_succession_for_network(network: u8) {
    set_global_committee_succession_frame(if network == 0 {
        MAINNET_GLOBAL_COMMITTEE_SUCCESSION_FRAME
    } else {
        u64::MAX
    });
}

/// Set the succession frame directly (tests). `u64::MAX`: no succession.
pub fn set_global_committee_succession_frame(frame: u64) {
    GLOBAL_COMMITTEE_SUCCESSION_FRAME.store(frame, std::sync::atomic::Ordering::Relaxed);
}

/// The first GLOBAL frame the successor committee finalizes; `u64::MAX` when
/// this network has none.
pub fn global_committee_succession_frame() -> u64 {
    GLOBAL_COMMITTEE_SUCCESSION_FRAME.load(std::sync::atomic::Ordering::Relaxed)
}

/// The GLOBAL consensus epoch, and so the committee, that finalizes GLOBAL
/// frame `frame`: 0 below the succession frame, 1 from it on.
pub fn global_committee_epoch(frame: u64) -> u64 {
    u64::from(frame >= global_committee_succession_frame())
}

/// First mainnet GLOBAL frame from which a frame this node takes from an
/// archive (the poller, record and hole backfill, the state jump, GLOBAL
/// anchors) is authenticated by the GLOBAL committee alone: a signature in
/// its header counts only as a commonware finalization certificate that
/// verifies against the committee of its frame, never as a signature
/// checked against a key the frame itself carries, and its request body
/// must hash to its `requests_root` before it is stored or executed.
///
/// It changes what a node accepts from archives, not what consensus
/// produces or votes for; frames below it keep the earlier checks. Mainnet
/// frame 943,920, the first of epoch 1311: commonware simplex finalizes
/// every frame since [`MAINNET_GLOBAL_COMMITTEE_SUCCESSION_FRAME`] (907,920)
/// with a certificate or no signature and voters bind its body before
/// voting, so a syncing node refuses no honest frame from it on.
/// `QUIL_GLOBAL_SYNC_AUTHENTICATION_FRAME` elsewhere, never by default.
pub const MAINNET_GLOBAL_SYNC_AUTHENTICATION_FRAME: Option<u64> = Some(943_920);

static GLOBAL_SYNC_AUTHENTICATION_FRAME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static GLOBAL_SYNC_AUTHENTICATION_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn global_sync_authentication_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_GLOBAL_SYNC_AUTHENTICATION_FRAME.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's GLOBAL sync authentication frame from its network, and
/// return it. Called at startup before any frame is fetched; the first call
/// decides.
pub fn init_global_sync_authentication_frame(network: u8) -> u64 {
    *GLOBAL_SYNC_AUTHENTICATION_FRAME.get_or_init(|| {
        global_sync_authentication_frame_for(
            network,
            std::env::var("QUIL_GLOBAL_SYNC_AUTHENTICATION_FRAME")
                .ok()
                .as_deref(),
        )
    })
}

/// The frame fixed by [`init_global_sync_authentication_frame`]; the mainnet
/// frame in a process that never called it, so the setting cannot reach
/// mainnet. `u64::MAX` when the network has none.
pub fn global_sync_authentication_frame() -> u64 {
    if let Some(frame) = GLOBAL_SYNC_AUTHENTICATION_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    *GLOBAL_SYNC_AUTHENTICATION_FRAME.get_or_init(|| global_sync_authentication_frame_for(0, None))
}

/// Whether an archive-sourced GLOBAL frame `frame` must be authenticated by
/// the committee alone (see [`MAINNET_GLOBAL_SYNC_AUTHENTICATION_FRAME`]).
pub fn global_sync_authenticated_at(frame: u64) -> bool {
    frame >= global_sync_authentication_frame()
}

/// Set the GLOBAL sync authentication frame for the calling thread only
/// (tests). `Some(u64::MAX)` disables it; `None` restores the process
/// setting.
pub fn set_global_sync_authentication_frame_for_thread(frame: Option<u64>) {
    GLOBAL_SYNC_AUTHENTICATION_OVERRIDE.with(|cell| cell.set(frame));
}

/// First GLOBAL frame whose included app frames record each signer's
/// `LastSignedFrameNumber` on its allocation. One inactivity threshold later,
/// when every member has had a full window to sign, the eviction stall census
/// counts an allocation as fresh by that field instead of
/// `LastActiveFrameNumber`, which confirms also advance. Recording the field
/// changes committed allocation trees, so every archive must start at the same
/// frame. From it GLOBAL also records the frame of each committee session's tip
/// advance (`session_tip_frame` in the execution crate's handoff records); the
/// silent-prover fence reads both records. Without one (`u64::MAX`) no frame
/// records the field and the census keeps reading `LastActiveFrameNumber`.
/// Mainnet: 1,024,560, the first frame of epoch 1423, which GLOBAL cannot reach
/// before 2026-11-07 00:00 UTC even at ten seconds a frame, with the presence
/// report frame; `QUIL_SIGNED_FRAME_ACTIVATION_FRAME` elsewhere, never by
/// default.
pub const MAINNET_SIGNED_FRAME_ACTIVATION_FRAME: Option<u64> = Some(1_024_560);

static SIGNED_FRAME_ACTIVATION: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static SIGNED_FRAME_ACTIVATION_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn signed_frame_activation_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_SIGNED_FRAME_ACTIVATION_FRAME.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's signed frame activation frame from its network, and
/// return it. Called at startup before any frame is processed; the first
/// call decides.
pub fn init_signed_frame_activation_frame(network: u8) -> u64 {
    *SIGNED_FRAME_ACTIVATION.get_or_init(|| {
        signed_frame_activation_frame_for(
            network,
            std::env::var("QUIL_SIGNED_FRAME_ACTIVATION_FRAME")
                .ok()
                .as_deref(),
        )
    })
}

/// The frame fixed by [`init_signed_frame_activation_frame`]; the mainnet
/// frame in a process that never called it (the explorer, tools), so the
/// setting cannot reach mainnet. `u64::MAX`: never.
pub fn signed_frame_activation_frame() -> u64 {
    if let Some(frame) = SIGNED_FRAME_ACTIVATION_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    SIGNED_FRAME_ACTIVATION
        .get()
        .copied()
        .unwrap_or_else(|| signed_frame_activation_frame_for(0, None))
}

/// Set the signed frame activation frame for the calling thread only
/// (tests). `Some(u64::MAX)` disables it; `None` restores the process
/// setting.
pub fn set_signed_frame_activation_frame_for_thread(frame: Option<u64>) {
    SIGNED_FRAME_ACTIVATION_OVERRIDE.with(|cell| cell.set(frame));
}

#[cfg(test)]
mod signed_frame_activation_tests {
    /// Mainnet records signed frames from its own frame, the first of an
    /// epoch, whatever the setting says; other networks only when set.
    #[test]
    fn only_a_test_network_reads_the_signed_frame_activation_setting() {
        let mainnet = 1423 * super::EPOCH_LENGTH_FRAMES;
        assert_eq!(super::MAINNET_SIGNED_FRAME_ACTIVATION_FRAME, Some(mainnet));
        for setting in [None, Some("7"), Some("bad")] {
            assert_eq!(
                super::signed_frame_activation_frame_for(0, setting),
                mainnet
            );
        }
        assert_eq!(super::signed_frame_activation_frame_for(1, Some("7")), 7);
        assert_eq!(
            super::signed_frame_activation_frame_for(1, Some("bad")),
            u64::MAX
        );
        assert_eq!(super::signed_frame_activation_frame_for(1, None), u64::MAX);
        super::set_signed_frame_activation_frame_for_thread(None);
        assert_eq!(
            super::signed_frame_activation_frame(),
            mainnet,
            "without init, the mainnet frame"
        );
        super::set_signed_frame_activation_frame_for_thread(Some(9));
        assert_eq!(super::signed_frame_activation_frame(), 9);
        super::set_signed_frame_activation_frame_for_thread(None);
    }
}

/// Minimum number of effectively-active provers a shard needs to run its
/// app-shard consensus (form a committee and reach quorum). A shard with
/// FEWER than this many active provers is under a coverage halt and cannot
/// produce a shard frame at all, so its provers physically CANNOT submit a
/// shard proof — they must NOT be evicted for inactivity. Evicting them is a
/// death spiral (too few provers → no frames → everyone evicted → zero
/// provers) and punishes provers for a shortfall that isn't their fault.
///
/// This mirrors the coverage monitor's `halt_threshold` (a shard with
/// `active_count <= 3` is halt-risk), but is a FIXED consensus constant, not
/// the per-node coverage config: eviction is consensus-state-mutating, so
/// every archive must apply the identical exemption or their prover roots
/// diverge. The eviction path derives each shard's active-prover census from
/// committed registry state (not the live coverage monitor) so the exemption
/// is deterministic across the fleet.
pub const MIN_SHARD_CONSENSUS_PROVERS: u64 = 4;

/// The first epoch in which seniority penalties apply (issue #976). Rule 2:
/// a leave that departs, confirmed or expired unconfirmed, with its shard at
/// or below [`SENIORITY_PENALTY_HALT_RISK_PROVERS`] effectively-active
/// provers costs [`HALT_RISK_LEAVE_PENALTY`] seniority. Rule 3: a committee
/// member that neither signs nor produces more than
/// [`ABSENCE_PENALTY_GRACE_FRAMES`] consecutive frames its committee produced
/// loses [`ABSENCE_PENALTY_PER_FRAME`] for every further absent frame and is
/// evicted after [`ABSENCE_EVICTION_FRAMES`]. A committee that produces no
/// frame (no quorum, GLOBAL or archives down) accrues no absence for anyone.
/// Rule 1 (missed turn) is not implemented. Consensus-affecting: every node
/// that executes GLOBAL frames applies both from committed GLOBAL state, so
/// archives and provers must run a build carrying the epoch before it.
/// Penalties never apply before [`MAINNET_SENIORITY_SUCCESSION_EPOCH`]: the
/// rules before it let a rejoin restore a prover's seniority to what its
/// keys' retro is worth, which would undo a penalty
/// ([`seniority_penalties_at`]). `None` on mainnet until it is decided;
/// `QUIL_SENIORITY_PENALTY_EPOCH` elsewhere, never by default.
pub const MAINNET_SENIORITY_PENALTY_EPOCH: Option<u64> = None;

/// Seniority a halt-risk departure costs: one epoch of accrual
/// (`SENIORITY_PER_ACTIVE_FRAME` × [`EPOCH_LENGTH_FRAMES`]).
pub const HALT_RISK_LEAVE_PENALTY: u64 = 7_200;

/// Effectively-active provers a shard may keep after a departure and still
/// cost the departing prover [`HALT_RISK_LEAVE_PENALTY`]: the halt-risk
/// threshold, one below [`MIN_SHARD_CONSENSUS_PROVERS`].
pub const SENIORITY_PENALTY_HALT_RISK_PROVERS: u64 = 3;

/// Consecutive frames of its committee, included in GLOBAL, a member may miss
/// (neither sign nor produce) before each further missed frame costs
/// [`ABSENCE_PENALTY_PER_FRAME`].
pub const ABSENCE_PENALTY_GRACE_FRAMES: u64 = 720;

/// Seniority an attributable absent frame costs: accrual reversed.
pub const ABSENCE_PENALTY_PER_FRAME: u64 = 10;

/// Consecutive missed committee frames after which the member's allocation is
/// evicted at the next epoch boundary.
pub const ABSENCE_EVICTION_FRAMES: u64 = 2_160;

static SENIORITY_PENALTY_EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static SENIORITY_PENALTY_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn seniority_penalty_epoch_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_SENIORITY_PENALTY_EPOCH.unwrap_or(u64::MAX);
    }
    setting
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Fix this process's seniority penalty epoch from its network, and return
/// it. Called at startup before any frame is processed; the first call
/// decides.
pub fn init_seniority_penalty_epoch(network: u8) -> u64 {
    *SENIORITY_PENALTY_EPOCH.get_or_init(|| {
        seniority_penalty_epoch_for(
            network,
            std::env::var("QUIL_SENIORITY_PENALTY_EPOCH")
                .ok()
                .as_deref(),
        )
    })
}

/// The epoch fixed by [`init_seniority_penalty_epoch`]; the mainnet epoch in
/// a process that never called it, so the setting cannot reach mainnet.
/// `u64::MAX`: never.
pub fn seniority_penalty_epoch() -> u64 {
    if let Some(epoch) = SENIORITY_PENALTY_OVERRIDE.with(|cell| cell.get()) {
        return epoch;
    }
    *SENIORITY_PENALTY_EPOCH.get_or_init(|| seniority_penalty_epoch_for(0, None))
}

/// Whether seniority penalties apply in `epoch`: from the penalty epoch, and
/// never before the seniority succession epoch. Before it a rejoin sets an
/// existing prover's seniority to at least what its merge targets' retro is
/// worth, which would refund a penalty, so a penalty epoch set earlier
/// takes effect at the succession epoch.
pub fn seniority_penalties_at(epoch: u64) -> bool {
    epoch >= seniority_penalty_epoch().max(seniority_succession_epoch())
}

/// Set the seniority penalty epoch for the calling thread only (tests).
pub fn set_seniority_penalty_epoch_for_thread(epoch: Option<u64>) {
    SENIORITY_PENALTY_OVERRIDE.with(|cell| cell.set(epoch));
}

/// Set both the seniority penalty and the seniority succession epoch to
/// `epoch` for the calling thread only (tests): penalties apply only from the
/// succession epoch too ([`seniority_penalties_at`]). `None` restores both
/// process settings.
pub fn set_seniority_penalty_and_succession_epoch_for_thread(epoch: Option<u64>) {
    set_seniority_penalty_epoch_for_thread(epoch);
    set_seniority_succession_epoch_for_thread(epoch);
}

impl ProverAllocationInfo {
    /// The epoch a leave departs at: the boundary after its confirm, or,
    /// never confirmed, the boundary that expires it, two after its proposal
    /// (`EffectiveStatus::ExpiredLeaving`). `None` unless the allocation is
    /// Leaving with a leave frame.
    pub fn departure_epoch(&self) -> Option<u64> {
        if self.status != ProverStatus::Leaving {
            return None;
        }
        if self.leave_confirm_frame_number > 0 {
            return Some(epoch_for_frame(self.leave_confirm_frame_number) + 1);
        }
        (self.leave_frame_number > 0).then(|| epoch_for_frame(self.leave_frame_number) + 2)
    }

    /// Whether this allocation counted toward its shard when its leave was
    /// proposed: it would have read effectively Active at its leave frame.
    /// A lapsed seat (missed its epoch renewal), a paused one or one still
    /// activating did not, so its departure takes no prover from the shard.
    pub fn counted_when_leaving(&self) -> bool {
        if self.leave_frame_number == 0 || self.pause_frame_number > self.resume_frame_number {
            return false;
        }
        let mut before = self.clone();
        before.status = ProverStatus::Active;
        before.effective_status(self.leave_frame_number) == EffectiveStatus::Active
    }
}

/// Whether a departure that leaves its shard with `remaining_active`
/// effectively-active provers is a halt-risk departure, which costs
/// [`HALT_RISK_LEAVE_PENALTY`] once penalties apply. A shard already halted
/// (none left) counts too.
pub fn halt_risk_departure(remaining_active: u64) -> bool {
    remaining_active <= SENIORITY_PENALTY_HALT_RISK_PROVERS
}

#[cfg(test)]
mod seniority_penalty_tests {
    use super::*;

    fn leaving(leave_frame: u64, confirm_frame: u64, epoch: u64) -> ProverAllocationInfo {
        ProverAllocationInfo {
            status: ProverStatus::Leaving,
            confirmation_filter: vec![7; 32],
            rejection_filter: Vec::new(),
            join_frame_number: 10,
            leave_frame_number: leave_frame,
            pause_frame_number: 0,
            resume_frame_number: 0,
            kick_frame_number: 0,
            join_confirm_frame_number: 0,
            join_reject_frame_number: 0,
            leave_confirm_frame_number: confirm_frame,
            leave_reject_frame_number: 0,
            last_active_frame_number: 0,
            last_signed_frame_number: 0,
            epoch,
            ring: 0,
            vertex_address: Vec::new(),
        }
    }

    #[test]
    fn only_a_test_network_reads_the_seniority_penalty_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                super::seniority_penalty_epoch_for(0, setting),
                super::MAINNET_SENIORITY_PENALTY_EPOCH.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(super::seniority_penalty_epoch_for(1, Some("4")), 4);
        assert_eq!(super::seniority_penalty_epoch_for(1, Some("bad")), u64::MAX);
        assert_eq!(super::seniority_penalty_epoch_for(1, None), u64::MAX);
    }

    #[test]
    fn only_a_test_network_reads_the_staged_state_recheck_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                staged_state_recheck_epoch_for(0, setting),
                MAINNET_STAGED_STATE_RECHECK_EPOCH.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(staged_state_recheck_epoch_for(1, Some("4")), 4);
        assert_eq!(staged_state_recheck_epoch_for(1, Some("bad")), u64::MAX);
        assert_eq!(staged_state_recheck_epoch_for(1, None), u64::MAX);
    }

    /// Whether a staged-state recheck epoch is active by the time a
    /// seniority penalty epoch is; vacuous while no penalty epoch is set.
    fn recheck_precedes_penalty(recheck: Option<u64>, penalty: Option<u64>) -> bool {
        match (recheck, penalty) {
            (Some(recheck), Some(penalty)) => recheck <= penalty,
            (None, Some(_)) => false,
            (_, None) => true,
        }
    }

    /// The recheck must be active no later than the seniority penalty.
    #[test]
    fn the_staged_state_recheck_starts_no_later_than_the_seniority_penalty() {
        assert!(recheck_precedes_penalty(
            MAINNET_STAGED_STATE_RECHECK_EPOCH,
            MAINNET_SENIORITY_PENALTY_EPOCH
        ));
        assert!(recheck_precedes_penalty(Some(5), Some(5)));
        assert!(!recheck_precedes_penalty(Some(6), Some(5)));
        assert!(!recheck_precedes_penalty(None, Some(5)));
    }

    /// Unset on mainnet: no epoch applies penalties, and a thread override
    /// is the only way a test turns them on.
    #[test]
    fn penalties_are_off_until_the_epoch_is_set() {
        assert_eq!(MAINNET_SENIORITY_PENALTY_EPOCH, None);
        set_seniority_succession_epoch_for_thread(Some(0));
        set_seniority_penalty_epoch_for_thread(None);
        assert!(!seniority_penalties_at(u64::MAX - 1));
        set_seniority_penalty_epoch_for_thread(Some(5));
        assert!(!seniority_penalties_at(4));
        assert!(seniority_penalties_at(5));
        set_seniority_penalty_and_succession_epoch_for_thread(None);
    }

    /// Before the succession epoch a rejoin restores seniority a penalty
    /// took, so penalties wait for it however early their own epoch is set.
    #[test]
    fn penalties_never_apply_before_the_succession_epoch() {
        set_seniority_penalty_epoch_for_thread(Some(0));
        set_seniority_succession_epoch_for_thread(Some(u64::MAX));
        assert!(!seniority_penalties_at(0));
        assert!(!seniority_penalties_at(u64::MAX - 1));
        set_seniority_penalty_and_succession_epoch_for_thread(Some(5));
        assert!(!seniority_penalties_at(4));
        assert!(seniority_penalties_at(5));
        // A succession epoch after the penalty epoch delays penalties to it.
        set_seniority_succession_epoch_for_thread(Some(7));
        assert!(!seniority_penalties_at(6));
        assert!(seniority_penalties_at(7));
        set_seniority_penalty_and_succession_epoch_for_thread(None);
    }

    #[test]
    fn halt_risk_leave_penalty_is_one_epoch_of_accrual() {
        assert_eq!(HALT_RISK_LEAVE_PENALTY, 10 * EPOCH_LENGTH_FRAMES);
        assert_eq!(
            SENIORITY_PENALTY_HALT_RISK_PROVERS + 1,
            MIN_SHARD_CONSENSUS_PROVERS
        );
        assert!(halt_risk_departure(0));
        assert!(halt_risk_departure(3));
        assert!(!halt_risk_departure(4));
    }

    #[test]
    fn a_leave_departs_after_its_confirm_or_at_its_expiry() {
        let len = epoch_length_frames();
        let confirmed = leaving(5 * len + 3, 6 * len + 1, 6);
        assert_eq!(confirmed.departure_epoch(), Some(7));
        // Never confirmed: expired, and so departed, from the same boundary.
        let unconfirmed = leaving(5 * len + 3, 0, 6);
        assert_eq!(unconfirmed.departure_epoch(), Some(7));
        assert_eq!(
            unconfirmed.effective_status(7 * len - 1),
            EffectiveStatus::Leaving
        );
        assert_eq!(
            unconfirmed.effective_status(7 * len),
            EffectiveStatus::ExpiredLeaving
        );
        let mut active = confirmed.clone();
        active.status = ProverStatus::Active;
        assert_eq!(active.departure_epoch(), None);
    }

    #[test]
    fn only_a_seat_that_counted_when_leaving_takes_a_prover_from_its_shard() {
        let len = epoch_length_frames();
        let leave = 5 * len + 3;
        // Renewed for the leave's epoch: counted.
        assert!(leaving(leave, 6 * len, 5).counted_when_leaving());
        // Missed its renewal before leaving: lapsed, not counted.
        assert!(!leaving(leave, 6 * len, 4).counted_when_leaving());
        // Paused when leaving: not counted.
        let mut paused = leaving(leave, 6 * len, 5);
        paused.pause_frame_number = leave - 1;
        assert!(!paused.counted_when_leaving());
        paused.resume_frame_number = leave - 1;
        assert!(paused.counted_when_leaving());
        // Confirmed join still activating when it left: not counted.
        let mut activating = leaving(leave, 6 * len, 6);
        activating.join_confirm_frame_number = leave - 1;
        assert!(!activating.counted_when_leaving());
    }
}

/// Registry inputs for one lifecycle evaluation. Membership lists use the
/// same raw allocation statuses as `get_provers_by_status`; this is planning
/// information, not committee authorization or storage-proof eligibility.
#[derive(Debug, Clone)]
pub struct ProverLifecycleView {
    pub prover: Option<ProverInfo>,
    pub summaries: Vec<ProverShardSummary>,
    pub members: HashMap<Vec<u8>, LifecycleMembers>,
    pub reward_rings: HashMap<Vec<u8>, crate::reward_ring::RewardRingEstimate>,
}

/// A shard's provers as the lifecycle counts them at one frame: who is a
/// member after the next epoch boundary, and whose leave is still undecided.
/// By effective status, not the raw status byte: a confirmed join's byte is
/// already Active but it becomes a member only at the boundary, a confirmed
/// leave keeps its Leaving byte while it departs regardless, and a departed or
/// stale-epoch allocation keeps its byte for good.
#[derive(Debug, Clone, Default)]
pub struct LifecycleMembers {
    /// Effective Active members.
    pub active: Vec<Vec<u8>>,
    /// Confirmed joins that become members at the next boundary.
    pub activating: Vec<Vec<u8>>,
    /// Members whose leave is proposed but not yet confirmed.
    pub leaving: Vec<Vec<u8>>,
    /// How many of `leaving` counted toward the shard when they asked to
    /// leave ([`ProverAllocationInfo::counted_when_leaving`]). The rest had
    /// lapsed before: no committee seats them while they wait.
    pub leaving_counted: usize,
}

impl LifecycleMembers {
    /// Count `address`, whose allocation on this shard is `alloc`, by its
    /// effective status at `frame`; confirmed leaves, paused, expired and
    /// terminal allocations are not counted.
    pub fn add(&mut self, address: Vec<u8>, alloc: &ProverAllocationInfo, frame: u64) {
        match alloc.effective_status(frame) {
            EffectiveStatus::Active => self.active.push(address),
            EffectiveStatus::Joining if alloc.join_confirm_frame_number > 0 => {
                self.activating.push(address)
            }
            EffectiveStatus::Leaving if alloc.leave_confirm_frame_number == 0 => {
                self.leaving.push(address);
                self.leaving_counted += usize::from(alloc.counted_when_leaving());
            }
            _ => {}
        }
    }

    /// How many provers remain members after the boundary if no undecided
    /// leave departs.
    pub fn staying(&self) -> usize {
        self.active.len() + self.activating.len()
    }

    /// Sort each list, so every node orders members the same way.
    pub fn sort(&mut self) {
        self.active.sort();
        self.activating.sort();
        self.leaving.sort();
    }
}

/// Manages the prover trie: state transitions, lookups, eviction.
pub trait ProverRegistry: Send + Sync {
    /// Identify a supported registry implementation before reconstructing an
    /// isolated execution context. Custom registries must opt in explicitly.
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }
    fn get_prover_info(&self, address: &[u8]) -> Result<Option<ProverInfo>>;
    /// Whether the registry holds the store's contents yet. A node loads its
    /// canonical registry in the background at startup and reads it empty
    /// until then; a reader whose decision outlasts the read (releasing
    /// workers, say) checks this first. Registries filled when built are
    /// loaded from the start.
    fn initial_load_complete(&self) -> bool {
        true
    }
    /// Capture the inputs used by lifecycle planning. Concurrent production
    /// registries must override this to capture all fields under one read lock.
    /// The compatibility implementation retains sequential getter semantics
    /// for immutable/test registries; it does not promise atomicity.
    fn get_lifecycle_view(&self, address: &[u8], frame: u64) -> Result<ProverLifecycleView> {
        let prover = self.get_prover_info(address)?;
        let summaries = self.get_prover_shard_summaries(frame)?;
        let filters: std::collections::BTreeSet<_> = prover
            .iter()
            .flat_map(|p| p.allocations.iter())
            .map(|a| a.confirmation_filter.clone())
            .chain(summaries.iter().map(|s| s.filter.clone()))
            .filter(|f| !f.is_empty())
            .collect();
        let mut members = HashMap::new();
        let mut reward_rings = HashMap::new();
        for filter in filters {
            if let Some(estimate) = self.get_reward_ring_estimate(address, &filter, frame)? {
                reward_rings.insert(filter.clone(), estimate);
            }
            let mut shard = LifecycleMembers::default();
            for status in [ProverStatus::Active, ProverStatus::Leaving] {
                for p in self.get_provers_by_status(&filter, status)? {
                    if let Some(alloc) = p
                        .allocations
                        .iter()
                        .find(|a| a.confirmation_filter == filter && a.status == status)
                    {
                        shard.add(p.address.clone(), alloc, frame);
                    }
                }
            }
            shard.sort();
            members.insert(filter, shard);
        }
        Ok(ProverLifecycleView {
            prover,
            summaries,
            members,
            reward_rings,
        })
    }
    /// A current or explicitly projected reward position. Concurrent
    /// registries override this to read committee and allocations atomically.
    fn get_reward_ring_estimate(
        &self,
        address: &[u8],
        filter: &[u8],
        frame: u64,
    ) -> Result<Option<crate::reward_ring::RewardRingEstimate>> {
        let committee = self.get_active_provers(filter, frame)?;
        let all = self.get_provers(filter)?;
        Ok(crate::reward_ring::estimate_reward_ring(
            &committee.iter().collect::<Vec<_>>(),
            &all.iter().collect::<Vec<_>>(),
            address,
            filter,
            frame,
        ))
    }
    /// A member's registered storage leaf root for `leaf_id`, as
    /// `(leaf_root, num_blocks, epoch)`, or `None` if not registered. `leaf_id`
    /// is the opening's `shard_id`. Default `None` (registries that don't track
    /// storage attestation); the real registry overrides it.
    fn get_leaf_root(
        &self,
        _member: &[u8],
        _leaf_id: &[u8],
        _epoch: u64,
    ) -> Result<Option<(Vec<u8>, u64, u64)>> {
        Ok(None)
    }
    /// `member`'s storage seat on `filter` for `epoch`, or `None`.
    fn get_storage_seat_slot(
        &self,
        _member: &[u8],
        _filter: &[u8],
        _epoch: u64,
    ) -> Result<Option<StorageSeatSlot>> {
        Ok(None)
    }
    /// The snapshot `filter`'s registrations for `epoch` commit to, once
    /// GLOBAL has recorded it, or `None`.
    fn get_storage_snapshot(
        &self,
        _filter: &[u8],
        _epoch: u64,
    ) -> Result<Option<StorageSnapshotRoots>> {
        Ok(None)
    }
    fn get_next_prover(
        &self,
        input: &[u8; 32],
        filter: &[u8],
        frame_number: u64,
    ) -> Result<Vec<u8>>;
    fn get_ordered_provers(
        &self,
        input: &[u8; 32],
        filter: &[u8],
        frame_number: u64,
    ) -> Result<Vec<Vec<u8>>>;
    /// The epoch-aligned committee under `filter` as of `frame_number` — the
    /// same `effective_status` view the rest of the node uses. Includes `Active`
    /// and `Leaving`-within-grace (a departing member stays in the frozen
    /// committee until the E+2 boundary; from the leaver currency frame only
    /// one that was current when it left); excludes `Joining` (incl.
    /// deferred-activation — a just-confirmed prover that is pre-E+2 and not yet
    /// running its consensus loop), `ExpiredEpoch` (storage-stale), `Leaving`
    /// past grace, and terminal allocations. An empty-committee floor re-admits
    /// demoted-but-raw-`Active` allocations (deferred / stale-epoch) if the
    /// strict set would leave a non-empty filter with no members (see
    /// `committee_eligible`). The empty/global filter is exempt from the epoch
    /// checks, so GLOBAL consensus is unaffected. `frame_number` is the frame
    /// whose committee is being evaluated (produced/validated), so all nodes
    /// agree by construction.
    fn get_active_provers(&self, filter: &[u8], frame_number: u64) -> Result<Vec<ProverInfo>>;
    fn get_prover_count(&self, filter: &[u8]) -> Result<usize>;
    fn get_provers(&self, filter: &[u8]) -> Result<Vec<ProverInfo>>;
    /// The provers of [`Self::get_provers`] over all of `filters` (the empty
    /// filter is the global committee), each once. The default asks
    /// `get_provers` per filter, cloning a prover once per filter it holds;
    /// the persistent registry clones each prover once.
    fn get_provers_on_filters(&self, filters: &[Vec<u8>]) -> Result<Vec<ProverInfo>> {
        let mut by_address: std::collections::HashMap<Vec<u8>, ProverInfo> =
            std::collections::HashMap::new();
        for filter in filters {
            for prover in self.get_provers(filter)? {
                by_address.entry(prover.address.clone()).or_insert(prover);
            }
        }
        Ok(by_address.into_values().collect())
    }
    fn get_provers_by_status(&self, filter: &[u8], status: ProverStatus)
        -> Result<Vec<ProverInfo>>;
    /// Touch the prover's last-active-frame counter under `filter`.
    /// Default: no-op (test stubs don't care; only the persistent
    /// registry overrides). Production maintains an in-memory cache
    /// of allocation activity that drives eviction.
    fn update_prover_activity(
        &self,
        _address: &[u8],
        _filter: &[u8],
        _frame_number: u64,
    ) -> Result<()> {
        Ok(())
    }
    /// Repopulate the registry's in-memory cache from the persistent
    /// store. Default: no-op (test stubs hold their state directly).
    fn refresh(&self) -> Result<()> {
        Ok(())
    }
    /// All Active provers across every non-empty filter. Default
    /// implementation falls back to `get_active_provers(&[])` so
    /// test stubs don't need to special-case "any filter" semantics.
    /// Production overrides to walk the per-prover cache directly.
    fn get_all_active_app_shard_provers(&self) -> Result<Vec<ProverInfo>> {
        // Test-stub fallback only (production overrides this to walk the
        // per-prover rollup). Stubs ignore the frame arg, so the value is
        // immaterial here.
        self.get_active_provers(&[], 0)
    }
    /// Per-filter prover count grouped by allocation status, with the
    /// 720-frame grace check applied so expired Joining/Leaving
    /// allocations don't inflate `status_counts`. Halt-risk
    /// classification reads `Joining` count from these summaries —
    /// without the expiry filter, a shard whose pending joins all
    /// timed out still looks "halt-risk-safe" (lots of pending
    /// provers) and the auto-allocator skips it.
    ///
    /// `frame_number` is the latest received frame (NOT the
    /// registry's internal `current_frame` — that one only advances
    /// when the materializer runs, so it lags on observer-only
    /// nodes).
    fn get_prover_shard_summaries(&self, frame_number: u64) -> Result<Vec<ProverShardSummary>>;
}

// ---------------------------------------------------------------------------
// Signer registry
// ---------------------------------------------------------------------------

/// Manages key registration and validation.
pub trait SignerRegistry: Send + Sync {
    fn get_key_registry(&self, identity_key_address: &[u8]) -> Result<proto::keys::KeyRegistry>;
    fn get_key_registry_by_prover(
        &self,
        prover_key_address: &[u8],
    ) -> Result<proto::keys::KeyRegistry>;
    fn validate_identity_key(&self, key: &proto::keys::Ed448PublicKey) -> Result<()>;
    fn validate_proving_key(
        &self,
        key: &proto::keys::Bls48581SignatureWithProofOfPossession,
    ) -> Result<()>;
    fn put_identity_key(
        &self,
        txn: &dyn store::Transaction,
        address: &[u8],
        key: &proto::keys::Ed448PublicKey,
    ) -> Result<()>;
    fn put_proving_key(
        &self,
        txn: &dyn store::Transaction,
        address: &[u8],
        key: &proto::keys::Bls48581SignatureWithProofOfPossession,
    ) -> Result<()>;
    fn put_cross_signature(
        &self,
        txn: &dyn store::Transaction,
        identity_key_address: &[u8],
        proving_key_address: &[u8],
        identity_sig: &[u8],
        proving_sig: &[u8],
    ) -> Result<()>;
    fn get_identity_key(&self, address: &[u8]) -> Result<proto::keys::Ed448PublicKey>;
    fn get_proving_key(
        &self,
        address: &[u8],
    ) -> Result<proto::keys::Bls48581SignatureWithProofOfPossession>;
}

// ---------------------------------------------------------------------------
// Consensus sub-components
// ---------------------------------------------------------------------------

/// ASERT-style difficulty adjustment.
pub trait DifficultyAdjuster: Send + Sync {
    fn get_next_difficulty(&self, current_frame_number: u64, current_time: i64) -> u64;
}

/// Dynamic fee multiplier management.
pub trait DynamicFeeManager: Send + Sync {
    fn add_frame_fee_vote(
        &self,
        filter: &[u8],
        frame_number: u64,
        fee_multiplier_vote: u64,
    ) -> Result<()>;
    fn get_next_fee_multiplier(&self, filter: &[u8]) -> Result<u64>;
    fn get_vote_history(&self, filter: &[u8]) -> Result<Vec<u64>>;
    fn get_average_window_size(&self, filter: &[u8]) -> Result<usize>;
    fn prune_old_data(&self, max_age: u64) -> Result<()>;
    fn rewind_to_frame(&self, filter: &[u8], frame_number: u64) -> Result<usize>;
}

/// Reward calculation.
pub trait RewardIssuance: Send + Sync {
    fn calculate(
        &self,
        difficulty: u64,
        world_state_bytes: u64,
        units: u64,
        provers: &[HashMap<String, ProverAllocation>],
        divisor: ShardRewardDivisor,
    ) -> Result<Vec<BigInt>>;
}

/// Shard detail for info queries.
#[derive(Debug, Clone)]
pub struct ShardDetail {
    /// Recorded local proposal intent, or `R` on an active seat whose leave
    /// waits for its renewal; absent when historical intent is unavailable.
    pub allocation_reason: Option<String>,
    /// Whether the reward position is established or explicitly projected.
    pub ring_known: bool,
    pub filter: Vec<u8>,
    pub shard_size: BigInt,
    pub active_provers: u32,
    pub ring: u32,
    pub estimated_reward: BigInt,
    pub is_allocated: bool,
    pub data_shards: u64,
    pub materialized_frame: u64,
    pub latest_frame: u64,
    /// The peer that reported the frames, as logs name peers; `None` when
    /// this node read them itself or does not know the peer.
    pub reported_by: Option<String>,
    /// The shard's provers by lifecycle phase; `None` when not computed.
    pub prover_counts: Option<PhaseCounts>,
    /// A split moved the shard to its children; the row stays only until this
    /// prover's allocation on it ends.
    pub split_away: bool,
}

/// Provides shard-level info.
pub trait ShardInfoProvider: Send + Sync {
    /// Local lifecycle scoring strategy, unavailable on older providers.
    fn allocation_scoring_strategy(&self) -> &'static str {
        ""
    }

    /// One committed GLOBAL cursor per filter, from a single snapshot.
    /// Missing coverage/session data stays unavailable; zero is a real cursor.
    fn get_global_app_heads(
        &self,
        filters: &[Vec<u8>],
    ) -> Result<Vec<Option<proto::node::GlobalAppFrameHead>>> {
        Ok(vec![None; filters.len()])
    }

    fn get_shard_info(
        &self,
        include_all: bool,
    ) -> Result<(Vec<ShardDetail>, u64, BigInt, u64, BigInt)>;
}

// ---------------------------------------------------------------------------
// Frame validators
// ---------------------------------------------------------------------------

pub trait GlobalFrameValidator: Send + Sync {
    fn validate(&self, frame: &proto::global::GlobalFrame) -> Result<bool>;
}

pub trait AppFrameValidator: Send + Sync {
    fn validate(&self, frame: &proto::global::AppShardFrame) -> Result<bool>;
}

#[cfg(test)]
pub(crate) mod epoch_tests {
    use super::*;

    /// The epoch length is process-global, and one test overrides it. Every
    /// test that reads it — which is every test computing a frame from
    /// `EPOCH_LENGTH_FRAMES` — takes this first, so the override is never in
    /// force while another test assumes the default.
    static EPOCH_LENGTH: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub(crate) fn epoch_length_guard() -> std::sync::MutexGuard<'static, ()> {
        EPOCH_LENGTH
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Each live allocation has one phase, a confirmed join or leave its own,
    /// and expired allocations none; counts add them up per shard.
    #[test]
    fn allocations_count_by_phase() {
        let _guard = epoch_length_guard();
        let e = EPOCH_LENGTH_FRAMES;
        let frame = 10 * e + 5;
        let with = |status, f: &dyn Fn(&mut ProverAllocationInfo)| {
            let mut a = active_alloc(vec![7], 10);
            a.status = status;
            f(&mut a);
            a
        };
        let allocations = [
            with(ProverStatus::Joining, &|a| a.join_frame_number = 10 * e),
            with(ProverStatus::Active, &|a| {
                a.join_confirm_frame_number = 10 * e + 1
            }),
            with(ProverStatus::Active, &|_| {}),
            with(ProverStatus::Active, &|_| {}),
            with(ProverStatus::Paused, &|_| {}),
            with(ProverStatus::Leaving, &|a| a.leave_frame_number = 10 * e),
            with(ProverStatus::Leaving, &|a| {
                a.leave_frame_number = 9 * e;
                a.leave_confirm_frame_number = 10 * e + 2;
            }),
            with(ProverStatus::Joining, &|a| a.join_frame_number = 2 * e),
            with(ProverStatus::Active, &|a| a.epoch = 8),
        ];
        let mut counts = PhaseCounts::default();
        for a in &allocations {
            if let Some(phase) = a.phase(frame) {
                counts.add(phase);
            }
        }
        assert_eq!(
            counts,
            PhaseCounts {
                joining: 1,
                activating: 1,
                active: 2,
                paused: 1,
                leaving: 1,
                departing: 1
            }
        );
    }

    /// A join waits for its confirmation in the epoch after the join, then,
    /// once confirmed, for the boundary after the confirmation; an active
    /// allocation waits for neither.
    #[test]
    fn a_join_waits_for_its_confirm_epoch_then_its_activation_boundary() {
        let _guard = epoch_length_guard();
        let e = EPOCH_LENGTH_FRAMES;
        let mut a = active_alloc(vec![7], 0);
        a.status = ProverStatus::Joining;
        a.join_frame_number = 1275 * e + 7;
        let wait = a.join_wait(1275 * e + 29);
        assert_eq!(wait, Some(JoinWait::Confirmation { epoch: 1276 }));
        assert_eq!(wait.map(JoinWait::activation_frame), Some(1277 * e));
        a.status = ProverStatus::Active;
        a.join_confirm_frame_number = 1276 * e + 8;
        a.epoch = 1277;
        assert_eq!(
            a.join_wait(1276 * e + 9),
            Some(JoinWait::Activation { frame: 1277 * e })
        );
        assert_eq!(a.join_wait(1277 * e), None, "active from the boundary");
        a.join_frame_number = 0;
        a.join_confirm_frame_number = 0;
        a.status = ProverStatus::Joining;
        assert_eq!(a.join_wait(5), None, "a genesis join has no confirm epoch");
    }

    fn active_alloc(filter: Vec<u8>, epoch: u64) -> ProverAllocationInfo {
        ProverAllocationInfo {
            status: ProverStatus::Active,
            confirmation_filter: filter,
            rejection_filter: Vec::new(),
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
            epoch,
            ring: 0,
            vertex_address: Vec::new(),
        }
    }

    // A frame in epoch `e` (storage attestation is always-on, so any epoch works).
    fn frame_in_epoch(e: u64) -> u64 {
        e * EPOCH_LENGTH_FRAMES + 1
    }

    #[test]
    fn stale_epoch_data_shard_is_expired_always_on() {
        let _guard = epoch_length_guard();
        // No activation gate: a stale-epoch data shard is ExpiredEpoch the moment
        // the current frame crosses into a later epoch than the one it recorded.
        let a = active_alloc(vec![0xAB; 32], 0); // epoch 0 < epoch_for_frame(1000)=1
        assert_eq!(a.effective_status(1000), EffectiveStatus::ExpiredEpoch);
        // ...but within epoch 0 (frame < 720) it's still Active — the epoch check
        // itself is the natural gate, no fork-height needed.
        assert_eq!(a.effective_status(700), EffectiveStatus::Active);
    }

    #[test]
    fn data_shard_active_with_current_epoch_stays_active() {
        let _guard = epoch_length_guard();
        let e = epoch_for_frame(frame_in_epoch(3));
        let a = active_alloc(vec![0xAB; 32], e);
        assert_eq!(
            a.effective_status(frame_in_epoch(3)),
            EffectiveStatus::Active
        );
    }

    #[test]
    fn data_shard_active_with_stale_epoch_is_expired() {
        let _guard = epoch_length_guard();
        let cur = frame_in_epoch(5);
        let stale = epoch_for_frame(cur) - 1;
        let a = active_alloc(vec![0xAB; 32], stale);
        assert_eq!(a.effective_status(cur), EffectiveStatus::ExpiredEpoch);
        assert!(a.effective_status(cur).is_expired());
        // ExpiredEpoch is recoverable, not terminal.
        assert!(!a.effective_status(cur).is_terminal());
        // And it no longer counts as allocated/live.
        assert!(!a.effective_status(cur).is_allocated());
    }

    #[test]
    fn global_empty_filter_is_exempt_from_epoch_expiry() {
        let _guard = epoch_length_guard();
        let cur = frame_in_epoch(9);
        // Empty filter (global prover), stale epoch 0 — still Active.
        let a = active_alloc(Vec::new(), 0);
        assert_eq!(a.effective_status(cur), EffectiveStatus::Active);
    }

    #[test]
    fn epoch_expiry_inert_within_genesis_epoch() {
        let _guard = epoch_length_guard();
        // Within epoch 0 (frame < EPOCH_LENGTH_FRAMES) a stale-epoch data-shard
        // allocation is NOT expired — there is no later epoch to be stale
        // against yet, so the always-on check naturally holds off until the
        // first epoch boundary.
        let a = active_alloc(vec![0xAB; 32], 0);
        let pre = EPOCH_LENGTH_FRAMES - 1;
        assert_eq!(a.effective_status(pre), EffectiveStatus::Active);
    }

    // Build a confirmed-join allocation: byte Active, with the confirm frame
    // and the registered (next-slot) epoch set explicitly.
    fn confirmed_alloc(
        filter: Vec<u8>,
        join_confirm_frame_number: u64,
        epoch: u64,
    ) -> ProverAllocationInfo {
        ProverAllocationInfo {
            status: ProverStatus::Active,
            confirmation_filter: filter,
            join_confirm_frame_number,
            epoch,
            ..active_alloc(Vec::new(), 0)
        }
    }

    #[test]
    fn fresh_join_is_pending_until_activation_epoch() {
        let _guard = epoch_length_guard();
        // Join proposed in epoch 2 (frame 2*720+10), confirmed in EXACTLY epoch 3
        // (frame 3*720+5), registers for its first active epoch 4.
        let join_confirm = 3 * EPOCH_LENGTH_FRAMES + 5; // epoch 3
        let a = confirmed_alloc(vec![0xAB; 32], join_confirm, 4);
        // During the confirm epoch (E+1 = 3) the byte is Active but the prover
        // is NOT yet in the committee — reads as Joining (deferred activation).
        assert_eq!(
            a.effective_status(frame_in_epoch(3)),
            EffectiveStatus::Joining
        );
        // It owns the slot (is_live) but is not yet a committee member — the
        // lifecycle `active` bucket (which excludes Joining), not is_allocated,
        // is what gates committee/coverage counting.
        assert!(a.effective_status(frame_in_epoch(3)).is_live());
        // At the activation boundary E+2 = 4, it becomes Active.
        assert_eq!(
            a.effective_status(frame_in_epoch(4)),
            EffectiveStatus::Active
        );
        // If it then fails to re-confirm, epoch 5 reads ExpiredEpoch.
        assert_eq!(
            a.effective_status(frame_in_epoch(5)),
            EffectiveStatus::ExpiredEpoch
        );
    }

    #[test]
    fn leave_confirmed_serves_notice_then_departs() {
        let _guard = epoch_length_guard();
        // Leave confirmed in epoch 3 → departs at the E+2 = 4 boundary.
        let mut a = active_alloc(vec![0xAB; 32], 4);
        a.status = ProverStatus::Leaving;
        a.leave_confirm_frame_number = 3 * EPOCH_LENGTH_FRAMES + 5; // epoch 3
                                                                    // Serving notice through the rest of epoch 3 — still counted as Leaving
                                                                    // (live coverage), keeps the committee frozen.
        assert_eq!(
            a.effective_status(frame_in_epoch(3)),
            EffectiveStatus::Leaving
        );
        assert!(a.effective_status(frame_in_epoch(3)).is_live());
        // Departs at epoch 4.
        assert_eq!(
            a.effective_status(frame_in_epoch(4)),
            EffectiveStatus::ExpiredLeaving
        );
        assert!(a.effective_status(frame_in_epoch(4)).is_terminal());
    }

    #[test]
    fn join_not_confirmed_in_next_epoch_expires() {
        let _guard = epoch_length_guard();
        // Joining byte, proposed epoch 2, never confirmed. By epoch 4 (past the
        // E+1=3 confirm slot) it is implicitly rejected.
        let mut a = active_alloc(vec![0xAB; 32], 0);
        a.status = ProverStatus::Joining;
        a.join_frame_number = 2 * EPOCH_LENGTH_FRAMES + 10; // epoch 2
                                                            // Still valid through its confirm epoch (3).
        assert_eq!(
            a.effective_status(frame_in_epoch(3)),
            EffectiveStatus::Joining
        );
        // Past it → ExpiredJoining.
        assert_eq!(
            a.effective_status(frame_in_epoch(4)),
            EffectiveStatus::ExpiredJoining
        );
    }

    #[test]
    fn reconfirm_ahead_does_not_demote_active_member() {
        let _guard = epoch_length_guard();
        // An established member re-confirms in epoch 5 for epoch 6 (registers
        // ahead, epoch field = 6). It must stay Active for the rest of epoch 5,
        // NOT demote to Joining — this is what the two-slot {current,next}
        // registration buys. join_confirm is old (activation in the past).
        let a = confirmed_alloc(
            vec![0xCD; 32],
            EPOCH_LENGTH_FRAMES + 1, /* epoch 1 */
            6,
        );
        assert_eq!(
            a.effective_status(frame_in_epoch(5)),
            EffectiveStatus::Active
        );
        assert_eq!(
            a.effective_status(frame_in_epoch(6)),
            EffectiveStatus::Active
        );
    }

    #[test]
    fn reconfirm_restores_active() {
        let _guard = epoch_length_guard();
        let cur = frame_in_epoch(7);
        let cur_epoch = epoch_for_frame(cur);
        // Stale → expired.
        assert_eq!(
            active_alloc(vec![1, 2, 3], cur_epoch - 1).effective_status(cur),
            EffectiveStatus::ExpiredEpoch
        );
        // Re-confirmed for the current epoch → Active again.
        assert_eq!(
            active_alloc(vec![1, 2, 3], cur_epoch).effective_status(cur),
            EffectiveStatus::Active
        );
    }

    // ---- Additional lifecycle coverage --------------------------------

    /// Leave PROPOSED but never confirmed: the `leave_confirm == 0` implicit-
    /// expiry branch (symmetric to `join_not_confirmed_in_next_epoch_expires`).
    /// Serves notice through its E+1 slot, then departs as ExpiredLeaving.
    #[test]
    fn leave_proposed_never_confirmed_expires_after_e_plus_1() {
        let _guard = epoch_length_guard();
        let leaving = |leave_frame: u64| ProverAllocationInfo {
            status: ProverStatus::Leaving,
            leave_frame_number: leave_frame,
            leave_confirm_frame_number: 0, // never confirmed
            ..active_alloc(vec![0xAB; 32], 0)
        };
        // Leave proposed in epoch 2.
        let a = leaving(frame_in_epoch(2));
        // Epoch 2 (proposal epoch) and epoch 3 (the E+1 notice slot) → still Leaving.
        assert_eq!(
            a.effective_status(frame_in_epoch(2)),
            EffectiveStatus::Leaving
        );
        assert_eq!(
            a.effective_status(frame_in_epoch(3)),
            EffectiveStatus::Leaving
        );
        assert!(a.is_live(frame_in_epoch(3)));
        // Epoch 4 (past E+1) → ExpiredLeaving + terminal, no longer live.
        assert_eq!(
            a.effective_status(frame_in_epoch(4)),
            EffectiveStatus::ExpiredLeaving
        );
        assert!(a.effective_status(frame_in_epoch(4)).is_terminal());
        assert!(!a.is_live(frame_in_epoch(4)));
    }

    /// Activation/expiry transitions land EXACTLY on the epoch boundary frame
    /// (`N * EPOCH_LENGTH_FRAMES`), not one frame early or late. Guards the
    /// `frame / epoch_length` division at the boundary.
    #[test]
    fn effective_status_flips_exactly_at_epoch_boundary() {
        let _guard = epoch_length_guard();
        // A confirmed join: byte Active, confirmed in epoch 2 → ActivationEpoch 3.
        // `epoch` set high so the re-confirm check never expires it.
        let a = ProverAllocationInfo {
            join_confirm_frame_number: frame_in_epoch(2),
            ..active_alloc(vec![0xCD; 32], 100)
        };
        let boundary = 3 * EPOCH_LENGTH_FRAMES; // first frame of epoch 3
                                                // One frame BEFORE the boundary (last frame of epoch 2) → still deferred.
        assert_eq!(
            a.effective_status(boundary - 1),
            EffectiveStatus::Joining,
            "last frame of epoch 2 is pre-activation"
        );
        // Exactly ON the boundary → Active.
        assert_eq!(
            a.effective_status(boundary),
            EffectiveStatus::Active,
            "activation lands on the epoch-3 boundary frame"
        );
    }

    /// `join_frame_number == 0` is the genesis/test sentinel: a Joining byte
    /// never expires regardless of how far the chain advances.
    #[test]
    fn joining_zero_frame_sentinel_never_expires() {
        let _guard = epoch_length_guard();
        let a = ProverAllocationInfo {
            status: ProverStatus::Joining,
            join_frame_number: 0,
            ..active_alloc(vec![0x11; 32], 0)
        };
        assert_eq!(
            a.effective_status(frame_in_epoch(50)),
            EffectiveStatus::Joining
        );
    }

    /// `join_confirm_frame_number == 0` (genesis/legacy) means NO deferred
    /// activation — the allocation is governed purely by the epoch re-confirm
    /// check, not read as a pending Joining.
    #[test]
    fn active_with_zero_join_confirm_is_not_deferred() {
        let _guard = epoch_length_guard();
        // Stale recorded epoch → ExpiredEpoch (NOT deferred Joining).
        assert_eq!(
            active_alloc(vec![0x22; 32], 1).effective_status(frame_in_epoch(5)),
            EffectiveStatus::ExpiredEpoch
        );
        // Current recorded epoch → Active.
        assert_eq!(
            active_alloc(vec![0x22; 32], 5).effective_status(frame_in_epoch(5)),
            EffectiveStatus::Active
        );
    }

    /// Direct assertions on the `EffectiveStatus` helper predicates for the
    /// three Expired* variants (previously only inferred via bucketing).
    #[test]
    fn expired_variant_helper_predicates() {
        let _guard = epoch_length_guard();
        // ExpiredJoining: terminal, expired, not allocated/live.
        let ej = EffectiveStatus::ExpiredJoining;
        assert!(ej.is_terminal() && ej.is_expired() && !ej.is_allocated() && !ej.is_live());
        // ExpiredLeaving: terminal, expired.
        let el = EffectiveStatus::ExpiredLeaving;
        assert!(el.is_terminal() && el.is_expired() && !el.is_allocated() && !el.is_live());
        // ExpiredEpoch: expired + recoverable (NOT terminal), not counting now.
        let ee = EffectiveStatus::ExpiredEpoch;
        assert!(ee.is_expired() && !ee.is_terminal() && !ee.is_allocated() && !ee.is_live());
    }

    /// Epoch-length override recomputes boundaries and round-trips back to the
    /// 720 default. Serialized via a process-global mutex so it never races the
    /// other unit tests reading the default.
    #[test]
    fn epoch_length_override_recomputes_and_restores() {
        let _guard = epoch_length_guard();
        set_epoch_length_frames(16);
        assert_eq!(epoch_length_frames(), 16);
        assert_eq!(epoch_for_frame(16), 1);
        assert_eq!(epoch_for_frame(15), 0);
        // A data-shard alloc recorded for epoch 0 is stale at frame 16 (epoch 1).
        assert_eq!(
            active_alloc(vec![0x33; 32], 0).effective_status(16),
            EffectiveStatus::ExpiredEpoch
        );
        // Restore default.
        set_epoch_length_frames(0);
        assert_eq!(epoch_length_frames(), EPOCH_LENGTH_FRAMES);
        assert_eq!(epoch_for_frame(720), 1);
    }

    /// A frame-interval schedule gives each frame the interval of the last
    /// entry starting at or before it, and an empty schedule restores the
    /// ten-second default. Serialized on the epoch-length mutex, which every
    /// test reading process-global consensus timing takes.
    #[test]
    fn frame_time_schedule_applies_by_frame_and_restores() {
        let _guard = epoch_length_guard();
        assert_eq!(ideal_frame_time_ms_at(0), IDEAL_FRAME_TIME_MS);
        set_frame_time_schedule(vec![(0, 2_500), (240, 10_000), (500, 3_000)]);
        assert_eq!(ideal_frame_time_ms_at(0), 2_500);
        assert_eq!(ideal_frame_time_ms_at(239), 2_500);
        assert_eq!(ideal_frame_time_ms_at(240), 10_000);
        assert_eq!(ideal_frame_time_ms_at(241), 10_000);
        assert_eq!(ideal_frame_time_ms_at(499), 10_000);
        assert_eq!(ideal_frame_time_ms_at(500), 3_000);
        assert_eq!(ideal_frame_time_ms_at(u64::MAX), 3_000);
        set_frame_time_schedule(vec![(0, 2_000)]);
        assert_eq!(ideal_frame_time_ms(), 2_000, "one interval throughout");
        set_frame_time_schedule(Vec::new());
        assert_eq!(ideal_frame_time_ms_at(240), 10_000);
        assert_eq!(ideal_frame_time_ms(), 10_000);
    }

    /// Members are counted by effective status: a confirmed join is
    /// activating, a confirmed leave and every expired, stale-epoch or paused
    /// allocation is not counted, and only an undecided leave is leaving.
    #[test]
    fn lifecycle_members_count_by_effective_status() {
        let _guard = epoch_length_guard();
        let e = EPOCH_LENGTH_FRAMES;
        let frame = 10 * e + 5;
        let with = |status, f: &dyn Fn(&mut ProverAllocationInfo)| {
            let mut a = active_alloc(vec![7], 10);
            a.status = status;
            f(&mut a);
            a
        };
        let cases = [
            (1u8, with(ProverStatus::Active, &|_| {})),
            (
                2,
                with(ProverStatus::Active, &|a| {
                    a.join_confirm_frame_number = 10 * e + 1
                }),
            ),
            (3, with(ProverStatus::Active, &|a| a.epoch = 8)),
            (
                4,
                with(ProverStatus::Leaving, &|a| {
                    a.leave_frame_number = 9 * e;
                    a.leave_confirm_frame_number = 10 * e + 2;
                }),
            ),
            (
                5,
                with(ProverStatus::Leaving, &|a| a.leave_frame_number = 2 * e),
            ),
            (
                6,
                with(ProverStatus::Leaving, &|a| a.leave_frame_number = 9 * e + 3),
            ),
            (7, with(ProverStatus::Paused, &|_| {})),
            (
                8,
                with(ProverStatus::Leaving, &|a| {
                    a.leave_frame_number = 9 * e + 3;
                    a.epoch = 8;
                }),
            ),
        ];
        let mut members = LifecycleMembers::default();
        for (id, a) in &cases {
            members.add(vec![*id], a, frame);
        }
        assert_eq!(members.active, vec![vec![1]]);
        assert_eq!(members.activating, vec![vec![2]]);
        assert_eq!(members.leaving, vec![vec![6], vec![8]]);
        assert_eq!(members.leaving_counted, 1, "LAPSED-LEAVER-COUNTED");
        assert_eq!(members.staying(), 2);
    }
}

#[cfg(test)]
mod hash_storage_proof_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_hash_storage_proof_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                super::hash_storage_proof_epoch_for(0, setting),
                super::MAINNET_HASH_STORAGE_PROOF_EPOCH.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(super::hash_storage_proof_epoch_for(1, Some("4")), 4);
        assert_eq!(
            super::hash_storage_proof_epoch_for(1, Some("bad")),
            u64::MAX
        );
        assert_eq!(super::hash_storage_proof_epoch_for(1, None), u64::MAX);
    }

    /// The unsealed issuance rule never starts on mainnet by a setting, and
    /// a test network starts it only when told to.
    #[test]
    fn only_a_test_network_reads_the_unsealed_issuance_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                super::unsealed_issuance_epoch_for(0, setting),
                super::MAINNET_UNSEALED_ISSUANCE_EPOCH.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(super::unsealed_issuance_epoch_for(1, Some("4")), 4);
        assert_eq!(super::unsealed_issuance_epoch_for(1, Some("bad")), u64::MAX);
        assert_eq!(super::unsealed_issuance_epoch_for(1, None), u64::MAX);
    }

    /// Mainnet pays unsealed participants their issuance at once from GLOBAL
    /// frame 951,120, seven epochs after the first hash-proof epoch.
    #[test]
    fn mainnet_unsealed_issuance_begins_at_frame_951120() {
        let epoch = super::MAINNET_UNSEALED_ISSUANCE_EPOCH.unwrap();
        assert_eq!(epoch * super::EPOCH_LENGTH_FRAMES, 951_120);
        assert!(epoch > super::MAINNET_HASH_STORAGE_PROOF_EPOCH.unwrap());
        assert_eq!(super::unsealed_issuance_epoch_for(0, None), epoch);
    }

    /// Mainnet's first hash-proof epoch begins at GLOBAL frame 946,080, and
    /// its snapshot and registrations come in the epoch before.
    #[test]
    fn mainnet_hash_storage_proofs_begin_at_frame_946080() {
        let epoch = super::MAINNET_HASH_STORAGE_PROOF_EPOCH.unwrap();
        assert_eq!(epoch * super::EPOCH_LENGTH_FRAMES, 946_080);
        assert_eq!((epoch - 1) * super::EPOCH_LENGTH_FRAMES, 945_360);
        assert_eq!(
            (epoch - 1) * super::EPOCH_LENGTH_FRAMES + super::STORAGE_SNAPSHOT_OFFSET,
            945_376
        );
    }
}

#[cfg(test)]
mod storage_attestation_pause_tests {
    #[test]
    fn only_a_test_network_reads_the_storage_attestation_pause_setting() {
        let mainnet = super::MAINNET_STORAGE_ATTESTATION_PAUSE.unwrap();
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(super::storage_attestation_pause_for(0, setting), mainnet);
        }
        assert_eq!(
            super::storage_attestation_pause_for(1, Some("4")),
            (4, u64::MAX)
        );
        assert_eq!(
            super::storage_attestation_pause_for(1, Some("bad")),
            (u64::MAX, u64::MAX)
        );
        assert_eq!(
            super::storage_attestation_pause_for(1, None),
            (u64::MAX, u64::MAX)
        );
    }

    /// Mainnet pauses storage attestations from GLOBAL frame 943,920, build
    /// .105's first hash epoch, up to the hash storage proof epoch.
    #[test]
    fn mainnet_pauses_storage_attestations_in_epochs_1311_to_1313() {
        let (start, end) = super::MAINNET_STORAGE_ATTESTATION_PAUSE.unwrap();
        assert_eq!(start * super::EPOCH_LENGTH_FRAMES, 943_920);
        assert_eq!(Some(end), super::MAINNET_HASH_STORAGE_PROOF_EPOCH);
        super::set_hash_storage_proof_epoch_for_thread(super::MAINNET_HASH_STORAGE_PROOF_EPOCH);
        super::set_storage_attestation_pause_for_thread(super::MAINNET_STORAGE_ATTESTATION_PAUSE);
        let paused: Vec<u64> = (1300..1320)
            .filter(|epoch| super::storage_attestation_paused(*epoch))
            .collect();
        super::set_storage_attestation_pause_for_thread(None);
        super::set_hash_storage_proof_epoch_for_thread(None);
        assert_eq!(paused, vec![1311, 1312, 1313]);
    }

    /// A test network's pause runs from its setting up to its hash epoch.
    #[test]
    fn the_pause_never_covers_a_hash_proof_epoch() {
        super::set_hash_storage_proof_epoch_for_thread(Some(12));
        super::set_storage_attestation_pause_for_thread(Some((10, u64::MAX)));
        let paused: Vec<u64> = (0..20)
            .filter(|epoch| super::storage_attestation_paused(*epoch))
            .collect();
        super::set_storage_attestation_pause_for_thread(None);
        super::set_hash_storage_proof_epoch_for_thread(None);
        assert_eq!(paused, vec![10, 11]);
    }
}

#[cfg(test)]
mod prover_op_replay_guard_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_prover_op_replay_guard_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                super::prover_op_replay_guard_epoch_for(0, setting),
                super::MAINNET_PROVER_OP_REPLAY_GUARD_EPOCH.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(super::prover_op_replay_guard_epoch_for(1, Some("4")), 4);
        assert_eq!(
            super::prover_op_replay_guard_epoch_for(1, Some("bad")),
            u64::MAX
        );
        assert_eq!(super::prover_op_replay_guard_epoch_for(1, None), u64::MAX);
    }

    #[test]
    fn the_replay_guard_starts_at_the_first_frame_of_its_epoch() {
        super::set_prover_op_replay_guard_epoch_for_thread(Some(u64::MAX));
        assert!(!super::prover_op_replay_guard_active(u64::MAX - 1));
        super::set_prover_op_replay_guard_epoch_for_thread(Some(10));
        let first = 10 * super::epoch_length_frames();
        assert!(!super::prover_op_replay_guard_active(first - 1));
        assert!(super::prover_op_replay_guard_active(first));
        super::set_prover_op_replay_guard_epoch_for_thread(None);
        assert_eq!(
            super::prover_op_replay_guard_epoch(),
            super::MAINNET_PROVER_OP_REPLAY_GUARD_EPOCH.unwrap_or(u64::MAX)
        );
    }
}

#[cfg(test)]
mod global_committee_succession_tests {
    use super::*;

    // The only test in this crate that sets the succession frame.
    #[test]
    fn only_mainnet_hands_global_consensus_to_the_successor_committee_at_its_frame() {
        init_global_committee_succession_for_network(1);
        assert_eq!(global_committee_epoch(u64::MAX - 1), 0);
        init_global_committee_succession_for_network(0);
        assert_eq!(global_committee_succession_frame(), 907_920);
        assert_eq!(global_committee_epoch(907_919), 0);
        assert_eq!(global_committee_epoch(907_920), 1);
        assert_eq!(global_committee_epoch(907_921), 1);
        set_global_committee_succession_frame(u64::MAX);
        assert_eq!(global_committee_epoch(907_920), 0);
    }
}

#[cfg(test)]
mod global_sync_authentication_tests {
    #[test]
    fn only_a_test_network_reads_the_global_sync_authentication_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                super::global_sync_authentication_frame_for(0, setting),
                super::MAINNET_GLOBAL_SYNC_AUTHENTICATION_FRAME.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(super::global_sync_authentication_frame_for(1, Some("4")), 4);
        assert_eq!(
            super::global_sync_authentication_frame_for(1, Some("bad")),
            u64::MAX
        );
        assert_eq!(
            super::global_sync_authentication_frame_for(1, None),
            u64::MAX
        );
    }

    /// Scheduled on mainnet at frame 943,920; from its frame once set.
    #[test]
    fn archive_frames_are_authenticated_by_the_committee_from_the_set_frame() {
        assert_eq!(
            super::MAINNET_GLOBAL_SYNC_AUTHENTICATION_FRAME,
            Some(943_920)
        );
        super::set_global_sync_authentication_frame_for_thread(Some(10));
        assert!(!super::global_sync_authenticated_at(9));
        assert!(super::global_sync_authenticated_at(10));
        super::set_global_sync_authentication_frame_for_thread(Some(u64::MAX));
        assert!(!super::global_sync_authenticated_at(u64::MAX - 1));
        super::set_global_sync_authentication_frame_for_thread(None);
    }
}

#[cfg(test)]
mod committee_handoff_policy_tests {
    use super::*;

    #[test]
    fn mainnet_activates_its_flag_day_whatever_the_environment_says() {
        let env = |name: &str| match name {
            "QUIL_COMMITTEE_HANDOFF_FRAME" => Some("5".to_string()),
            "QUIL_COMMITTEE_HANDOFF_DISCARD_LEGACY" => Some("0".to_string()),
            _ => None,
        };
        let mainnet = committee_handoff_policy_for_network(0, env).unwrap();
        assert_eq!(mainnet.activation_frame, 861_840);
        assert_eq!(mainnet.activation_frame % 720, 0, "an epoch boundary");
        assert_eq!(mainnet.legacy_history, LegacyHistory::Discard);
        assert_eq!(mainnet.membership_boundary_frame, 862_560);
        assert_eq!(
            mainnet.membership_boundary_frame % 720,
            0,
            "an epoch boundary"
        );
        assert_eq!(mainnet.first_session_boundary_frame, 864_000);
        assert_eq!(
            mainnet.first_session_boundary_frame % 720,
            0,
            "an epoch boundary"
        );
        assert_eq!(mainnet.chain_id, committee_handoff_chain_id(0));

        assert_eq!(
            committee_handoff_policy_for_network(1, |_| None),
            None,
            "other networks opt in"
        );
        let testnet = committee_handoff_policy_for_network(1, env).unwrap();
        assert_eq!(
            (testnet.activation_frame, testnet.legacy_history),
            (5, LegacyHistory::Migrate)
        );
        assert_eq!(
            testnet.membership_boundary_frame, 5,
            "on from activation unless set"
        );
        let drill = committee_handoff_policy_for_network(1, |name| match name {
            "QUIL_COMMITTEE_HANDOFF_FRAME" => Some("9".to_string()),
            "QUIL_COMMITTEE_HANDOFF_DISCARD_LEGACY" => Some("1".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            (drill.activation_frame, drill.legacy_history),
            (9, LegacyHistory::Discard)
        );
        assert_ne!(drill.chain_id, mainnet.chain_id);
    }
}

#[cfg(test)]
mod kick_signed_slot_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_kick_signed_slot_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                super::kick_signed_slot_epoch_for(0, setting),
                super::MAINNET_KICK_SIGNED_SLOT_EPOCH.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(super::kick_signed_slot_epoch_for(1, Some("4")), 4);
        assert_eq!(super::kick_signed_slot_epoch_for(1, Some("bad")), u64::MAX);
        assert_eq!(super::kick_signed_slot_epoch_for(1, None), u64::MAX);
    }

    #[test]
    fn kick_signed_slot_rule_starts_at_the_first_frame_of_its_epoch() {
        super::set_kick_signed_slot_epoch_for_thread(Some(u64::MAX));
        assert!(!super::kick_signed_slot_active(u64::MAX - 1));
        super::set_kick_signed_slot_epoch_for_thread(Some(10));
        let first = 10 * super::epoch_length_frames();
        assert!(!super::kick_signed_slot_active(first - 1));
        assert!(super::kick_signed_slot_active(first));
        super::set_kick_signed_slot_epoch_for_thread(None);
        assert_eq!(
            super::kick_signed_slot_epoch(),
            super::MAINNET_KICK_SIGNED_SLOT_EPOCH.unwrap_or(u64::MAX)
        );
    }
}

#[cfg(test)]
mod required_anchor_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_required_anchor_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(super::required_anchor_epoch_for(0, setting), 1311);
        }
        assert_eq!(super::MAINNET_REQUIRED_ANCHOR_EPOCH, Some(1311));
        assert_eq!(super::required_anchor_epoch_for(1, Some("4")), 4);
        assert_eq!(super::required_anchor_epoch_for(1, Some("bad")), u64::MAX);
        assert_eq!(super::required_anchor_epoch_for(1, None), u64::MAX);
    }

    #[test]
    fn the_anchor_is_required_from_the_first_frame_of_its_epoch() {
        super::set_required_anchor_epoch_for_thread(Some(u64::MAX));
        assert!(!super::required_anchor_active(u64::MAX - 1));
        super::set_required_anchor_epoch_for_thread(Some(10));
        let first = 10 * super::epoch_length_frames();
        assert!(!super::required_anchor_active(first - 1));
        assert!(super::required_anchor_active(first));
        super::set_required_anchor_epoch_for_thread(None);
        assert_eq!(
            super::required_anchor_epoch(),
            super::MAINNET_REQUIRED_ANCHOR_EPOCH.unwrap_or(u64::MAX)
        );
    }
}

#[cfg(test)]
mod strict_validation_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_strict_validation_setting() {
        let mainnet = super::MAINNET_STRICT_VALIDATION_EPOCH.unwrap_or(u64::MAX);
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(super::strict_validation_epoch_for(0, setting), mainnet);
        }
        assert_eq!(super::strict_validation_epoch_for(1, Some("4")), 4);
        assert_eq!(super::strict_validation_epoch_for(1, Some("bad")), u64::MAX);
        assert_eq!(super::strict_validation_epoch_for(1, None), u64::MAX);
    }

    #[test]
    fn strict_validation_starts_at_the_first_frame_of_its_epoch() {
        super::set_strict_validation_epoch_for_thread(Some(u64::MAX));
        assert!(
            !super::strict_validation_active(u64::MAX - 1),
            "STRICT-GATE-EDGE: active with no epoch"
        );
        super::set_strict_validation_epoch_for_thread(Some(10));
        let first = 10 * super::epoch_length_frames();
        assert!(
            !super::strict_validation_active(first - 1),
            "STRICT-GATE-EDGE: active before its epoch"
        );
        assert!(super::strict_validation_active(first));
        super::set_strict_validation_epoch_for_thread(None);
        assert_eq!(
            super::strict_validation_epoch(),
            super::MAINNET_STRICT_VALIDATION_EPOCH.unwrap_or(u64::MAX)
        );
    }
}

#[cfg(test)]
mod seniority_succession_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_seniority_succession_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                super::seniority_succession_epoch_for(0, setting),
                super::MAINNET_SENIORITY_SUCCESSION_EPOCH.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(super::seniority_succession_epoch_for(1, Some("4")), 4);
        assert_eq!(
            super::seniority_succession_epoch_for(1, Some("bad")),
            u64::MAX
        );
        assert_eq!(super::seniority_succession_epoch_for(1, None), u64::MAX);
    }

    /// Mode selection hangs on this: inert while unset, from the first frame
    /// of the activation epoch once set.
    #[test]
    fn succession_is_active_from_the_first_frame_of_its_epoch() {
        super::set_seniority_succession_epoch_for_thread(Some(u64::MAX));
        assert!(
            !super::seniority_succession_active(u64::MAX - 1),
            "inert while unset"
        );
        super::set_seniority_succession_epoch_for_thread(Some(10));
        let first = 10 * super::epoch_length_frames();
        assert!(!super::seniority_succession_active(first - 1));
        assert!(super::seniority_succession_active(first));
        super::set_seniority_succession_epoch_for_thread(None);
        assert_eq!(
            super::seniority_succession_epoch(),
            super::MAINNET_SENIORITY_SUCCESSION_EPOCH.unwrap_or(u64::MAX)
        );
    }

    #[test]
    fn only_a_test_network_reads_the_anchored_issuance_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                super::anchored_issuance_epoch_for(0, setting),
                super::MAINNET_ANCHORED_ISSUANCE_EPOCH.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(super::anchored_issuance_epoch_for(1, Some("4")), 4);
        assert_eq!(super::anchored_issuance_epoch_for(1, Some("x")), u64::MAX);
        assert_eq!(super::anchored_issuance_epoch_for(1, None), u64::MAX);
        assert_eq!(super::MAINNET_ANCHORED_ISSUANCE_EPOCH, Some(1311));
    }

    #[test]
    fn anchored_issuance_is_active_from_the_first_frame_of_its_epoch() {
        super::set_anchored_issuance_epoch_for_thread(Some(u64::MAX));
        assert!(!super::anchored_issuance_active(u64::MAX - 1));
        super::set_anchored_issuance_epoch_for_thread(Some(10));
        let first = 10 * super::epoch_length_frames();
        assert!(!super::anchored_issuance_active(first - 1));
        assert!(super::anchored_issuance_active(first));
        super::set_anchored_issuance_epoch_for_thread(None);
        assert_eq!(
            super::anchored_issuance_epoch(),
            super::MAINNET_ANCHORED_ISSUANCE_EPOCH.unwrap_or(u64::MAX)
        );
    }

    #[test]
    fn only_a_test_network_reads_the_share_divisor_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                super::share_divisor_epoch_for(0, setting),
                super::MAINNET_SHARE_DIVISOR_EPOCH.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(super::share_divisor_epoch_for(1, Some("4")), 4);
        assert_eq!(super::share_divisor_epoch_for(1, Some("x")), u64::MAX);
        assert_eq!(super::share_divisor_epoch_for(1, None), u64::MAX);
        assert_eq!(super::MAINNET_SHARE_DIVISOR_EPOCH, None);
    }

    #[test]
    fn share_divisor_epoch_never_precedes_the_required_anchor_epoch() {
        use super::share_divisor_epoch_needs_no_anchorless_header as ordered;
        assert!(ordered(
            super::MAINNET_SHARE_DIVISOR_EPOCH,
            super::MAINNET_REQUIRED_ANCHOR_EPOCH
        ));
        assert_eq!(super::MAINNET_REQUIRED_ANCHOR_EPOCH, Some(1311));
        assert!(!ordered(Some(1000), Some(1311)), "epoch 1000 accepted");
        assert!(!ordered(Some(1310), Some(1311)));
        assert!(ordered(Some(1311), Some(1311)));
        assert!(!ordered(Some(1311), None));
        assert!(ordered(None, None));
    }

    #[test]
    fn share_divisor_counts_byte_chunks_from_its_epoch() {
        use super::ShardRewardDivisor::{ByteChunks, DataObjects};
        super::set_share_divisor_epoch_for_thread(Some(u64::MAX));
        assert_eq!(
            super::ShardRewardDivisor::at_epoch(u64::MAX - 1),
            DataObjects
        );
        super::set_share_divisor_epoch_for_thread(Some(10));
        assert_eq!(super::ShardRewardDivisor::at_epoch(9), DataObjects);
        assert_eq!(super::ShardRewardDivisor::at_epoch(10), ByteChunks);
        super::set_share_divisor_epoch_for_thread(None);
        assert_eq!(
            super::ShardRewardDivisor::at_epoch(u64::MAX - 1),
            DataObjects
        );
    }

    #[test]
    fn mainnet_succession_shares_the_hash_storage_proof_epoch() {
        assert_eq!(
            super::MAINNET_SENIORITY_SUCCESSION_EPOCH,
            super::MAINNET_HASH_STORAGE_PROOF_EPOCH
        );
        assert!(super::MAINNET_SENIORITY_SUCCESSION_EPOCH.is_some());
    }

    #[test]
    fn the_quiet_period_is_two_epochs() {
        assert_eq!(super::SENIORITY_SUCCESSION_QUIET_FRAMES, 1_440);
        assert_eq!(
            super::seniority_succession_quiet_frames(),
            2 * super::epoch_length_frames()
        );
    }
}

#[cfg(test)]
mod vertex_value_binding_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_vertex_value_binding_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                super::vertex_value_binding_epoch_for(0, setting),
                super::MAINNET_VERTEX_VALUE_BINDING_EPOCH.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(super::vertex_value_binding_epoch_for(1, Some("4")), 4);
        assert_eq!(
            super::vertex_value_binding_epoch_for(1, Some("bad")),
            u64::MAX
        );
        assert_eq!(super::vertex_value_binding_epoch_for(1, None), u64::MAX);
    }

    #[test]
    fn binding_is_active_from_the_first_frame_of_its_epoch() {
        super::set_vertex_value_binding_epoch_for_thread(Some(u64::MAX));
        assert!(!super::vertex_value_binding_active(u64::MAX - 1));
        assert!(!super::vertex_value_binding_scheduled());
        super::set_vertex_value_binding_epoch_for_thread(Some(10));
        let first = 10 * super::epoch_length_frames();
        assert!(!super::vertex_value_binding_active(first - 1));
        assert!(super::vertex_value_binding_active(first));
        assert!(super::vertex_value_binding_scheduled());
        super::set_vertex_value_binding_epoch_for_thread(None);
        assert_eq!(
            super::vertex_value_binding_epoch(),
            super::MAINNET_VERTEX_VALUE_BINDING_EPOCH.unwrap_or(u64::MAX)
        );
    }
}

#[cfg(test)]
mod strict_peer_info_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_strict_peer_info_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                super::strict_peer_info_epoch_for(0, setting),
                super::MAINNET_STRICT_PEER_INFO_EPOCH.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(super::strict_peer_info_epoch_for(1, Some("4")), 4);
        assert_eq!(super::strict_peer_info_epoch_for(1, None), u64::MAX);
        assert_eq!(super::MAINNET_STRICT_PEER_INFO_EPOCH, Some(1311));
    }

    #[test]
    fn strict_peer_info_is_active_from_the_first_frame_of_its_epoch() {
        super::set_strict_peer_info_epoch_for_thread(Some(u64::MAX));
        assert!(!super::strict_peer_info_active(u64::MAX - 1));
        super::set_strict_peer_info_epoch_for_thread(Some(3));
        let first = 3 * super::epoch_length_frames();
        assert!(!super::strict_peer_info_active(first - 1));
        assert!(super::strict_peer_info_active(first));
        super::set_strict_peer_info_epoch_for_thread(None);
    }
}

#[cfg(test)]
mod sealed_storage_activation_tests {
    use super::*;
    #[test]
    fn sealed_storage_cutover_is_the_mainnet_constant_and_mainnet_ignores_overrides() {
        let first = MAINNET_SEALED_STORAGE_EPOCH.expect("mainnet seals");
        for setting in [None, Some("0"), Some("9999"), Some("bad")] {
            assert_eq!(
                sealed_storage_epoch_for(0, setting),
                first,
                "mainnet seals from epoch {first} whatever the setting"
            );
        }
        assert_eq!(sealed_storage_epoch_for(1, None), u64::MAX);
        assert_eq!(sealed_storage_epoch_for(1, Some("7")), 7);
        set_sealed_storage_epoch_for_thread(Some(1393));
        set_unsealed_issuance_epoch_for_thread(Some(1321));
        let boundary = epoch_start_frame(1393);
        assert!(unsealed_issuance_active(boundary - 1));
        assert!(!unsealed_issuance_active(boundary));
        assert!(storage_seat_eligible(&[1], boundary - 1, None));
        assert!(!storage_seat_eligible(&[1], boundary, None));
        assert!(
            storage_seat_eligible(&[], boundary, None),
            "GLOBAL archives have separate membership"
        );
        let mut slot = StorageSeatSlot {
            epoch: 1393,
            leaves: vec![vec![]],
            registered_at: boundary - 10,
            sealed_at: Some(boundary - 1),
            frames: 0,
            accumulator: [0; 32],
            chained: vec![],
            open: true,
        };
        assert!(storage_seat_eligible(&[1], boundary, Some(&slot)));
        slot.sealed_at = Some(boundary);
        assert!(!storage_seat_eligible(&[1], boundary, Some(&slot)));
        slot.sealed_at = Some(boundary - 1);
        slot.epoch = 1392;
        assert!(!storage_seat_eligible(&[1], boundary, Some(&slot)));
        slot.epoch = 1393;
        slot.leaves.clear();
        assert!(!storage_seat_eligible(&[1], boundary, Some(&slot)));
        set_unsealed_issuance_epoch_for_thread(None);
        set_sealed_storage_epoch_for_thread(None);
    }

    /// The mainnet defaults, with no setting or thread override: a frame
    /// before the first frame of [`MAINNET_SEALED_STORAGE_EPOCH`], the
    /// warmup included, neither requires a sealed seat nor stops the unsealed
    /// issuance share; that frame does both.
    #[test]
    fn mainnet_requires_sealing_from_the_first_frame_of_the_sealed_epoch() {
        set_sealed_storage_epoch_for_thread(None);
        set_persistent_storage_epoch_for_thread(None);
        set_unsealed_issuance_epoch_for_thread(None);
        let first = MAINNET_SEALED_STORAGE_EPOCH.expect("mainnet seals");
        let boundary = epoch_start_frame(first);
        let warmup = epoch_start_frame(first - PERSISTENT_STORAGE_WARMUP_EPOCHS);
        for frame in [1_002_960, warmup, boundary - 1] {
            assert!(
                !sealed_storage_required_at(frame),
                "frame {frame}: sealing is required only from epoch {first}"
            );
            assert!(
                storage_seat_eligible(&[1], frame, None),
                "frame {frame}: an unsealed member counts until epoch {first}"
            );
            assert!(
                unsealed_issuance_active(frame),
                "frame {frame}: unsealed issuance is paid until epoch {first}"
            );
        }
        assert!(
            sealed_storage_required_at(boundary),
            "sealing is required from epoch {first}"
        );
        assert!(
            !storage_seat_eligible(&[1], boundary, None),
            "an unsealed member stops counting at epoch {first}"
        );
        assert!(
            !unsealed_issuance_active(boundary),
            "unsealed issuance stops at epoch {first}"
        );
    }

    #[test]
    fn seal_gate_recovery_epoch_is_the_mainnet_constant_and_mainnet_ignores_overrides() {
        let first = MAINNET_SEAL_GATE_RECOVERY_EPOCH.expect("mainnet recovers");
        assert!(
            first > MAINNET_SEALED_STORAGE_EPOCH.expect("mainnet seals"),
            "a recovery for shards that stopped at the sealed storage epoch"
        );
        for setting in [None, Some("0"), Some("9999"), Some("bad")] {
            assert_eq!(
                seal_gate_recovery_epoch_for(0, setting),
                first,
                "mainnet ignores the setting {setting:?}"
            );
        }
        assert_eq!(seal_gate_recovery_epoch_for(1, None), u64::MAX);
        assert_eq!(seal_gate_recovery_epoch_for(1, Some("7")), 7);
    }

    /// Sealing gates rewards only from the recovery epoch, while it is
    /// required; before it, it still refuses.
    #[test]
    fn the_seal_gate_gates_rewards_only_from_the_recovery_epoch() {
        set_sealed_storage_epoch_for_thread(Some(20));
        set_seal_gate_recovery_epoch_for_thread(Some(22));
        assert!(
            !seal_gate_rewards_only(21),
            "before the recovery epoch the seal gate refuses"
        );
        assert!(seal_gate_rewards_only(22));
        assert!(seal_gate_rewards_only(23));
        let shard = [[7u8; 32].as_slice(), &[0, 8]].concat();
        let unsealed = |_: u64| Ok::<_, ()>(None);
        let unread = |_: u64| -> std::result::Result<Option<StorageSeatSlot>, ()> { Err(()) };
        assert_eq!(
            storage_participant_admitted(&shard, epoch_start_frame(22), unread),
            Ok(true),
            "an unsealed member proposes and votes from the recovery epoch"
        );
        assert_eq!(
            storage_participant_admitted(&shard, epoch_start_frame(22) - 1, unsealed),
            Ok(false),
            "before the recovery epoch an unsealed member neither proposes nor votes"
        );
        assert_eq!(
            storage_participant_admitted(&shard, epoch_start_frame(22) - 1, unread),
            Err(()),
            "before the recovery epoch a seat that cannot be read refuses"
        );
        assert_eq!(
            storage_participant_admitted(&shard, epoch_start_frame(20) - 1, unread),
            Ok(true),
            "before the sealed storage epoch no seat is read"
        );
        set_seal_gate_recovery_epoch_for_thread(Some(u64::MAX));
        assert!(
            !seal_gate_rewards_only(23),
            "without the recovery epoch the seal gate refuses"
        );
        assert_eq!(
            storage_participant_admitted(&shard, epoch_start_frame(23), unsealed),
            Ok(false),
            "without the recovery epoch an unsealed member neither proposes nor votes"
        );
        set_seal_gate_recovery_epoch_for_thread(Some(22));
        set_sealed_storage_epoch_for_thread(Some(30));
        assert!(
            !seal_gate_rewards_only(23),
            "before the sealed storage epoch there is no seal gate"
        );
        set_seal_gate_recovery_epoch_for_thread(None);
        set_sealed_storage_epoch_for_thread(None);
    }

    /// From the recovery epoch an unsealed member counts in its shard's
    /// committee, leader order and scheduling, whether or not the shard's
    /// snapshot is recorded; before it only a sealed seat counts, and its
    /// slot is read only then.
    #[test]
    fn an_unsealed_member_counts_in_its_committee_from_the_recovery_epoch() {
        set_sealed_storage_epoch_for_thread(Some(20));
        set_seal_gate_recovery_epoch_for_thread(Some(22));
        let shard = [[7u8; 32].as_slice(), &[0, 8, 11]].concat();
        let sealed = StorageSeatSlot {
            epoch: 21,
            leaves: vec![vec![0]],
            registered_at: 1,
            sealed_at: Some(2),
            frames: 0,
            accumulator: [0; 32],
            chained: Vec::new(),
            open: true,
        };
        let unread = |_: u64| -> Option<&'static StorageSeatSlot> {
            panic!("the seat is read only before the recovery epoch")
        };
        for epoch in [22, 23] {
            assert!(
                storage_member_eligible(&shard, epoch_start_frame(epoch) + 5, unread),
                "an unsealed member counts in epoch {epoch}, from the recovery epoch"
            );
        }
        let before = epoch_start_frame(21) + 5;
        assert!(
            !storage_member_eligible(&shard, before, |_| None),
            "before the recovery epoch an unsealed member does not count"
        );
        assert!(
            storage_member_eligible(&shard, before, |epoch| {
                assert_eq!(epoch, 21, "the slot is read for the frame's epoch");
                Some(&sealed)
            }),
            "before the recovery epoch a sealed member counts"
        );
        assert!(
            storage_member_eligible(&[], before, unread),
            "GLOBAL has no storage seats"
        );
        set_seal_gate_recovery_epoch_for_thread(Some(u64::MAX));
        assert!(
            !storage_member_eligible(&shard, epoch_start_frame(23) + 5, |_| None),
            "without the recovery epoch an unsealed member does not count"
        );
        set_seal_gate_recovery_epoch_for_thread(Some(22));
        set_sealed_storage_epoch_for_thread(Some(30));
        assert!(
            storage_member_eligible(&shard, epoch_start_frame(23) + 5, unread),
            "before the sealed storage epoch every member counts"
        );
        set_seal_gate_recovery_epoch_for_thread(None);
        set_sealed_storage_epoch_for_thread(None);
    }
}

#[cfg(test)]
mod strict_shard_gossip_epoch_tests {
    #[test]
    fn only_a_test_network_reads_the_strict_shard_gossip_setting() {
        for setting in [None, Some("4"), Some("0"), Some("bad")] {
            assert_eq!(
                super::strict_shard_gossip_epoch_for(0, setting),
                super::MAINNET_STRICT_SHARD_GOSSIP_EPOCH.unwrap_or(u64::MAX)
            );
        }
        assert_eq!(super::strict_shard_gossip_epoch_for(1, Some("4")), 4);
        assert_eq!(super::strict_shard_gossip_epoch_for(1, None), u64::MAX);
        assert_eq!(super::MAINNET_STRICT_SHARD_GOSSIP_EPOCH, Some(1483));
    }

    #[test]
    fn strict_shard_gossip_is_active_from_the_first_frame_of_its_epoch() {
        super::set_strict_shard_gossip_epoch_for_thread(Some(u64::MAX));
        assert!(!super::strict_shard_gossip_active(u64::MAX - 1));
        super::set_strict_shard_gossip_epoch_for_thread(Some(3));
        let first = 3 * super::epoch_length_frames();
        assert!(!super::strict_shard_gossip_active(first - 1));
        assert!(super::strict_shard_gossip_active(first));
        super::set_strict_shard_gossip_epoch_for_thread(None);
    }
}
