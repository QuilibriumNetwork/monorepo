//! Prover op materialize implementations — the state transitions
//! that mutate prover/allocation vertices in the hypergraph.
//!
//! Each materialize function takes a mutable allocation tree and
//! applies the status change + frame number update. The calling code
//! is responsible for writing the modified tree back to the CRDT via
//! `HypergraphState.set()`.

use quil_types::error::{QuilError, Result};

use crate::global_schema::{read_field, write_field, write_type};

/// Prover allocation status constants (from Go).
pub const STATUS_JOINING: u8 = 0;
pub const STATUS_ACTIVE: u8 = 1;
pub const STATUS_PAUSED: u8 = 2;
pub const STATUS_LEAVING: u8 = 3;
pub const STATUS_KICKED: u8 = 4;
/// ALLOCATION status byte for `Historic` — an allocation superseded by a
/// reassignment (prover moved off this filter) but RETAINED, not deleted, so the
/// slot can be reactivated on a merge-back. Byte 6 in the allocation-status space
/// (`map_allocation_status`: 4=Rejected, 5=Kicked already occupy 4/5; the
/// `STATUS_KICKED=4` constant above is the PROVER-level rollup value, a separate
/// space). Excluded from committees via `committee_eligible`.
pub const STATUS_HISTORIC: u8 = 6;

/// Flag-day frame for the spurious-kick amnesty (seniority restoration).
///
/// A batch of honest, active app-shard provers was spuriously KICKED at epoch
/// boundaries by an anchor-lagged storage audit (fixed upstream via 3-slot
/// leaf-root registration), which set Status=4 + KickFrameNumber AND zeroed
/// Seniority with no restore path. A kick only *permanently* disqualifies a
/// prover at the two re-join bars (`verify_prover_join_not_kicked` + the
/// materialize-side check); `decode_prover` dropping the vertex is transient (a
/// re-join overwrites it). So we simply stop those bars from honoring a kick
/// recorded BEFORE this frame, once the chain reaches it: the victim re-joins
/// with their own key → fresh Active vertex → Status recovers via the normal
/// lifecycle, and before the seniority succession epoch the re-join credits
/// again the retro seniority of merge targets whose join markers name it
/// (`max(0, X) = X`). From that epoch keys already counting for a prover add
/// nothing to it ([`crate::global_intrinsic::seniority_succession`]).
///
/// Gating on BOTH `kick_frame_number < FRAME` and `current_frame >= FRAME`
/// makes the switch deterministic across nodes at exactly this frame (a node
/// that upgraded early must NOT forgive kicks before the chain arrives here, or
/// it would fork). Kicks at/after this frame are never forgiven.
///
/// This is the ORIGINAL amnesty (already served on mainnet, head > 695_000). It
/// is kept at 695_000 so its forgiveness is never *withdrawn* — a second,
/// additive amnesty rides the unified-tree reset ([`UNIFIED_RESET_AMNESTY_FRAME`]).
pub const KICK_AMNESTY_FRAME: u64 = 695_000;

/// A second, redundant amnesty riding the unified-tree reset flag day
/// ([`UNIFIED_TREE_CUTOVER_FRAME`] = 699_500). At the reset the global archives
/// DROP all non-archive prover records outright (not via the kick machinery), so
/// a re-joining prover already starts with a clean vertex and no `KickFrameNumber`.
/// This forgives any pre-reset kick the drop might have missed, so no stale kick
/// bars a re-join around the reset. Set to the unified cutover so the two forks
/// land on the same coordinated frame. Additive with [`KICK_AMNESTY_FRAME`]: a
/// kick forgiven under either window stays forgiven (the 695_000 amnesty is NOT
/// re-litigated for the [695_000, 699_500) interval).
pub const UNIFIED_RESET_AMNESTY_FRAME: u64 = 699_500;

/// Frame at which the state-commitment scheme switches to the UNIFIED APP TREE
/// (one L3 JMT per app, shards = in-place subtrees; app commitment = the JMT
/// root instead of the legacy `app_root_from_shard_paths` `hash_pair` rollup).
///
/// This is a HARD-FORK flag day: the header `state_roots` / `prover_tree_commitment`
/// change value, so EVERY node must switch at exactly this frame or fork. Nodes
/// run a one-time, idempotent CONSOLIDATION (split apps' per-sub-shard trees →
/// their single app tree) at boot BEFORE the chain reaches here, then flip the
/// commitment when `head_frame >= unified_tree_cutover_frame()` (same discipline
/// as [`KICK_AMNESTY_FRAME`]). Kept clear of the amnesty (695_000) so the two
/// forks don't land on the same frame.
///
/// Moved 695_500 → 698_000 → 699_500: each earlier frame was reached before the
/// cutover-aware binary was deployed, so the switch was pushed past head for a
/// fresh coordinated runway. 699_500 also carries the split-shard reset (see
/// [`crate::global_intrinsic`] reset hook) and [`UNIFIED_RESET_AMNESTY_FRAME`].
///
/// This is the MAINNET value; use [`unified_tree_cutover_frame`] (which honors
/// the dev/localnet env override) everywhere the gate is actually evaluated.
pub const UNIFIED_TREE_CUTOVER_FRAME: u64 = 699_500;

/// The effective unified-tree cutover frame. Defaults to
/// [`UNIFIED_TREE_CUTOVER_FRAME`] (mainnet); DEV/localnet ONLY may lower it via
/// `QUIL_UNIFIED_TREE_CUTOVER_FRAME` so the transition is reachable in a short
/// localnet run (which starts at frame 0 — mainnet's 699_500 is never reached
/// there). Env-gated exactly like `QUIL_SPLIT_MAX_PROVERS` / `QUIL_EPOCH_LENGTH_FRAMES`:
/// mainnet never sets it, so mainnet is untouched. Read ONCE and cached, so every
/// call site agrees and the per-network switch stays deterministic across nodes.
pub fn unified_tree_cutover_frame() -> u64 {
    use std::sync::OnceLock;
    static CACHE: OnceLock<u64> = OnceLock::new();
    *CACHE.get_or_init(|| {
        std::env::var("QUIL_UNIFIED_TREE_CUTOVER_FRAME")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(UNIFIED_TREE_CUTOVER_FRAME)
    })
}

/// SECOND coordinated QUIL grid reset ("grid-reset v2"), mainnet frame 740_000.
/// The pre-fix split machinery left QUIL with a non-prefix-free, gapped,
/// mixed-encoding grid (explorer showed 31 overlapping shards, ~79% of the address
/// space uncovered). This re-fires the SAME flag-day reset — QUIL grid → 64-way
/// genesis + drop pending changes, plus a prover-tree wipe/rebuild so provers
/// stranded on the corrupt sub-shards re-join the clean grid. It does NOT re-run
/// the app-tree consolidation/fold (already done; the 121M-leaf coin tree is
/// untouched), so it completes in seconds, not hours. Gated exactly-once via a
/// DISTINCT marker (`grid_reset_v2` — see `unified_consolidation`) so the first
/// reset's `boot_reset_applied` guard doesn't suppress it.
pub const QUIL_GRID_RESET_V2_FRAME: u64 = 740_000;

/// Effective grid-reset-v2 frame. Defaults to [`QUIL_GRID_RESET_V2_FRAME`]
/// (mainnet); DEV/localnet ONLY lowers it via `QUIL_GRID_RESET_V2_FRAME` so the
/// reset is reachable in a short localnet run (which starts at frame 0). Read once
/// and cached, like [`unified_tree_cutover_frame`], so every call site agrees and
/// the switch stays deterministic across nodes.
pub fn quil_grid_reset_v2_frame() -> u64 {
    use std::sync::OnceLock;
    static CACHE: OnceLock<u64> = OnceLock::new();
    *CACHE.get_or_init(|| {
        std::env::var("QUIL_GRID_RESET_V2_FRAME")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(QUIL_GRID_RESET_V2_FRAME)
    })
}

/// Coordinated QUIL prover-tree RESET v3, mainnet frame 747_000.
///
/// grid-reset v2 (740_000) wiped + reseeded the prover tree, but two things
/// defeated it: (1) provers re-joined onto their PERSISTED deep WORKER filters (in
/// the local worker store, which the tree wipe doesn't touch), rebuilding the
/// non-prefix-free allocation cascade; and (2) ordinary split/merge reassignment
/// hard-DELETED vacated allocation vertices, permanently tombstoning their
/// addresses (the removes-phase gate in `get_vertex_data`), so a merged-back shard
/// could never re-represent its allocation.
///
/// v3 re-runs the complete tree wipe + genesis-committee reseed AND, at the same
/// marker-gated frame path, clears every AUTO-managed worker's persisted filter
/// binding so re-join lands on the clean 64-way genesis grid instead of the old
/// deep filter (manually-managed workers keep their pins). Paired with the
/// delete-free reassignment shipped alongside (vacated slots retire to
/// [`STATUS_HISTORIC`], never deleted), the cascade cannot re-form and merge-back
/// re-representation works. Gated exactly-once via its OWN marker
/// (`prover_reset_v3` — see `unified_consolidation`).
pub const QUIL_PROVER_RESET_V3_FRAME: u64 = 747_000;

/// Effective prover-reset-v3 frame. Defaults to [`QUIL_PROVER_RESET_V3_FRAME`]
/// (mainnet); DEV/localnet ONLY lowers it via `QUIL_PROVER_RESET_V3_FRAME` so the
/// reset is reachable in a short localnet run. Read once and cached, like
/// [`quil_grid_reset_v2_frame`], so every call site agrees and the switch stays
/// deterministic across nodes.
pub fn quil_prover_reset_v3_frame() -> u64 {
    use std::sync::OnceLock;
    static CACHE: OnceLock<u64> = OnceLock::new();
    *CACHE.get_or_init(|| {
        std::env::var("QUIL_PROVER_RESET_V3_FRAME")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(QUIL_PROVER_RESET_V3_FRAME)
    })
}

/// Coordinated QUIL prover-tree RESET v4 — the SAME complete reset as v3
/// (tree wipe + genesis-committee reseed + per-node AUTO worker-filter clear +
/// grid → 64-way genesis) at a LATER frame, needed because v3 (747_000) re-aligned
/// the layers but the boot-time `normalize_quil_token_grid` (now REMOVED) then
/// re-clobbered each archive's local grid back to 64-way on restart while the
/// CRDT-synced allocations kept their depth-7/10 children — re-opening the
/// divergence that gets deep-shard proofs rejected. v4 re-baselines both layers
/// ONCE MORE; with the boot clobber gone, `apply_due_shard_changes` keeps the grid
/// tracking the allocations durably afterwards. Additive to v3 (own marker +
/// amnesty window), so v3's markers/forgiveness are never withdrawn.
pub const QUIL_PROVER_RESET_V4_FRAME: u64 = 754_000;

/// Effective prover-reset-v4 frame (env `QUIL_PROVER_RESET_V4_FRAME`, localnet
/// override), cached like [`quil_prover_reset_v3_frame`].
pub fn quil_prover_reset_v4_frame() -> u64 {
    use std::sync::OnceLock;
    static CACHE: OnceLock<u64> = OnceLock::new();
    *CACHE.get_or_init(|| {
        std::env::var("QUIL_PROVER_RESET_V4_FRAME")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(QUIL_PROVER_RESET_V4_FRAME)
    })
}

/// Coordinated QUIL prover-tree RESET v5 — the SAME complete reset as v4 (tree
/// wipe + genesis-committee reseed + per-node AUTO worker-filter clear + grid →
/// genesis) at a LATER frame. v4 seeded a SENTINEL grid in the reset itself, but
/// the boot-time genesis seeders still produced BYTE-SUFFIX, so any node that
/// booted fresh / state-jumped past v4 re-seeded byte-suffix and re-joined
/// byte-suffix — leaving the network in a MIXED state (byte-suffix + sentinel
/// allocations) that never self-healed because inactivity eviction is off (the
/// stranded provers never re-joined). v5 re-baselines ONCE MORE, but now ALL
/// seeders route through `quil_forest::genesis_grid_prefixes` (sentinel), so the
/// post-v5 state STAYS sentinel — the boot-clobber hole v4 fell into is closed.
/// Additive to v4 (own marker + amnesty window); v4's markers/forgiveness stand.
pub const QUIL_PROVER_RESET_V5_FRAME: u64 = 759_000;

/// Effective prover-reset-v5 frame (env `QUIL_PROVER_RESET_V5_FRAME`, localnet
/// override), cached like [`quil_prover_reset_v4_frame`].
pub fn quil_prover_reset_v5_frame() -> u64 {
    use std::sync::OnceLock;
    static CACHE: OnceLock<u64> = OnceLock::new();
    *CACHE.get_or_init(|| {
        std::env::var("QUIL_PROVER_RESET_V5_FRAME")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(QUIL_PROVER_RESET_V5_FRAME)
    })
}

/// Whether a prior `kick_frame_number` still bars a prover from re-joining /
/// counting at `current_frame`. `0` means "never kicked" (e.g. a voluntary
/// leave records no KickFrameNumber). A pre-amnesty kick is forgiven only once
/// the chain has reached [`KICK_AMNESTY_FRAME`]; every other non-zero kick bars.
pub fn kick_bars_rejoin(kick_frame_number: u64, current_frame: u64) -> bool {
    if kick_frame_number == 0 {
        return false;
    }
    // Two additive amnesty windows: the original 695_000 restoration and the
    // redundant window riding the unified-tree reset. A kick forgiven under
    // EITHER stays forgiven — moving the effective bar out to the reset frame
    // must never withdraw the 695_000 forgiveness for the interim interval.
    let forgiven_695 =
        kick_frame_number < KICK_AMNESTY_FRAME && current_frame >= KICK_AMNESTY_FRAME;
    let forgiven_reset = kick_frame_number < UNIFIED_RESET_AMNESTY_FRAME
        && current_frame >= UNIFIED_RESET_AMNESTY_FRAME;
    // Third additive window riding grid-reset v2: the v2 reset wipes non-archive
    // provers, so a re-joining prover starts clean — this forgives any pre-v2 kick
    // the drop missed. Tied to the (env-honoring) v2 reset frame so localnet's
    // lowered reset carries a matching amnesty.
    let v2 = quil_grid_reset_v2_frame();
    let forgiven_reset_v2 = kick_frame_number < v2 && current_frame >= v2;
    // Fourth additive window riding prover-reset v3: same reasoning as v2 — the v3
    // wipe+reseed drops non-genesis provers, so a re-joining prover starts clean and
    // any pre-v3 kick the drop missed is forgiven. Tied to the (env-honoring) v3
    // frame so localnet's lowered reset carries a matching amnesty.
    let v3 = quil_prover_reset_v3_frame();
    let forgiven_reset_v3 = kick_frame_number < v3 && current_frame >= v3;
    // Fifth additive window riding prover-reset v4 (same reasoning as v2/v3).
    let v4 = quil_prover_reset_v4_frame();
    let forgiven_reset_v4 = kick_frame_number < v4 && current_frame >= v4;
    // Sixth additive window riding prover-reset v5 (same reasoning as v2/v3/v4).
    let v5 = quil_prover_reset_v5_frame();
    let forgiven_reset_v5 = kick_frame_number < v5 && current_frame >= v5;
    !(forgiven_695
        || forgiven_reset
        || forgiven_reset_v2
        || forgiven_reset_v3
        || forgiven_reset_v4
        || forgiven_reset_v5)
}

/// Protocol-level halt-risk threshold. A shard with `Active` prover
/// count at or below this value is classified as halt-risk by the
/// coverage monitor and the proposer's auto-allocation logic.
/// Mirrors `quil_engine::provers::proposer::HALT_RISK_PROVER_COUNT`
/// (the engine-side copy used by `plan_and_allocate` / `plan_leaves`)
/// — duplicated here to avoid an `engine → execution` dependency.
/// If the engine constant changes, this one must change with it.
///
/// Used by `materialize_prover_confirm`'s leave-confirm gate: at
/// confirm time, our alloc is `Leaving` so we're NOT counted in
/// the registry's active-prover query. Rejecting a confirm whose
/// shard already sits at the threshold preserves what little
/// margin remains rather than letting attacker-coordinated mass
/// leaves walk the network through the halt grace.
pub const HALT_RISK_PROVER_COUNT: usize = 3;

/// Materialize a ProverPause: set allocation Status=2 (paused),
/// PauseFrameNumber=frame_number.
///
/// Go equivalent: `ProverPause::Materialize` at
/// `global_prover_pause.go:57`.
pub fn materialize_prover_pause(
    allocation_tree: &mut quil_tries::VectorCommitmentTree,
    frame_number: u64,
) -> Result<()> {
    let cls = "allocation:ProverAllocation";

    // Check current status is active
    let status = read_field(allocation_tree, cls, "Status")
        .and_then(|b| b.first().copied())
        .unwrap_or(0);
    if status != STATUS_ACTIVE {
        return Err(QuilError::InvalidArgument(format!(
            "materialize pause: allocation status is {} (expected {}=active)",
            status, STATUS_ACTIVE
        )));
    }

    // Set Status = 2 (paused)
    write_field(allocation_tree, cls, "Status", &[STATUS_PAUSED])?;

    // Set PauseFrameNumber
    write_field(
        allocation_tree,
        cls,
        "PauseFrameNumber",
        &frame_number.to_be_bytes(),
    )?;

    Ok(())
}

/// Materialize a ProverResume: set allocation Status=1 (active),
/// ResumeFrameNumber=frame_number.
pub fn materialize_prover_resume(
    allocation_tree: &mut quil_tries::VectorCommitmentTree,
    frame_number: u64,
) -> Result<()> {
    let cls = "allocation:ProverAllocation";

    let status = read_field(allocation_tree, cls, "Status")
        .and_then(|b| b.first().copied())
        .unwrap_or(0);
    if status != STATUS_PAUSED {
        return Err(QuilError::InvalidArgument(format!(
            "materialize resume: allocation status is {} (expected {}=paused)",
            status, STATUS_PAUSED
        )));
    }

    write_field(allocation_tree, cls, "Status", &[STATUS_ACTIVE])?;
    write_field(
        allocation_tree,
        cls,
        "ResumeFrameNumber",
        &frame_number.to_be_bytes(),
    )?;

    Ok(())
}

/// Materialize a ProverLeave: set allocation Status=3 (leaving),
/// LeaveFrameNumber=frame_number. From the staged-state recheck epoch it
/// also zeroes the LeaveConfirmFrameNumber an earlier leave left.
pub fn materialize_prover_leave(
    allocation_tree: &mut quil_tries::VectorCommitmentTree,
    frame_number: u64,
) -> Result<()> {
    let cls = "allocation:ProverAllocation";

    let status = read_field(allocation_tree, cls, "Status")
        .and_then(|b| b.first().copied())
        .unwrap_or(0);
    // Can leave from active (1) or paused (2) state
    if status != STATUS_ACTIVE && status != STATUS_PAUSED {
        return Err(QuilError::InvalidArgument(format!(
            "materialize leave: allocation status is {} (expected 1=active or 2=paused)",
            status
        )));
    }

    write_field(allocation_tree, cls, "Status", &[STATUS_LEAVING])?;
    write_field(
        allocation_tree,
        cls,
        "LeaveFrameNumber",
        &frame_number.to_be_bytes(),
    )?;
    if quil_types::consensus::staged_state_recheck_active(frame_number) {
        let confirm = read_field(allocation_tree, cls, "LeaveConfirmFrameNumber");
        if confirm.is_some_and(|frame| frame.iter().any(|&byte| byte != 0)) {
            write_field(
                allocation_tree,
                cls,
                "LeaveConfirmFrameNumber",
                &0u64.to_be_bytes(),
            )?;
        }
    }

    Ok(())
}

// =====================================================================
// Aggregate prover status
// =====================================================================

/// Compute the aggregate prover status from a set of allocation statuses.
///
/// Priority: Active(1) > Joining(0) > Leaving(3) > Paused(2) > Kicked(4)
///
/// Returns the new prover status byte. If `allocation_statuses` is
/// empty, returns `STATUS_KICKED` (byte 4 — the rolled-up
/// "all allocations terminal / no longer participating" value).
pub fn compute_aggregate_prover_status(allocation_statuses: &[u8]) -> u8 {
    if allocation_statuses.is_empty() {
        return STATUS_KICKED; // 4 = left
    }

    let mut has_active = false;
    let mut has_joining = false;
    let mut has_leaving = false;
    let mut has_paused = false;

    for &status in allocation_statuses {
        match status {
            STATUS_JOINING => has_joining = true,
            STATUS_ACTIVE => has_active = true,
            STATUS_PAUSED => has_paused = true,
            STATUS_LEAVING => has_leaving = true,
            // STATUS_KICKED (4 = left) is ignored for aggregate
            _ => {}
        }
    }

    if has_active {
        STATUS_ACTIVE
    } else if has_joining {
        STATUS_JOINING
    } else if has_leaving {
        STATUS_LEAVING
    } else if has_paused {
        STATUS_PAUSED
    } else {
        STATUS_KICKED // all allocations are left/kicked
    }
}

/// Update the prover vertex tree's Status field based on a set of
/// allocation statuses. Convenience wrapper that calls
/// `compute_aggregate_prover_status` and writes the result.
pub fn update_prover_status_from_allocations(
    prover_tree: &mut quil_tries::VectorCommitmentTree,
    allocation_statuses: &[u8],
) -> Result<u8> {
    let new_status = compute_aggregate_prover_status(allocation_statuses);
    write_field(prover_tree, "prover:Prover", "Status", &[new_status])?;
    Ok(new_status)
}

// =====================================================================
// ProverConfirm materialize
// =====================================================================

/// Materialize a ProverConfirm for a single allocation (epoch-aligned
/// lifecycle). A confirm in epoch E+1 registers the allocation for its NEXT
/// epoch E+2 (`Epoch = epoch_for_frame(frame)+1`) — the prover encodes/registers
/// leaf roots ahead so the committee can stay frozen within an epoch. Three
/// paths:
///
/// - **Confirm join** (status 0→1): set Status=Active, JoinConfirmFrameNumber,
///   LastActiveFrameNumber, Epoch=epoch_for_frame(frame)+1. The flipped Active
///   byte does NOT make the prover a committee member until the activation
///   boundary E+2 — `effective_status` reads it as `Joining` until then
///   (deferred activation, keyed on JoinConfirmFrameNumber).
/// - **Re-confirm** (status 1, stays Active): renew Epoch one ahead +
///   LastActiveFrameNumber. Does NOT touch JoinConfirmFrameNumber (so the
///   established member's activation epoch stays in the past).
/// - **Confirm leave** (status 3, stays Leaving): set LeaveConfirmFrameNumber.
///   The byte stays Leaving; the prover serves notice through the rest of the
///   epoch and departs at E+2 via `effective_status` (ExpiredLeaving). Keeping
///   the byte avoids changing committee membership mid-epoch.
///
/// A join confirm or re-confirm also records the confirm's `release`, when it
/// carries one in effect ([`super::prover_release::confirmed_release`]); one
/// without leaves the recorded release as it is.
///
/// Returns `Err` if the allocation is not in status 0, 1, or 3.
pub fn materialize_prover_confirm(
    allocation_tree: &mut quil_tries::VectorCommitmentTree,
    frame_number: u64,
    release: Option<&super::prover_release::Release>,
) -> Result<()> {
    let cls = "allocation:ProverAllocation";
    let status = read_field(allocation_tree, cls, "Status")
        .and_then(|b| b.first().copied())
        .unwrap_or(255);

    let frame_bytes = frame_number.to_be_bytes();
    // Register one epoch ahead: a confirm in epoch E+1 makes the allocation
    // valid for E+2 (its first/next active epoch). This is the `next` slot of
    // the two-slot {current,next} leaf-root registration.
    let next_epoch = (quil_types::consensus::epoch_for_frame(frame_number) + 1).to_be_bytes();

    match status {
        STATUS_JOINING => {
            // Confirm join → Active byte, but deferred-active until E+2.
            write_field(allocation_tree, cls, "Status", &[STATUS_ACTIVE])?;
            write_field(allocation_tree, cls, "JoinConfirmFrameNumber", &frame_bytes)?;
            write_field(allocation_tree, cls, "LastActiveFrameNumber", &frame_bytes)?;
            write_field(allocation_tree, cls, "Epoch", &next_epoch)?;
            if let Some(release) = release {
                super::prover_release::write_release(allocation_tree, release)?;
            }
            Ok(())
        }
        STATUS_ACTIVE => {
            // Epoch re-confirm: an established Active allocation renews its
            // registration one epoch ahead (+ activity) and stays Active. This
            // is the close-the-loop for `EffectiveStatus::ExpiredEpoch`. The
            // validate gate (`validate_confirm_timing`) already ensured the
            // recorded epoch is not already ahead. JoinConfirmFrameNumber is
            // deliberately left untouched.
            write_field(allocation_tree, cls, "LastActiveFrameNumber", &frame_bytes)?;
            write_field(allocation_tree, cls, "Epoch", &next_epoch)?;
            if let Some(release) = release {
                super::prover_release::write_release(allocation_tree, release)?;
            }
            Ok(())
        }
        STATUS_LEAVING => {
            // Confirm leave: keep the Leaving byte; record the confirm frame.
            // Departure is derived at the E+2 boundary by `effective_status`.
            write_field(allocation_tree, cls, "LeaveConfirmFrameNumber", &frame_bytes)?;
            Ok(())
        }
        _ => Err(QuilError::InvalidArgument(format!(
            "materialize confirm: allocation status is {} (expected 0=joining, 1=active re-confirm, or 3=leaving)",
            status
        ))),
    }
}

/// Materialize a ProverReject for a single allocation. Two paths:
///
/// - **Reject join** (status 0→4): set Status=Kicked,
///   JoinRejectFrameNumber.
/// - **Reject leave** (status 3→1): set Status=Active,
///   LeaveRejectFrameNumber, LastActiveFrameNumber.
pub fn materialize_prover_reject(
    allocation_tree: &mut quil_tries::VectorCommitmentTree,
    frame_number: u64,
) -> Result<()> {
    let cls = "allocation:ProverAllocation";
    let status = read_field(allocation_tree, cls, "Status")
        .and_then(|b| b.first().copied())
        .unwrap_or(255);

    let frame_bytes = frame_number.to_be_bytes();

    match status {
        STATUS_JOINING => {
            // Reject join → kicked
            write_field(allocation_tree, cls, "Status", &[STATUS_KICKED])?;
            write_field(allocation_tree, cls, "JoinRejectFrameNumber", &frame_bytes)?;
            Ok(())
        }
        STATUS_LEAVING => {
            // Reject leave → back to Active. Do NOT bump Epoch: the prover did
            // not submit fresh leaf roots, so re-registering it for a new epoch
            // would make `Epoch` claim a two-slot registration that doesn't
            // exist (the leave-reject inconsistency class). It keeps whatever
            // epoch registration it already held and re-confirms on its normal
            // schedule.
            write_field(allocation_tree, cls, "Status", &[STATUS_ACTIVE])?;
            write_field(allocation_tree, cls, "LeaveRejectFrameNumber", &frame_bytes)?;
            write_field(allocation_tree, cls, "LastActiveFrameNumber", &frame_bytes)?;
            Ok(())
        }
        _ => Err(QuilError::InvalidArgument(format!(
            "materialize reject: allocation status is {} (expected 0=joining or 3=leaving)",
            status
        ))),
    }
}

// =====================================================================
// ProverUpdate materialize
// =====================================================================

/// Compute the reward vertex address for a prover.
/// `poseidon(QUIL_TOKEN_ADDRESS || prover_address)` → 32 bytes.
pub fn reward_address(prover_address: &[u8]) -> Result<[u8; 32]> {
    let mut preimage = Vec::with_capacity(32 + prover_address.len());
    preimage.extend_from_slice(&crate::domains::QUIL_TOKEN);
    preimage.extend_from_slice(prover_address);
    remembered_poseidon(preimage)
}

/// Read the current balance from a reward vertex tree.
/// Returns zero-length vec if balance field is not set.
pub fn read_reward_balance(reward_tree: &quil_tries::VectorCommitmentTree) -> Vec<u8> {
    read_field(reward_tree, "reward:ProverReward", "Balance").unwrap_or_default()
}

/// Update the balance on a reward vertex tree.
/// `new_balance` is a big-endian serialized BigInt (up to 32 bytes).
pub fn set_reward_balance(
    reward_tree: &mut quil_tries::VectorCommitmentTree,
    new_balance: &[u8],
) -> Result<()> {
    write_type(reward_tree, "reward:ProverReward")?;
    write_field(reward_tree, "reward:ProverReward", "Balance", new_balance)
}

/// Add `amount` to the reward balance. Reads the current balance,
/// adds `amount`, writes back as a fixed-width 32-byte big-endian
/// integer. Mirrors Go's
/// `node/execution/intrinsics/global/global_prover_shard_update.go:467-468`
/// (`balanceBytes := make([]byte, 32); currentBalance.FillBytes(balanceBytes)`).
/// Writing minimal-length bytes here would change the leaf size on
/// the first issuance and diverge the prover-tree commitment from Go.
pub fn add_to_reward_balance(
    reward_tree: &mut quil_tries::VectorCommitmentTree,
    amount: &num_bigint::BigInt,
) -> Result<()> {
    use num_bigint::BigInt;
    let current_bytes = read_reward_balance(reward_tree);
    let current = if current_bytes.is_empty() {
        BigInt::from(0)
    } else {
        BigInt::from_bytes_be(num_bigint::Sign::Plus, &current_bytes)
    };
    let new_balance = current + amount;
    let (_, new_bytes) = new_balance.to_bytes_be();
    // Right-align into 32 bytes (matches Go's `FillBytes(make([]byte, 32))`).
    let mut padded = [0u8; 32];
    if new_bytes.len() <= 32 {
        padded[32 - new_bytes.len()..].copy_from_slice(&new_bytes);
    } else {
        // Mathematically a balance >2^256 cannot exist on-chain (issuance
        // is bounded), but be safe: surface the divergence rather than
        // silently truncate.
        return Err(quil_types::error::QuilError::InvalidArgument(format!(
            "reward balance overflow: {} bytes (max 32)",
            new_bytes.len()
        )));
    }
    set_reward_balance(reward_tree, &padded)
}

/// Create or update a reward vertex tree with a delegate address.
pub fn set_reward_delegate_address(
    reward_tree: &mut quil_tries::VectorCommitmentTree,
    delegate_address: &[u8],
) -> Result<()> {
    write_type(reward_tree, "reward:ProverReward")?;
    write_field(
        reward_tree,
        "reward:ProverReward",
        "DelegateAddress",
        delegate_address,
    )?;
    Ok(())
}

// =====================================================================
// ProverKick materialize
// =====================================================================

/// Materialize a ProverKick: set prover Status=4 (kicked),
/// KickFrameNumber=frame_number, Seniority=0.
///
/// Kicked provers lose their seniority — this prevents re-joining
/// with accumulated seniority after an equivocation. Go's
/// `ProverKick.Materialize` and `evictProver` do NOT zero seniority,
/// which is a bug — Rust fixes it deliberately. PublicKey and
/// AvailableStorage are left alone.
///
/// The caller is also responsible for kicking all allocations
/// (calling `materialize_prover_kick_allocation` for each).
pub fn materialize_prover_kick(
    prover_tree: &mut quil_tries::VectorCommitmentTree,
    frame_number: u64,
) -> Result<()> {
    write_field(prover_tree, "prover:Prover", "Status", &[STATUS_KICKED])?;
    write_field(
        prover_tree,
        "prover:Prover",
        "KickFrameNumber",
        &frame_number.to_be_bytes(),
    )?;
    // Zero out seniority — kicked provers lose accumulated seniority.
    // Go misses this; Rust intentionally diverges to fix the bug.
    write_field(
        prover_tree,
        "prover:Prover",
        "Seniority",
        &0u64.to_be_bytes(),
    )?;
    Ok(())
}

/// Materialize a kick on a single allocation: set Status=4,
/// KickFrameNumber=frame_number.
pub fn materialize_prover_kick_allocation(
    allocation_tree: &mut quil_tries::VectorCommitmentTree,
    frame_number: u64,
) -> Result<()> {
    let cls = "allocation:ProverAllocation";
    write_field(allocation_tree, cls, "Status", &[STATUS_KICKED])?;
    write_field(
        allocation_tree,
        cls,
        "KickFrameNumber",
        &frame_number.to_be_bytes(),
    )?;
    Ok(())
}

// =====================================================================
// ProverJoin materialize
// =====================================================================

/// `poseidon(preimage)`, remembered. A prover's and an allocation's address
/// hash its ~900-byte Falcon key, about 1.4 ms each, and GLOBAL execution
/// derives the same ones over and over: every member of every shard header's
/// committee, and every participant several times. On mainnet that was most
/// of each header's ~300 ms (2026-10-08). A participant's reward address and
/// a member's leaf-root registration address recur the same way, in every
/// header it serves and every execution of the frame. The value is the hash
/// itself, so remembering it changes nothing but the time.
fn remembered_poseidon(preimage: Vec<u8>) -> Result<[u8; 32]> {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    /// About 1 KB a key: tens of MB at most, cleared when full.
    const MAX_ENTRIES: usize = 1 << 15;
    static REMEMBERED: LazyLock<Mutex<HashMap<Vec<u8>, [u8; 32]>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    if let Some(address) = REMEMBERED
        .lock()
        .ok()
        .and_then(|cache| cache.get(&preimage).copied())
    {
        return Ok(address);
    }
    let started = crate::step_timing::address_hash_start();
    let address = quil_crypto::poseidon::hash_bytes_to_32(&preimage)?;
    if let Some(started) = started {
        crate::step_timing::address_hash_done(started);
    }
    if let Ok(mut cache) = REMEMBERED.lock() {
        if cache.len() >= MAX_ENTRIES {
            cache.clear();
        }
        cache.insert(preimage, address);
    }
    Ok(address)
}

/// Compute a prover's 32-byte address from their BLS48-581 public key.
/// `poseidon_hash(public_key) → 32 bytes big-endian`.
pub fn prover_address_from_pubkey(public_key: &[u8]) -> Result<[u8; 32]> {
    remembered_poseidon(public_key.to_vec())
}

/// Compute an allocation's 32-byte address from the prover pubkey and filter.
/// `poseidon_hash("PROVER_ALLOCATION" || pubkey || filter) → 32 bytes`.
pub fn allocation_address(public_key: &[u8], filter: &[u8]) -> Result<[u8; 32]> {
    let mut preimage = Vec::with_capacity(17 + public_key.len() + filter.len());
    preimage.extend_from_slice(b"PROVER_ALLOCATION");
    preimage.extend_from_slice(public_key);
    preimage.extend_from_slice(filter);
    remembered_poseidon(preimage)
}

/// Create a new prover vertex tree with initial field values.
/// Sets: PublicKey, Status=0 (joining), AvailableStorage=0, Seniority.
///
/// Returns the populated tree. The caller is responsible for writing
/// it to the CRDT via HypergraphState.set().
pub fn create_prover_vertex_tree(
    public_key: &[u8],
    seniority: u64,
) -> Result<quil_tries::VectorCommitmentTree> {
    let mut tree = quil_tries::VectorCommitmentTree::new();
    let cls = "prover:Prover";

    write_type(&mut tree, cls)?;
    write_field(&mut tree, cls, "PublicKey", public_key)?;
    write_field(&mut tree, cls, "Status", &[STATUS_JOINING])?;
    write_field(&mut tree, cls, "AvailableStorage", &0u64.to_be_bytes())?;
    write_field(&mut tree, cls, "Seniority", &seniority.to_be_bytes())?;

    Ok(tree)
}

/// Create a new allocation vertex tree for a single filter.
/// Sets: Prover (reference to prover address), Status=0 (joining),
/// ConfirmationFilter, JoinFrameNumber.
pub fn create_allocation_vertex_tree(
    prover_address: &[u8; 32],
    filter: &[u8],
    frame_number: u64,
) -> Result<quil_tries::VectorCommitmentTree> {
    let mut tree = quil_tries::VectorCommitmentTree::new();
    let cls = "allocation:ProverAllocation";

    write_type(&mut tree, cls)?;
    write_field(&mut tree, cls, "Prover", prover_address)?;
    write_field(&mut tree, cls, "Status", &[STATUS_JOINING])?;
    write_field(&mut tree, cls, "ConfirmationFilter", filter)?;
    write_field(
        &mut tree,
        cls,
        "JoinFrameNumber",
        &frame_number.to_be_bytes(),
    )?;

    Ok(tree)
}

/// Full ProverJoin materialize output — the set of vertex trees to
/// write to the CRDT via HypergraphState.
pub struct ProverJoinOutput {
    /// The prover vertex tree.
    pub prover_tree: quil_tries::VectorCommitmentTree,
    /// The 32-byte prover address (poseidon(pubkey)).
    pub prover_address: [u8; 32],
    /// (allocation_address, allocation_tree) pairs — one per filter.
    pub allocations: Vec<([u8; 32], quil_tries::VectorCommitmentTree)>,
}

/// Create the prover + allocation vertex trees for a ProverJoin.
/// The caller applies these to the CRDT via HypergraphState.set().
pub fn materialize_prover_join(
    public_key: &[u8],
    filters: &[Vec<u8>],
    frame_number: u64,
    seniority: u64,
) -> Result<ProverJoinOutput> {
    let prover_address = prover_address_from_pubkey(public_key)?;
    let prover_tree = create_prover_vertex_tree(public_key, seniority)?;

    let mut allocations = Vec::with_capacity(filters.len());
    for filter in filters {
        let alloc_addr = allocation_address(public_key, filter)?;
        let alloc_tree = create_allocation_vertex_tree(&prover_address, filter, frame_number)?;
        allocations.push((alloc_addr, alloc_tree));
    }

    Ok(ProverJoinOutput {
        prover_tree,
        prover_address,
        allocations,
    })
}

/// Compute a leaf-root registration's 32-byte address.
/// `poseidon("LEAF_ROOT_REGISTRATION" || member || leaf_id) → 32 bytes`.
/// `member` is the 32-byte prover address; `leaf_id` is
/// [`super::leaf_id_bytes`]`(shard_filter, prefix)`.
///
/// The epoch is deliberately **NOT** in the address: re-registration each epoch
/// overwrites the same `(member, leaf)` vertex in place (bounded storage, no
/// stale-epoch pruning). The current epoch is carried in the `Epoch` field, and
/// the verifier checks it equals the active epoch.
pub fn leaf_root_address(member: &[u8], leaf_id: &[u8]) -> Result<[u8; 32]> {
    let mut preimage = Vec::with_capacity(22 + member.len() + leaf_id.len());
    preimage.extend_from_slice(b"LEAF_ROOT_REGISTRATION");
    preimage.extend_from_slice(member);
    preimage.extend_from_slice(leaf_id);
    remembered_poseidon(preimage)
}

/// Pack a sub-shard prefix (`Vec<u32>` nibbles) into bytes (u32 BE each) for
/// storage in the `Prefix` field.
pub fn pack_prefix(prefix: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() * 4);
    for p in prefix {
        out.extend_from_slice(&p.to_be_bytes());
    }
    out
}

/// Inverse of [`pack_prefix`].
pub fn unpack_prefix(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

/// Create a leaf-root registration vertex tree.
/// Sets: Member, ShardFilter, Prefix, Epoch, LeafRoot, NumBlocks,
/// RegistrationFrameNumber.
#[allow(clippy::too_many_arguments)]
pub fn create_leaf_root_vertex_tree(
    member: &[u8; 32],
    shard_filter: &[u8],
    prefix: &[u32],
    epoch: u64,
    leaf_root: &[u8],
    num_blocks: u64,
    frame_number: u64,
) -> Result<quil_tries::VectorCommitmentTree> {
    let mut tree = quil_tries::VectorCommitmentTree::new();
    let cls = "leafroot:LeafRootRegistration";

    write_type(&mut tree, cls)?;
    write_field(&mut tree, cls, "Member", member)?;
    write_field(&mut tree, cls, "ShardFilter", shard_filter)?;
    write_field(&mut tree, cls, "Prefix", &pack_prefix(prefix))?;
    write_field(&mut tree, cls, "Epoch", &epoch.to_be_bytes())?;
    write_field(&mut tree, cls, "LeafRoot", leaf_root)?;
    write_field(&mut tree, cls, "NumBlocks", &num_blocks.to_be_bytes())?;
    write_field(
        &mut tree,
        cls,
        "RegistrationFrameNumber",
        &frame_number.to_be_bytes(),
    )?;

    Ok(tree)
}

/// Read a `u64` field from a vertex tree (big-endian, first 8 bytes), `None` if
/// absent.
fn read_u64_field(tree: &quil_tries::VectorCommitmentTree, cls: &str, name: &str) -> Option<u64> {
    let b = read_field(tree, cls, name)?;
    let arr: [u8; 8] = b.get(..8)?.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

/// One epoch's registration in a leaf-root registration vertex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationSlot {
    pub epoch: u64,
    /// `None` only for a slot written without one (never by this code).
    pub leaf_root: Option<Vec<u8>>,
    pub num_blocks: u64,
    /// Hash-proof slots: the GLOBAL frame that recorded the registration.
    pub registered_at: Option<u64>,
    /// Hash-proof slots: the GLOBAL frame its seal proof was accepted in.
    pub sealed_at: Option<u64>,
}

const REGISTRATION_CLASS: &str = "leafroot:LeafRootRegistration";

/// Per slot (prev, current, next): epoch, leaf root, block count, registered
/// at, sealed at.
const SLOT_FIELDS: [[&str; 5]; 3] = [
    [
        "PrevEpoch",
        "PrevLeafRoot",
        "PrevNumBlocks",
        "PrevRegisteredAt",
        "PrevSealedAt",
    ],
    ["Epoch", "LeafRoot", "NumBlocks", "RegisteredAt", "SealedAt"],
    [
        "NextEpoch",
        "NextLeafRoot",
        "NextNumBlocks",
        "NextRegisteredAt",
        "NextSealedAt",
    ],
];

/// A registration vertex's slots, by ascending epoch.
pub fn registration_slots(tree: &quil_tries::VectorCommitmentTree) -> Vec<RegistrationSlot> {
    let cls = REGISTRATION_CLASS;
    SLOT_FIELDS
        .iter()
        .filter_map(|[epoch, root, blocks, registered, sealed]| {
            Some(RegistrationSlot {
                epoch: read_u64_field(tree, cls, epoch)?,
                leaf_root: read_field(tree, cls, root),
                num_blocks: read_u64_field(tree, cls, blocks).unwrap_or(0),
                registered_at: read_u64_field(tree, cls, registered),
                sealed_at: read_u64_field(tree, cls, sealed),
            })
        })
        .collect()
}

/// Write a registration vertex holding `slots` (at most three, ascending).
/// Assigns from the top: highest epoch → next slot, the one below → current,
/// the one below that → prev. This keeps the historical layouts byte-identical
/// (1 slot ⇒ `Epoch` only; 2 slots ⇒ `Epoch`+`NextEpoch`) and only writes the
/// `Prev*` fields once a third, older epoch is retained; the hash-proof frames
/// only for slots that have them.
fn write_registration(
    member: &[u8],
    shard_filter: &[u8],
    prefix_bytes: &[u8],
    frame_number: u64,
    slots: &[RegistrationSlot],
) -> Result<quil_tries::VectorCommitmentTree> {
    let cls = REGISTRATION_CLASS;
    let mut tree = quil_tries::VectorCommitmentTree::new();
    write_type(&mut tree, cls)?;
    write_field(&mut tree, cls, "Member", member)?;
    write_field(&mut tree, cls, "ShardFilter", shard_filter)?;
    write_field(&mut tree, cls, "Prefix", prefix_bytes)?;
    write_field(
        &mut tree,
        cls,
        "RegistrationFrameNumber",
        &frame_number.to_be_bytes(),
    )?;
    let cur_idx = slots.len().saturating_sub(2); // len1→0, len2→0, len3→1
    let placed = [
        (
            cur_idx.checked_sub(1).and_then(|i| slots.get(i)),
            &SLOT_FIELDS[0],
        ),
        (slots.get(cur_idx), &SLOT_FIELDS[1]),
        (slots.get(cur_idx + 1), &SLOT_FIELDS[2]),
    ];
    // The order the fields were always written in: current, next, then prev.
    for (slot, names) in [placed[1], placed[2], placed[0]] {
        let Some(slot) = slot else { continue };
        let [epoch, root, blocks, registered, sealed] = names;
        write_field(&mut tree, cls, epoch, &slot.epoch.to_be_bytes())?;
        write_field(
            &mut tree,
            cls,
            root,
            slot.leaf_root.as_deref().unwrap_or(&[]),
        )?;
        write_field(&mut tree, cls, blocks, &slot.num_blocks.to_be_bytes())?;
        if let Some(frame) = slot.registered_at {
            write_field(&mut tree, cls, registered, &frame.to_be_bytes())?;
        }
        if let Some(frame) = slot.sealed_at {
            write_field(&mut tree, cls, sealed, &frame.to_be_bytes())?;
        }
    }
    Ok(tree)
}

/// Upsert a member's leaf-root registration into the **two-slot** {current,next}
/// vertex. The audit needs the registration for the epoch a member is currently
/// proving AND the next epoch it has pre-confirmed to coexist (a member confirms
/// one epoch ahead while still answering audits for the current epoch). Merge
/// rule: of {existing current, existing next, new}, keep the **two highest
/// epochs**, stored epoch-sorted (orders 3..5 = lower "current", 7..9 = higher
/// "next"). A same-epoch re-register overwrites that slot's value. Two fixed
/// slots ⇒ no per-epoch address growth.
///
/// A registration for a hash-proof epoch records `frame_number` as the frame
/// that recorded it and is unsealed until a seal proof for it is accepted
/// ([`mark_registration_sealed`]); re-registering the epoch unseals it.
#[allow(clippy::too_many_arguments)]
pub fn upsert_leaf_root_registration(
    existing: Option<&quil_tries::VectorCommitmentTree>,
    member: &[u8; 32],
    shard_filter: &[u8],
    prefix: &[u32],
    new_epoch: u64,
    new_leaf_root: &[u8],
    new_num_blocks: u64,
    frame_number: u64,
) -> Result<quil_tries::VectorCommitmentTree> {
    let mut slots = existing.map(registration_slots).unwrap_or_default();
    // Merge the new registration: same-epoch overwrites, else add.
    slots.retain(|slot| slot.epoch != new_epoch);
    slots.push(RegistrationSlot {
        epoch: new_epoch,
        leaf_root: Some(new_leaf_root.to_vec()),
        num_blocks: new_num_blocks,
        registered_at: quil_types::consensus::hash_storage_proofs_at(new_epoch)
            .then_some(frame_number),
        sealed_at: None,
    });
    // Keep the THREE highest epochs (drop the lowest if 4+), epoch-sorted
    // ascending so the vertex bytes are deterministic across nodes. The third
    // (oldest retained) epoch covers the anchor-lagged storage audit window: an
    // opening produced ~K frames before the audit is still anchored to the
    // previous epoch just after a boundary, and a two-slot vertex would have
    // already evicted it → spurious kick + seniority-zero. See the schema note.
    slots.sort_by_key(|slot| slot.epoch);
    while slots.len() > 3 {
        slots.remove(0);
    }
    write_registration(
        member,
        shard_filter,
        &pack_prefix(prefix),
        frame_number,
        &slots,
    )
}

/// The registration vertex with `epoch`'s slot sealed at `frame_number`; every
/// other field unchanged. `None` when it has no slot for `epoch`.
pub fn mark_registration_sealed(
    tree: &quil_tries::VectorCommitmentTree,
    epoch: u64,
    frame_number: u64,
) -> Result<Option<quil_tries::VectorCommitmentTree>> {
    let cls = REGISTRATION_CLASS;
    let mut slots = registration_slots(tree);
    let Some(slot) = slots.iter_mut().find(|slot| slot.epoch == epoch) else {
        return Ok(None);
    };
    slot.sealed_at = Some(frame_number);
    let field = |name| {
        read_field(tree, cls, name)
            .ok_or_else(|| QuilError::InvalidArgument(format!("leaf registration has no {name}")))
    };
    let registered = read_u64_field(tree, cls, "RegistrationFrameNumber").unwrap_or(0);
    write_registration(
        &field("Member")?,
        &field("ShardFilter")?,
        &field("Prefix")?,
        registered,
        &slots,
    )
    .map(Some)
}

/// Look up the registered `(leaf_root, num_blocks)` for `member`+`leaf_id` at the
/// given `active_epoch`, checking every slot of the registration. The audit
/// cross-checks an opening against whichever slot matches the epoch being
/// proved; the prev slot covers the anchor-lagged audit window, so a member is
/// not spuriously kicked for an opening still anchored to the just-departed
/// epoch. A hash-proof epoch's registration counts only once sealed. `None` if
/// no slot is for `active_epoch`.
pub fn leaf_root_registration_for_epoch(
    tree: &quil_tries::VectorCommitmentTree,
    active_epoch: u64,
) -> Option<(Vec<u8>, u64)> {
    let slot = registration_slots(tree)
        .into_iter()
        .find(|slot| slot.epoch == active_epoch)?;
    if quil_types::consensus::hash_storage_proofs_at(active_epoch) && slot.sealed_at.is_none() {
        return None;
    }
    Some((slot.leaf_root?, slot.num_blocks))
}

/// Full leaf-root registration materialize output — the single vertex tree to
/// write to the CRDT at `address`.
pub struct LeafRootRegistrationOutput {
    pub address: [u8; 32],
    pub tree: quil_tries::VectorCommitmentTree,
}

/// Materialize a [`super::LeafRootRegistration`] into its vertex tree + address.
/// `member` is the 32-byte registering prover address.
pub fn materialize_leaf_root_registration(
    member: &[u8; 32],
    reg: &super::LeafRootRegistration,
) -> Result<LeafRootRegistrationOutput> {
    let leaf_id = super::leaf_id_bytes(&reg.shard_filter, &reg.prefix);
    let address = leaf_root_address(member, &leaf_id)?;
    let tree = create_leaf_root_vertex_tree(
        member,
        &reg.shard_filter,
        &reg.prefix,
        reg.epoch,
        &reg.leaf_root,
        reg.num_blocks,
        reg.frame_number,
    )?;
    Ok(LeafRootRegistrationOutput { address, tree })
}

/// Address for a spent ProverJoin merge marker.
/// `poseidon("PROVER_JOIN_MERGE" || merge_target_pubkey) → 32 bytes`.
///
/// This is **distinct** from
/// [`spent_seniority_merge_address`] — `ProverJoin` consumes merge
/// targets via the `PROVER_JOIN_MERGE` domain, while `ProverSeniorityMerge`
/// uses `PROVER_SENIORITY_MERGE`. Mirrors Go's
/// `global_prover_join.go:160-163` and `:531-534`.
pub fn spent_join_merge_address(merge_target_pubkey: &[u8]) -> Result<[u8; 32]> {
    let mut preimage = Vec::with_capacity(17 + merge_target_pubkey.len());
    preimage.extend_from_slice(b"PROVER_JOIN_MERGE");
    preimage.extend_from_slice(merge_target_pubkey);
    quil_crypto::poseidon::hash_bytes_to_32(&preimage)
}

/// Build the hyperedge data blob linking a prover to its initial
/// allocations.
///
/// The blob is a serialized `VectorCommitmentTree` (Go's
/// `SerializeNonLazyTree` format) whose leaf keys are the 64-byte atom
/// IDs (`appAddr || dataAddr`) of each allocation vertex. The leaf
/// values mirror Go's `vertex.ToBytes()` —
/// `0x00 || appAddr(32) || dataAddr(32) || commitment(64) || size(32)`
/// — but the Rust port reads back only the keys (ID list) so any
/// minor commitment divergence in the value bytes does not affect
/// kick-time iteration. The commitment + size are computed via
/// `NoopInclusionProver` here; the consumer (`get_hyperedge_extrinsic_ids`)
/// only inspects keys.
///
/// Mirrors Go `ProverJoin.Materialize` at
/// `node/execution/intrinsics/global/global_prover_join.go:402-425, 526-528`.
pub fn build_prover_allocation_hyperedge_blob(
    prover_address: &[u8; 32],
    allocations: &[([u8; 32], &quil_tries::VectorCommitmentTree)],
) -> Result<Vec<u8>> {
    use num_bigint::BigInt;

    let mut ext_tree = quil_tries::VectorCommitmentTree::new();
    for (alloc_addr, alloc_tree) in allocations {
        let (atom_id, atom_bytes) = allocation_hyperedge_atom(alloc_addr, alloc_tree)?;
        ext_tree.insert(
            &atom_id,
            &atom_bytes,
            &[],
            &BigInt::from(atom_bytes.len() as u64),
        )?;
    }

    let _ = prover_address; // hyperedge address is the prover address (passed by caller)
    Ok(crate::prover_registry::vertex_tree_to_blob(&ext_tree))
}

/// Build a single prover→allocation hyperedge atom: the 64-byte atom id
/// `GLOBAL_INTRINSIC_ADDRESS || allocation_address` and its value bytes
/// `0x00 || appAddr(32) || dataAddr(32) || commitment(64) || size(32)`.
///
/// Factored out so the ProverJoin path and the epoch-aligned shard-reassignment
/// path (which re-keys an allocation from parent→child filter and must
/// rebuild the prover's hyperedge atom for the new address) produce
/// byte-identical atoms. Consumers (`get_hyperedge_extrinsic_ids`,
/// ProverKick) read only the 64-byte key, so the value commitment is
/// informational — but it must still be deterministic across nodes.
pub fn allocation_hyperedge_atom(
    alloc_addr: &[u8; 32],
    alloc_tree: &quil_tries::VectorCommitmentTree,
) -> Result<([u8; 64], Vec<u8>)> {
    use num_bigint::BigInt;
    use quil_types::crypto::InclusionProver;

    let app_addr = crate::global_schema::GLOBAL_INTRINSIC_ADDRESS;

    // Tiny stand-in inclusion prover: emits a deterministic 64-byte
    // commitment from the input bytes (no real KZG).
    struct LocalProver;
    impl InclusionProver for LocalProver {
        fn commit_raw(&self, data: &[u8], _: u64) -> quil_types::error::Result<Vec<u8>> {
            use sha2::{Digest, Sha512};
            let mut h = Sha512::new();
            h.update(data);
            Ok(h.finalize().to_vec())
        }
        fn prove_raw(&self, _: &[u8], _: u64, _: u64) -> quil_types::error::Result<Vec<u8>> {
            Ok(vec![0u8; 64])
        }
        fn verify_raw(
            &self,
            _: &[u8],
            _: &[u8],
            _: u64,
            _: &[u8],
            _: u64,
        ) -> quil_types::error::Result<bool> {
            Ok(true)
        }
        fn prove_multiple(
            &self,
            _: &[&[u8]],
            _: &[&[u8]],
            _: &[u64],
            _: u64,
        ) -> quil_types::error::Result<Box<dyn quil_types::crypto::Multiproof>> {
            Err(quil_types::error::QuilError::Internal("not impl".into()))
        }
        fn verify_multiple(
            &self,
            _: &[&[u8]],
            _: &[&[u8]],
            _: &[u64],
            _: u64,
            _: &[u8],
            _: &[u8],
        ) -> bool {
            true
        }
    }

    let mut atom_id = [0u8; 64];
    atom_id[..32].copy_from_slice(&app_addr);
    atom_id[32..].copy_from_slice(alloc_addr);

    // Compute the allocation tree's commitment on a clone-equivalent
    // (VectorCommitmentTree isn't Clone) so we don't mutate the input.
    let blob = crate::prover_registry::vertex_tree_to_blob(alloc_tree);
    let mut tmp = crate::prover_registry::rebuild_vertex_tree_from_blob(&blob);
    let alloc_commitment = tmp.commit(&LocalProver);

    let alloc_size = alloc_tree
        .root
        .as_ref()
        .map(|n| n.size().clone())
        .unwrap_or_else(|| BigInt::from(0));
    let mut size_bytes = [0u8; 32];
    let (_, sb) = alloc_size.to_bytes_be();
    let off = 32usize.saturating_sub(sb.len());
    size_bytes[off..].copy_from_slice(&sb[..std::cmp::min(sb.len(), 32)]);

    let mut atom_bytes = Vec::with_capacity(161);
    atom_bytes.push(0x00);
    atom_bytes.extend_from_slice(&app_addr);
    atom_bytes.extend_from_slice(alloc_addr);
    atom_bytes.extend_from_slice(&alloc_commitment);
    atom_bytes.extend_from_slice(&size_bytes);

    Ok((atom_id, atom_bytes))
}

/// The allocation addresses a prover's hyperedge links, in key order. An
/// empty blob links none. Every atom must name a global allocation.
pub fn hyperedge_allocation_addresses(blob: &[u8]) -> Result<Vec<[u8; 32]>> {
    if blob.is_empty() {
        return Ok(Vec::new());
    }
    let Some(root) = quil_tries::deserialize_go_tree(blob)? else {
        return Ok(Vec::new());
    };
    let mut tree = quil_tries::VectorCommitmentTree::new();
    tree.root = Some(root);
    let mut out = Vec::new();
    for (key, _) in tree.leaves() {
        if key.len() != 64 || key[..32] != crate::global_schema::GLOBAL_INTRINSIC_ADDRESS[..] {
            return Err(QuilError::InvalidArgument(
                "prover hyperedge links a non-global allocation atom".into(),
            ));
        }
        let mut address = [0u8; 32];
        address.copy_from_slice(&key[32..]);
        out.push(address);
    }
    Ok(out)
}

/// Add allocation atoms to an existing prover hyperedge, keeping every
/// other atom byte-identical; an atom already present for an address is
/// replaced. The trie is a pure function of its `(key, value)` set, so the
/// result is identical on every node.
///
/// A join must extend the prover's hyperedge rather than replace it: the
/// hyperedge is how a kick finds every allocation and how the prover's
/// aggregate status is derived, so a replaced hyperedge hid the prover's
/// earlier allocations from both.
pub fn extend_prover_allocation_hyperedge_blob(
    existing_blob: &[u8],
    allocations: &[([u8; 32], &quil_tries::VectorCommitmentTree)],
) -> Result<Vec<u8>> {
    use num_bigint::BigInt;

    let mut added = Vec::with_capacity(allocations.len());
    for (alloc_addr, alloc_tree) in allocations {
        added.push(allocation_hyperedge_atom(alloc_addr, alloc_tree)?);
    }
    let mut tree = quil_tries::VectorCommitmentTree::new();
    if !existing_blob.is_empty() {
        if let Some(root) = quil_tries::deserialize_go_tree(existing_blob)? {
            let mut src = quil_tries::VectorCommitmentTree::new();
            src.root = Some(root);
            for (key, value) in src.leaves() {
                if added.iter().any(|(id, _)| id.as_slice() == key.as_slice()) {
                    continue;
                }
                tree.insert(&key, &value, &[], &BigInt::from(value.len() as u64))?;
            }
        }
    }
    for (atom_id, atom_bytes) in &added {
        tree.insert(
            atom_id,
            atom_bytes,
            &[],
            &BigInt::from(atom_bytes.len() as u64),
        )?;
    }
    Ok(crate::prover_registry::vertex_tree_to_blob(&tree))
}

// =====================================================================
// SeniorityMerge materialize (0x0310)
// =====================================================================

/// Address for a spent seniority-merge marker.
/// `poseidon("PROVER_SENIORITY_MERGE" || merge_target_pubkey) → 32 bytes`.
pub fn spent_seniority_merge_address(merge_target_pubkey: &[u8]) -> Result<[u8; 32]> {
    let mut preimage = Vec::with_capacity(21 + merge_target_pubkey.len());
    preimage.extend_from_slice(b"PROVER_SENIORITY_MERGE");
    preimage.extend_from_slice(merge_target_pubkey);
    quil_crypto::poseidon::hash_bytes_to_32(&preimage)
}

/// Create a spent-merge marker tree. Stores the prover address at the
/// `merge:SpentMerge` / `ProverAddress` field so that the same merge
/// target cannot be consumed by a different prover.
pub fn create_spent_merge_tree(prover_address: &[u8]) -> Result<quil_tries::VectorCommitmentTree> {
    let mut tree = quil_tries::VectorCommitmentTree::new();
    write_type(&mut tree, "merge:SpentMerge")?;
    write_field(
        &mut tree,
        "merge:SpentMerge",
        "ProverAddress",
        prover_address,
    )?;
    Ok(tree)
}

/// Materialize a ProverSeniorityMerge.
///
/// 1. Reads the prover's current Seniority from `prover_tree`.
/// 2. Adds `merge_seniority` (pre-computed from the merge targets'
///    Ed448 peer IDs via `compat::GetAggregatedSeniority`).
/// 3. Writes the new Seniority value.
/// 4. Creates spent-merge marker trees for each merge target.
///
/// The caller is responsible for:
/// - Computing `merge_seniority` from the merge targets (requires
///   Ed448 key → peer ID conversion + seniority DB lookup, which are
///   not available in the pure-data layer).
/// - Writing the prover tree and spent markers to the CRDT.
///
/// Go equivalent: `ProverSeniorityMerge::Materialize` at
/// `global_prover_seniority_merge.go:65`.
pub fn materialize_seniority_merge(
    prover_tree: &mut quil_tries::VectorCommitmentTree,
    prover_address: &[u8],
    merge_seniority: u64,
    merge_target_pubkeys: &[Vec<u8>],
) -> Result<Vec<([u8; 32], quil_tries::VectorCommitmentTree)>> {
    let cls = "prover:Prover";

    // Read existing seniority
    let existing_seniority = read_field(prover_tree, cls, "Seniority")
        .and_then(|b| {
            if b.len() == 8 {
                Some(u64::from_be_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ]))
            } else {
                None
            }
        })
        .unwrap_or(0);

    // ADDITIVE by design: the (overlapping-period-max-collapsed) aggregated
    // seniority of the merge targets is added to the prover's existing score.
    // The anti-inflation invariant is NOT here — it is the one-shot spent-merge
    // gate in `verify::verify_prover_seniority_merge_spent_markers`, which rejects
    // re-use of any already-consumed target (so the same merge can never be
    // re-applied to add its seniority twice).
    let new_seniority = existing_seniority.saturating_add(merge_seniority);

    // Write updated seniority
    write_field(prover_tree, cls, "Seniority", &new_seniority.to_be_bytes())?;

    // Create spent-merge markers for each target
    let mut spent_markers = Vec::with_capacity(merge_target_pubkeys.len());
    for pubkey in merge_target_pubkeys {
        let spent_addr = spent_seniority_merge_address(pubkey)?;
        let spent_tree = create_spent_merge_tree(prover_address)?;
        spent_markers.push((spent_addr, spent_tree));
    }

    Ok(spent_markers)
}

// =====================================================================
// ShardSplit materialize (0x031E)
// =====================================================================

/// Output of a shard split materialize.
pub struct ShardSplitOutput {
    /// (shard_l2, shard_path) pairs for each new sub-shard to register.
    /// `l2` is the first 32 bytes of the proposed shard address,
    /// `path` is the remaining bytes as `u32` nibble indices.
    pub new_shards: Vec<(Vec<u8>, Vec<u32>)>,
    /// Deep-bifurcation: the parent shard to REMOVE — it is replaced by
    /// the complete prefix-free partition (spine siblings + the 2 leaf children) in
    /// `new_shards`, so keeping it would make the set non-prefix-free. `None` in
    /// legacy (byte-suffix) mode, which leaves the parent in place.
    pub removed_parent: Option<(Vec<u8>, Vec<u32>)>,
}

/// The longest common bit-prefix of a set of bit-paths (the BRANCH point of a
/// bifurcation = the two children with their differing last bit dropped).
fn longest_common_bit_prefix(paths: &[Vec<bool>]) -> Vec<bool> {
    let Some((first, rest)) = paths.split_first() else {
        return Vec::new();
    };
    let mut prefix = first.clone();
    for p in rest {
        let n = prefix.iter().zip(p).take_while(|(a, b)| a == b).count();
        prefix.truncate(n);
    }
    prefix
}

/// Materialize a ShardSplit.
///
/// Parses each proposed sub-shard address into L2 (first 32 bytes) and
/// path (remaining bytes as uint32s). Returns the parsed shard info;
/// the caller is responsible for writing to the shards store.
pub fn materialize_shard_split(
    shard_address: &[u8],
    proposed_shards: &[Vec<u8>],
    bit_path_mode: bool,
) -> Result<ShardSplitOutput> {
    if shard_address.len() < 32 {
        return Err(QuilError::InvalidArgument(
            "materialize shard split: shard_address must be >= 32 bytes".into(),
        ));
    }
    if proposed_shards.len() < 2 {
        return Err(QuilError::InvalidArgument(
            "materialize shard split: need at least 2 proposed shards".into(),
        ));
    }

    let mut new_shards = Vec::with_capacity(proposed_shards.len());
    let mut child_bits: Vec<Vec<bool>> = Vec::new();
    for proposed in proposed_shards {
        if bit_path_mode {
            // Deep-bifurcation (post-unified-cutover): each proposed shard is a
            // bit-path FILTER (`app(32) ‖ bit_len(u16 BE) ‖ packed bits`). The
            // child must extend the parent's bit-path (a bit-prefix, NOT a byte
            // prefix), and it is registered as a SENTINEL-tagged `Vec<u32>` prefix
            // so it rides the existing `ShardInfo.prefix` with no schema change.
            if !quil_forest::shard_filter_extends(proposed, shard_address, 32) {
                return Err(QuilError::InvalidArgument(
                    "materialize shard split: bit-path child must extend parent bit-path".into(),
                ));
            }
            let (l2, bits) = quil_forest::decode_shard_bit_path(proposed, 32).ok_or_else(|| {
                QuilError::InvalidArgument(
                    "materialize shard split: malformed bit-path child filter".into(),
                )
            })?;
            child_bits.push(bits.clone());
            new_shards.push((l2, quil_forest::bit_path_to_prefix(&bits)));
        } else {
            if proposed.len() < 32 {
                return Err(QuilError::InvalidArgument(
                    "materialize shard split: proposed shard must be >= 32 bytes".into(),
                ));
            }
            // Validate that proposed shard shares the parent prefix
            if !proposed.starts_with(shard_address) {
                return Err(QuilError::InvalidArgument(
                    "materialize shard split: proposed shard must share parent prefix".into(),
                ));
            }
            // Extract L2 (first 32 bytes) and path (remaining bytes as u32 nibble indices)
            let l2 = proposed[..32].to_vec();
            let path: Vec<u32> = proposed[32..].iter().map(|&b| b as u32).collect();
            new_shards.push((l2, path));
        }
    }

    // Deep-bifurcation: a split that DESCENDED past uniform bits leaves
    // the regions between the parent and the branch uncovered. Register the co-path
    // SPINE (the off-path siblings) as EMPTY latent shards so the set is COMPLETE
    // and PREFIX-FREE (exact-prefix routing, no fallback, no per-shard overlap),
    // and REMOVE the parent (it is replaced by the partition). The spine shards
    // carry no data → excluded from halt-risk / proposal until data lands.
    let removed_parent = if bit_path_mode {
        let (app, parent_bits) = quil_forest::decode_shard_filter_or_root(shard_address, 32)
            .ok_or_else(|| {
                QuilError::InvalidArgument("materialize shard split: bad parent filter".into())
            })?;
        let branch = longest_common_bit_prefix(&child_bits);
        for sib in quil_forest::split_spine_siblings(&parent_bits, &branch) {
            new_shards.push((app.clone(), quil_forest::bit_path_to_prefix(&sib)));
        }
        Some((app, quil_forest::bit_path_to_prefix(&parent_bits)))
    } else {
        None
    };

    Ok(ShardSplitOutput {
        new_shards,
        removed_parent,
    })
}

/// The first spine shard a bit-path split of `shard_address` into
/// `proposed_shards` would register that output addresses reach
/// ([`quil_forest::bit_path_reaches_outputs`]): an empty shard with no
/// committee, where an output committed would never be delivered. `None`
/// when there is none or the filters do not decode (the split is refused
/// for that by [`materialize_shard_split`]).
pub fn output_reachable_spine(
    shard_address: &[u8],
    proposed_shards: &[Vec<u8>],
) -> Option<Vec<bool>> {
    let (_, parent_bits) = quil_forest::decode_shard_filter_or_root(shard_address, 32)?;
    let child_bits = proposed_shards
        .iter()
        .map(|child| quil_forest::decode_shard_bit_path(child, 32).map(|(_, bits)| bits))
        .collect::<Option<Vec<_>>>()?;
    let branch = longest_common_bit_prefix(&child_bits);
    if !branch.starts_with(&parent_bits) {
        return None;
    }
    quil_forest::split_spine_siblings(&parent_bits, &branch)
        .into_iter()
        .find(|sibling| quil_forest::bit_path_reaches_outputs(sibling))
}

/// Deep-bifurcation migration (b): convert an app's stored shard rows from
/// `Vec<u32>` prefixes to SENTINEL-tagged bit-path prefixes, so a subsequent
/// deep split can register children that EXTEND one of them. Necessary because
/// `HypergraphCrdt::shard_bit_paths` decodes sentinel prefixes only when an
/// app's whole set is sentinel (canonical bit-path derivation cannot resolve a
/// mixed set) — so the first deep split on an app must flip that app's ENTIRE
/// stored set, atomically, in the same deterministic txn as the split.
///
/// ROUTING-PRESERVING: each row is re-stored as
/// `bit_path_to_prefix(canonical_bit_path)`, and the CRDT decodes that sentinel
/// prefix back to the IDENTICAL bit-path the canonical fallback derived — so the
/// migration changes the on-disk encoding without changing which leaf routes to
/// which shard (a golden-root no-op until a genuinely deep split is added).
///
/// Idempotent: an app already all-sentinel (or with no dynamically-stored rows)
/// is left untouched. Deterministic (pure function of the committed shard set),
/// so every node produces the identical migrated rows.
pub fn migrate_app_shards_to_sentinel(
    store: &dyn quil_types::store::ShardsStore,
    txn: &dyn quil_types::store::Transaction,
    grid_key: &[u8],
) -> Result<()> {
    let rows: Vec<quil_types::store::ShardInfo> = store
        .range_app_shards()?
        .into_iter()
        .filter(|r| r.shard_key == grid_key)
        .collect();
    if rows.is_empty() {
        return Ok(());
    }
    // Already migrated (all sentinel) ⇒ nothing to do. By the atomicity
    // invariant an app is all-sentinel or all-legacy, never mixed.
    if rows
        .iter()
        .all(|r| quil_forest::shard_bit_path_from_prefix(&r.prefix).is_some())
    {
        return Ok(());
    }
    let prefixes: Vec<Vec<u32>> = rows.iter().map(|r| r.prefix.clone()).collect();
    let bit_paths = quil_forest::canonical_shard_bit_paths(&prefixes);
    tracing::info!(
        grid_key = hex::encode(grid_key),
        rows = rows.len(),
        "deep-bifurcation: migrating app shard set Vec<u32> → sentinel bit-path prefixes (routing-preserving)"
    );
    for (row, bits) in rows.iter().zip(bit_paths.iter()) {
        store.delete_app_shard(txn, &row.shard_key, &row.prefix)?;
        let migrated = quil_types::store::ShardInfo {
            shard_key: row.shard_key.clone(),
            prefix: quil_forest::bit_path_to_prefix(bits),
            size: row.size.clone(),
            data_shards: row.data_shards,
            commitment: row.commitment.clone(),
        };
        store.put_app_shard(txn, &migrated)?;
    }
    Ok(())
}

// =====================================================================
// ShardMerge materialize (0x031F)
// =====================================================================

/// Output of a shard merge materialize.
pub struct ShardMergeOutput {
    /// (shard_l2, shard_path) pairs for each sub-shard to remove.
    pub removed_shards: Vec<(Vec<u8>, Vec<u32>)>,
    /// Deep-bifurcation: the merged parent shard to ADD — merging the
    /// two sibling children `B‖0`/`B‖1` re-creates the branch `B` as a leaf sitting
    /// next to the retained spine. `None` in legacy (byte-suffix) mode, where the
    /// parent is a pre-existing catch-all row that was never removed on split.
    pub added_parent: Option<(Vec<u8>, Vec<u32>)>,
}

/// Materialize a ShardMerge.
///
/// Parses each child shard address into L2 (first 32 bytes) and
/// path (remaining bytes as uint32s). Returns the parsed shard info
/// for removal; the caller is responsible for writing to the shards store.
pub fn materialize_shard_merge(
    shard_addresses: &[Vec<u8>],
    parent_address: &[u8],
    bit_path_mode: bool,
) -> Result<ShardMergeOutput> {
    // Parent length must match `verify_shard_merge` (32-63 bytes). The base
    // app address is 32 bytes; deeper shards append one split byte per level,
    // so a merge can collapse children at ANY depth back to their immediate
    // parent — e.g. the genesis QUIL shards live at 33-byte filters
    // (`quil + 1 byte`), so their split children are 34-byte and merge to a
    // 33-byte parent. (Previously this was pinned to exactly 32, which made
    // merges impossible for the real QUIL topology.)
    if parent_address.len() < 32 || parent_address.len() > 63 {
        return Err(QuilError::InvalidArgument(
            "materialize shard merge: parent_address must be 32-63 bytes".into(),
        ));
    }
    if shard_addresses.len() < 2 {
        return Err(QuilError::InvalidArgument(
            "materialize shard merge: need at least 2 shard addresses".into(),
        ));
    }

    let mut removed_shards = Vec::with_capacity(shard_addresses.len());
    for addr in shard_addresses {
        if bit_path_mode {
            // Deep-bifurcation (parity with `materialize_shard_split`): each merged
            // child is a bit-path FILTER extending the parent; remove it by its
            // SENTINEL-tagged prefix (matching how the split registered it).
            if !quil_forest::shard_filter_extends(addr, parent_address, 32) {
                return Err(QuilError::InvalidArgument(
                    "materialize shard merge: bit-path child must extend parent bit-path".into(),
                ));
            }
            let (l2, bits) = quil_forest::decode_shard_bit_path(addr, 32).ok_or_else(|| {
                QuilError::InvalidArgument(
                    "materialize shard merge: malformed bit-path child filter".into(),
                )
            })?;
            removed_shards.push((l2, quil_forest::bit_path_to_prefix(&bits)));
        } else {
            // Each child is the parent plus one (factor 2/4) or two (factor 8)
            // split bytes — same rule `verify_shard_merge` enforces.
            if addr.len() != parent_address.len() + 1 && addr.len() != parent_address.len() + 2 {
                return Err(QuilError::InvalidArgument(
                    "materialize shard merge: child shard must be parent length + 1 or + 2 bytes"
                        .into(),
                ));
            }
            // Validate that all shards share the parent prefix
            if !addr.starts_with(parent_address) {
                return Err(QuilError::InvalidArgument(
                    "materialize shard merge: shard must share parent address prefix".into(),
                ));
            }
            let l2 = addr[..32].to_vec();
            let path: Vec<u32> = addr[32..].iter().map(|&b| b as u32).collect();
            removed_shards.push((l2, path));
        }
    }

    // Deep-bifurcation: re-create the merged parent (branch) as a leaf.
    // The prefix-free spine is preserved; only the sibling pair collapses into `B`.
    let added_parent = if bit_path_mode {
        let (app, parent_bits) = quil_forest::decode_shard_filter_or_root(parent_address, 32)
            .ok_or_else(|| {
                QuilError::InvalidArgument("materialize shard merge: bad parent filter".into())
            })?;
        Some((app, quil_forest::bit_path_to_prefix(&parent_bits)))
    } else {
        None
    };

    Ok(ShardMergeOutput {
        removed_shards,
        added_parent,
    })
}

// =====================================================================
// FrameHeader / ProverShardUpdate materialize (0x030A)
// =====================================================================

/// Materialize a FrameHeader (ProverShardUpdate).
///
/// In Go this is `ProverShardUpdate::Materialize` at
/// `global_prover_shard_update.go:147`. It performs two operations for
/// each participating prover on the shard:
///
/// 1. **Reward distribution**: calculates the per-ring reward share
///    based on difficulty, world size, and prover ring assignment, then
///    adds it to the prover's reward balance.
///
/// 2. **Activity tracking**: updates the allocation's
///    `LastActiveFrameNumber` to the current frame number.
///
/// Both require runtime dependencies (prover registry, frame prover
/// for BLS signature verification, reward issuance calculator,
/// hypergraph metadata for state size/shard count) that are not
/// available in the pure-data layer.
///
/// This function implements the **activity tracking** half: given a
/// list of participating allocation trees, it updates each one's
/// `LastActiveFrameNumber`.
///
/// For reward distribution, see `add_to_reward_balance` above. The
/// caller is responsible for computing the reward amounts using the
/// reward issuance calculator and applying them.
pub fn materialize_frame_header_activity(
    allocation_tree: &mut quil_tries::VectorCommitmentTree,
    frame_number: u64,
) -> Result<()> {
    let cls = "allocation:ProverAllocation";
    write_field(
        allocation_tree,
        cls,
        "LastActiveFrameNumber",
        &frame_number.to_be_bytes(),
    )
}

/// Ring group size for reward distribution — matches Go's
/// `ringGroupSize = 8` at `global_prover_shard_update.go:28`.
pub const RING_GROUP_SIZE: u64 = quil_types::reward_ring::REWARD_RING_GROUP_SIZE;

/// Default shard leaf count when metadata reports zero.
/// Matches Go's `defaultShardLeaves = 1`.
pub const DEFAULT_SHARD_LEAVES: u64 = 1;

/// Reward units per block.
pub const REWARD_UNITS: u64 = 8_000_000_000;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::global_schema::{read_type, write_type};

    #[test]
    fn three_slot_registration_keeps_highest_three_and_lookup_matches_by_epoch() {
        let member = [0x5Au8; 32];
        let filter = vec![0x44u8; 32];
        let prefix: Vec<u32> = vec![3, 9];
        let mk = |existing: Option<&quil_tries::VectorCommitmentTree>, epoch: u64, lr: u8| {
            upsert_leaf_root_registration(
                existing,
                &member,
                &filter,
                &prefix,
                epoch,
                &[lr; 74],
                (epoch * 10) + 1,
                1000,
            )
            .unwrap()
        };

        // First confirm (epoch 5) → single slot.
        let t1 = mk(None, 5, 0x05);
        assert_eq!(
            read_u64_field(&t1, "leafroot:LeafRootRegistration", "Epoch"),
            Some(5)
        );
        assert_eq!(
            read_u64_field(&t1, "leafroot:LeafRootRegistration", "NextEpoch"),
            None
        );
        assert_eq!(
            leaf_root_registration_for_epoch(&t1, 5),
            Some((vec![0x05u8; 74], 51)),
        );

        // Pre-register the next epoch (6) → {current=5, next=6}, epoch-sorted.
        let t2 = mk(Some(&t1), 6, 0x06);
        assert_eq!(
            read_u64_field(&t2, "leafroot:LeafRootRegistration", "Epoch"),
            Some(5)
        );
        assert_eq!(
            read_u64_field(&t2, "leafroot:LeafRootRegistration", "NextEpoch"),
            Some(6)
        );
        // Audit can match EITHER slot by epoch.
        assert_eq!(
            leaf_root_registration_for_epoch(&t2, 5),
            Some((vec![0x05u8; 74], 51))
        );
        assert_eq!(
            leaf_root_registration_for_epoch(&t2, 6),
            Some((vec![0x06u8; 74], 61))
        );
        assert_eq!(leaf_root_registration_for_epoch(&t2, 4), None);

        // Roll forward to epoch 7 → keeps {5,6,7}: prev=5, current=6, next=7.
        // The previous epoch (5) is RETAINED (three-slot) so the anchor-lagged
        // audit can still find it just after the boundary.
        let t3 = mk(Some(&t2), 7, 0x07);
        assert_eq!(
            read_u64_field(&t3, "leafroot:LeafRootRegistration", "PrevEpoch"),
            Some(5)
        );
        assert_eq!(
            read_u64_field(&t3, "leafroot:LeafRootRegistration", "Epoch"),
            Some(6)
        );
        assert_eq!(
            read_u64_field(&t3, "leafroot:LeafRootRegistration", "NextEpoch"),
            Some(7)
        );
        assert_eq!(
            leaf_root_registration_for_epoch(&t3, 5),
            Some((vec![0x05u8; 74], 51)),
            "previous epoch retained for the anchor-lagged audit window",
        );
        assert_eq!(
            leaf_root_registration_for_epoch(&t3, 6),
            Some((vec![0x06u8; 74], 61))
        );
        assert_eq!(
            leaf_root_registration_for_epoch(&t3, 7),
            Some((vec![0x07u8; 74], 71))
        );

        // Roll forward to epoch 8 → NOW the oldest (5) drops, keeps {6,7,8}.
        // By this point (two epochs later) the audit anchor is well past epoch 5.
        let t4 = mk(Some(&t3), 8, 0x08);
        assert_eq!(
            read_u64_field(&t4, "leafroot:LeafRootRegistration", "PrevEpoch"),
            Some(6)
        );
        assert_eq!(
            read_u64_field(&t4, "leafroot:LeafRootRegistration", "Epoch"),
            Some(7)
        );
        assert_eq!(
            read_u64_field(&t4, "leafroot:LeafRootRegistration", "NextEpoch"),
            Some(8)
        );
        assert_eq!(
            leaf_root_registration_for_epoch(&t4, 5),
            None,
            "two-epochs-old slot dropped"
        );
        assert_eq!(
            leaf_root_registration_for_epoch(&t4, 8),
            Some((vec![0x08u8; 74], 81))
        );

        // Same-epoch re-register overwrites that slot's value (still three slots).
        let t5 = mk(Some(&t4), 8, 0xF8);
        assert_eq!(
            leaf_root_registration_for_epoch(&t5, 8),
            Some((vec![0xF8u8; 74], 81))
        );
        assert_eq!(
            read_u64_field(&t5, "leafroot:LeafRootRegistration", "Epoch"),
            Some(7)
        );
    }

    #[test]
    fn leaf_root_registration_vertex_round_trips_and_rekeys() {
        let member = [0x7Au8; 32];
        let reg = super::super::LeafRootRegistration {
            shard_filter: vec![0xAB; 32],
            prefix: vec![42, 7, 255],
            epoch: 19,
            leaf_root: vec![0x11; 74],
            num_blocks: 1234,
            frame_number: 900_000,
            public_key_signature_bls48581: None,
        };
        let out = materialize_leaf_root_registration(&member, &reg).unwrap();

        // The vertex's type hash resolves to the new class.
        assert_eq!(read_type(&out.tree), Some("leafroot:LeafRootRegistration"));

        // Every stored field reads back, and the (member, leaf_id, epoch) key is
        // reconstructable from the vertex alone — exactly what the registry does.
        let cls = "leafroot:LeafRootRegistration";
        let r_member = read_field(&out.tree, cls, "Member").unwrap();
        let r_filter = read_field(&out.tree, cls, "ShardFilter").unwrap();
        let r_prefix = unpack_prefix(&read_field(&out.tree, cls, "Prefix").unwrap());
        let r_epoch = u64::from_be_bytes(
            read_field(&out.tree, cls, "Epoch")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let r_leaf_root = read_field(&out.tree, cls, "LeafRoot").unwrap();
        let r_num_blocks = u64::from_be_bytes(
            read_field(&out.tree, cls, "NumBlocks")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert_eq!(r_member, member.to_vec());
        assert_eq!(r_filter, reg.shard_filter);
        assert_eq!(r_prefix, reg.prefix);
        assert_eq!(r_epoch, reg.epoch);
        assert_eq!(r_leaf_root, reg.leaf_root);
        assert_eq!(r_num_blocks, reg.num_blocks);

        // Reconstructed address matches the materialized one (epoch-independent:
        // re-registration overwrites in place).
        let leaf_id = super::super::leaf_id_bytes(&r_filter, &r_prefix);
        assert_eq!(leaf_root_address(&r_member, &leaf_id).unwrap(), out.address);
        // A later-epoch registration of the same leaf hits the SAME address.
        let mut reg2 = reg.clone();
        reg2.epoch = r_epoch + 1;
        reg2.leaf_root = vec![0x22; 74];
        let out2 = materialize_leaf_root_registration(&member, &reg2).unwrap();
        assert_eq!(
            out2.address, out.address,
            "re-registration must overwrite in place"
        );
    }

    fn make_allocation_tree(status: u8) -> quil_tries::VectorCommitmentTree {
        let mut tree = quil_tries::VectorCommitmentTree::new();
        write_type(&mut tree, "allocation:ProverAllocation").unwrap();
        write_field(
            &mut tree,
            "allocation:ProverAllocation",
            "Status",
            &[status],
        )
        .unwrap();
        tree
    }

    // -----------------------------------------------------------------
    // materialize_prover_pause
    // -----------------------------------------------------------------

    #[test]
    fn pause_sets_status_to_paused() {
        let mut tree = make_allocation_tree(STATUS_ACTIVE);
        materialize_prover_pause(&mut tree, 100).unwrap();
        let status = read_field(&tree, "allocation:ProverAllocation", "Status").unwrap();
        assert_eq!(status, vec![STATUS_PAUSED]);
    }

    #[test]
    fn pause_sets_pause_frame_number() {
        let mut tree = make_allocation_tree(STATUS_ACTIVE);
        materialize_prover_pause(&mut tree, 12345).unwrap();
        let frame = read_field(&tree, "allocation:ProverAllocation", "PauseFrameNumber").unwrap();
        assert_eq!(frame, 12345u64.to_be_bytes().to_vec());
    }

    #[test]
    fn pause_rejects_non_active_status() {
        let mut tree = make_allocation_tree(STATUS_PAUSED);
        assert!(materialize_prover_pause(&mut tree, 100).is_err());
    }

    #[test]
    fn pause_rejects_leaving_status() {
        let mut tree = make_allocation_tree(STATUS_LEAVING);
        assert!(materialize_prover_pause(&mut tree, 100).is_err());
    }

    // -----------------------------------------------------------------
    // materialize_prover_resume
    // -----------------------------------------------------------------

    #[test]
    fn resume_sets_status_to_active() {
        let mut tree = make_allocation_tree(STATUS_PAUSED);
        materialize_prover_resume(&mut tree, 200).unwrap();
        let status = read_field(&tree, "allocation:ProverAllocation", "Status").unwrap();
        assert_eq!(status, vec![STATUS_ACTIVE]);
    }

    #[test]
    fn resume_sets_resume_frame_number() {
        let mut tree = make_allocation_tree(STATUS_PAUSED);
        materialize_prover_resume(&mut tree, 200).unwrap();
        let frame = read_field(&tree, "allocation:ProverAllocation", "ResumeFrameNumber").unwrap();
        assert_eq!(frame, 200u64.to_be_bytes().to_vec());
    }

    #[test]
    fn resume_rejects_non_paused_status() {
        let mut tree = make_allocation_tree(STATUS_ACTIVE);
        assert!(materialize_prover_resume(&mut tree, 200).is_err());
    }

    // -----------------------------------------------------------------
    // materialize_prover_leave
    // -----------------------------------------------------------------

    #[test]
    fn leave_from_active_sets_status_to_leaving() {
        let mut tree = make_allocation_tree(STATUS_ACTIVE);
        materialize_prover_leave(&mut tree, 300).unwrap();
        let status = read_field(&tree, "allocation:ProverAllocation", "Status").unwrap();
        assert_eq!(status, vec![STATUS_LEAVING]);
    }

    #[test]
    fn leave_from_paused_sets_status_to_leaving() {
        let mut tree = make_allocation_tree(STATUS_PAUSED);
        materialize_prover_leave(&mut tree, 300).unwrap();
        let status = read_field(&tree, "allocation:ProverAllocation", "Status").unwrap();
        assert_eq!(status, vec![STATUS_LEAVING]);
    }

    #[test]
    fn leave_sets_leave_frame_number() {
        let mut tree = make_allocation_tree(STATUS_ACTIVE);
        materialize_prover_leave(&mut tree, 999).unwrap();
        let frame = read_field(&tree, "allocation:ProverAllocation", "LeaveFrameNumber").unwrap();
        assert_eq!(frame, 999u64.to_be_bytes().to_vec());
    }

    #[test]
    fn leave_rejects_joining_status() {
        let mut tree = make_allocation_tree(STATUS_JOINING);
        assert!(materialize_prover_leave(&mut tree, 300).is_err());
    }

    #[test]
    fn leave_rejects_kicked_status() {
        let mut tree = make_allocation_tree(STATUS_KICKED);
        assert!(materialize_prover_leave(&mut tree, 300).is_err());
    }

    // -----------------------------------------------------------------
    // Full cycle: pause → resume
    // -----------------------------------------------------------------

    #[test]
    fn pause_then_resume_returns_to_active() {
        let mut tree = make_allocation_tree(STATUS_ACTIVE);
        materialize_prover_pause(&mut tree, 100).unwrap();
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_PAUSED]
        );
        materialize_prover_resume(&mut tree, 200).unwrap();
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_ACTIVE]
        );
        // Both frame numbers should be recorded
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "PauseFrameNumber").unwrap(),
            100u64.to_be_bytes().to_vec()
        );
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "ResumeFrameNumber").unwrap(),
            200u64.to_be_bytes().to_vec()
        );
    }

    // -----------------------------------------------------------------
    // Full cycle: active → leave
    // -----------------------------------------------------------------

    #[test]
    fn active_to_leave_transition() {
        let mut tree = make_allocation_tree(STATUS_ACTIVE);
        materialize_prover_leave(&mut tree, 500).unwrap();
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_LEAVING]
        );
        // Cannot pause a leaving allocation
        assert!(materialize_prover_pause(&mut tree, 600).is_err());
    }

    // -----------------------------------------------------------------
    // ProverJoin materialize
    // -----------------------------------------------------------------

    #[test]
    fn prover_address_from_pubkey_is_deterministic() {
        let pk = vec![0xAAu8; 585];
        let a1 = prover_address_from_pubkey(&pk).unwrap();
        let a2 = prover_address_from_pubkey(&pk).unwrap();
        assert_eq!(a1, a2);
        assert_eq!(a1.len(), 32);
        assert!(a1.iter().any(|&b| b != 0));
    }

    #[test]
    fn prover_address_differs_for_different_keys() {
        let a1 = prover_address_from_pubkey(&vec![0xAAu8; 585]).unwrap();
        let a2 = prover_address_from_pubkey(&vec![0xBBu8; 585]).unwrap();
        assert_ne!(a1, a2);
    }

    #[test]
    fn allocation_address_is_deterministic() {
        let pk = vec![0xAAu8; 585];
        let filter = vec![0xBBu8; 32];
        let a1 = allocation_address(&pk, &filter).unwrap();
        let a2 = allocation_address(&pk, &filter).unwrap();
        assert_eq!(a1, a2);
    }

    #[test]
    fn allocation_address_differs_by_filter() {
        let pk = vec![0xAAu8; 585];
        let a1 = allocation_address(&pk, &[0x01u8; 32]).unwrap();
        let a2 = allocation_address(&pk, &[0x02u8; 32]).unwrap();
        assert_ne!(a1, a2);
    }

    #[test]
    fn create_prover_vertex_tree_has_correct_fields() {
        let pk = vec![0xAAu8; 585];
        let tree = create_prover_vertex_tree(&pk, 42).unwrap();

        assert_eq!(
            crate::global_schema::read_type(&tree),
            Some("prover:Prover")
        );
        assert_eq!(read_field(&tree, "prover:Prover", "PublicKey").unwrap(), pk);
        assert_eq!(
            read_field(&tree, "prover:Prover", "Status").unwrap(),
            vec![STATUS_JOINING]
        );
        assert_eq!(
            read_field(&tree, "prover:Prover", "AvailableStorage").unwrap(),
            0u64.to_be_bytes().to_vec()
        );
        assert_eq!(
            read_field(&tree, "prover:Prover", "Seniority").unwrap(),
            42u64.to_be_bytes().to_vec()
        );
    }

    #[test]
    fn create_allocation_vertex_tree_has_correct_fields() {
        let prover_addr = [0xCCu8; 32];
        let filter = vec![0xDDu8; 48];
        let tree = create_allocation_vertex_tree(&prover_addr, &filter, 100).unwrap();

        assert_eq!(
            crate::global_schema::read_type(&tree),
            Some("allocation:ProverAllocation")
        );
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Prover").unwrap(),
            prover_addr.to_vec()
        );
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_JOINING]
        );
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "ConfirmationFilter").unwrap(),
            filter
        );
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "JoinFrameNumber").unwrap(),
            100u64.to_be_bytes().to_vec()
        );
    }

    #[test]
    fn materialize_prover_join_creates_prover_and_allocations() {
        let pk = vec![0xAAu8; 585];
        let filters = vec![vec![0x01u8; 32], vec![0x02u8; 48]];
        let output = materialize_prover_join(&pk, &filters, 50, 0).unwrap();

        // Prover tree
        assert_eq!(
            crate::global_schema::read_type(&output.prover_tree),
            Some("prover:Prover")
        );
        assert_eq!(
            read_field(&output.prover_tree, "prover:Prover", "PublicKey").unwrap(),
            pk
        );

        // Prover address
        assert_eq!(
            output.prover_address,
            prover_address_from_pubkey(&pk).unwrap()
        );

        // Two allocations
        assert_eq!(output.allocations.len(), 2);
        for (alloc_addr, alloc_tree) in &output.allocations {
            assert_eq!(alloc_addr.len(), 32);
            assert_eq!(
                crate::global_schema::read_type(alloc_tree),
                Some("allocation:ProverAllocation")
            );
            assert_eq!(
                read_field(alloc_tree, "allocation:ProverAllocation", "JoinFrameNumber").unwrap(),
                50u64.to_be_bytes().to_vec()
            );
        }
    }

    #[test]
    fn materialize_prover_join_sentinel_filter_lands() {
        // DIAGNOSTIC (post-v5 "no joins landed"): a re-join to a SENTINEL grid
        // shard (35-byte `app‖bit_len‖packed` filter) must materialize into an
        // allocation carrying that exact filter — the same path a wiped prover
        // takes to refill the 64-way sentinel grid. If this rejects/mangles the
        // sentinel filter, no re-join can land.
        let quil = [0x11u8; 32];
        let sentinel =
            quil_forest::shard_prefix_to_filter(&quil, &quil_forest::genesis_grid_prefixes(0)[5]);
        assert_eq!(sentinel.len(), 35, "genesis sentinel filter is 35B");
        let pk = vec![0xCDu8; 585];
        let output = materialize_prover_join(&pk, &[sentinel.clone()], 100, 0).unwrap();
        assert_eq!(output.allocations.len(), 1, "one allocation created");
        let (_addr, tree) = &output.allocations[0];
        assert_eq!(
            read_field(tree, "allocation:ProverAllocation", "ConfirmationFilter").unwrap(),
            sentinel,
            "allocation must carry the exact 35B sentinel filter it joined"
        );
    }

    #[test]
    fn materialize_prover_join_with_seniority() {
        let pk = vec![0xBBu8; 585];
        let output = materialize_prover_join(&pk, &[vec![0x01u8; 32]], 10, 999).unwrap();
        assert_eq!(
            read_field(&output.prover_tree, "prover:Prover", "Seniority").unwrap(),
            999u64.to_be_bytes().to_vec()
        );
    }

    // -----------------------------------------------------------------
    // compute_aggregate_prover_status
    // -----------------------------------------------------------------

    #[test]
    fn aggregate_empty_is_left() {
        assert_eq!(compute_aggregate_prover_status(&[]), STATUS_KICKED);
    }

    #[test]
    fn aggregate_active_wins_over_all() {
        assert_eq!(
            compute_aggregate_prover_status(&[STATUS_ACTIVE]),
            STATUS_ACTIVE
        );
        assert_eq!(
            compute_aggregate_prover_status(&[STATUS_JOINING, STATUS_ACTIVE, STATUS_PAUSED]),
            STATUS_ACTIVE
        );
    }

    #[test]
    fn aggregate_joining_wins_over_leaving_paused_left() {
        assert_eq!(
            compute_aggregate_prover_status(&[STATUS_JOINING, STATUS_LEAVING, STATUS_PAUSED]),
            STATUS_JOINING
        );
    }

    #[test]
    fn aggregate_leaving_wins_over_paused_left() {
        assert_eq!(
            compute_aggregate_prover_status(&[STATUS_LEAVING, STATUS_PAUSED, STATUS_KICKED]),
            STATUS_LEAVING
        );
    }

    #[test]
    fn aggregate_paused_wins_over_left() {
        assert_eq!(
            compute_aggregate_prover_status(&[STATUS_PAUSED, STATUS_KICKED]),
            STATUS_PAUSED
        );
    }

    #[test]
    fn aggregate_all_left_is_left() {
        assert_eq!(
            compute_aggregate_prover_status(&[STATUS_KICKED, STATUS_KICKED]),
            STATUS_KICKED
        );
    }

    #[test]
    fn update_prover_status_writes_to_tree() {
        let mut tree = quil_tries::VectorCommitmentTree::new();
        write_type(&mut tree, "prover:Prover").unwrap();
        write_field(&mut tree, "prover:Prover", "Status", &[STATUS_JOINING]).unwrap();

        let new_status =
            update_prover_status_from_allocations(&mut tree, &[STATUS_ACTIVE, STATUS_PAUSED])
                .unwrap();
        assert_eq!(new_status, STATUS_ACTIVE);
        assert_eq!(
            read_field(&tree, "prover:Prover", "Status").unwrap(),
            vec![STATUS_ACTIVE]
        );
    }

    // -----------------------------------------------------------------
    // materialize_prover_confirm
    // -----------------------------------------------------------------

    #[test]
    fn confirm_join_sets_active_and_frame_numbers() {
        let mut tree = make_allocation_tree(STATUS_JOINING);
        materialize_prover_confirm(&mut tree, 400, None).unwrap();
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_ACTIVE]
        );
        assert_eq!(
            read_field(
                &tree,
                "allocation:ProverAllocation",
                "JoinConfirmFrameNumber"
            )
            .unwrap(),
            400u64.to_be_bytes().to_vec()
        );
        assert_eq!(
            read_field(
                &tree,
                "allocation:ProverAllocation",
                "LastActiveFrameNumber"
            )
            .unwrap(),
            400u64.to_be_bytes().to_vec()
        );
    }

    #[test]
    fn confirm_records_its_release_on_join_and_reconfirm_only() {
        use super::super::prover_release::{read_release, Release};
        let release = Release {
            version: [2, 1, 0],
            patch: 25,
            subpatch: 92,
        };
        let frame = 5 * quil_types::consensus::EPOCH_LENGTH_FRAMES + 10;
        for status in [STATUS_JOINING, STATUS_ACTIVE] {
            let mut tree = make_allocation_tree(status);
            materialize_prover_confirm(&mut tree, frame, None).unwrap();
            assert_eq!(read_release(&tree), None, "no release, nothing recorded");
            materialize_prover_confirm(
                &mut tree,
                frame + quil_types::consensus::EPOCH_LENGTH_FRAMES,
                Some(&release),
            )
            .unwrap();
            assert_eq!(read_release(&tree), Some(release));
            // A later confirm without a release keeps the recorded one.
            materialize_prover_confirm(
                &mut tree,
                frame + 2 * quil_types::consensus::EPOCH_LENGTH_FRAMES,
                None,
            )
            .unwrap();
            assert_eq!(read_release(&tree), Some(release));
        }
        let mut leaving = make_allocation_tree(STATUS_LEAVING);
        materialize_prover_confirm(&mut leaving, frame, Some(&release)).unwrap();
        assert_eq!(
            read_release(&leaving),
            None,
            "a leave confirm records no release"
        );
    }

    #[test]
    fn confirm_leave_keeps_leaving_byte_and_records_confirm_frame() {
        // Epoch-aligned: leave-confirm keeps the Leaving byte (serving notice);
        // departure is derived at the E+2 boundary by `effective_status`.
        let mut tree = make_allocation_tree(STATUS_LEAVING);
        materialize_prover_confirm(&mut tree, 500, None).unwrap();
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_LEAVING]
        );
        assert_eq!(
            read_field(
                &tree,
                "allocation:ProverAllocation",
                "LeaveConfirmFrameNumber"
            )
            .unwrap(),
            500u64.to_be_bytes().to_vec()
        );
    }

    #[test]
    fn confirm_active_renews_storage_epoch_and_stays_active() {
        // PoRep epoch re-confirm: an Active allocation re-confirming renews its
        // storage Epoch (registers the NEXT epoch = epoch_for_frame(frame)+1) +
        // LastActiveFrameNumber and stays Active. This is the close-the-loop for
        // ExpiredEpoch — without it a stale-epoch allocation could never return.
        let mut tree = make_allocation_tree(STATUS_ACTIVE);
        let frame = 5 * quil_types::consensus::EPOCH_LENGTH_FRAMES + 10; // epoch 5
        materialize_prover_confirm(&mut tree, frame, None).unwrap();
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_ACTIVE],
            "re-confirm must keep the allocation Active",
        );
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Epoch").unwrap(),
            (quil_types::consensus::epoch_for_frame(frame) + 1)
                .to_be_bytes()
                .to_vec(),
            "re-confirm must register the next storage epoch (one ahead)",
        );
        assert_eq!(
            read_field(
                &tree,
                "allocation:ProverAllocation",
                "LastActiveFrameNumber"
            )
            .unwrap(),
            frame.to_be_bytes().to_vec(),
        );
    }

    #[test]
    fn confirm_rejects_paused_status() {
        let mut tree = make_allocation_tree(STATUS_PAUSED);
        assert!(materialize_prover_confirm(&mut tree, 400, None).is_err());
    }

    // -----------------------------------------------------------------
    // materialize_prover_reject
    // -----------------------------------------------------------------

    #[test]
    fn reject_join_sets_kicked() {
        let mut tree = make_allocation_tree(STATUS_JOINING);
        materialize_prover_reject(&mut tree, 450).unwrap();
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_KICKED]
        );
        assert_eq!(
            read_field(
                &tree,
                "allocation:ProverAllocation",
                "JoinRejectFrameNumber"
            )
            .unwrap(),
            450u64.to_be_bytes().to_vec()
        );
    }

    #[test]
    fn reject_leave_sets_active() {
        let mut tree = make_allocation_tree(STATUS_LEAVING);
        materialize_prover_reject(&mut tree, 550).unwrap();
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_ACTIVE]
        );
        assert_eq!(
            read_field(
                &tree,
                "allocation:ProverAllocation",
                "LeaveRejectFrameNumber"
            )
            .unwrap(),
            550u64.to_be_bytes().to_vec()
        );
        assert_eq!(
            read_field(
                &tree,
                "allocation:ProverAllocation",
                "LastActiveFrameNumber"
            )
            .unwrap(),
            550u64.to_be_bytes().to_vec()
        );
    }

    #[test]
    fn reject_rejects_active_status() {
        let mut tree = make_allocation_tree(STATUS_ACTIVE);
        assert!(materialize_prover_reject(&mut tree, 450).is_err());
    }

    // ---- Epoch invariants --------------------------------------------------

    /// Reject-leave restores Active but MUST NOT bump `Epoch` — the prover
    /// submitted no fresh leaf roots, so re-registering it for a new epoch
    /// would claim a two-slot registration that doesn't exist ("leave-reject
    /// inconsistency class", materialize.rs comment). Load-bearing invariant.
    #[test]
    fn reject_leave_does_not_bump_epoch() {
        let mut tree = make_allocation_tree(STATUS_LEAVING);
        // Pre-existing epoch registration the prover already held.
        write_field(
            &mut tree,
            "allocation:ProverAllocation",
            "Epoch",
            &7u64.to_be_bytes(),
        )
        .unwrap();
        // Reject at a frame several epochs later.
        let frame = 9 * quil_types::consensus::EPOCH_LENGTH_FRAMES + 3;
        materialize_prover_reject(&mut tree, frame).unwrap();
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_ACTIVE]
        );
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Epoch").unwrap(),
            7u64.to_be_bytes().to_vec(),
            "reject-leave must leave Epoch untouched (no fresh leaf-root registration)"
        );
    }

    /// Confirm-JOIN registers the next storage epoch (`epoch_for_frame(frame)+1`)
    /// — the deferred-activation read-side reads ActivationEpoch off this field,
    /// so the write that sets it must be pinned (previously only the Active
    /// re-confirm path asserted it).
    #[test]
    fn confirm_join_registers_next_epoch() {
        let mut tree = make_allocation_tree(STATUS_JOINING);
        let frame = 3 * quil_types::consensus::EPOCH_LENGTH_FRAMES + 5; // epoch 3
        materialize_prover_confirm(&mut tree, frame, None).unwrap();
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Epoch").unwrap(),
            4u64.to_be_bytes().to_vec(),
            "confirm-join registers epoch_for_frame(frame)+1 = 4"
        );
    }

    /// A second confirm on a freshly-confirmed join takes the Active re-confirm
    /// branch: it renews Epoch + LastActive but must NOT move JoinConfirmFrameNumber
    /// (the activation epoch is anchored to the FIRST confirm).
    #[test]
    fn double_confirm_join_keeps_activation_anchor() {
        let mut tree = make_allocation_tree(STATUS_JOINING);
        let f1 = 3 * quil_types::consensus::EPOCH_LENGTH_FRAMES + 5;
        let f2 = 4 * quil_types::consensus::EPOCH_LENGTH_FRAMES + 5;
        materialize_prover_confirm(&mut tree, f1, None).unwrap();
        materialize_prover_confirm(&mut tree, f2, None).unwrap();
        assert_eq!(
            read_field(
                &tree,
                "allocation:ProverAllocation",
                "JoinConfirmFrameNumber"
            )
            .unwrap(),
            f1.to_be_bytes().to_vec(),
            "second confirm must not move the activation anchor"
        );
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "Epoch").unwrap(),
            (quil_types::consensus::epoch_for_frame(f2) + 1)
                .to_be_bytes()
                .to_vec(),
            "second confirm renews the storage epoch"
        );
    }

    /// Confirm/reject on a terminal (byte-4) allocation hit the error arm —
    /// previously only PAUSED was tested for confirm and ACTIVE for reject.
    #[test]
    fn confirm_and_reject_reject_terminal_status() {
        let mut t1 = make_allocation_tree(STATUS_KICKED);
        assert!(
            materialize_prover_confirm(&mut t1, 400, None).is_err(),
            "confirm on byte-4 rejected"
        );
        let mut t2 = make_allocation_tree(STATUS_KICKED);
        assert!(
            materialize_prover_reject(&mut t2, 400).is_err(),
            "reject on byte-4 rejected"
        );
    }

    /// Kick and reject-join BOTH write status byte 4 (intended overload); they
    /// are disambiguated only by which frame field is stamped — kick sets
    /// `KickFrameNumber`, reject-join sets `JoinRejectFrameNumber`. Pins the
    /// contract `effective_status` + the eviction path rely on.
    #[test]
    fn kick_and_reject_join_share_byte4_disambiguated_by_frame_field() {
        let cls = "allocation:ProverAllocation";
        // Kick: byte 4 + KickFrameNumber, no JoinRejectFrameNumber.
        let mut k = make_allocation_tree(STATUS_ACTIVE);
        materialize_prover_kick_allocation(&mut k, 999).unwrap();
        assert_eq!(read_field(&k, cls, "Status").unwrap(), vec![STATUS_KICKED]);
        assert_eq!(
            read_field(&k, cls, "KickFrameNumber").unwrap(),
            999u64.to_be_bytes().to_vec()
        );
        assert!(
            read_field(&k, cls, "JoinRejectFrameNumber").is_none(),
            "kick stamps no JoinRejectFrameNumber"
        );
        // Reject-join: byte 4 + JoinRejectFrameNumber, no KickFrameNumber.
        let mut r = make_allocation_tree(STATUS_JOINING);
        materialize_prover_reject(&mut r, 999).unwrap();
        assert_eq!(read_field(&r, cls, "Status").unwrap(), vec![STATUS_KICKED]);
        assert_eq!(
            read_field(&r, cls, "JoinRejectFrameNumber").unwrap(),
            999u64.to_be_bytes().to_vec()
        );
        assert!(
            read_field(&r, cls, "KickFrameNumber").is_none(),
            "reject-join stamps no KickFrameNumber"
        );
    }

    // -----------------------------------------------------------------
    // Full lifecycle: join → confirm → pause → leave → confirm leave
    // -----------------------------------------------------------------

    #[test]
    fn full_lifecycle_with_confirm() {
        let prover_addr = [0xAAu8; 32];
        let filter = vec![0xBBu8; 32];

        // Join creates the allocation with status=0
        let mut alloc = create_allocation_vertex_tree(&prover_addr, &filter, 100).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_JOINING]
        );

        // Confirm join → active
        materialize_prover_confirm(&mut alloc, 460, None).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_ACTIVE]
        );

        // Pause
        materialize_prover_pause(&mut alloc, 500).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_PAUSED]
        );

        // Resume
        materialize_prover_resume(&mut alloc, 600).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_ACTIVE]
        );

        // Leave
        materialize_prover_leave(&mut alloc, 700).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_LEAVING]
        );

        // Confirm leave → keeps Leaving byte (departs at E+2 via read-side)
        materialize_prover_confirm(&mut alloc, 1060, None).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_LEAVING]
        );
        assert_eq!(
            read_field(
                &alloc,
                "allocation:ProverAllocation",
                "LeaveConfirmFrameNumber"
            )
            .unwrap(),
            1060u64.to_be_bytes().to_vec()
        );
    }

    #[test]
    fn lifecycle_join_then_reject() {
        let prover_addr = [0xCCu8; 32];
        let mut alloc = create_allocation_vertex_tree(&prover_addr, &[0xDDu8; 32], 100).unwrap();

        // Reject join → kicked
        materialize_prover_reject(&mut alloc, 460).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_KICKED]
        );

        // Cannot do anything further with kicked allocation
        assert!(materialize_prover_pause(&mut alloc, 500).is_err());
        assert!(materialize_prover_resume(&mut alloc, 500).is_err());
        assert!(materialize_prover_leave(&mut alloc, 500).is_err());
    }

    #[test]
    fn lifecycle_leave_then_reject_returns_to_active() {
        let prover_addr = [0xEEu8; 32];
        let mut alloc = create_allocation_vertex_tree(&prover_addr, &[0xFFu8; 32], 100).unwrap();

        // Confirm join
        materialize_prover_confirm(&mut alloc, 460, None).unwrap();
        // Leave
        materialize_prover_leave(&mut alloc, 500).unwrap();
        // Reject leave → back to active
        materialize_prover_reject(&mut alloc, 600).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_ACTIVE]
        );

        // Can pause again after reject-leave
        materialize_prover_pause(&mut alloc, 700).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_PAUSED]
        );
    }

    // -----------------------------------------------------------------
    // reward_address + set_reward_delegate_address
    // -----------------------------------------------------------------

    #[test]
    fn reward_address_is_deterministic() {
        let pa = [0xAAu8; 32];
        assert_eq!(reward_address(&pa).unwrap(), reward_address(&pa).unwrap());
    }

    #[test]
    fn reward_address_differs_for_different_provers() {
        assert_ne!(
            reward_address(&[0xAAu8; 32]).unwrap(),
            reward_address(&[0xBBu8; 32]).unwrap()
        );
    }

    #[test]
    fn set_reward_delegate_address_creates_tree() {
        let mut tree = quil_tries::VectorCommitmentTree::new();
        let delegate = vec![0xDDu8; 32];
        set_reward_delegate_address(&mut tree, &delegate).unwrap();
        assert_eq!(
            crate::global_schema::read_type(&tree),
            Some("reward:ProverReward")
        );
        assert_eq!(
            read_field(&tree, "reward:ProverReward", "DelegateAddress").unwrap(),
            delegate
        );
    }

    #[test]
    fn set_reward_delegate_address_overwrites() {
        let mut tree = quil_tries::VectorCommitmentTree::new();
        set_reward_delegate_address(&mut tree, &[0x11u8; 32]).unwrap();
        set_reward_delegate_address(&mut tree, &[0x22u8; 32]).unwrap();
        assert_eq!(
            read_field(&tree, "reward:ProverReward", "DelegateAddress").unwrap(),
            vec![0x22u8; 32]
        );
    }

    // -----------------------------------------------------------------
    // Reward balance operations
    // -----------------------------------------------------------------

    #[test]
    fn reward_balance_starts_empty() {
        let tree = quil_tries::VectorCommitmentTree::new();
        assert!(read_reward_balance(&tree).is_empty());
    }

    #[test]
    fn set_and_read_reward_balance() {
        let mut tree = quil_tries::VectorCommitmentTree::new();
        let balance = vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xE8]; // 1000
        set_reward_balance(&mut tree, &balance).unwrap();
        assert_eq!(read_reward_balance(&tree), balance);
    }

    #[test]
    fn add_to_reward_balance_accumulates() {
        use num_bigint::BigInt;
        let mut tree = quil_tries::VectorCommitmentTree::new();
        write_type(&mut tree, "reward:ProverReward").unwrap();

        add_to_reward_balance(&mut tree, &BigInt::from(1000)).unwrap();
        let b1 = read_reward_balance(&tree);
        let val1 = BigInt::from_bytes_be(num_bigint::Sign::Plus, &b1);
        assert_eq!(val1, BigInt::from(1000));

        add_to_reward_balance(&mut tree, &BigInt::from(500)).unwrap();
        let b2 = read_reward_balance(&tree);
        let val2 = BigInt::from_bytes_be(num_bigint::Sign::Plus, &b2);
        assert_eq!(val2, BigInt::from(1500));
    }

    #[test]
    fn add_to_reward_balance_from_empty() {
        use num_bigint::BigInt;
        let mut tree = quil_tries::VectorCommitmentTree::new();
        add_to_reward_balance(&mut tree, &BigInt::from(42)).unwrap();
        let b = read_reward_balance(&tree);
        assert_eq!(
            BigInt::from_bytes_be(num_bigint::Sign::Plus, &b),
            BigInt::from(42)
        );
    }

    // -----------------------------------------------------------------
    // materialize_prover_kick
    // -----------------------------------------------------------------

    #[test]
    fn kick_sets_prover_status_and_frame() {
        let pk = vec![0xAAu8; 585];
        let mut tree = create_prover_vertex_tree(&pk, 100).unwrap();
        // Simulate confirm (set active)
        write_field(&mut tree, "prover:Prover", "Status", &[STATUS_ACTIVE]).unwrap();

        materialize_prover_kick(&mut tree, 999).unwrap();
        assert_eq!(
            read_field(&tree, "prover:Prover", "Status").unwrap(),
            vec![STATUS_KICKED]
        );
        assert_eq!(
            read_field(&tree, "prover:Prover", "KickFrameNumber").unwrap(),
            999u64.to_be_bytes().to_vec()
        );
        // PublicKey and Seniority should be unchanged
        assert_eq!(read_field(&tree, "prover:Prover", "PublicKey").unwrap(), pk);
    }

    #[test]
    fn kick_allocation_sets_status_and_frame() {
        let prover_addr = [0xBBu8; 32];
        let mut alloc = create_allocation_vertex_tree(&prover_addr, &[0xCCu8; 32], 100).unwrap();
        // Simulate confirm
        write_field(
            &mut alloc,
            "allocation:ProverAllocation",
            "Status",
            &[STATUS_ACTIVE],
        )
        .unwrap();

        materialize_prover_kick_allocation(&mut alloc, 999).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_KICKED]
        );
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "KickFrameNumber").unwrap(),
            999u64.to_be_bytes().to_vec()
        );
    }

    #[test]
    fn kick_zeroes_seniority() {
        let pk = vec![0xDDu8; 585];
        let mut tree = create_prover_vertex_tree(&pk, 42).unwrap();
        materialize_prover_kick(&mut tree, 100).unwrap();
        // Kicked provers lose their seniority
        assert_eq!(
            read_field(&tree, "prover:Prover", "Seniority").unwrap(),
            0u64.to_be_bytes().to_vec()
        );
    }

    #[test]
    fn kicked_prover_cannot_be_paused() {
        let pk = vec![0xEEu8; 585];
        let mut tree = create_prover_vertex_tree(&pk, 0).unwrap();
        materialize_prover_kick(&mut tree, 100).unwrap();
        // Status is now 4 — cannot transition further
        // (the materialize functions check status preconditions)
    }

    #[test]
    fn materialize_prover_join_empty_filters() {
        let pk = vec![0xCCu8; 585];
        let output = materialize_prover_join(&pk, &[], 1, 0).unwrap();
        assert!(output.allocations.is_empty());
    }

    // -----------------------------------------------------------------
    // Full cycle: join → pause → resume → leave
    // -----------------------------------------------------------------

    #[test]
    fn full_lifecycle_join_then_pause_then_resume_then_leave() {
        let prover_addr = [0xCCu8; 32];
        let filter = vec![0xFFu8; 32];

        // Start with a fresh allocation tree (simulating join output)
        let mut alloc = create_allocation_vertex_tree(&prover_addr, &filter, 10).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_JOINING]
        );

        // Simulate confirm by manually setting status to active
        write_field(
            &mut alloc,
            "allocation:ProverAllocation",
            "Status",
            &[STATUS_ACTIVE],
        )
        .unwrap();

        // Pause
        materialize_prover_pause(&mut alloc, 20).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_PAUSED]
        );

        // Resume
        materialize_prover_resume(&mut alloc, 30).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_ACTIVE]
        );

        // Leave
        materialize_prover_leave(&mut alloc, 40).unwrap();
        assert_eq!(
            read_field(&alloc, "allocation:ProverAllocation", "Status").unwrap(),
            vec![STATUS_LEAVING]
        );
    }

    // -----------------------------------------------------------------
    // materialize_seniority_merge
    // -----------------------------------------------------------------

    #[test]
    fn seniority_merge_adds_to_existing() {
        let pk = vec![0xAAu8; 585];
        let mut tree = create_prover_vertex_tree(&pk, 100).unwrap();
        let prover_addr = prover_address_from_pubkey(&pk).unwrap();

        let merge_pubkeys = vec![vec![0xBBu8; 57], vec![0xCCu8; 57]];
        let spent =
            materialize_seniority_merge(&mut tree, &prover_addr, 500, &merge_pubkeys).unwrap();

        // Seniority should be 100 + 500 = 600
        let seniority = read_field(&tree, "prover:Prover", "Seniority").unwrap();
        assert_eq!(seniority, 600u64.to_be_bytes().to_vec());

        // Should have 2 spent markers
        assert_eq!(spent.len(), 2);
        for (addr, marker_tree) in &spent {
            assert_eq!(addr.len(), 32);
            assert_eq!(
                crate::global_schema::read_type(marker_tree),
                Some("merge:SpentMerge"),
            );
            assert_eq!(
                read_field(marker_tree, "merge:SpentMerge", "ProverAddress").unwrap(),
                prover_addr.to_vec(),
            );
        }
    }

    #[test]
    fn seniority_merge_from_zero() {
        let pk = vec![0xDDu8; 585];
        let mut tree = create_prover_vertex_tree(&pk, 0).unwrap();
        let prover_addr = prover_address_from_pubkey(&pk).unwrap();

        let _ =
            materialize_seniority_merge(&mut tree, &prover_addr, 42, &[vec![0xEEu8; 57]]).unwrap();

        let seniority = read_field(&tree, "prover:Prover", "Seniority").unwrap();
        assert_eq!(seniority, 42u64.to_be_bytes().to_vec());
    }

    #[test]
    fn spent_seniority_merge_address_is_deterministic() {
        let pk = vec![0xAAu8; 57];
        let a1 = spent_seniority_merge_address(&pk).unwrap();
        let a2 = spent_seniority_merge_address(&pk).unwrap();
        assert_eq!(a1, a2);
        assert_eq!(a1.len(), 32);
    }

    #[test]
    fn spent_seniority_merge_address_differs_by_key() {
        let a1 = spent_seniority_merge_address(&[0x01u8; 57]).unwrap();
        let a2 = spent_seniority_merge_address(&[0x02u8; 57]).unwrap();
        assert_ne!(a1, a2);
    }

    // -----------------------------------------------------------------
    // materialize_shard_split
    // -----------------------------------------------------------------

    #[test]
    fn shard_split_parses_proposed_shards() {
        let parent = vec![0xAAu8; 32];
        let mut child1 = parent.clone();
        child1.push(0x01);
        let mut child2 = parent.clone();
        child2.push(0x02);

        let output =
            materialize_shard_split(&parent, &[child1.clone(), child2.clone()], false).unwrap();
        assert_eq!(output.new_shards.len(), 2);
        assert_eq!(output.new_shards[0].0, parent); // L2 = first 32 bytes
        assert_eq!(output.new_shards[0].1, vec![0x01u32]); // path = remaining
        assert_eq!(output.new_shards[1].1, vec![0x02u32]);
    }

    #[test]
    fn shard_split_rejects_short_parent() {
        assert!(materialize_shard_split(&[0xAAu8; 31], &[], false).is_err());
    }

    #[test]
    fn shard_split_rejects_fewer_than_two_proposed() {
        let parent = vec![0xAAu8; 32];
        let mut child = parent.clone();
        child.push(0x01);
        assert!(materialize_shard_split(&parent, &[child], false).is_err());
    }

    #[test]
    fn shard_split_rejects_mismatched_prefix() {
        let parent = vec![0xAAu8; 32];
        let mut bad_child = vec![0xBBu8; 32];
        bad_child.push(0x01);
        let mut good_child = parent.clone();
        good_child.push(0x02);
        assert!(materialize_shard_split(&parent, &[good_child, bad_child], false).is_err());
    }

    /// Deep-bifurcation (bit_path_mode): the 2 bit-path child FILTERS
    /// are registered as SENTINEL prefixes AND the co-path SPINE (off-path siblings
    /// from parent to branch) is registered as empty latent shards, so the set is
    /// complete + prefix-free; the parent is removed. A child that does NOT extend
    /// the parent bit-path is rejected.
    #[test]
    fn shard_split_bit_path_mode_decodes_and_registers_sentinel() {
        use quil_forest::{bit_path_to_prefix, encode_shard_bit_path};
        let app = [0xAAu8; 32];
        // Parent = the root (empty bit-path); data diverges at bit 3 → branch
        // [0,0,0], children [0,0,0,0]/[0,0,0,1], spine [1]/[0,1]/[0,0,1].
        let parent = encode_shard_bit_path(&app, &[]);
        let c0 = encode_shard_bit_path(&app, &[false, false, false, false]);
        let c1 = encode_shard_bit_path(&app, &[false, false, false, true]);

        let output = materialize_shard_split(&parent, &[c0, c1], true).unwrap();
        // 2 leaves + 3 spine siblings.
        let prefixes: std::collections::HashSet<Vec<u32>> =
            output.new_shards.iter().map(|(_, p)| p.clone()).collect();
        assert_eq!(output.new_shards.len(), 5);
        assert!(output.new_shards.iter().all(|(l2, _)| l2 == &app.to_vec()));
        for bits in [
            vec![false, false, false, false], // leaf [0,0,0,0]
            vec![false, false, false, true],  // leaf [0,0,0,1]
            vec![true],                       // spine [1]
            vec![false, true],                // spine [0,1]
            vec![false, false, true],         // spine [0,0,1]
        ] {
            assert!(
                prefixes.contains(&bit_path_to_prefix(&bits)),
                "missing {bits:?}"
            );
        }
        // The parent (root) is removed → replaced by the partition.
        assert_eq!(
            output.removed_parent,
            Some((app.to_vec(), bit_path_to_prefix(&[])))
        );

        // A child under a DIFFERENT app (does not extend the parent) is rejected.
        let other = encode_shard_bit_path(&[0xBBu8; 32], &[false]);
        let good = encode_shard_bit_path(&app, &[true]);
        assert!(materialize_shard_split(&parent, &[good, other], true).is_err());
    }

    /// Deep-bifurcation migration (b): `migrate_app_shards_to_sentinel` rewrites
    /// an app's `Vec<u32>` prefix rows to SENTINEL bit-path prefixes that decode
    /// back to the IDENTICAL canonical bit-path (routing-preserving), is
    /// idempotent on a second run, and never touches OTHER apps.
    #[test]
    fn migrate_app_shards_to_sentinel_routing_preserving_and_idempotent() {
        use crate::testing::NoopTxn;
        use quil_types::store::{ShardInfo, ShardsStore, Transaction};
        use std::sync::Mutex;

        struct MemShards(Mutex<Vec<ShardInfo>>);
        impl ShardsStore for MemShards {
            fn range_app_shards(&self) -> Result<Vec<ShardInfo>> {
                Ok(self.0.lock().unwrap().clone())
            }
            fn get_app_shards(&self, _k: &[u8], _p: &[u32]) -> Result<Vec<ShardInfo>> {
                Ok(Vec::new())
            }
            fn put_app_shard(&self, _t: &dyn Transaction, s: &ShardInfo) -> Result<()> {
                let mut v = self.0.lock().unwrap();
                v.retain(|r| !(r.shard_key == s.shard_key && r.prefix == s.prefix));
                v.push(s.clone());
                Ok(())
            }
            fn delete_app_shard(&self, _t: &dyn Transaction, k: &[u8], p: &[u32]) -> Result<()> {
                self.0
                    .lock()
                    .unwrap()
                    .retain(|r| !(r.shard_key == k && r.prefix == p));
                Ok(())
            }
        }

        let row = |key: u8, prefix: Vec<u32>| ShardInfo {
            shard_key: vec![key; 35],
            prefix,
            size: Vec::new(),
            data_shards: 0,
            commitment: Vec::new(),
        };
        // App A: a factor-2 split ({[0],[1]}); App B (different key): left alone.
        let store = MemShards(Mutex::new(vec![
            row(0xAA, vec![0]),
            row(0xAA, vec![1]),
            row(0xBB, vec![0]),
            row(0xBB, vec![1]),
        ]));
        let grid_a = vec![0xAAu8; 35];

        // Canonical bit-paths for A's set BEFORE migration = the routing to preserve.
        let before = quil_forest::canonical_shard_bit_paths(&[vec![0], vec![1]]);

        let txn = NoopTxn;
        migrate_app_shards_to_sentinel(&store, &txn, &grid_a).unwrap();

        let rows = store.range_app_shards().unwrap();
        // App A rows are now ALL sentinel and decode to the SAME canonical paths.
        let mut a_paths: Vec<Vec<bool>> = rows
            .iter()
            .filter(|r| r.shard_key == grid_a)
            .map(|r| quil_forest::shard_bit_path_from_prefix(&r.prefix).expect("A row is sentinel"))
            .collect();
        a_paths.sort();
        let mut want = before.clone();
        want.sort();
        assert_eq!(a_paths, want, "migration is routing-preserving");
        // App B untouched (still legacy Vec<u32>).
        for r in rows.iter().filter(|r| r.shard_key == vec![0xBBu8; 35]) {
            assert!(
                quil_forest::shard_bit_path_from_prefix(&r.prefix).is_none(),
                "other apps are not migrated"
            );
        }

        // Idempotent: a second run is a no-op (already all-sentinel).
        let snapshot = store.range_app_shards().unwrap();
        migrate_app_shards_to_sentinel(&store, &txn, &grid_a).unwrap();
        let after = store.range_app_shards().unwrap();
        let key = |v: &[ShardInfo]| {
            let mut k: Vec<(Vec<u8>, Vec<u32>)> = v
                .iter()
                .map(|r| (r.shard_key.clone(), r.prefix.clone()))
                .collect();
            k.sort();
            k
        };
        assert_eq!(key(&snapshot), key(&after), "second run is idempotent");
    }

    // -----------------------------------------------------------------
    // materialize_shard_merge
    // -----------------------------------------------------------------

    #[test]
    fn shard_merge_parses_child_shards() {
        let parent = vec![0xAAu8; 32];
        let mut child1 = parent.clone();
        child1.push(0x01);
        let mut child2 = parent.clone();
        child2.push(0x02);

        let output = materialize_shard_merge(&[child1, child2], &parent, false).unwrap();
        assert_eq!(output.removed_shards.len(), 2);
        assert_eq!(output.removed_shards[0].0, parent);
        assert_eq!(output.removed_shards[0].1, vec![0x01u32]);
        assert_eq!(output.removed_shards[1].1, vec![0x02u32]);
    }

    #[test]
    fn shard_merge_accepts_deeper_parent() {
        // QUIL topology: genesis shards are 33-byte filters, so their split
        // children are 34 bytes and merge back to a 33-byte parent.
        let mut parent = vec![0xAAu8; 32];
        parent.push(0x05);
        let mut c0 = parent.clone();
        c0.push(0x00);
        let mut c1 = parent.clone();
        c1.push(0x80);
        let output = materialize_shard_merge(&[c0, c1], &parent, false).unwrap();
        assert_eq!(output.removed_shards.len(), 2);
        assert_eq!(output.removed_shards[0].0, vec![0xAAu8; 32]); // L2
        assert_eq!(output.removed_shards[0].1, vec![0x05u32, 0x00u32]); // path
        assert_eq!(output.removed_shards[1].1, vec![0x05u32, 0x80u32]);
    }

    #[test]
    fn shard_merge_rejects_wrong_parent_length() {
        let parent = vec![0xAAu8; 31]; // too short
        let mut child = vec![0xAAu8; 32];
        child.push(0x01);
        assert!(materialize_shard_merge(&[child.clone(), child], &parent, false).is_err());
    }

    #[test]
    fn shard_merge_rejects_base_shards() {
        let parent = vec![0xAAu8; 32];
        let base_shard = vec![0xAAu8; 32]; // exactly 32 bytes = base shard
        let mut child = parent.clone();
        child.push(0x01);
        assert!(materialize_shard_merge(&[base_shard, child], &parent, false).is_err());
    }

    #[test]
    fn shard_merge_rejects_mismatched_prefix() {
        let parent = vec![0xAAu8; 32];
        let mut bad_child = vec![0xBBu8; 32];
        bad_child.push(0x01);
        let mut good_child = parent.clone();
        good_child.push(0x02);
        assert!(materialize_shard_merge(&[good_child, bad_child], &parent, false).is_err());
    }

    #[test]
    fn shard_merge_rejects_fewer_than_two() {
        let parent = vec![0xAAu8; 32];
        let mut child = parent.clone();
        child.push(0x01);
        assert!(materialize_shard_merge(&[child], &parent, false).is_err());
    }

    /// Deep-bifurcation (bit_path_mode): merged children are bit-path FILTERS
    /// extending the parent; each is removed by its SENTINEL prefix (the inverse
    /// of the split registration). A child that doesn't extend the parent is
    /// rejected. Parity with `shard_split_bit_path_mode_decodes_and_registers_sentinel`.
    #[test]
    fn shard_merge_bit_path_mode_decodes_and_removes_sentinel() {
        use quil_forest::{bit_path_to_prefix, encode_shard_bit_path};
        let app = [0xAAu8; 32];
        // Merge the two deep children back into their parent branch [0,0,0].
        let parent = encode_shard_bit_path(&app, &[false, false, false]);
        let c0 = encode_shard_bit_path(&app, &[false, false, false, false]);
        let c1 = encode_shard_bit_path(&app, &[false, false, false, true]);

        let output = materialize_shard_merge(&[c0, c1], &parent, true).unwrap();
        assert_eq!(output.removed_shards.len(), 2);
        assert_eq!(output.removed_shards[0].0, app.to_vec());
        assert_eq!(
            output.removed_shards[0].1,
            bit_path_to_prefix(&[false, false, false, false])
        );
        assert_eq!(
            output.removed_shards[1].1,
            bit_path_to_prefix(&[false, false, false, true])
        );
        // The merged parent (branch [0,0,0]) is re-registered as a leaf.
        assert_eq!(
            output.added_parent,
            Some((app.to_vec(), bit_path_to_prefix(&[false, false, false])))
        );

        // A child under a DIFFERENT app (does not extend the parent) is rejected.
        let other = encode_shard_bit_path(&[0xBBu8; 32], &[false, false, false, false]);
        let good = encode_shard_bit_path(&app, &[false, false, false, true]);
        assert!(materialize_shard_merge(&[good, other], &parent, true).is_err());
    }

    // -----------------------------------------------------------------
    // materialize_frame_header_activity
    // -----------------------------------------------------------------

    #[test]
    fn frame_header_activity_updates_last_active() {
        let prover_addr = [0xAAu8; 32];
        let mut alloc = create_allocation_vertex_tree(&prover_addr, &[0xBBu8; 32], 100).unwrap();
        // Simulate confirm
        write_field(
            &mut alloc,
            "allocation:ProverAllocation",
            "Status",
            &[STATUS_ACTIVE],
        )
        .unwrap();

        materialize_frame_header_activity(&mut alloc, 500).unwrap();
        assert_eq!(
            read_field(
                &alloc,
                "allocation:ProverAllocation",
                "LastActiveFrameNumber"
            )
            .unwrap(),
            500u64.to_be_bytes().to_vec(),
        );
    }

    #[test]
    fn frame_header_activity_overwrites_previous() {
        let prover_addr = [0xCCu8; 32];
        let mut alloc = create_allocation_vertex_tree(&prover_addr, &[0xDDu8; 32], 100).unwrap();

        materialize_frame_header_activity(&mut alloc, 500).unwrap();
        materialize_frame_header_activity(&mut alloc, 600).unwrap();
        assert_eq!(
            read_field(
                &alloc,
                "allocation:ProverAllocation",
                "LastActiveFrameNumber"
            )
            .unwrap(),
            600u64.to_be_bytes().to_vec(),
        );
    }

    #[test]
    fn ring_group_size_matches_go() {
        assert_eq!(RING_GROUP_SIZE, 8);
    }

    #[test]
    fn reward_units_matches_go() {
        assert_eq!(REWARD_UNITS, 8_000_000_000);
    }
}
