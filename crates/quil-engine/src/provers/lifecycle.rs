//! Prover lifecycle coordinator. Determines what the node should do
//! on each new frame: propose joins/leaves, confirm pending proposals,
//! or reject inferior ones.
//!
//! Port of Go's `evaluateForProposals` + `collectAllocationSnapshot`
//! in `node/consensus/global/worker_allocator.go`.
//!
//! Split of responsibilities with `WorkerAllocator`:
//! - `WorkerAllocator::on_new_frame`: reconciles registry state with
//! running workers (assigns filters to idle cores, clears stale
//! filters). Pure state sync, no proposals.
//! - `ProverLifecycle::evaluate`: examines registry + worker state
//! and returns the full list of actions to submit this frame
//! (matching Go's `evaluateForProposals`, which can emit Propose
//! + Decide actions in the same cycle). The caller dispatches each
//! through the submission pipeline; per-address locking in the
//! consensus engine serializes them so only one takes effect per
//! affected prover address per frame. The single cooldown timer
//! lives on the `WorkerAllocator`.

use num_bigint::BigInt;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tracing::info;

use quil_types::consensus::{ProverRegistry, ProverShardSummary, ProverStatus};
use quil_types::error::Result;

use crate::halt_state::HaltState;
use crate::provers::leave_waits::{LeaveCycle, LeaveWaits, Renewal};
use crate::provers::proposer::{self, ShardDescriptor, Strategy};
use crate::provers::seniority_guard::{penalised_departure, SeniorityGuard};
use crate::worker::{manually_managed_filters, WorkerManager, WorkerView};
use crate::worker_allocator::WorkerAllocator;

/// Confirm window for pending joins/leaves (matches Go's 360 frames).
/// This is the mainnet default; testnet bootstraps may override via
/// [`ProverLifecycle::set_confirm_window_frames`] so a 4-node smoke
/// test doesn't need to wait an hour for each join cycle.
pub const DEFAULT_CONFIRM_WINDOW_FRAMES: u64 = 360;

/// Frames into an epoch by which this node's registry has refreshed for the
/// boundary (it refreshes on events, so sooner it may not show a leave that
/// landed). A leave signed in the last epoch has landed or never will: every
/// node refuses one landing in a later epoch.
const OPERATOR_LEAVE_SETTLE_FRAMES: u64 = 5;
/// Cap on join filters per cycle (matches Go's 100).
pub const MAX_PROPOSALS_PER_CYCLE: usize = 100;
/// Max proposals per single PlanAndAllocate call in Go (worker_allocator.go:215).
pub const GO_PLAN_ALLOCATE_CAP: usize = 100;
/// Per-filter cooldown between successive Leave proposals on the same
/// filter. Suppresses duplicate Leave publishes during the
/// publish→archive-materialize→registry-sync round-trip. Wider than
/// `JOIN_COOLDOWN_FRAMES` because Leave round-trips include both
/// archive-side materialization and the (~5-minute-cadence) prover
/// tree sync that updates our local view of allocation status. 20
/// frames ≈ 10 minutes on mainnet, comfortably spanning one full
/// sync cycle so the next plan_leaves cycle sees the Leaving status.
pub const LEAVE_COOLDOWN_FRAMES: u64 = 20;
/// Minimum frames an allocation must have been Active (since its join
/// confirmed) before it is eligible for a *pure-score* leave. A freshly
/// established, producing allocation is "fine" — shedding it to chase a
/// marginally-higher unallocated shard is the churn this dwell prevents
/// (workers leaving good allocations, rejoining elsewhere, then leaving
/// again). Health-driven leaves (empty / orphan / halt-risk-deficit swap)
/// ignore the dwell. Matches one confirm window so a holding is kept at
/// least as long as it took to establish it.
pub const SCORE_LEAVE_MIN_HOLD_FRAMES: u64 = DEFAULT_CONFIRM_WINDOW_FRAMES;
/// Per-filter cooldown between successive Join proposals on the same
/// filter. Closes the orphan-Joining gap created by
/// `PROPOSAL_TIMEOUT_FRAMES` (10) being shorter than typical
/// bundle-to-local-registry round-trip latency. When the worker-level
/// pending marker times out, the worker goes back into `free_auto`
/// and the next cycle can re-pick the same filter via a fresh bundle
/// — but the prior bundle is still on the wire. Both eventually land,
/// the registry holds two Joining allocs for the same filter (or
/// overlapping cycles dilute the worker budget), and the assignment
/// loop runs out of idle workers, leaving the excess as orphans
/// (Joining alloc with no worker bound, observed in the wild:
/// 5 overlapping ProposeJoin cycles for the same ~13
/// halt-risk filters within 45 frames produced 22 unique Joining
/// allocs against 13 available worker slots, leaving ~9 orphans).
/// This is the shortest hold. It lasts longer while the registry may
/// still lack the join (`ProverLifecycle::join_hold_ended`): a regular
/// node's registry shows its own join only with the next prover-tree sync
/// begun after the join's inclusion, which can end well past 30 frames
/// (a five-minute pull is about 25 frames on mainnet, after the wait for
/// the next sync to begin).
pub const JOIN_FILTER_COOLDOWN_FRAMES: u64 = 30;

/// Backoff before re-proposing a join to a shard that *rejected* our
/// last join. `JOIN_FILTER_COOLDOWN_FRAMES` only gates re-proposal off
/// the last join *attempt*, so a contested shard that keeps rejecting us
/// is re-hammered every ~cooldown forever (observed: a single filter
/// oscillating Joining↔Rejected for hours, ~480 rejected allocs on one
/// node, workers saturated by never-confirming pending joins). When our
/// allocation lands in Rejected, hold off re-proposing that filter for
/// this window so the node tries *other* (less contested) unallocated
/// shards instead of fighting for the same one. Matches one confirm
/// window. Tunable.
pub const JOIN_REJECT_BACKOFF_FRAMES: u64 = DEFAULT_CONFIRM_WINDOW_FRAMES;

/// Epochs after a departure that this node's planner stays off a shard its
/// operator left (`operator_left_holds`), so a free auto worker does not undo
/// the leave at the next cycle. Bounded, and a shard at halt risk is joined
/// anyway: the hold never decides a shard's coverage.
pub const OPERATOR_LEAVE_HOLD_EPOCHS: u64 = 1;

/// Why a proposed join stopped keeping its filter from new joins
/// (`ProverLifecycle::join_hold_ended`).
enum JoinHoldEnd {
    /// The registry shows the join.
    Shown,
    /// The registry does not show it, for the reason given.
    NotShown(&'static str),
}

/// Result of evaluating the current frame for prover lifecycle actions.
pub enum LifecycleAction {
    /// Nothing to do this frame.
    Noop,
    /// Submit a ProverJoin for these filters.
    ProposeJoin {
        filters: Vec<Vec<u8>>,
        /// Worker core IDs this proposal maps to (for pending_filter_frame).
        worker_ids: Vec<u32>,
        /// Frame the proposal is anchored at.
        frame_number: u64,
    },
    /// Submit a ProverConfirm for these filters.
    ConfirmJoins {
        filters: Vec<Vec<u8>>,
        frame_number: u64,
    },
    /// Submit a ProverReject for these filters.
    RejectJoins {
        filters: Vec<Vec<u8>>,
        frame_number: u64,
    },
    /// Submit a ProverLeave for these filters.
    ProposeLeave {
        filters: Vec<Vec<u8>>,
        frame_number: u64,
    },
    /// Submit a ProverConfirm for these leave filters.
    ConfirmLeaves {
        filters: Vec<Vec<u8>>,
        frame_number: u64,
    },
    /// Re-confirm Active allocations whose storage epoch went stale: re-encode
    /// fresh-epoch SDR replicas + re-register leaf roots (a ProverConfirm at the
    /// current frame), then prune replicas below the new epoch. PoRep epoch
    /// rotation — without it the storage audit evicts the prover next epoch.
    ReconfirmEpoch {
        filters: Vec<Vec<u8>>,
        frame_number: u64,
    },
    /// Submit a ProverReject for these leave filters (stay on shard).
    RejectLeaves {
        filters: Vec<Vec<u8>>,
        frame_number: u64,
    },
    /// Submit a ProverSeniorityMerge to raise on-chain seniority. The
    /// caller (prover pipeline) owns the multisig helper Ed448 signers
    /// loaded at startup — the frame number is the only per-call data.
    ProposeSeniorityMerge { frame_number: u64 },
}

impl std::fmt::Debug for LifecycleAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Custom Debug — render `filters: Vec<Vec<u8>>` as hex strings
        // instead of the default `[10, 20, 30]` decimal byte dump, so
        // the log line `prover lifecycle action ... ProposeJoin { ... }`
        // stays operator-readable.
        fn hex_list(filters: &[Vec<u8>]) -> Vec<String> {
            filters.iter().map(|b| hex::encode(b)).collect()
        }
        match self {
            Self::Noop => f.write_str("Noop"),
            Self::ProposeJoin {
                filters,
                worker_ids,
                frame_number,
            } => f
                .debug_struct("ProposeJoin")
                .field("filters", &hex_list(filters))
                .field("worker_ids", worker_ids)
                .field("frame_number", frame_number)
                .finish(),
            Self::ConfirmJoins {
                filters,
                frame_number,
            } => f
                .debug_struct("ConfirmJoins")
                .field("filters", &hex_list(filters))
                .field("frame_number", frame_number)
                .finish(),
            Self::RejectJoins {
                filters,
                frame_number,
            } => f
                .debug_struct("RejectJoins")
                .field("filters", &hex_list(filters))
                .field("frame_number", frame_number)
                .finish(),
            Self::ProposeLeave {
                filters,
                frame_number,
            } => f
                .debug_struct("ProposeLeave")
                .field("filters", &hex_list(filters))
                .field("frame_number", frame_number)
                .finish(),
            Self::ConfirmLeaves {
                filters,
                frame_number,
            } => f
                .debug_struct("ConfirmLeaves")
                .field("filters", &hex_list(filters))
                .field("frame_number", frame_number)
                .finish(),
            Self::ReconfirmEpoch {
                filters,
                frame_number,
            } => f
                .debug_struct("ReconfirmEpoch")
                .field("filters", &hex_list(filters))
                .field("frame_number", frame_number)
                .finish(),
            Self::RejectLeaves {
                filters,
                frame_number,
            } => f
                .debug_struct("RejectLeaves")
                .field("filters", &hex_list(filters))
                .field("frame_number", frame_number)
                .finish(),
            Self::ProposeSeniorityMerge { frame_number } => f
                .debug_struct("ProposeSeniorityMerge")
                .field("frame_number", frame_number)
                .finish(),
        }
    }
}

/// Allocations this prover holds on-chain that NOTHING is working — the
/// "Leave regardless of score" set.
///
/// Candidates are `active` UNION `expired_epoch`. Including `expired_epoch` is
/// what makes the sweep terminating rather than one-shot: being orphaned is
/// precisely what makes an allocation expire, since no worker means no proofs
/// and so a missed per-epoch re-confirm at the next boundary, after which the
/// allocation leaves `active`. Sweeping `active` alone therefore gave an orphan
/// a single epoch of eligibility and no way back, so an orphan that survived one
/// boundary became permanently unsheddable. Observed in the wild as a node
/// holding 35 allocations against 15 workers, the 20 unbound ones all reading
/// `re-confirm!`, with no Leave ever proposed.
///
/// `expired_epoch` deliberately does NOT join `active` itself — that set is
/// coverage accounting and an unconfirmed allocation genuinely does not count.
/// This widens only who may be SHED.
///
/// Excluded: filters a worker is bound to (including in-flight joins, whose
/// `worker.filter` is set at submit time), operator-pinned filters, and filters
/// already mid-Leave.
pub(crate) fn orphaned_allocation_filters(
    active_filters: &[Vec<u8>],
    expired_epoch_filters: &[Vec<u8>],
    bound_filters: &std::collections::HashSet<Vec<u8>>,
    manually_managed_filters: &std::collections::HashSet<Vec<u8>>,
    pending_leave_filters: &std::collections::HashSet<Vec<u8>>,
) -> Vec<Vec<u8>> {
    let mut seen: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    active_filters
        .iter()
        .chain(expired_epoch_filters.iter())
        .filter(|f| seen.insert(f.as_slice()))
        .filter(|f| !bound_filters.contains(*f))
        .filter(|f| !manually_managed_filters.contains(*f))
        .filter(|f| !pending_leave_filters.contains(*f))
        .cloned()
        .collect()
}

/// The unbound Active seats a split or merge moved off a shard a worker of
/// this node still serves, each with that shard's filter. The move left this
/// prover's allocation there Historic, registered for the current epoch or
/// later, with no live allocation of ours on it, and the seat's shard
/// descends from it (a split) or covers it (a merge). Such a worker stays
/// on the shard it left while the committee session there closes
/// (`app_handoff::worker_retention`), to the end of the epoch, and the
/// allocator then rebinds it to the seat. The renewal renews these seats
/// although no worker is bound to them yet: skipped, the seat lapsed at the
/// boundary and started its new shard outside its committee. A seat still
/// held over once the left allocation's registration has passed is not one.
pub(crate) fn held_over_seats(
    allocations: &[quil_types::consensus::ProverAllocationInfo],
    bound_filters: &std::collections::HashSet<Vec<u8>>,
    frame_number: u64,
) -> HashMap<Vec<u8>, Vec<u8>> {
    let epoch = quil_types::consensus::epoch_for_frame(frame_number);
    let vacated: Vec<&[u8]> = allocations
        .iter()
        .filter(|a| a.status == ProverStatus::Historic && a.epoch >= epoch)
        .map(|a| a.confirmation_filter.as_slice())
        .filter(|f| !f.is_empty() && bound_filters.contains(*f))
        .filter(|f| {
            !allocations.iter().any(|b| {
                b.confirmation_filter == *f
                    && b.status != ProverStatus::Historic
                    && !b.effective_status(frame_number).is_terminal()
            })
        })
        .collect();
    allocations
        .iter()
        .filter(|a| a.status == ProverStatus::Active)
        .filter(|a| !bound_filters.contains(&a.confirmation_filter))
        .filter_map(|a| {
            let seat = a.confirmation_filter.as_slice();
            vacated
                .iter()
                .find(|left| {
                    quil_forest::shard_filter_extends(seat, left, 32)
                        || quil_forest::shard_filter_extends(left, seat, 32)
                })
                .map(|left| (seat.to_vec(), left.to_vec()))
        })
        .collect()
}

/// Allocations partitioned by their effective status at a given
/// frame. Lifecycle's `evaluate` collects these once and dispatches
/// each downstream subroutine against the appropriate slice. Pulling
/// the partitioning out of the inline match expression makes it
/// testable in isolation — important because mis-bucketing has been
/// a recurring source of regressions (`tree.Delete` was wrongly
/// removing expired Joining allocs that should have been bucketed as
/// ExpiredJoining and left alone).
#[derive(Debug, Default)]
pub struct AllocationBuckets {
    /// Allocs in Joining (still within grace) — eligible for confirm.
    pub joining: Vec<(Vec<u8>, u64)>,
    /// Allocs in Active — drive surplus / leave decisions.
    pub active: Vec<Vec<u8>>,
    /// Allocs in Leaving (still within grace) — eligible for leave-confirm.
    pub leaving: Vec<(Vec<u8>, u64)>,
    /// Every filter we own (Joining, Active, Paused, Leaving) but
    /// NOT terminal/expired. The "are we already on this shard" set.
    pub all_ours: Vec<Vec<u8>>,
    /// On-chain Active allocations whose recorded storage epoch is stale
    /// (`EffectiveStatus::ExpiredEpoch`) — must re-confirm fresh leaf roots
    /// for the current epoch to keep counting + avoid the storage audit.
    pub expired_epoch: Vec<Vec<u8>>,
    /// Expired joins and leaves the network still refuses to re-join (until
    /// `REJOIN_WINDOW_FRAMES` after their join frame). No worker serves them,
    /// so they stay out of `all_ours` and hold no worker slot; they only leave
    /// the join candidates ([`Self::join_excluded`]).
    pub rejoin_blocked: Vec<Vec<u8>>,
}

impl AllocationBuckets {
    /// The filters no join may name: those we hold, and those still inside
    /// their rejoin window.
    pub fn join_excluded(&self) -> Vec<Vec<u8>> {
        self.all_ours
            .iter()
            .chain(&self.rejoin_blocked)
            .cloned()
            .collect()
    }

    /// Partition a prover's allocation list by effective status at
    /// `frame_number`. Terminal and expired statuses (Rejected,
    /// Kicked, ExpiredJoining, ExpiredLeaving, Unknown) are
    /// excluded from every bucket but `rejoin_blocked` — the
    /// lifecycle treats them as "doesn't exist," which prevents
    /// `plan_leaves` from proposing a Leave for an allocation the
    /// network already considers terminal.
    pub fn from_allocations(
        allocations: &[quil_types::consensus::ProverAllocationInfo],
        frame_number: u64,
    ) -> Self {
        use quil_types::consensus::{EffectiveStatus, ProverStatus};
        let mut buckets = AllocationBuckets::default();
        for alloc in allocations {
            match alloc.effective_status(frame_number) {
                EffectiveStatus::Joining => {
                    buckets.all_ours.push(alloc.confirmation_filter.clone());
                    // Only a NOT-YET-CONFIRMED join (raw byte still Joining) is
                    // eligible for confirm. A join that already confirmed reads
                    // as Joining too — deferred activation keeps it out of the
                    // committee until the next epoch boundary — but its raw byte
                    // is Active and it must NOT be re-confirmed. It owns the slot
                    // (all_ours) and its worker prepares during the wait.
                    if alloc.status == ProverStatus::Joining {
                        buckets
                            .joining
                            .push((alloc.confirmation_filter.clone(), alloc.join_frame_number));
                    }
                }
                EffectiveStatus::Active => {
                    buckets.all_ours.push(alloc.confirmation_filter.clone());
                    buckets.active.push(alloc.confirmation_filter.clone());
                    // Proactive per-epoch re-confirm. An allocation registered
                    // only for the current epoch (alloc.epoch == current) is
                    // still Active now but flips ExpiredEpoch at the next
                    // boundary — and, worse, the global storage audit at the new
                    // epoch finds no leaf-root registration for it. Re-confirming
                    // NOW registers current+1 (and encodes its replica ahead), so
                    // the member stays continuously Active/attesting. The prior
                    // ExpiredEpoch-ONLY trigger only fired after expiry, yielding
                    // an every-other-epoch cadence with a coverage/attestation
                    // gap at each boundary. Global (empty-filter) allocations are
                    // exempt (no storage epoch). Stays in `active` so it keeps
                    // counting for coverage; the re-confirm is cooldown-gated
                    // downstream so it isn't re-published every frame.
                    if !alloc.confirmation_filter.is_empty()
                        && alloc.epoch <= quil_types::consensus::epoch_for_frame(frame_number)
                    {
                        buckets
                            .expired_epoch
                            .push(alloc.confirmation_filter.clone());
                    }
                }
                EffectiveStatus::Leaving => {
                    buckets.all_ours.push(alloc.confirmation_filter.clone());
                    // A confirmed leave still serves until the next epoch, but
                    // must not submit another confirmation while serving notice.
                    if alloc.leave_confirm_frame_number == 0 {
                        buckets
                            .leaving
                            .push((alloc.confirmation_filter.clone(), alloc.leave_frame_number));
                    }
                }
                EffectiveStatus::Paused => {
                    // We still own the alloc — keep it in `all_ours`
                    // so the proposer doesn't re-propose joining the
                    // same shard — but neither active (no
                    // surplus/leave pressure) nor joining/leaving
                    // (no decide-pending action).
                    buckets.all_ours.push(alloc.confirmation_filter.clone());
                }
                // ExpiredEpoch: the prover holds an on-chain Active allocation
                // but hasn't re-confirmed its leaf roots for the current epoch.
                // Recoverable, not terminal — keep it in `all_ours` (we still
                // own the shard, so don't re-propose a join) but NOT in `active`
                // (it doesn't count toward coverage until re-confirmed), and
                // queue it for the per-epoch re-confirm (PoRep increment E).
                EffectiveStatus::ExpiredEpoch => {
                    buckets.all_ours.push(alloc.confirmation_filter.clone());
                    buckets
                        .expired_epoch
                        .push(alloc.confirmation_filter.clone());
                }
                // Expired, but the NETWORK has not forgotten it. Expiry is
                // computed from elapsed frames and never written back, so the
                // raw `Status` byte on chain is still Joining/Leaving, and
                // `verify_prover_join_allocations_expired` refuses a re-join
                // until `REJOIN_WINDOW_FRAMES` after JoinFrameNumber. Treating
                // it as "doesn't exist" here makes the proposer re-propose a
                // join the network always drops (`0x0312 existing allocation
                // still active`) — the node keeps spending its free workers on
                // the one filter it cannot take, which after split/merge churn
                // left whole nodes carrying no shard at all. So keep it out of
                // every ACTION bucket exactly as before (no Leave for something
                // already terminal on chain) but keep it out of the join
                // candidates until the window passes, so those workers go to a
                // shard it CAN join. Not in `all_ours`: no worker serves it, and
                // counting it against capacity held the very worker it should
                // redirect, so the node proposed no join anywhere.
                EffectiveStatus::ExpiredJoining | EffectiveStatus::ExpiredLeaving => {
                    if frame_number
                        < alloc.join_frame_number.saturating_add(
                            quil_execution::global_intrinsic::verify::REJOIN_WINDOW_FRAMES,
                        )
                    {
                        buckets
                            .rejoin_blocked
                            .push(alloc.confirmation_filter.clone());
                    }
                }
                // Terminal / past-grace. Treat as "doesn't exist":
                // don't push anywhere, otherwise these would leak
                // into `allocated_descriptors` and `plan_leaves`
                // may emit a Leave for an allocation that's already
                // terminal on-chain.
                // Historic: superseded by a reassignment. Treat as "doesn't
                // exist" like the terminals — crucially NOT in `all_ours`, so the
                // proposer is free to re-propose joining this shard, which
                // reactivates the retained slot (the reversibility the status
                // exists for) instead of hitting a permanent delete-tombstone.
                // Rejected and Historic are the two the on-chain verifier also
                // skips, so re-proposing them is accepted.
                EffectiveStatus::Rejected
                | EffectiveStatus::Kicked
                | EffectiveStatus::Historic
                | EffectiveStatus::Unknown => {}
            }
        }
        buckets
    }
}

/// How long this process's longest waiter has waited for an archive recovery turn.
fn process_recovery_wait() -> std::time::Duration {
    crate::recovery_turns::SHARD_RECOVERY_TURNS.longest_wait()
}

/// Whether new joins wait because a worker of this process has waited
/// `longest_wait` for an archive recovery turn: an epoch or more. A seat must
/// host its session within an epoch or its renewal is withheld
/// (`session_hosting`), so behind such a queue a new seat without its shard's
/// state lapses before it first votes, is left, and its worker joins another:
/// each cycle costs join, confirm and leave messages and a pending join in every
/// other prover's plan, and adds an install to the queue (2026-11-02: two nodes
/// with 53 and 18 workers waiting up to 6.4 and 4.0 h for two turns, seats hopping
/// shards every few epochs, none or one of 55 and 20 workers serving).
///
/// It cannot refuse forever: a waiting seat either gets its turns or lapses within
/// its recovery epoch and leaves the queue, which is bounded by the seats already
/// held. Joins that landed are still decided, and an operator's manual joins and
/// leaves are not held.
fn joins_wait_for_recovery(longest_wait: std::time::Duration) -> bool {
    let epoch_ms = super::session_hosting::epoch_ms(quil_types::consensus::epoch_length_frames());
    longest_wait.as_millis() >= u128::from(epoch_ms)
}

/// Snapshot of every gate the lifecycle consults when deciding what
/// to emit on a given frame. Populated once at the top of
/// [`ProverLifecycle::evaluate`] (and exposed via
/// [`ProverLifecycle::readiness_for`] for diagnostics) so each
/// downstream branch consults a single, consistent set of conditions
/// rather than re-reading atomics one by one. Each gate carries the
/// *positive* meaning ("ok to proceed") and the readiness checkers
/// below report the first failure as a stable `&'static str` reason
/// suitable for logging.
#[derive(Debug, Clone, Copy)]
pub struct LifecycleReadiness {
    /// Frame the readiness was evaluated at. Lets callers cross-check
    /// the readiness snapshot against the frame they intend to act on.
    pub frame_number: u64,
    /// At least one frame has been observed (via BlossomSub recv,
    /// archive poller, or startup clock-store seed). Cold-start
    /// nodes will fail this gate.
    pub frame_seen: bool,
    /// Initial prover-tree sync has reported completion. Set by
    /// the bootstrap path once we've drained the initial archive
    /// fetch.
    pub initial_sync_complete: bool,
    /// The local prover-tree root commitment has been verified at
    /// or past `frame_number` against an archive snapshot.
    pub tree_verified: bool,
    /// Initial `GetAppShards` refresh has completed at least once.
    /// Gates auto-pick branches (Propose*) but NOT confirm/seniority
    /// branches (those depend only on local pending state).
    pub shard_info_loaded: bool,
    /// Enough frames have elapsed since the last join attempt to
    /// allow another. Driven by `WorkerAllocator::last_join_attempt`
    /// + `JOIN_COOLDOWN_FRAMES`.
    pub join_cooldown_ok: bool,
    /// This node has a non-empty prover address (loaded from keys).
    /// Without one we can't sign anything.
    pub identity_known: bool,
    /// VDF proof generation is NOT currently in flight. While a
    /// proof is being computed, the lifecycle defers all evaluation
    /// to avoid layering an additional join proposal on top of an
    /// expensive in-progress computation.
    pub proof_idle: bool,
}

impl LifecycleReadiness {
    /// Minimum readiness for any lifecycle action (including
    /// confirms and seniority-merge): the local view must be valid
    /// and the registry must be current at the target frame.
    /// Returns `Err(reason)` on the first failing gate; reasons are
    /// stable strings suitable for trace logging.
    pub fn baseline_ready(&self) -> std::result::Result<(), &'static str> {
        if !self.proof_idle {
            return Err("proof in progress");
        }
        if !self.identity_known {
            return Err("prover address not set");
        }
        if !self.frame_seen {
            return Err("awaiting initial frame");
        }
        if !self.initial_sync_complete {
            return Err("awaiting prover root sync");
        }
        if !self.tree_verified {
            return Err("latest frame not yet verified");
        }
        Ok(())
    }

    pub fn propose_ready(&self) -> std::result::Result<(), &'static str> {
        self.baseline_ready()?;
        if !self.join_cooldown_ok {
            return Err("cooldown between join attempts");
        }
        Ok(())
    }

    /// Auto-pick readiness: propose_ready + initial `GetAppShards`
    /// data is in. Required for paths that automatically choose
    /// shards from the remote-sourced size cache (vs. confirming a
    /// proposal that came in over the wire).
    pub fn auto_pick_ready(&self) -> std::result::Result<(), &'static str> {
        self.propose_ready()?;
        if !self.shard_info_loaded {
            return Err("shard info not yet loaded");
        }
        Ok(())
    }
}

/// The surplus leave's choice: how many Active seats it sheds
/// (`shed_count`), how many seats it may leave, the bound seats the
/// halt-risk shield holds, and the seats it leaves, lowest reward first.
#[derive(Debug, Default)]
struct SurplusSelection {
    surplus: usize,
    eligible: usize,
    shielded: std::collections::HashSet<Vec<u8>>,
    picks: Vec<Vec<u8>>,
    /// Seats the ranking would have picked that are spared while their
    /// storage renewal is under way (`ProverLifecycle::storage_renewals_under_way`).
    spared: Vec<Vec<u8>>,
    /// Kept workers idle with no slot left (`DrainingSeats::idle_kept`).
    idle_kept: usize,
}

/// The seats of draining workers (above the configured count) and the kept
/// workers idle for want of a slot, as the capacity sheds read them.
struct DrainingSeats<'a> {
    filters: &'a std::collections::HashSet<Vec<u8>>,
    /// Auto-managed workers within the count that are free, owed no held
    /// seat, and get no slot although each lendable seat lends one.
    idle_kept: usize,
    /// What each held seat's storage slot earns (`SlotTier`).
    tiers: &'a HashMap<Vec<u8>, SlotTier>,
    /// Our joins confirmed but not yet active: each takes a slot at the
    /// next boundary, so the shed counts it held.
    confirmed_joins: usize,
    /// The draining seats lent to kept workers (`LendView`).
    lends: &'a LendView,
}

/// What a held seat's storage slot earns, as the capacity sheds rank it
/// (hash storage proofs), from the prover registry's seat slots
/// (`ProverRegistry::get_storage_seat_slot`), which the refresh each
/// evaluation reads fills. GLOBAL credits a seat whose epoch proof sealed
/// its slot (`kind=held` in the reward lines) and nothing to a seat with
/// none, so a shed leaving a credited seat for one with no slot costs the
/// node its credit until a new registration seals. Seats rank by tier
/// first, lowest first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum SlotTier {
    /// No slot this epoch or the next: the seat earns no issuance.
    #[default]
    None,
    /// A slot registered for this epoch or the next, not sealed this
    /// epoch; or a registry it could not be read from, which spares the
    /// seat rather than shed it on no evidence.
    Sealing,
    /// This epoch's slot sealed: GLOBAL credits the seat.
    Credited,
}

impl SlotTier {
    fn of(registry: &dyn ProverRegistry, member: &[u8], filter: &[u8], frame_number: u64) -> Self {
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        let slot = |epoch| registry.get_storage_seat_slot(member, filter, epoch);
        match (slot(epoch), slot(epoch + 1)) {
            (Ok(Some(now)), _) if now.sealed_at.is_some() => Self::Credited,
            (Ok(None), Ok(None)) => Self::None,
            _ => Self::Sealing,
        }
    }
}

/// A draining seat lent to a kept worker idle at the count: that worker's
/// join of `replacement` was proposed past the count in the seat's place
/// (`lendable_seats`). The seat leaves once the join is due (`lend_due`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct SeatLend {
    replacement: Vec<u8>,
    /// The frame the replacement's join was proposed.
    lent_at: u64,
    /// The first frame this node saw the replacement's join confirmed.
    confirmed_at: Option<u64>,
    /// The replacement was due at an evaluation (`lend_due`): the seat
    /// stays due, so a slot reading that drops later (a new epoch's slot
    /// not yet registered) does not hold back its leave's confirm.
    due: bool,
}

/// The lends standing at one evaluation
/// (`ProverLifecycle::refresh_seat_lends`), which the join allowance, the
/// confirm cap and the capacity sheds all read.
#[derive(Debug, Default)]
struct LendView {
    /// Each standing lend's replacement, by draining seat.
    replacements: HashMap<Vec<u8>, Vec<u8>>,
    /// The lent seats whose replacement is due: they leave first.
    due: std::collections::HashSet<Vec<u8>>,
}

impl LendView {
    /// Lends not due yet: each takes the node one seat past its count.
    fn pending(&self) -> usize {
        self.replacements.len().saturating_sub(self.due.len())
    }

    fn is_replacement(&self, filter: &[u8]) -> bool {
        self.replacements.values().any(|r| r.as_slice() == filter)
    }
}

/// Whether a lent seat whose slot earns `lent` may leave at `frame`: its
/// replacement's join is confirmed, and the replacement's slot earns as
/// much, up to a registered one (`SlotTier::Sealing`), or an epoch has
/// passed since the confirm. A seat with no slot leaves at the confirm; one
/// with a slot waits for the replacement's registration, so the node keeps
/// its credit, but no longer than the epoch, so a replacement that never
/// registers does not keep the draining worker.
fn lend_due(lent: SlotTier, replacement: SlotTier, confirmed_at: Option<u64>, frame: u64) -> bool {
    confirmed_at.is_some_and(|at| {
        replacement >= lent.min(SlotTier::Sealing)
            || frame >= at.saturating_add(quil_types::consensus::epoch_length_frames())
    })
}

/// The order the capacity sheds leave seats in, first first: a lent seat
/// whose replacement is due (`LendView::due`), then by storage slot
/// (`SlotTier`), then a draining worker's seat, then the lowest score, then
/// an unbound seat. The surplus leave, the overcapacity sweep and the
/// confirm boundary's capacity rule share it, so a seat one keeps is not the
/// one another leaves; the score replacements and the halt-risk swap rank by
/// its tiers too (`proposer::plan_leaves_releasing_spread`).
struct ShedOrder<'a> {
    tiers: &'a HashMap<Vec<u8>, SlotTier>,
    draining: &'a std::collections::HashSet<Vec<u8>>,
    bound: &'a std::collections::HashSet<Vec<u8>>,
    lends: &'a LendView,
}

impl ShedOrder<'_> {
    /// The class a seat sheds in: due lends, then each tier.
    fn class(&self, filter: &[u8]) -> (bool, SlotTier) {
        (
            !self.lends.due.contains(filter),
            self.tiers.get(filter).copied().unwrap_or_default(),
        )
    }

    fn sort(&self, ranked: &mut [(Vec<u8>, BigInt)]) {
        ranked.sort_by(|a, b| {
            self.class(&a.0)
                .cmp(&self.class(&b.0))
                .then_with(|| {
                    self.draining
                        .contains(&b.0)
                        .cmp(&self.draining.contains(&a.0))
                })
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| self.bound.contains(&a.0).cmp(&self.bound.contains(&b.0)))
        });
    }

    /// The first `count` seats of `ranked` (in this order) to leave, and the
    /// seats spared among the first `count` because their storage renewal is
    /// under way (`protected`). A spared seat is passed over only for a seat
    /// of its own class: the shed waits rather than take a later one, so a
    /// credited seat never leaves in place of a spared seat with no slot.
    fn pick(
        &self,
        ranked: &[(Vec<u8>, BigInt)],
        count: usize,
        protected: &HashMap<Vec<u8>, RenewalStorage>,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let (mut picks, mut spared) = (Vec::new(), Vec::new());
        let mut ceiling: Option<(bool, SlotTier)> = None;
        for (filter, _) in ranked {
            if picks.len() == count {
                break;
            }
            let class = self.class(filter);
            if protected.contains_key(filter) {
                if picks.len() + spared.len() < count {
                    spared.push(filter.clone());
                }
                ceiling = Some(ceiling.map_or(class, |c| c.min(class)));
            } else if ceiling.is_some_and(|c| class > c) {
                break;
            } else {
                picks.push(filter.clone());
            }
        }
        (picks, spared)
    }

    /// The due lent seats among `held` that `ranked` lacks (the halt-risk
    /// shield holds them): each keeps its place in the shed, so no other
    /// seat leaves for it.
    fn held_back_due<'f>(
        &self,
        held: impl IntoIterator<Item = &'f Vec<u8>>,
        ranked: &[(Vec<u8>, BigInt)],
    ) -> usize {
        held.into_iter()
            .filter(|f| self.lends.due.contains(*f) && !ranked.iter().any(|(r, _)| r == *f))
            .count()
    }
}

/// How many seats a capacity shed leaves: the `held` seats above
/// `capacity`. A draining seat does not leave for a kept worker idle at the
/// count; that worker joins first (`lendable_seats`), and the shed takes the
/// draining seat once the join is due (`lend_due`), so the node never serves
/// fewer than its count. Leaving it first ran the node below its count until
/// the replacement joined: over six hours on an operator's node
/// (2026-11-29).
fn shed_count(held: usize, capacity: usize) -> usize {
    held.saturating_sub(capacity)
}

/// The draining seats a kept worker may join in place of: Active, auto,
/// rankable (`descriptors`), not shielded and without storage under way,
/// whatever their storage slot. A seat with a slot keeps its credit while
/// its replacement registers (`lend_due`); keeping its worker instead left
/// the kept worker idle and the draining worker serving for good.
fn lendable_seats(
    descriptors: &[ShardDescriptor],
    draining: &std::collections::HashSet<Vec<u8>>,
    shielded: &std::collections::HashSet<Vec<u8>>,
    manual: &std::collections::HashSet<Vec<u8>>,
    storage_protected: &HashMap<Vec<u8>, RenewalStorage>,
) -> std::collections::HashSet<Vec<u8>> {
    descriptors
        .iter()
        .map(|d| &d.filter)
        .filter(|f| {
            draining.contains(*f)
                && !manual.contains(*f)
                && !shielded.contains(*f)
                && !storage_protected.contains_key(*f)
        })
        .cloned()
        .collect()
}

/// Bound auto seats the halt-risk shield keeps from the surplus leave:
/// those whose shard our departure would put at the halt-risk count or
/// below (`active_count` includes us). See `select_excess_active_filters`.
fn surplus_shielded(
    descriptors: &[ShardDescriptor],
    bound: &std::collections::HashSet<Vec<u8>>,
    manual: &std::collections::HashSet<Vec<u8>>,
) -> std::collections::HashSet<Vec<u8>> {
    descriptors
        .iter()
        .filter(|d| {
            d.size > 0
                && d.active_count <= proposer::HALT_RISK_PROVER_COUNT + 1
                && bound.contains(&d.filter)
                && !manual.contains(&d.filter)
        })
        .map(|d| d.filter.clone())
        .collect()
}

/// Auto workers this pass's join rejects free that could take another seat:
/// those bound to a join in `rejected` that was rejected for its own reason
/// (`own_reason`: its shard split or retired, or it is no candidate or scores
/// below the threshold), each counted once and only if `takes_seats` (not
/// held back, stopped or draining, as for a free worker). The join's worker
/// is released at the boundary as a confirmed departure's is, so the
/// halt-risk swap counts it, or it sheds a serving seat for a shard that
/// worker covers. A join rejected for capacity frees no slot for another
/// shard and is not counted.
fn freed_by_rejected_joins(
    workers: &[crate::worker::WorkerInfo],
    rejected: &[Vec<u8>],
    own_reason: &std::collections::HashSet<Vec<u8>>,
    takes_seats: &dyn Fn(u32) -> bool,
) -> usize {
    workers
        .iter()
        .filter(|w| !w.manually_managed && !w.filter.is_empty())
        .filter(|w| own_reason.contains(&w.filter) && rejected.contains(&w.filter))
        .filter(|w| takes_seats(w.core_id))
        .map(|w| &w.filter)
        .collect::<std::collections::HashSet<_>>()
        .len()
}

pub use super::renewal_storage::RenewalStorage;

/// The epoch a renewal at `frame_number` registers storage for, and its
/// grace frame (`crate::app_shard_metadata::storage_snapshot_grace`), past
/// which a seat renews without its snapshot; `None` before hash storage
/// proofs.
fn renewal_grace(frame_number: u64) -> Option<(u64, u64)> {
    let epoch = quil_types::consensus::epoch_for_frame(frame_number) + 1;
    quil_types::consensus::hash_storage_proofs_at(epoch).then(|| {
        let grace = quil_types::consensus::storage_snapshot_frame(epoch)
            .saturating_add(crate::app_shard_metadata::storage_snapshot_grace());
        (epoch, grace)
    })
}

/// The epoch whose snapshots a node started at GLOBAL `frame_number`
/// requests at its registry load when they were noted encoding
/// ([`ProverLifecycle::noted_snapshot_encodes`]): the epoch a renewal then
/// registers, from its snapshot frame until the renewal's grace frame.
pub(crate) fn noted_encode_epoch(frame_number: u64) -> Option<u64> {
    let (epoch, grace_frame) = renewal_grace(frame_number)?;
    (frame_number >= quil_types::consensus::storage_snapshot_frame(epoch)
        && frame_number < grace_frame)
        .then_some(epoch)
}

/// Tracks the lifecycle state for this node's prover.
pub struct ProverLifecycle {
    /// Serialize candidate construction and accepted-plan bookkeeping across
    /// the gossip and poller callers. No network work runs under this lock.
    evaluation_lock: std::sync::Mutex<()>,
    /// Whether evaluations keep failing: a failed evaluation decides no
    /// joins, confirms or leaves for its frame.
    evaluation_outage: std::sync::Mutex<crate::outage::Outage>,
    /// The contents and time of the last `lifecycle allocation buckets` line.
    buckets_logged: std::sync::Mutex<Option<(String, std::time::Instant)>>,
    /// The contents and time of the last `lifecycle capacity` line.
    capacity_logged: std::sync::Mutex<Option<(String, std::time::Instant)>>,
    /// Whether free workers are waiting on capacity; see [`capacity_wait_note`].
    capacity_wait: std::sync::Mutex<Option<CapacityWait>>,
    /// Whether a replacement wave waits for pending leaves; see
    /// [`deferred_replacements_note`].
    deferred_replacements: std::sync::Mutex<Option<CapacityWait>>,
    /// Halt-risk leave penalty notices already logged (#976).
    seniority_guard: std::sync::Mutex<SeniorityGuard>,
    /// How long each bound seat's worker has not hosted the committee
    /// session that counts it; a seat an epoch unhosted is not renewed.
    session_hosting: std::sync::Mutex<super::session_hosting::SessionHosting>,
    /// How long this process's longest waiter has waited for an archive
    /// recovery turn ([`joins_wait_for_recovery`]).
    recovery_wait: std::sync::Mutex<fn() -> std::time::Duration>,
    /// Set while that wait holds new joins, so a line marks each change.
    joins_held: AtomicBool,
    leave_decisions: super::leave_decisions::LeaveDecisions,
    /// What the latest plan repeats, for its bounded log lines.
    plan_repeats: std::sync::Mutex<super::plan_repeats::PlanRepeats>,
    pub allocation_reasons: super::allocation_reasons::AllocationReasons,
    /// This node's prover address (32 bytes, Poseidon hash of BLS pubkey).
    pub prover_address: Vec<u8>,
    /// Whether a VDF computation is currently in progress. While set,
    /// the lifecycle must not start another join proposal (VDF is
    /// expensive and multiple overlapping computations would thrash).
    proof_in_progress: AtomicBool,
    /// Whether the initial prover-tree sync has completed.
    initial_sync_complete: AtomicBool,
    /// The frame at which `proverRoot` was most recently verified.
    /// Matches Go's `materializer.proverRootVerifiedFrame`. Gates
    /// proposals on the registry being current.
    prover_root_verified_frame: AtomicU64,
    /// Shared node-level current-frame tracker. Consulted by the
    /// readiness snapshot for the `frame_seen` gate; populated by
    /// the BlossomSub recv path, archive poller, finalize hook,
    /// and frame materializer. Replaces the lifecycle's prior
    /// `last_observed_frame: AtomicU64` — that mirror was a
    /// duplicate of the same value and had to be set by callers
    /// of `evaluate`, which was a synchronization invariant
    /// they often forgot.
    current_frame: Arc<crate::current_frame::CurrentFrame>,
    /// Reward strategy. Matches `config.engine.data_greedy`. Set
    /// at construction; treated as immutable for the lifetime of
    /// the lifecycle (production never changes it after startup,
    /// and the previous `&mut self` setter forced every holder
    /// into a `mut` binding for a one-time init write).
    strategy: Strategy,
    /// Issuance units constant (default 8_000_000_000).
    units: u64,
    /// WorkerAllocator holds the single-source-of-truth join cooldown timer.
    allocator: Arc<WorkerAllocator>,
    /// Shared halt state — proposals pause while any shard is in a
    /// coverage halt. Populated by the coverage-event subscriber.
    halt_state: Arc<HaltState>,
    /// Per-shard byte sizes derived from the local hypergraph CRDT
    /// (`local_app_shard_get_sizes` walks `vertex_adds`). Authoritative
    /// for shards this node holds data for. A shard whose data it does not
    /// store reports a nominal size with no data shards
    /// (`reported_shard_size`); `merged_shard_metrics` lets such a row only
    /// fill in a filter the archives did not report. Refreshed every frame
    /// by the archive poller's `on_frame` closure.
    ///
    /// **Split from a previous single-cache design**: a single
    /// `shard_sizes_by_filter` field was overwritten on each
    /// `set_local_shard_sizes` / `set_remote_shard_sizes` call. The per-frame
    /// local writer clobbered the (~60-frame-cadence) remote writer,
    /// leaving the lifecycle with a near-empty score map for 59 out
    /// of every 60 frames. Splitting into two caches lets each writer
    /// own its source-of-truth without racing.
    local_shard_sizes: RwLock<HashMap<Vec<u8>, (u64, u64)>>,
    /// The contents and time of the last `no join candidate` line; see
    /// [`ProverLifecycle::report_empty_candidates`].
    empty_candidates_logged: std::sync::Mutex<Option<(String, std::time::Instant)>>,
    /// Per-shard (byte size, data-shard count) pairs from the most recent successful
    /// `GetAppShards` archive fetch. Authoritative for shards we are
    /// NOT allocated to (the local cache would have 0 / missing
    /// entries for those). Refreshed every 60 frames or on first-
    /// success by the `shard_info_refresh` task; setting it flips the
    /// `shard_info_loaded` gate.
    remote_shard_sizes: RwLock<HashMap<Vec<u8>, (u64, u64)>>,
    /// Shards the last archive refresh reported frozen by a recorded split
    /// or merge that has not applied yet. The chain refuses a whole join
    /// that names one, so they are not join candidates.
    frozen_shards: RwLock<std::collections::HashSet<Vec<u8>>>,
    /// Shards the synced registry shows live allocations on that the
    /// archive sizes do not include, as of the last `evaluate`. A split
    /// moves the parent's allocations to its children as the registry
    /// syncs; until the sizes refresh, the children that got no
    /// allocation are invisible to the proposer.
    unsized_live_shards: RwLock<std::collections::HashSet<Vec<u8>>>,
    /// The unsized live shards an archive refresh has already failed to
    /// report; they do not ask for another refresh.
    settled_unsized_shards: RwLock<std::collections::HashSet<Vec<u8>>>,
    /// When an archive refresh last reported each shard. Archives can
    /// disagree (one group may still list a split's parent instead of its
    /// children), so a settled unsized shard is retired only once no refresh
    /// has reported it for [`RETIRE_UNREPORTED_AFTER`].
    remote_reported_at: std::sync::Mutex<HashMap<Vec<u8>, std::time::Instant>>,
    /// Frame window between a join (or leave) proposal and its
    /// confirm/reject. Defaults to `DEFAULT_CONFIRM_WINDOW_FRAMES`
    /// (360, mainnet); can be lowered to a small value for testnet
    /// bootstraps via `set_confirm_window_frames`.
    confirm_window_frames: AtomicU64,
    /// Optional `ShardsStore` handle. When wired, `evaluate` calls
    /// `range_app_shards` on each tick and treats every (shard_key,
    /// prefix) entry as a known confirmation filter. This is what
    /// lets the proposer see app shards that exist in genesis but
    /// have no provers allocated yet (mirrors Go's
    /// `worker_allocator.go:599` flow). Without this, the proposer
    /// only sees filters that already have at least one allocation
    /// in the registry — which on a fresh testnet means only the
    /// global filter, which is explicitly skipped, so no joins
    /// are ever proposed.
    shards_store: RwLock<Option<Arc<dyn quil_types::store::ShardsStore>>>,
    /// Per-filter "last frame we proposed Leave on this filter."
    /// Used to suppress duplicate Leave publishes during the
    /// publish→archive→materialize→sync round-trip — without this,
    /// every cycle within that window re-proposes Leave on the same
    /// filter (the local registry still shows it Active until the
    /// round-trip completes), and the pipeline republishes
    /// identical bundles. Entries older than `LEAVE_COOLDOWN_FRAMES`
    /// are pruned lazily on read so the map can't grow unbounded.
    last_leave_attempt: RwLock<HashMap<Vec<u8>, u64>>,
    /// Seats whose renewal was skipped for a pending leave, with the epoch
    /// it was last reported in (`renewal_awaits_leave`).
    renewal_skips_reported: std::sync::Mutex<HashMap<Vec<u8>, u64>>,
    /// Seats whose renewal waits past the leave cooldown for the registry to
    /// show their included leave, with that inclusion frame, once reported
    /// (`leave_awaits_registry`).
    leave_landing_reported: std::sync::Mutex<HashMap<Vec<u8>, u64>>,
    /// Seats whose storage for the epoch their renewal registers was encoding
    /// or encoded when the confirm pipeline last prepared them, with that
    /// epoch (`note_renewal_storage`); kept in the node's store from
    /// `configure_leave_decision_store` on, so a restart keeps them.
    renewal_storage: super::renewal_storage::RenewalStorageNotes,
    /// Which session each bound seat's worker was last seen hosting, kept
    /// in the node's store from `configure_leave_decision_store` on, so a
    /// restart spares a seat that hosted until then the settle period
    /// (`super::session_hosting::SessionHosting::resume`).
    hosted_sessions: super::hosted_sessions::HostedSessions,
    /// Seats whose renewal a leave skipped while their storage work was
    /// under way, with the epoch they were last warned of in
    /// (`renewal_awaits_leave`).
    storage_skips_warned: std::sync::Mutex<HashMap<Vec<u8>, u64>>,
    /// Unbound seats due for renewal, with whether they were held over
    /// (`held_over_seats`) and the epoch last reported
    /// (`note_unbound_renewal`).
    unbound_renewals_reported: std::sync::Mutex<HashMap<(Vec<u8>, bool), u64>>,
    /// Operator leaves already reported as never landed, by filter and signed
    /// frame (`report_unlanded_operator_leaves`).
    unlanded_leaves_reported: std::sync::Mutex<std::collections::HashSet<(Vec<u8>, u64)>>,
    /// Seats the capacity shed spares while their storage renewal is under
    /// way, with the frame it first did (`report_storage_spared`).
    storage_shed_spared: std::sync::Mutex<HashMap<Vec<u8>, u64>>,
    /// Leaves that wait for their seat's renewal (`super::leave_waits`).
    leave_waits: LeaveWaits,
    /// Rejected operator joins already reported, by filter and join frame
    /// (`report_rejected_joins`).
    rejected_joins_reported: std::sync::Mutex<std::collections::HashSet<(Vec<u8>, u64)>>,
    /// Capacity leaves the halt-risk shield kept, with the epoch they were
    /// last reported in (`report_capacity_shield`).
    capacity_shield_reported: std::sync::Mutex<HashMap<Vec<u8>, u64>>,
    /// Silent seats a shield keeps renewing, with the epoch they were last
    /// reported in (`report_silence_shield`).
    silence_shield_reported: std::sync::Mutex<HashMap<Vec<u8>, u64>>,
    /// Holds on shards the operator left already reported, by filter and leave
    /// frame (`report_operator_left_holds`).
    operator_left_reported: std::sync::Mutex<std::collections::HashSet<(Vec<u8>, u64)>>,
    /// Per-filter "last frame we proposed Join on this filter."
    /// Worker-level `pending_filter_frame` already prevents re-using
    /// the same worker slot mid-flight, but it times out after 10
    /// frames (`PROPOSAL_TIMEOUT_FRAMES`) — after which the worker
    /// is freed for reuse, and the next cycle can propose a Join
    /// for a DIFFERENT filter via that worker even though the first
    /// bundle is still in flight on the wire. When both bundles
    /// eventually materialize, the registry ends up with more
    /// Joining allocs than we have workers for, and the excess
    /// becomes orphans (alloc Joining, no worker bound). This map
    /// gates `plan_and_allocate` candidate selection so a filter
    /// with an in-flight bundle isn't re-picked until the registry
    /// shows the join or shows it lost (`join_hold_ended`). Pruned
    /// lazily on read.
    last_join_attempt: RwLock<HashMap<Vec<u8>, u64>>,
    /// Set to true after the first successful `GetAppShards` refresh
    /// (`set_remote_shard_sizes`). Gates `ProposeJoin` and `ProposeLeave`:
    /// the lifecycle must not auto-pick shards while it lacks any
    /// remote-sourced size data, because picking on local-only data
    /// (which is 0 for shards we're not on) makes "empty" shards look
    /// identical to genuinely-uninteresting ones. The local cache
    /// (`set_local_shard_sizes`) does NOT flip this flag — local data is
    /// only authoritative for shards we already hold. Confirm /
    /// leave-confirm / seniority-merge paths run regardless of this
    /// gate since they depend on local pending state, not shard sizes.
    shard_info_loaded: AtomicBool,
    pub(crate) submission_attempts: Arc<crate::submission_attempts::SubmissionAttempts>,
    /// Set on a node whose registry learns the chain's split and merge
    /// reassignments only from prover-tree syncs: a regular node's own grid
    /// never flips. A gone shard (split away or retired) it still holds
    /// Active may just predate the sync that shows the allocation moved,
    /// and the chain refuses a leave off a shard the reassignment emptied.
    gone_shard_leaves_await_sync: AtomicBool,
    /// Prover-tree syncs begun, and the latest begun sync that completed
    /// with the registry refreshed from it.
    registry_syncs_begun: AtomicU64,
    registry_synced_through: AtomicU64,
    /// Held gone shards, each with the syncs begun when first seen gone.
    /// Its leave waits for a sync begun after that.
    gone_shards_seen: std::sync::Mutex<HashMap<Vec<u8>, u64>>,
    /// Seats of draining workers whose leave this node proposed, with the
    /// frame it first did, until the registry shows them leaving.
    drain_leaves_proposed: std::sync::Mutex<HashMap<Vec<u8>, u64>>,
    /// The epoch the draining summary was last logged in.
    drain_summary_epoch: std::sync::Mutex<Option<u64>>,
    /// Draining seats lent to kept workers idle at the count, by seat
    /// (`SeatLend`). In memory only: after a restart a seat lent before it
    /// leaves by the shed's order.
    seat_lends: std::sync::Mutex<HashMap<Vec<u8>, SeatLend>>,
}

impl ProverLifecycle {
    /// Construct a lifecycle backed by the given `CurrentFrame`
    /// tracker. The lifecycle reads from the tracker for the
    /// `frame_seen` readiness gate; it never writes back, so any
    /// site that already advances the shared tracker (BlossomSub
    /// recv, archive poller, materializer) covers the lifecycle
    /// automatically.
    pub fn new(
        prover_address: Vec<u8>,
        allocator: Arc<WorkerAllocator>,
        halt_state: Arc<HaltState>,
        current_frame: Arc<crate::current_frame::CurrentFrame>,
        strategy: Strategy,
    ) -> Self {
        let submission_attempts = allocator.submission_attempts.clone();
        Self {
            evaluation_lock: std::sync::Mutex::new(()),
            leave_decisions: super::leave_decisions::LeaveDecisions::default(),
            plan_repeats: Default::default(),
            allocation_reasons: super::allocation_reasons::AllocationReasons::default(),
            prover_address,
            proof_in_progress: AtomicBool::new(false),
            // Evaluated once per GLOBAL frame: three failed frames in a row.
            evaluation_outage: std::sync::Mutex::new(crate::outage::Outage::begin_after(3)),
            buckets_logged: std::sync::Mutex::new(None),
            capacity_logged: std::sync::Mutex::new(None),
            capacity_wait: std::sync::Mutex::new(None),
            deferred_replacements: std::sync::Mutex::new(None),
            seniority_guard: Default::default(),
            session_hosting: Default::default(),
            recovery_wait: std::sync::Mutex::new(
                process_recovery_wait as fn() -> std::time::Duration,
            ),
            joins_held: AtomicBool::new(false),
            initial_sync_complete: AtomicBool::new(false),
            prover_root_verified_frame: AtomicU64::new(0),
            current_frame,
            strategy,
            units: proposer::DEFAULT_UNITS,
            allocator,
            halt_state,
            local_shard_sizes: RwLock::new(HashMap::new()),
            empty_candidates_logged: std::sync::Mutex::new(None),
            remote_shard_sizes: RwLock::new(HashMap::new()),
            frozen_shards: RwLock::new(std::collections::HashSet::new()),
            unsized_live_shards: RwLock::new(std::collections::HashSet::new()),
            settled_unsized_shards: RwLock::new(std::collections::HashSet::new()),
            remote_reported_at: std::sync::Mutex::new(HashMap::new()),
            confirm_window_frames: AtomicU64::new(DEFAULT_CONFIRM_WINDOW_FRAMES),
            shards_store: RwLock::new(None),
            last_leave_attempt: RwLock::new(HashMap::new()),
            renewal_skips_reported: std::sync::Mutex::new(HashMap::new()),
            leave_landing_reported: std::sync::Mutex::new(HashMap::new()),
            renewal_storage: super::renewal_storage::RenewalStorageNotes::default(),
            hosted_sessions: super::hosted_sessions::HostedSessions::default(),
            storage_skips_warned: std::sync::Mutex::new(HashMap::new()),
            unbound_renewals_reported: std::sync::Mutex::new(HashMap::new()),
            unlanded_leaves_reported: Default::default(),
            storage_shed_spared: std::sync::Mutex::new(HashMap::new()),
            leave_waits: LeaveWaits::default(),
            rejected_joins_reported: Default::default(),
            capacity_shield_reported: std::sync::Mutex::new(HashMap::new()),
            silence_shield_reported: std::sync::Mutex::new(HashMap::new()),
            operator_left_reported: Default::default(),
            last_join_attempt: RwLock::new(HashMap::new()),
            shard_info_loaded: AtomicBool::new(false),
            submission_attempts,
            gone_shard_leaves_await_sync: AtomicBool::new(false),
            registry_syncs_begun: AtomicU64::new(0),
            registry_synced_through: AtomicU64::new(0),
            gone_shards_seen: std::sync::Mutex::new(HashMap::new()),
            drain_leaves_proposed: std::sync::Mutex::new(HashMap::new()),
            drain_summary_epoch: std::sync::Mutex::new(None),
            seat_lends: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Wire a `ShardsStore` so `evaluate` can discover shards that
    /// have no allocations yet. Mainnet's worker allocator does this
    /// by iterating the local shards-store on every frame; we mirror
    /// that without the gRPC sub-shard fetch step (the local store
    /// already has the canonical set of shards on every node).
    pub fn set_shards_store(&self, shards_store: Arc<dyn quil_types::store::ShardsStore>) {
        if let Ok(mut guard) = self.shards_store.write() {
            *guard = Some(shards_store);
        }
    }

    /// Override the confirm window. Mainnet uses 360 frames (the
    /// default); testnet bootstraps lower this so the join → confirm
    /// cycle finishes in minutes instead of an hour. Mainnet nodes
    /// must NOT call this — they require the full 360-frame
    /// observation window for the protocol to be sound.
    pub fn set_confirm_window_frames(&self, frames: u64) {
        self.confirm_window_frames
            .store(frames, std::sync::atomic::Ordering::Relaxed);
    }

    /// Current confirm window — see `set_confirm_window_frames`.
    pub fn confirm_window_frames(&self) -> u64 {
        self.confirm_window_frames
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test-only handle to the shared halt state, so tests can simulate
    /// degraded-coverage / prover-only mode and assert leave proposals
    /// are suppressed.
    #[cfg(test)]
    pub(crate) fn halt_state(&self) -> &Arc<HaltState> {
        &self.halt_state
    }

    /// Populate the **local** per-shard byte size map (sizes derived
    /// from this node's CRDT vertex-adds). Caller is the archive
    /// poller's `on_frame` closure; it computes sizes per frame via
    /// `local_app_shard_get_sizes`. Routes to `local_shard_sizes`
    /// only — the remote cache is untouched.
    ///
    /// **Does NOT flip `shard_info_loaded`** — local data is only
    /// authoritative for shards we already hold; to unblock the
    /// `ProposeJoin` / `ProposeLeave` gate, the remote refresh task
    /// must succeed at least once via `set_remote_shard_sizes`.
    pub fn set_local_shard_sizes(&self, sizes: HashMap<Vec<u8>, u64>) {
        self.set_local_shard_metrics(sizes.into_iter().map(|(f, n)| (f, (n, 1))).collect());
    }

    /// Replace byte sizes and data-shard counts together, from one local scan.
    pub fn set_local_shard_metrics(&self, sizes: HashMap<Vec<u8>, (u64, u64)>) {
        if let Ok(mut guard) = self.local_shard_sizes.write() {
            *guard = sizes;
        }
    }

    /// Populate the **remote** per-shard byte size map (sizes from a
    /// successful `GetAppShards` archive fetch) and flip
    /// `shard_info_loaded` to true. After the first successful call,
    /// `ProposeJoin` and `ProposeLeave` are eligible to fire.
    ///
    /// Missing-from-refresh filters are dropped from the remote
    /// cache: the entire remote map is replaced atomically with the
    /// fresh fetch. The local cache is untouched, so partial remote
    /// refreshes do NOT lose local data for shards we hold.
    pub fn set_remote_shard_sizes(&self, sizes: HashMap<Vec<u8>, u64>) {
        self.set_remote_shard_metrics(sizes.into_iter().map(|(f, n)| (f, (n, 1))).collect());
    }

    /// Replace byte sizes and data-shard counts together, from one archive response.
    pub fn set_remote_shard_metrics(&self, sizes: HashMap<Vec<u8>, (u64, u64)>) {
        if let (Ok(mut lacking), Ok(mut settled)) = (
            self.unsized_live_shards.write(),
            self.settled_unsized_shards.write(),
        ) {
            lacking.retain(|filter| !sizes.contains_key(filter));
            *settled = lacking.clone();
        }
        if let Ok(mut reported) = self.remote_reported_at.lock() {
            note_reported(&mut reported, sizes.keys(), std::time::Instant::now());
        }
        if let Ok(mut guard) = self.remote_shard_sizes.write() {
            log_shard_list_change(&guard, &sizes);
            *guard = sizes;
        }
        self.shard_info_loaded.store(true, Ordering::Relaxed);
    }

    /// The shard list of the last archive refresh: each filter with its
    /// byte size and data-shard count, `None` before the first refresh. A
    /// regular node's current grid (its shards store keeps the genesis one).
    pub fn remote_shard_metrics(&self) -> Option<HashMap<Vec<u8>, (u64, u64)>> {
        if !self.shard_info_loaded() {
            return None;
        }
        self.remote_shard_sizes
            .read()
            .ok()
            .map(|sizes| sizes.clone())
    }

    /// Replace the shards the last archive refresh reported frozen by a
    /// pending split or merge. See `frozen_shards`.
    pub fn set_frozen_shards(&self, frozen: std::collections::HashSet<Vec<u8>>) {
        if let Ok(mut guard) = self.frozen_shards.write() {
            *guard = frozen;
        }
    }

    /// True when the synced registry shows a live shard the archive sizes
    /// lack and no refresh has yet come back without it: the topology
    /// changed since the last refresh, so the refresh should not wait for
    /// its cadence.
    pub fn wants_shard_info_refresh(&self) -> bool {
        match (
            self.unsized_live_shards.read(),
            self.settled_unsized_shards.read(),
        ) {
            (Ok(lacking), Ok(settled)) => lacking.iter().any(|filter| !settled.contains(filter)),
            _ => false,
        }
    }

    /// Which shards are current by `registry` at `frame_number` and this
    /// node's views of the grid. Takes the lifecycle's locks one at a time
    /// and holds none on return, so call it before taking any other lock.
    pub fn current_shards(
        &self,
        registry: &dyn ProverRegistry,
        frame_number: u64,
    ) -> CurrentShards {
        // Without the summaries no shard is known split away.
        let summaries = registry
            .get_prover_shard_summaries(frame_number)
            .unwrap_or_default();
        self.current_shards_of(&summaries)
    }

    fn current_shards_of(&self, summaries: &[ProverShardSummary]) -> CurrentShards {
        let store = self.shards_store.read().ok().and_then(|g| g.clone());
        let grid: Vec<Vec<u8>> = store
            .as_ref()
            .and_then(|ss| ss.range_app_shards().ok())
            .unwrap_or_default()
            .into_iter()
            .map(|s| {
                // Wire filter = L2 || prefix.byte() per Go
                // (`worker_allocator.go:758`). The shards-store returns
                // shard_key = L1(3) || L2(32); strip the leading 3 bytes of
                // L1. Canonical prefix → filter (sentinel-aware).
                let l2_start = if s.shard_key.len() >= 3 { 3 } else { 0 };
                quil_forest::shard_prefix_to_filter(&s.shard_key[l2_start..], &s.prefix)
            })
            .filter(|f| !f.is_empty())
            .collect();
        let arriving: std::collections::HashSet<Vec<u8>> = store
            .and_then(|ss| ss.all_pending_shard_changes().ok())
            .unwrap_or_default()
            .into_iter()
            .flat_map(|change| match change.kind {
                quil_types::store::ShardChangeKind::Merge => vec![change.parent],
                quil_types::store::ShardChangeKind::Split => change.children,
            })
            .collect();
        let settled = self
            .settled_unsized_shards
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let (remote, awaiting_refresh) = self
            .remote_shard_sizes
            .read()
            .map(|sizes| {
                let mut lacking = unsized_live_filters(summaries, &sizes);
                lacking.retain(|f| !settled.contains(f));
                (sizes.keys().cloned().collect(), lacking)
            })
            .unwrap_or_default();
        // A filter under a shard the archives report frozen is a split child
        // they have not executed yet, not a retired shard. Nor is one another
        // archive reported within the last hour: archives can disagree about
        // a split.
        let frozen_parents = self
            .frozen_shards
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let reported_at = self
            .remote_reported_at
            .lock()
            .map(|r| r.clone())
            .unwrap_or_default();
        let now = std::time::Instant::now();
        let retired: std::collections::HashSet<Vec<u8>> = settled
            .into_iter()
            .filter(|f| !grid.contains(f) && !arriving.contains(f))
            .filter(|f| {
                !frozen_parents
                    .iter()
                    .any(|parent| is_split_parent(parent, std::iter::once(f)))
            })
            .filter(|f| !reported_recently(&reported_at, f, now))
            .collect();
        CurrentShards {
            live: summaries
                .iter()
                .filter(|s| has_live_allocation(s) && !retired.contains(&s.filter))
                .map(|s| s.filter.clone())
                .collect(),
            retired,
            grid_follows_chain: !self.gone_shard_leaves_await_sync.load(Ordering::SeqCst),
            grid,
            remote,
            arriving,
            awaiting_refresh,
        }
    }

    /// Merged read of the two size caches. Remote entries form the
    /// base map (authoritative for shards we're not on); a local row
    /// with data shards overrides it (authoritative for shards we hold
    /// data for), and any local row fills in a filter the archives did
    /// not report. Cloned per call — typical map sizes are O(thousands)
    /// at most, called once per `evaluate` (~10 s cadence), so the
    /// alloc cost is negligible. Returned by value so callers
    /// don't hold either lock during proposal building.
    pub fn merged_shard_sizes(&self) -> HashMap<Vec<u8>, u64> {
        self.merged_shard_metrics()
            .into_iter()
            .map(|(f, (bytes, _))| (f, bytes))
            .collect()
    }

    fn merged_shard_metrics(&self) -> HashMap<Vec<u8>, (u64, u64)> {
        let mut merged = self
            .remote_shard_sizes
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        if let Ok(local) = self.local_shard_sizes.read() {
            for (filter, &(bytes, data_shards)) in local.iter() {
                // A row without data shards measured nothing: its size is
                // the nominal one `reported_shard_size` gives a shard whose
                // data this node does not store. Replacing the archive's
                // row with it zeroes the shard's data-shard count (the
                // reward-greedy planner then drops the shard as a join
                // candidate) and shrinks the world byte total.
                if data_shards > 0 || !merged.contains_key(filter) {
                    merged.insert(filter.clone(), (bytes, data_shards));
                }
            }
        }
        merged
    }

    /// True once the lifecycle has successfully consumed at least one
    /// remote `GetAppShards` response. Until this is set,
    /// `ProposeJoin` and `ProposeLeave` paths short-circuit (no
    /// auto-pick decisions). Used both as the gate inside `evaluate`
    /// and exposed for observability.
    pub fn shard_info_loaded(&self) -> bool {
        self.shard_info_loaded.load(Ordering::Relaxed)
    }

    /// Mark initial sync as complete. Proposals are gated on this.
    pub fn set_sync_complete(&self) {
        self.initial_sync_complete.store(true, Ordering::Relaxed);
    }

    /// Hold leaves off gone shards (split away or retired) until a
    /// prover-tree sync begun after the shard was first seen gone has
    /// refreshed the registry. For nodes whose registry follows the chain's
    /// splits and merges only through those syncs; see
    /// `gone_shard_leaves_await_sync`.
    pub fn hold_gone_shard_leaves_for_sync(&self) {
        self.gone_shard_leaves_await_sync
            .store(true, Ordering::SeqCst);
        // Such a registry also shows a landed join only after a sync.
        self.allocator.hold_pending_joins_for_registry_sync();
    }

    /// A prover-tree sync is starting; pass the returned number to
    /// [`Self::note_registry_synced`] once the registry is refreshed from it.
    pub fn begin_registry_sync(&self) -> u64 {
        let sync = self.registry_syncs_begun.fetch_add(1, Ordering::SeqCst) + 1;
        self.allocator
            .note_registry_sync_begun(sync, self.current_frame.effective());
        sync
    }

    /// The registry now reflects the state after GLOBAL `frame`
    /// (`WorkerAllocator::note_registry_view`).
    pub fn note_registry_view(&self, frame: u64) {
        self.allocator.note_registry_view(frame);
    }

    /// The registry now reflects the sync [`Self::begin_registry_sync`]
    /// numbered `sync`.
    pub fn note_registry_synced(&self, sync: u64) {
        self.registry_synced_through
            .fetch_max(sync, Ordering::SeqCst);
        self.allocator.note_registry_synced(sync);
    }

    /// The gone shards a leave may be proposed off now, and how many wait
    /// for a sync. Forgets shards no longer passed in.
    fn gone_shard_leaves_ready(
        &self,
        gone: &[Vec<u8>],
        frame_number: u64,
    ) -> (std::collections::HashSet<Vec<u8>>, usize) {
        if !self.gone_shard_leaves_await_sync.load(Ordering::SeqCst) {
            return (gone.iter().cloned().collect(), 0);
        }
        let begun = self.registry_syncs_begun.load(Ordering::SeqCst);
        let synced = self.registry_synced_through.load(Ordering::SeqCst);
        let Ok(mut seen) = self.gone_shards_seen.lock() else {
            return (std::collections::HashSet::new(), gone.len());
        };
        seen.retain(|filter, _| gone.contains(filter));
        let mut ready = std::collections::HashSet::new();
        for filter in gone {
            let first_seen = *seen.entry(filter.clone()).or_insert_with(|| {
                info!(
                    filter = %hex::encode(filter),
                    frame = frame_number,
                    "lifecycle: a held shard is gone; its leave waits for the next prover-tree sync to show whether the split or merge moved the allocation",
                );
                begun
            });
            if synced > first_seen {
                ready.insert(filter.clone());
            }
        }
        let waiting = seen.len() - ready.len();
        (ready, waiting)
    }

    /// Mark VDF proof computation as in-progress / done.
    pub fn set_proof_in_progress(&self, in_progress: bool) {
        self.proof_in_progress.store(in_progress, Ordering::Relaxed);
    }

    /// Update the latest-verified frame. Called by the caller whenever
    /// the prover tree has been re-synced / re-verified at a given
    /// frame height.
    pub fn set_prover_root_verified_frame(&self, frame: u64) {
        self.prover_root_verified_frame
            .store(frame, Ordering::Relaxed);
    }

    /// Load durable rejection decisions before enabling lifecycle dispatch,
    /// the capacity shed's storage notes (`note_renewal_storage`): the
    /// first shed after a restart runs before the confirm pipeline prepares
    /// any seat again, and the seats' hosting records, read at each seat's
    /// first observation (`super::session_hosting::SessionHosting::resume`).
    pub fn configure_leave_decision_store(&self, db: Arc<quil_store::RocksDb>) -> Result<()> {
        self.allocation_reasons
            .attach(db.clone(), &self.prover_address)?;
        self.renewal_storage
            .attach(db.clone(), &self.prover_address);
        let hosted = self
            .hosted_sessions
            .attach(db.clone(), &self.prover_address);
        self.session_hosting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .restore(hosted);
        self.leave_decisions.attach(db, &self.prover_address)
    }

    /// Record a successful `ProverJoin` submission at `frame_number`.
    /// Called by the pipeline AFTER `publish_prover_message` succeeds
    /// so transient archive failures don't burn the 4-frame join
    /// cooldown and skip legitimate retry opportunities. Matches Go's
    /// post-success cooldown semantics at `worker_allocator.go:224`.
    pub fn record_join_attempt(&self, frame_number: u64) {
        self.allocator.set_last_join_attempt(frame_number);
    }

    /// Called by the pipeline when GLOBAL already consumed every seniority
    /// merge target: no merge is proposed again until the next epoch.
    pub fn hold_seniority_merge(&self, frame_number: u64) {
        self.allocator.hold_seniority_merge(frame_number);
    }

    /// Serialize discretionary replacement waves until the workers from the
    /// previous wave are available. Per-cycle pairing cannot prevent the same
    /// destination from funding another leave while its first source still
    /// serves notice. Use chain state so this also survives restarts.
    ///
    /// Each pending leave of an auto-bound worker's seat, as it stands: none
    /// means a replacement wave may be planned.
    fn pending_departures(
        &self,
        prover: Option<&quil_types::consensus::ProverInfo>,
        workers: &[crate::worker::WorkerInfo],
        frame_number: u64,
    ) -> Vec<PendingDeparture> {
        use quil_types::consensus::{epoch_for_frame, epoch_start_frame, EffectiveStatus};
        let auto_bound: std::collections::BTreeSet<&Vec<u8>> = workers
            .iter()
            .filter(|w| !w.manually_managed && !w.filter.is_empty())
            .map(|w| &w.filter)
            .collect();
        let mut pending: Vec<PendingDeparture> = prover
            .into_iter()
            .flat_map(|p| p.allocations.iter())
            .filter(|a| {
                auto_bound.contains(&a.confirmation_filter)
                    && a.effective_status(frame_number) == EffectiveStatus::Leaving
            })
            .map(|a| {
                // A confirmed leave departs at the boundary after its
                // confirm; an unconfirmed one by then at the latest, as it
                // expires unless confirmed in the next epoch.
                let release = if a.leave_confirm_frame_number > 0 {
                    epoch_start_frame(epoch_for_frame(a.leave_confirm_frame_number) + 1)
                } else {
                    epoch_start_frame(epoch_for_frame(a.leave_frame_number) + 2)
                };
                PendingDeparture {
                    filter: a.confirmation_filter.clone(),
                    proposed: a.leave_frame_number,
                    stage: if a.leave_confirm_frame_number > 0 {
                        "confirmed, serving notice"
                    } else {
                        "proposed, awaiting its confirm"
                    },
                    release: Some(release),
                }
            })
            .collect();
        // Before publication, the registry still calls the source Active.
        // Keep the existing bounded retry window for a failed submission,
        // and past it wait for the registry to show an included leave.
        let attempts = self.last_leave_attempt.read().ok();
        for filter in auto_bound {
            if pending.iter().any(|p| &p.filter == filter) {
                continue;
            }
            let attempt = attempts.as_ref().and_then(|a| a.get(filter).copied());
            if let Some(included) = self.leave_unseen(filter, frame_number) {
                pending.push(PendingDeparture {
                    filter: filter.clone(),
                    proposed: attempt.unwrap_or(included),
                    stage: "included, not yet shown by the registry",
                    release: None,
                });
            } else if let Some(last) =
                attempt.filter(|last| frame_number.saturating_sub(*last) < LEAVE_COOLDOWN_FRAMES)
            {
                pending.push(PendingDeparture {
                    filter: filter.clone(),
                    proposed: last,
                    stage: "submitted, awaiting inclusion",
                    release: Some(last.saturating_add(LEAVE_COOLDOWN_FRAMES)),
                });
            }
        }
        if attempts.is_none() && pending.is_empty() {
            // An unreadable attempt record blocks, as it always did.
            pending.push(PendingDeparture {
                filter: Vec::new(),
                proposed: frame_number,
                stage: "leave attempts unreadable",
                release: None,
            });
        }
        pending
    }

    /// Log a replacement wave held back by `departures` while
    /// `candidates` better shards wait: once at its start, every
    /// [`CAPACITY_WAIT_LOG_EVERY`] while it lasts, once at its end.
    fn note_deferred_replacements(
        &self,
        frame_number: u64,
        departures: &[PendingDeparture],
        candidates: usize,
    ) {
        let detail = (candidates > 0 && !departures.is_empty())
            .then(|| self.deferred_replacements_detail(frame_number, departures, candidates));
        let note = self
            .deferred_replacements
            .lock()
            .map(|mut state| {
                deferred_replacements_note(
                    &mut state,
                    frame_number,
                    detail,
                    departures.is_empty(),
                    std::time::Instant::now(),
                )
            })
            .unwrap_or(None);
        if let Some(note) = note {
            log_deferred_replacements(frame_number, &note);
        }
    }

    /// What holds a replacement wave back at `frame_number`: the pending
    /// leaves by the cause that proposed them, and the oldest of them.
    fn deferred_replacements_detail(
        &self,
        frame_number: u64,
        departures: &[PendingDeparture],
        candidates: usize,
    ) -> DeferredReplacements {
        let mut causes = std::collections::BTreeMap::<String, usize>::new();
        for d in departures {
            *causes
                .entry(self.leave_cause(&d.filter, d.proposed))
                .or_default() += 1;
        }
        let causes = causes
            .iter()
            .map(|(cause, n)| format!("{cause} ({n})"))
            .collect::<Vec<_>>()
            .join(", ");
        let oldest = departures
            .iter()
            .min_by_key(|d| (d.proposed, &d.filter))
            .expect("a deferral has a pending leave");
        DeferredReplacements {
            pending_leaves: departures.len(),
            causes,
            oldest_shard: hex::encode(&oldest.filter),
            oldest_stage: oldest.stage,
            oldest_waited_frames: frame_number.saturating_sub(oldest.proposed),
            // Replacements resume once every pending leave is gone.
            resumes_by: departures
                .iter()
                .map(|d| d.release)
                .collect::<Option<Vec<_>>>()
                .and_then(|r| r.into_iter().max()),
            candidates,
        }
    }

    /// Who proposed this node's leave of `filter` at `proposed`, as the
    /// allocation record names it: `operator`, or the planner's cause, or
    /// `unknown` with no record (a restart before the record was saved).
    fn leave_cause(&self, filter: &[u8], proposed: u64) -> String {
        let name = match self
            .allocation_reasons
            .reason(filter, false, proposed)
            .as_deref()
        {
            Some("M") => return "operator".into(),
            Some("$") => "score replacement",
            Some("D") => "data-greedy score replacement",
            Some("H") => "halt-risk swap",
            Some("E") => "empty shard",
            Some("O") => "unrecoverable orphan",
            Some("C") => "capacity shed",
            Some("S") => "split-away parent",
            Some("G") => "retired split parent",
            Some("T") => "retired shard",
            Some("W") => "worker shortage",
            Some(_) | None => return "unknown".into(),
        };
        format!("planner: {name}")
    }

    /// Whether this node proposed leaving `filter` within
    /// `LEAVE_COOLDOWN_FRAMES` of `frame_number`, so its renewal waits: once
    /// the leave lands the seat is Leaving, every node refuses a confirm that
    /// names it, and the refusal takes the other seats of its message down
    /// with it. Reported at info once per seat per epoch, or warned of once
    /// per seat per epoch while the seat's storage for the next epoch is
    /// being encoded or is encoded and the renewal's grace frame is ahead:
    /// that work is then lost.
    /// Past the cooldown, it still waits while this node's leave of it was
    /// included and the registry may not show it yet
    /// ([`Self::leave_awaits_registry`]).
    fn renewal_awaits_leave(&self, filter: &[u8], frame_number: u64) -> bool {
        let Some(proposed) = self
            .last_leave_attempt
            .read()
            .ok()
            .and_then(|attempts| attempts.get(filter).copied())
            .filter(|last| frame_number.saturating_sub(*last) < LEAVE_COOLDOWN_FRAMES)
        else {
            return self.leave_awaits_registry(filter, frame_number);
        };
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        if let Some((storage, registers, grace_frame)) =
            self.renewal_storage_under_way(filter, frame_number)
        {
            let due = self.storage_skips_warned.lock().is_ok_and(|mut warned| {
                if warned.get(filter).is_some_and(|last| *last >= epoch) {
                    return false;
                }
                warned.retain(|_, last| last.saturating_add(1) >= epoch);
                warned.insert(filter.to_vec(), epoch);
                true
            });
            if due {
                tracing::warn!(frame = frame_number, epoch = registers, filter = hex::encode(filter),
                    storage = storage.name(), leave_proposed_frame = proposed,
                    resume_frame = proposed + LEAVE_COOLDOWN_FRAMES, grace_frame,
                    frames_to_grace = grace_frame.saturating_sub(frame_number), scope = "local",
                    leave_cause = self.leave_cause(filter, proposed),
                    action = "cause 'operator': your own leave, wait for it to land; \
                              any other cause: the planner proposed it, and a repeat on several seats is a \
                              defect to report with this line",
                    "seat renewal skipped while its storage for the next epoch is being encoded or is encoded: \
                     this node proposed leaving the seat, and a seat being left is not renewed, so the encoding \
                     is wasted and the seat holds no storage registration that epoch. If the leave has not \
                     landed by the resume frame the seat renews, past the grace frame without a registration \
                     (reported once per seat per epoch)");
            }
            return true;
        }
        let due = self
            .renewal_skips_reported
            .lock()
            .is_ok_and(|mut reported| {
                if reported.get(filter).is_some_and(|last| *last >= epoch) {
                    return false;
                }
                reported.retain(|_, last| last.saturating_add(1) >= epoch);
                reported.insert(filter.to_vec(), epoch);
                true
            });
        if due {
            tracing::info!(frame = frame_number, epoch, filter = hex::encode(filter), leave_proposed_frame = proposed,
                resume_frame = proposed + LEAVE_COOLDOWN_FRAMES, scope = "local",
                "seat renewal skipped: this node proposed leaving the seat; a confirm naming a seat being left is \
                 refused with every seat of its message. Expected while the leave lands; renewal resumes if it \
                 has not landed by the resume frame (reported once per seat per epoch)");
        }
        true
    }

    /// Whether this node's leave of `filter` reached a GLOBAL frame
    /// (`own_prover_ops`) that the registry may not show yet: no prover-tree
    /// sync begun after the inclusion has refreshed it
    /// (`WorkerAllocator::registry_may_lack_renewal`), for at most
    /// `PROPOSAL_SYNC_CEILING_FRAMES` after it. Such a registry still reads
    /// the seat as renewable, and a confirm naming it is refused once it is
    /// Leaving (2026-11-03, a devnet: renewal resumed at the cooldown's end
    /// for a seat whose leave was included 19 frames before). Reported once
    /// per seat and inclusion.
    fn leave_awaits_registry(&self, filter: &[u8], frame_number: u64) -> bool {
        let ceiling = crate::worker_allocator::PROPOSAL_SYNC_CEILING_FRAMES;
        let Some(included) = self.leave_unseen(filter, frame_number) else {
            return false;
        };
        let due = self
            .leave_landing_reported
            .lock()
            .is_ok_and(|mut reported| {
                reported.retain(|_, at| frame_number <= at.saturating_add(ceiling));
                reported.insert(filter.to_vec(), included) != Some(included)
            });
        if due {
            tracing::info!(frame = frame_number, filter = hex::encode(filter), leave_included_frame = included,
                ceiling_frame = included + ceiling, scope = "local",
                "seat renewal stays skipped past the leave cooldown: this node's leave of the seat was included, \
                 and the registry shows it Leaving only after a prover-tree sync begun after the inclusion; \
                 renewal resumes if that sync still shows the seat renewable, or at the ceiling frame");
        }
        true
    }

    /// The frame that included this node's leave of `filter`, while the
    /// registry may not show it yet ([`Self::leave_awaits_registry`]).
    /// Until then the leave cooldown's end neither renews the seat nor
    /// proposes leaving it again, nor starts another replacement wave.
    fn leave_unseen(&self, filter: &[u8], frame_number: u64) -> Option<u64> {
        crate::own_prover_ops::tracker()
            .leave_included(filter)
            .filter(|included| {
                frame_number
                    <= included
                        .saturating_add(crate::worker_allocator::PROPOSAL_SYNC_CEILING_FRAMES)
                    && self.allocator.registry_may_lack_renewal(*included)
            })
    }

    /// Record how the confirm pipeline prepared seats' storage at
    /// `frame_number` for the epoch their renewal registers: `encoded` seats'
    /// snapshots are encoded, `encoding` seats' are requested and not
    /// encoded yet. The capacity shed spares them until their renewal lands
    /// or its grace frame passes (`storage_renewals_under_way`). Saved in the
    /// node's store when they change, so a restart keeps them.
    pub fn note_renewal_storage(
        &self,
        frame_number: u64,
        encoded: &[Vec<u8>],
        encoding: &[Vec<u8>],
    ) {
        let epoch = quil_types::consensus::epoch_for_frame(frame_number) + 1;
        self.renewal_storage.note(epoch, encoded, encoding);
    }

    /// The seats whose storage for the epoch a renewal at `frame_number`
    /// registers was last noted encoding (`note_renewal_storage`), restored
    /// from before a restart, between that epoch's snapshot frame and the
    /// renewal's grace frame: their snapshots are requested at the registry
    /// load (`crate::prover_pipeline::ProverPipeline::request_noted_snapshots`),
    /// not first at a renewal the settle period or a GLOBAL frame may hold.
    pub fn noted_snapshot_encodes(&self, frame_number: u64) -> Vec<Vec<u8>> {
        let Some(epoch) = noted_encode_epoch(frame_number) else {
            return Vec::new();
        };
        self.renewal_storage.encoding(epoch)
    }

    /// `filter`'s storage work for the epoch a renewal at `frame_number`
    /// registers (`note_renewal_storage`), with that epoch and the renewal's
    /// grace frame, while the grace frame is ahead.
    fn renewal_storage_under_way(
        &self,
        filter: &[u8],
        frame_number: u64,
    ) -> Option<(RenewalStorage, u64, u64)> {
        let (epoch, grace_frame) = renewal_grace(frame_number)?;
        if frame_number >= grace_frame {
            return None;
        }
        match self.renewal_storage.get(filter) {
            Some((registers, storage)) if registers == epoch => Some((storage, epoch, grace_frame)),
            _ => None,
        }
    }

    /// The seats among `renewing` (bound seats whose renewal for the next
    /// epoch has not landed) whose storage for it is being encoded or is
    /// encoded while the renewal's grace frame is ahead. The capacity shed
    /// spares them: a leave proposed now skips their renewal
    /// (`renewal_awaits_leave`), wasting the encoding and, if the leave is
    /// rejected, costing the seat its storage registration for the epoch.
    /// The spare is bounded by the renewal landing or the grace frame.
    fn storage_renewals_under_way<'a>(
        &self,
        renewing: impl Iterator<Item = &'a Vec<u8>>,
        frame_number: u64,
    ) -> HashMap<Vec<u8>, RenewalStorage> {
        renewing
            .filter_map(|filter| {
                self.renewal_storage_under_way(filter, frame_number)
                    .map(|(storage, ..)| (filter.clone(), storage))
            })
            .collect()
    }

    /// Report the seats the capacity shed (`path`) spared at `frame_number`
    /// while their storage renewal is under way, once each as it is first
    /// spared, with how many seats it shed instead and how many sheds wait.
    fn report_storage_spared(
        &self,
        frame_number: u64,
        path: &'static str,
        spared: &[Vec<u8>],
        protected: &HashMap<Vec<u8>, RenewalStorage>,
        shed_instead: usize,
    ) {
        let Ok(mut known) = self.storage_shed_spared.lock() else {
            return;
        };
        let new: Vec<&Vec<u8>> = spared.iter().filter(|f| !known.contains_key(*f)).collect();
        if new.is_empty() {
            return;
        }
        for filter in &new {
            known.insert((*filter).clone(), frame_number);
        }
        drop(known);
        let (epoch, grace_frame) = renewal_grace(frame_number).unwrap_or((0, frame_number));
        let seats: Vec<String> = new
            .iter()
            .map(|f| {
                let storage = protected.get(*f).map_or("unknown", |s| s.name());
                format!("{}:{storage}", hex::encode(f))
            })
            .collect();
        info!(frame = frame_number, epoch, path, spared = new.len(), shed_instead,
            waiting = spared.len(), grace_frame, frames_to_grace = grace_frame.saturating_sub(frame_number),
            ?seats, scope = "local",
            "capacity shed spares seats whose storage for the next epoch is being encoded or is encoded: \
             it sheds other seats instead, or waits for each spared seat's renewal to land or its grace \
             frame to pass, whichever comes first (reported once per spared seat)");
    }

    /// End the capacity shed's spare of seats no longer in `protected`:
    /// their renewal landed (no longer in `renewing`), the grace frame
    /// passed, or their storage work is no longer reported. One line with
    /// each seat's reason and how long it was spared.
    fn end_storage_spares(
        &self,
        frame_number: u64,
        protected: &HashMap<Vec<u8>, RenewalStorage>,
        renewing: &[Vec<u8>],
    ) {
        let Ok(mut known) = self.storage_shed_spared.lock() else {
            return;
        };
        let ended: Vec<(Vec<u8>, u64)> = known
            .iter()
            .filter(|(f, _)| !protected.contains_key(*f))
            .map(|(f, since)| (f.clone(), *since))
            .collect();
        if ended.is_empty() {
            return;
        }
        for (filter, _) in &ended {
            known.remove(filter);
        }
        drop(known);
        let grace_passed =
            renewal_grace(frame_number).is_none_or(|(_, grace)| frame_number >= grace);
        let seats: Vec<String> = ended
            .iter()
            .map(|(f, since)| {
                let reason = if !renewing.contains(f) {
                    "renewal landed or seat no longer renewing"
                } else if grace_passed {
                    "grace frame passed"
                } else {
                    "storage work no longer reported"
                };
                format!(
                    "{}:{reason}:{}",
                    hex::encode(f),
                    frame_number.saturating_sub(*since)
                )
            })
            .collect();
        info!(
            frame = frame_number,
            ended = ended.len(),
            ?seats,
            scope = "local",
            "capacity shed spares end: these seats may be shed again (seat:reason:frames spared)"
        );
    }

    /// What keeps the seat on `filter` renewing however silent its worker is
    /// (`super::session_hosting`).
    fn silence_shield(
        &self,
        filter: &[u8],
        workers: &[crate::worker::WorkerInfo],
        descriptors: &[ShardDescriptor],
    ) -> Option<super::session_hosting::SilenceShield> {
        use super::session_hosting::SilenceShield;
        if workers
            .iter()
            .any(|w| w.manually_managed && w.filter == filter)
        {
            return Some(SilenceShield::Pinned);
        }
        if self.halt_state.any_halted() {
            return Some(SilenceShield::CoverageHalt);
        }
        match descriptors.iter().find(|d| d.filter == filter) {
            Some(d) if d.size > 0 && d.active_count > proposer::HALT_RISK_PROVER_COUNT + 1 => None,
            Some(d) if d.size > 0 => Some(SilenceShield::HaltRisk {
                active: d.active_count,
            }),
            _ => Some(SilenceShield::ShardUnknown),
        }
    }

    /// Report, once per seat and epoch, a renewal due for a seat no worker is
    /// bound to: renewed when a split or merge moved it off the shard its
    /// worker still serves (`from`, see `held_over_seats`), else skipped.
    fn note_unbound_renewal(
        &self,
        frame_number: u64,
        allocations: &[quil_types::consensus::ProverAllocationInfo],
        filter: &[u8],
        from: Option<&[u8]>,
    ) {
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        let due = self
            .unbound_renewals_reported
            .lock()
            .is_ok_and(|mut reported| {
                let key = (filter.to_vec(), from.is_some());
                if reported.get(&key).is_some_and(|last| *last >= epoch) {
                    return false;
                }
                reported.retain(|_, last| last.saturating_add(1) >= epoch);
                reported.insert(key, epoch);
                true
            });
        if !due {
            return;
        }
        let seat_epoch = allocations
            .iter()
            .find(|a| a.confirmation_filter == filter && a.status == ProverStatus::Active)
            .map(|a| a.epoch);
        match from {
            Some(from) => info!(frame = frame_number, epoch, ?seat_epoch, filter = hex::encode(filter),
                from = hex::encode(from), scope = "local",
                "renewing a seat a split or merge moved off the shard its worker still serves: the worker \
                 stays on that shard's closing committee session and binds to this seat when the session \
                 closes (reported once per seat per epoch)"),
            None => info!(frame = frame_number, epoch, ?seat_epoch, filter = hex::encode(filter),
                reason = "no worker bound", scope = "local",
                "seat renewal skipped: no worker serves this seat, and a seat nothing serves is not renewed. \
                 Expected while the allocator binds a free worker to it, which renews it then; a seat still \
                 unbound past its recovery epoch is left (reported once per seat per epoch)"),
        }
    }

    /// Report a seat silent for an epoch that keeps renewing under `why`,
    /// once per seat per epoch.
    fn report_silence_shield(
        &self,
        frame_number: u64,
        filter: &[u8],
        run: &super::session_hosting::Unvoted,
        why: super::session_hosting::SilenceShield,
    ) {
        use super::session_hosting::SilenceShield;
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        let Ok(mut reported) = self.silence_shield_reported.lock() else {
            return;
        };
        reported.retain(|_, last| *last >= epoch);
        if reported.insert(filter.to_vec(), epoch).is_some() {
            return;
        }
        let active = match why {
            SilenceShield::HaltRisk { active } => active,
            _ => 0,
        };
        tracing::warn!(frame = frame_number, epoch, filter = hex::encode(filter),
            core_id = run.core_id, silent_since = run.since, silent_frames = run.silent_frames,
            silent_secs = run.silent_ms / 1000, peer_votes = run.peer_votes, shield = why.describe(),
            active, scope = "local", action = "check",
            "seat renews although its worker has sent no vote for an epoch while the session's other \
             members voted: withholding it would cost the network more. Check this worker: restart it \
             if it stays silent (reported once per seat per epoch)");
    }

    /// One line per operator join the node rejects: the seat just goes, and
    /// nothing else tells the operator, who was told it was sent. The planner's
    /// own joins carry a recorded reason other than `M`: each gets one line with
    /// why, and what it was judged on (`planner_rejects`), unless a line of its
    /// own already said why (forced rejections, split-away shards).
    fn report_rejected_joins(
        &self,
        actions: &[LifecycleAction],
        joining: &[(Vec<u8>, u64)],
        planner_rejects: &HashMap<Vec<u8>, PlannerJoinReject>,
        frame_number: u64,
    ) {
        let Ok(mut reported) = self.rejected_joins_reported.lock() else {
            return;
        };
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        reported.retain(|(_, jf)| quil_types::consensus::epoch_for_frame(*jf) + 1 >= epoch);
        for filter in actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::RejectJoins { filters, .. } => Some(filters),
                _ => None,
            })
            .flatten()
        {
            let Some((_, join_frame)) = joining.iter().find(|(f, _)| f == filter) else {
                continue;
            };
            let reason = self.allocation_reasons.reason(filter, true, *join_frame);
            if reason.as_deref().is_some_and(|r| r != "M") {
                if let Some(why) = planner_rejects.get(filter) {
                    if reported.insert((filter.clone(), *join_frame)) {
                        info!(frame = frame_number, filter = %hex::encode(filter), join_frame = *join_frame,
                            reason = why.reason, ring = why.ring, ring_source = why.ring_source,
                            worker_cap = why.worker_cap, pending_joins = why.pending,
                            active = why.active, joining = why.joining, workers = why.workers,
                            owed_workers = why.owed_workers, scope = "local",
                            "lifecycle: rejecting a join this node's planner proposed");
                    }
                }
                continue;
            }
            if !reported.insert((filter.clone(), *join_frame)) {
                continue;
            }
            info!(frame = frame_number, filter = %hex::encode(filter), join_frame = *join_frame,
                scope = "local",
                reason = "it scores well below the best shard, or the node has no worker for it",
                action = "for a seat regardless of score, switch a free worker to manual \
                          (qclient node prover manage, Ctrl+O) and send the join again",
                "lifecycle: rejecting an operator's join; the seat goes");
        }
    }

    /// Log the seats held against the worker capacity, as both capacity
    /// sheds see them: the surplus-actives leave (all actives against the
    /// worker capacity) and the leave sweep (auto-managed seats against the
    /// workers that can serve them). Without a leave neither comparison left
    /// a trace, so a node that fits could not be told from one that failed to
    /// shed. On change, else every [`BUCKETS_LOG_EVERY`].
    fn report_capacity_view(
        &self,
        frame_number: u64,
        active: &[Vec<u8>],
        leaving: &[(Vec<u8>, u64)],
        workers: &[crate::worker::WorkerInfo],
        worker_capacity: usize,
        surplus: &SurplusSelection,
    ) {
        let pins = manually_managed_filters(workers);
        let auto_held = active
            .iter()
            .filter(|f| !pins.contains(*f) && !leaving.iter().any(|(l, _)| l == *f))
            .count();
        let auto_capacity = auto_worker_capacity(workers, worker_capacity, pins.len());
        let overcapacity = auto_held.saturating_sub(auto_capacity);
        let view = (
            active.len(),
            worker_capacity,
            surplus.surplus,
            surplus.eligible,
            surplus.idle_kept,
            auto_held,
            auto_capacity,
            pins.len(),
        );
        let contents = format!("{view:?}");
        let due = self
            .capacity_logged
            .lock()
            .map(|mut last| buckets_line_due(&mut last, contents, std::time::Instant::now()))
            .unwrap_or(true);
        if !due {
            return;
        }
        info!(
            frame = frame_number,
            active = active.len(),
            worker_capacity,
            surplus = surplus.surplus,
            eligible = surplus.eligible,
            shielded = surplus.shielded.len(),
            idle_kept_workers = surplus.idle_kept,
            auto_held,
            auto_worker_capacity = auto_capacity,
            overcapacity,
            workers = workers.len(),
            manual_pins = pins.len(),
            pending_leaves = leaving.len(),
            scope = "local",
            "lifecycle capacity: seats held against the workers that can serve them; a surplus \
             is proposed to leave, seats with no storage slot first, then worst-scoring, unless \
             the halt-risk shield keeps it; a kept worker idle at the count joins in place of a \
             draining worker's seat, which leaves once that join is confirmed and its storage \
             slot registers, or an epoch after the confirm (logged on change, else every 10 min)"
        );
    }

    /// Report the leaves rejected at `frame_number` because the halt-risk
    /// shield kept them, although the node serves more seats than its worker
    /// count: the seat stays and renews, and the surplus leave does not
    /// propose it again while its shard is that small. Once per seat per
    /// epoch.
    fn report_capacity_shield(
        &self,
        frame_number: u64,
        kept: &[&Vec<u8>],
        held: &[ShardDescriptor],
        serving: usize,
        worker_capacity: usize,
    ) {
        if kept.is_empty() {
            return;
        }
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        let Ok(mut reported) = self.capacity_shield_reported.lock() else {
            return;
        };
        reported.retain(|_, last| *last >= epoch);
        for filter in kept {
            if reported.insert((*filter).clone(), epoch).is_some() {
                continue;
            }
            let active_after = held
                .iter()
                .find(|d| &d.filter == *filter)
                .map_or(0, |d| d.active_count);
            info!(frame = frame_number, epoch, filter = %hex::encode(filter), active_after,
                halt_risk_count = proposer::HALT_RISK_PROVER_COUNT, serving, worker_capacity,
                scope = "local",
                "capacity leave rejected: once this seat departed its shard would hold no more \
                 active provers than the halt-risk count, so the seat stays and renews for the \
                 next epoch, and the surplus leave does not propose it again while the shard is \
                 that small (reported once per seat per epoch)");
        }
    }

    /// One line per hold, when it starts: the planner's silence on a shard is
    /// otherwise indistinguishable from the shard scoring low.
    fn report_operator_left_holds(&self, frame_number: u64, holds: &[OperatorLeftHold]) {
        let Ok(mut reported) = self.operator_left_reported.lock() else {
            return;
        };
        reported.retain(|(f, lf)| holds.iter().any(|h| &h.filter == f && h.leave_frame == *lf));
        for hold in holds {
            if reported.insert((hold.filter.clone(), hold.leave_frame)) {
                info!(frame = frame_number, filter = %hex::encode(&hold.filter),
                    leave_frame = hold.leave_frame, until_epoch = hold.until_epoch, scope = "local",
                    action = "none needed; to keep free workers off the shard for longer, switch \
                              them to manual; a join you send yourself goes ahead",
                    "lifecycle: the planner stays off a shard the operator left, unless it falls \
                     to halt risk");
            }
        }
    }

    /// One line when workers are free to join but every candidate was
    /// filtered out (`drops` is `Some`), with the count each filter
    /// dropped: on change, and every [`BUCKETS_LOG_EVERY`] while it lasts.
    /// `None` ends the state, so its next start logs at once.
    fn report_empty_candidates(
        &self,
        frame_number: u64,
        drops: Option<&CandidateDrops>,
        free_workers: usize,
        assignable_workers: usize,
    ) {
        let Ok(mut last) = self.empty_candidates_logged.lock() else {
            return;
        };
        let Some(drops) = drops else {
            *last = None;
            return;
        };
        let contents = format!("{drops:?} {free_workers} {assignable_workers}");
        if !buckets_line_due(&mut last, contents, std::time::Instant::now()) {
            return;
        }
        info!(
            frame = frame_number,
            free_workers,
            assignable_workers,
            live_shards = drops.live_shards,
            held_or_rejoin_blocked = drops.held_or_rejoin_blocked,
            split_parent = drops.split_parent,
            no_size = drops.no_size,
            built = drops.built,
            reject_backoff = drops.reject_backoff,
            operator_left = drops.operator_left,
            frozen = drops.frozen,
            no_data_shards = drops.no_data_shards,
            strategy = ?self.strategy,
            scope = "this node",
            action = "none while every live shard is held or backed off; counts under no_size \
                      or no_data_shards are shards the archive sizes do not cover: check the \
                      archive refresh",
            "no join candidate: free workers stay idle, every shard was filtered out"
        );
    }

    /// Drop filters whose last Leave proposal is within
    /// `LEAVE_COOLDOWN_FRAMES` of `frame_number`. Also opportunistically
    /// prunes expired entries from the cooldown map so it can't grow
    /// unbounded.
    fn filter_recent_leave_attempts(
        &self,
        candidates: Vec<Vec<u8>>,
        frame_number: u64,
    ) -> Vec<Vec<u8>> {
        let Ok(mut guard) = self.last_leave_attempt.write() else {
            return candidates;
        };
        // Lazy prune: drop entries that are past the cooldown window.
        guard.retain(|_, last| frame_number.saturating_sub(*last) < LEAVE_COOLDOWN_FRAMES);
        candidates
            .into_iter()
            .filter(|f| {
                guard
                    .get(f)
                    .map(|&last| frame_number.saturating_sub(last) >= LEAVE_COOLDOWN_FRAMES)
                    .unwrap_or(true)
                    && self.leave_unseen(f, frame_number).is_none()
            })
            .collect()
    }

    /// Stamp the per-filter Leave cooldown map. Called immediately
    /// before pushing a ProposeLeave action so the next cycle's
    /// `filter_recent_leave_attempts` excludes these filters.
    fn record_leave_attempts(&self, filters: &[Vec<u8>], frame_number: u64) {
        let Ok(mut guard) = self.last_leave_attempt.write() else {
            return;
        };
        for f in filters {
            guard.insert(f.clone(), frame_number);
        }
    }

    /// Build a set of filters with an in-flight Join proposal — i.e.,
    /// any filter we stamped in `last_join_attempt` whose join may still
    /// land (`join_hold_ended`). Used by the propose path to
    /// exclude these filters from the candidate set passed to
    /// `plan_and_allocate`, preventing the orphan-Joining failure
    /// mode where overlapping cycles propose the same filter via
    /// different workers and both bundles eventually materialize.
    /// Also prunes ended entries so the map can't grow unbounded.
    fn filters_with_inflight_join(
        &self,
        frame_number: u64,
        allocations: &[quil_types::consensus::ProverAllocationInfo],
    ) -> std::collections::HashSet<Vec<u8>> {
        let Ok(mut guard) = self.last_join_attempt.write() else {
            return std::collections::HashSet::new();
        };
        guard.retain(|filter, proposed| {
            let ended = self.join_hold_ended(filter, *proposed, frame_number, allocations);
            if let Some(JoinHoldEnd::NotShown(reason)) = ended {
                info!(
                    filter = %hex::encode(filter),
                    frame = frame_number,
                    proposed_frame = *proposed,
                    last_inclusion_frame =
                        crate::worker_allocator::last_join_inclusion_frame(*proposed),
                    reason,
                    "lifecycle: a join this node proposed is not in its registry; \
                     the shard is a join candidate again"
                );
            }
            ended.is_none()
        });
        guard.keys().cloned().collect()
    }

    /// Why a join this node proposed for `filter` at `proposed` no longer
    /// keeps the filter from new joins at `frame_number`, or `None` while it
    /// may still land.
    ///
    /// The registry shows it once an allocation of ours on the filter
    /// carries a join frame at or after `proposed`, whatever its status:
    /// from then on the allocation keeps the filter from new joins while the
    /// chain refuses a re-join, and a rejection or expiry frees it as usual.
    /// The registry may lack it for `JOIN_FILTER_COOLDOWN_FRAMES`, and on a
    /// node whose registry shows a landed join only after a prover-tree
    /// sync, until a sync begun after the last frame that can include the
    /// join (`last_join_inclusion_frame`) has refreshed it.
    /// Proposing the filter again before then puts a second worker on it,
    /// and GLOBAL refuses that join (`existing allocation still active`).
    /// The hold never outlasts the chain's re-join window: a join that had
    /// landed would no longer hold the filter by then.
    fn join_hold_ended(
        &self,
        filter: &[u8],
        proposed: u64,
        frame_number: u64,
        allocations: &[quil_types::consensus::ProverAllocationInfo],
    ) -> Option<JoinHoldEnd> {
        if allocations
            .iter()
            .any(|a| a.confirmation_filter == filter && a.join_frame_number >= proposed)
        {
            return Some(JoinHoldEnd::Shown);
        }
        let window = quil_execution::global_intrinsic::verify::REJOIN_WINDOW_FRAMES;
        if frame_number >= proposed.saturating_add(window) {
            return Some(JoinHoldEnd::NotShown("its re-join window ended"));
        }
        if frame_number < proposed.saturating_add(JOIN_FILTER_COOLDOWN_FRAMES)
            || self.allocator.registry_may_lack_join(proposed)
        {
            return None;
        }
        Some(JoinHoldEnd::NotShown(
            "a registry refreshed since the last frame that can include it lacks it",
        ))
    }

    /// Warn once about a leave an operator sent through this node that never
    /// landed. The sender was told only that it went out, and the node that
    /// drops it may be another: a bad signature or a seat that cannot leave
    /// says so nowhere this operator reads. Checked for a few frames once the
    /// registry has refreshed for the next epoch, for the leaves of the last one,
    /// so a restart later on does not replay old ones.
    fn report_unlanded_operator_leaves(
        &self,
        allocations: &[quil_types::consensus::ProverAllocationInfo],
        frame_number: u64,
    ) {
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        let length = quil_types::consensus::epoch_length_frames();
        let into = frame_number - epoch * length;
        if epoch == 0
            || !(OPERATOR_LEAVE_SETTLE_FRAMES..2 * OPERATOR_LEAVE_SETTLE_FRAMES).contains(&into)
        {
            return;
        }
        let (lo, hi) = ((epoch - 1) * length, epoch * length - 1);
        let Ok(mut reported) = self.unlanded_leaves_reported.lock() else {
            return;
        };
        reported.retain(|(_, signed)| *signed >= lo);
        for (filter, signed) in self.allocation_reasons.operator_leaves_between(lo, hi) {
            // Execution writes the frame including the leave, and a later
            // reject or confirm keeps it.
            let landed = allocations
                .iter()
                .any(|a| a.confirmation_filter == filter && a.leave_frame_number >= signed);
            if landed || !reported.insert((filter.clone(), signed)) {
                continue;
            }
            tracing::warn!(frame = frame_number, filter = %hex::encode(&filter), signed_frame = signed,
                scope = "this prover",
                action = "the leave had no effect: check the seat with qclient node prover status, \
                          update qclient to this node's version, and send it again; report it if \
                          this repeats",
                "lifecycle: an operator's leave never landed, and no longer can");
        }
    }

    /// Release the published joins GLOBAL refuses, so their retry fences do
    /// not hold the allocation already on their filter off its confirm or
    /// leave. GLOBAL refuses a join of a filter while this prover's
    /// allocation there, in any status but Rejected or Historic, is within
    /// `REJOIN_WINDOW_FRAMES` of its join frame (`existing allocation still
    /// active`); a join published in that window cannot land. A regular node
    /// does not see the refusal itself, only that allocation in its registry.
    fn release_refused_joins(
        &self,
        allocations: &[quil_types::consensus::ProverAllocationInfo],
        frame_number: u64,
    ) {
        let window = quil_execution::global_intrinsic::verify::REJOIN_WINDOW_FRAMES;
        let refusing: Vec<(Vec<u8>, std::ops::Range<u64>)> = allocations
            .iter()
            .filter(|a| {
                !matches!(
                    a.status,
                    ProverStatus::Unknown | ProverStatus::Rejected | ProverStatus::Historic
                )
            })
            .map(|a| {
                let joined = a.join_frame_number;
                (
                    a.confirmation_filter.clone(),
                    joined..joined.saturating_add(window),
                )
            })
            .collect();
        if refusing.is_empty() {
            return;
        }
        for (filter, published) in self.submission_attempts.release_published_joins(&refusing) {
            info!(
                filter = %hex::encode(&filter),
                frame = frame_number,
                published_frame = published,
                "lifecycle: GLOBAL refuses a join this node published for a shard it already \
                 holds; the join no longer holds off that allocation's confirm or leave"
            );
        }
    }

    /// Stamp the per-filter Join cooldown map. Called immediately
    /// before pushing a ProposeJoin action so the next cycle excludes
    /// these filters from `plan_and_allocate`'s candidate pool until
    /// `JOIN_FILTER_COOLDOWN_FRAMES` elapses.
    fn record_join_filter_attempts(&self, filters: &[Vec<u8>], frame_number: u64) {
        let Ok(mut guard) = self.last_join_attempt.write() else {
            return;
        };
        for f in filters {
            guard.insert(f.clone(), frame_number);
        }
    }

    /// Commit retry bookkeeping only after the complete plan was accepted.
    /// Publication and registry acknowledgement remain distinct steps.
    fn commit_plan_attempts(
        &self,
        actions: &[LifecycleAction],
        frame: u64,
        forced_rejection: bool,
    ) {
        for action in actions {
            match action {
                LifecycleAction::ProposeJoin { filters, .. } => {
                    self.record_join_filter_attempts(filters, frame);
                }
                LifecycleAction::ProposeLeave { filters, .. } => {
                    self.allocator.set_last_join_attempt(frame);
                    self.record_leave_attempts(filters, frame);
                }
                LifecycleAction::RejectJoins { .. } if forced_rejection => {
                    self.allocator.set_last_reject_attempt(frame);
                }
                LifecycleAction::ProposeSeniorityMerge { .. } => {
                    self.allocator.set_last_seniority_merge_attempt(frame);
                }
                _ => {}
            }
        }
    }

    /// Whether `action`, of the latest plan, was not in the one before it: a
    /// repeat is covered by the plan's repeat lines.
    pub fn action_is_new(&self, action: &LifecycleAction) -> bool {
        self.plan_repeats
            .lock()
            .map_or(true, |repeats| repeats.is_new(action))
    }

    /// Whether the latest plan repeats work on any of `filters`.
    pub(crate) fn plan_repeats_filters(&self, filters: &[Vec<u8>]) -> bool {
        self.plan_repeats
            .lock()
            .is_ok_and(|repeats| repeats.repeats_filters(filters))
    }

    /// Log when the plan starts or stops withholding halt-risk swap leaves
    /// because a shard's missing members are undecided leavers, and when the
    /// shards or the swaps they would ask for change: never once per frame
    /// (`PlanRepeats::leaver_held_due`).
    fn report_leaver_held(
        &self,
        frame_number: u64,
        swap_demand_withheld: usize,
        leaver_held: &[(&Vec<u8>, u64)],
    ) {
        let held = if swap_demand_withheld == 0 {
            super::plan_repeats::LeaverHeld::default()
        } else {
            super::plan_repeats::LeaverHeld {
                swap_demand: swap_demand_withheld,
                shards: leaver_held.iter().map(|(f, _)| (*f).clone()).collect(),
            }
        };
        if !self
            .plan_repeats
            .lock()
            .is_ok_and(|mut repeats| repeats.leaver_held_due(frame_number, held))
        {
            return;
        }
        if swap_demand_withheld == 0 {
            info!(
                frame = frame_number,
                "plan_leaves: no halt-risk swap leave is withheld for undecided leavers any more"
            );
            return;
        }
        let shards = listed_leaver_held(leaver_held);
        info!(
            frame = frame_number,
            swap_demand_withheld,
            leaver_held_shards = leaver_held.len(),
            undecided_leavers = leaver_held.iter().map(|(_, n)| n).sum::<u64>(),
            ?shards,
            "plan_leaves: halt-risk swap leaves withheld: the shards' missing members asked to \
             leave and are undecided, so they still hold their seats; each leave is decided or \
             expires within two epochs, and a confirmed or expired one counts as gone \
             (swap_demand_withheld is what the shards would ask for, not what this node could \
             release; shards lists the first of leaver_held_shards)"
        );
    }

    /// Log the transitions of a plan that repeats, with why it does, and say
    /// whether the plan holds new work, so its own line is logged only then.
    fn report_plan_repeats(
        &self,
        actions: &[LifecycleAction],
        held: &[ShardDescriptor],
        frame_number: u64,
    ) -> bool {
        use crate::outage::OutageEvent;
        let Ok(mut repeats) = self.plan_repeats.lock() else {
            return !actions.is_empty();
        };
        let seen = repeats.observe(actions, frame_number, std::time::Instant::now());
        if seen.event.is_none() {
            return seen.new_work;
        }
        // Every node refuses a leave confirm at this floor
        // (`check_leave_confirm_halt_risk`).
        let floor =
            quil_execution::global_intrinsic::materialize::HALT_RISK_PROVER_COUNT as u64 + 1;
        let at_floor: Vec<String> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ConfirmLeaves { filters, .. } => Some(filters),
                _ => None,
            })
            .flatten()
            .filter(|f| {
                held.iter()
                    .any(|d| &d.filter == *f && d.active_count <= floor)
            })
            .map(hex::encode)
            .collect();
        let reason = if at_floor.is_empty() {
            "the registry does not show its outcome yet; a send is retried at most every 30 frames"
        } else {
            "every node refuses a leave confirm while its shard keeps at most 4 active provers; \
             the seat lapses at the epoch boundary and departs all the same"
        };
        let repeated = repeats.repeated();
        match seen.event {
            Some(OutageEvent::Began) => {
                info!(
                    frame = frame_number,
                    ?repeated,
                    ?at_floor,
                    reason,
                    scope = "local",
                    action = "none needed unless it outlasts the epoch",
                    "lifecycle: the plan repeats until the registry shows its outcome"
                );
            }
            Some(OutageEvent::Continues { secs, failures }) => {
                info!(
                    frame = frame_number,
                    since_frame = seen.since_frame,
                    secs,
                    plans = failures,
                    ?repeated,
                    ?at_floor,
                    reason,
                    scope = "local",
                    action = "none needed unless it outlasts the epoch",
                    "lifecycle: the plan still repeats"
                );
            }
            Some(OutageEvent::Ended { secs, failures }) => {
                info!(
                    frame = frame_number,
                    since_frame = seen.since_frame,
                    secs,
                    plans = failures,
                    scope = "local",
                    "lifecycle: the plan no longer repeats"
                );
            }
            None => {}
        }
        seen.new_work
    }

    /// Go's `selectExcessPendingFilters` (`worker_allocator.go:1319-1385`)
    /// force-rejects a random subset of pending joins above the worker
    /// capacity. Here it selects none: the chain admits a reject of
    /// a Joining allocation only in its confirm epoch (`validate_confirm_timing`),
    /// sooner it refuses it, and in that epoch `decide_joins` already rejects
    /// every pending join above the free-worker cap in rank order. A random
    /// pick here could reject the join the decision keeps, since a reject
    /// outranks a confirm in the compiled plan.
    fn select_excess_pending_filters(
        &self,
        _active_filters: &[Vec<u8>],
        _joining_filters: &[(Vec<u8>, u64)],
        _worker_capacity: usize,
    ) -> Vec<Vec<u8>> {
        Vec::new()
    }

    /// more than it may: Active seats and confirmed joins above
    /// `total_capacity` (the configured worker count) and the lends not due
    /// (`shed_count`). Picks (`SurplusSelection::picks`, `ShedOrder`) lent
    /// seats whose replacement is due first, then seats with no storage slot,
    /// then sealing, then credited ones (`SlotTier`); within each, the seats of
    /// draining workers first, then the lowest-scoring. Manually-managed pins are
    /// draining workers first, then the lowest-scoring. Manually-managed pins are
    /// protected — they're never picked as leave candidates — but
    /// they DO count toward capacity (an idle manual worker is still
    /// a worker, capable of hosting whichever filter the operator
    /// pins next).
    fn select_excess_active_filters(
        &self,
        active_filters: &[Vec<u8>],
        workers: &[crate::worker::WorkerInfo],
        total_capacity: usize,
        allocated_descriptors: &[ShardDescriptor],
        difficulty: u64,
        world_bytes: &BigInt,
        draining: &DrainingSeats<'_>,
        storage_protected: &HashMap<Vec<u8>, RenewalStorage>,
    ) -> SurplusSelection {
        let draining_filters = draining.filters;
        let mm_filters = manually_managed_filters(workers);
        let bound_filters: std::collections::HashSet<Vec<u8>> = workers
            .iter()
            .filter(|w| !w.filter.is_empty())
            .map(|w| w.filter.clone())
            .collect();

        // Total worker capacity, NOT auto-only. The previous
        // `!w.manually_managed` filter caused phantom-surplus leaves
        // during the TUI's manual-join window — when the operator
        // flips workers to manual *before* the matching alloc lands,
        // those workers are idle (`filter.is_empty()` so absent from
        // `mm_filters`) and the surplus calc subtracted them from
        // capacity while still counting all actives, falsely
        // concluding "too many allocs, propose leave."
        let total_active_count = active_filters.len();

        // Shed the worst-scoring allocations, bound or not.
        //
        // Rank all holdings rather than shedding unbound allocations first:
        // worker loss or delayed joins can leave a valuable holding unbound.
        // This chooses protocol leave proposals; priority review cannot move
        // a serving worker before its source allocation actually departs.
        // Ties prefer the unbound holding so equal value does not interrupt
        // an allocation whose worker is already serving it.
        //
        // Exclusion set: manually-managed pins + any shard whose
        // post-leave Active count would land at or below the halt-risk
        // threshold (`active_count <= HALT_RISK_PROVER_COUNT + 1`,
        // matching `plan_leaves` and `decide_leaves`). Shedding a shard
        // already at the threshold OR one our departure would push into
        // it would immediately worsen the network's exposure. Operators
        // dealing with chronic capacity pressure should reduce worker
        // count or add manual pins, not auto-shed halt-risk-adjacent
        // shards.
        //
        // The shield protects coverage we are actually providing, so it
        // covers bound allocations only. An allocation with no worker
        // runs nothing: it counts towards the shard's Active total
        // on-chain while contributing no proofs, so our departure costs
        // the shard no coverage it was really getting — and holding it
        // is not free either. Nothing encodes the replica or registers
        // leaf roots for the epoch, so the FrameHeader possession audit
        // evicts us from that shard anyway, and meanwhile the slot is
        // kept from a prover who could staff it. Shielding an
        // allocation we cannot staff protects a number, not a shard.
        // This also matches the pre-ranking behaviour, where orphans
        // bypassed the shield entirely. It does not make a halt-risk
        // orphan likely to be shed: few provers means a low ring, which
        // scores high, so the ranking keeps it anyway — and
        // `priority_key` gives it the top rebind tier.
        //
        // Eligibility comes first: the shield's predicate is applied to the
        // shard's count after our departure (`active_count` includes us), and
        // shielded seats are dropped before ranking, so a shielded low scorer
        // never takes a pick an eligible seat could have.
        let shielded = surplus_shielded(allocated_descriptors, &bound_filters, &mm_filters);
        let mut excluded = mm_filters.clone();
        excluded.extend(shielded.iter().cloned());
        // A lent seat's replacement is the seat its draining one leaves for:
        // shedding it as well cut the node below its count again.
        excluded.extend(
            allocated_descriptors
                .iter()
                .filter(|d| draining.lends.is_replacement(&d.filter))
                .map(|d| d.filter.clone()),
        );
        let mut ranked = proposer::rank_allocated_by_score_ascending(
            allocated_descriptors,
            difficulty,
            world_bytes,
            self.units,
            self.strategy,
            &excluded,
        );
        // A lent seat whose replacement is due goes first (`lend_due`). Then
        // a seat with no storage slot goes before a sealing one, and that
        // before a credited one (`SlotTier`): shedding a credited seat while
        // one with no slot stays cut the node's credit to a quarter
        // (2026-11-29). Within a tier, a seat bound to a draining worker (one
        // above the configured count) goes first, lowest score first, so the
        // draining worker can stop (`ShedOrder`).
        let order = ShedOrder {
            tiers: draining.tiers,
            draining: draining_filters,
            bound: &bound_filters,
            lends: draining.lends,
        };
        order.sort(&mut ranked);
        let eligible = ranked.len();
        // Lends not due take the node one seat past its count each, until
        // their replacement is due.
        let surplus = shed_count(
            total_active_count + draining.confirmed_joins,
            total_capacity + draining.lends.pending(),
        );
        // A filter that's `Active` but absent from `allocated_descriptors`
        // is, in practice, a size-0 shard (build_decide_descriptors
        // skipped it). Mirroring Go's `worker_allocator.go:821-824` —
        // where `if size == 0 { continue }` lands BEFORE
        // `leaveProposalCandidates = append(...)` — we deliberately
        // do NOT pick those here. The empty-allocated path in the
        // main ProposeLeave block surfaces them.
        //
        // A seat whose storage for the next epoch is being encoded or is
        // encoded is spared while its renewal's grace frame is ahead
        // (`storage_renewals_under_way`): the next seat of its class goes
        // instead, or the shed waits for the renewal to land or the grace to
        // pass (`ShedOrder::pick`). A due lent seat the shield holds waits
        // the same way.
        let wanted = surplus.saturating_sub(order.held_back_due(active_filters, &ranked));
        let (picks, spared) = order.pick(
            &ranked,
            wanted.min(MAX_PROPOSALS_PER_CYCLE),
            storage_protected,
        );
        SurplusSelection {
            surplus,
            eligible,
            shielded,
            picks,
            spared,
            idle_kept: draining.idle_kept,
        }
    }

    /// The lends standing at `frame_number` (`SeatLend`), after ending each
    /// whose draining seat is no longer held on a draining worker (it left)
    /// or whose replacement's join is gone (rejected, lapsed, or never
    /// shown within its hold, `join_hold_ended`), and noting the frame each
    /// replacement is first seen confirmed.
    fn refresh_seat_lends(
        &self,
        own_allocations: &[quil_types::consensus::ProverAllocationInfo],
        draining_filters: &std::collections::HashSet<Vec<u8>>,
        tiers: &HashMap<Vec<u8>, SlotTier>,
        frame_number: u64,
    ) -> LendView {
        use quil_types::consensus::AllocationPhase;
        let mut lends = self.seat_lends.lock().unwrap_or_else(|e| e.into_inner());
        lends.retain(|seat, lend| {
            let held = draining_filters.contains(seat)
                && own_allocations.iter().any(|a| {
                    &a.confirmation_filter == seat
                        && super::draining::holds_seat(a, frame_number, false)
                });
            let joined = own_allocations.iter().find(|a| {
                a.confirmation_filter == lend.replacement && a.join_frame_number >= lend.lent_at
            });
            let ended = if !held {
                Some("the lent seat left or no longer drains")
            } else {
                match joined.map(|a| a.phase(frame_number)) {
                    Some(Some(AllocationPhase::Joining)) => None,
                    Some(Some(
                        AllocationPhase::Activating
                        | AllocationPhase::Active
                        | AllocationPhase::Paused,
                    )) => {
                        lend.confirmed_at.get_or_insert(frame_number);
                        None
                    }
                    Some(_) => Some("the replacement's join was rejected or lapsed"),
                    None => self
                        .join_hold_ended(
                            &lend.replacement,
                            lend.lent_at,
                            frame_number,
                            own_allocations,
                        )
                        .map(|_| "the replacement's join is not in the registry"),
                }
            };
            if let Some(reason) = ended {
                info!(
                    frame = frame_number,
                    seat = %hex::encode(seat),
                    replacement = %hex::encode(&lend.replacement),
                    lent_frame = lend.lent_at,
                    confirmed_frame = lend.confirmed_at,
                    reason,
                    scope = "this node",
                    "lifecycle: a seat lend ended; the capacity shed ranks the seats as usual"
                );
            }
            ended.is_none()
        });
        let tier = |f: &[u8]| tiers.get(f).copied().unwrap_or_default();
        for (seat, lend) in lends.iter_mut() {
            lend.due = lend.due
                || lend_due(
                    tier(seat),
                    tier(&lend.replacement),
                    lend.confirmed_at,
                    frame_number,
                );
        }
        LendView {
            replacements: lends
                .iter()
                .map(|(seat, lend)| (seat.clone(), lend.replacement.clone()))
                .collect(),
            due: lends
                .iter()
                .filter(|(_, lend)| lend.due)
                .map(|(seat, _)| seat.clone())
                .collect(),
        }
    }

    /// Record each (draining seat, replacement) pair of `offered` whose
    /// replacement's join the accepted plan proposes.
    fn commit_seat_lends(
        &self,
        actions: &[LifecycleAction],
        offered: &[(Vec<u8>, Vec<u8>)],
        frame_number: u64,
    ) {
        let proposed = |filter: &Vec<u8>| {
            actions.iter().any(|a| {
                matches!(a, LifecycleAction::ProposeJoin { filters, .. } if filters.contains(filter))
            })
        };
        let mut lends = self.seat_lends.lock().unwrap_or_else(|e| e.into_inner());
        for (seat, replacement) in offered.iter().filter(|(_, r)| proposed(r)) {
            info!(
                frame = frame_number,
                seat = %hex::encode(seat),
                replacement = %hex::encode(replacement),
                scope = "this node",
                "lifecycle: a draining seat lends its slot: a kept worker idle at the count \
                 joins in its place past the count, and the seat leaves once that join is \
                 confirmed and its storage slot registers, or an epoch after the confirm"
            );
            lends.insert(
                seat.clone(),
                SeatLend {
                    replacement: replacement.clone(),
                    lent_at: frame_number,
                    confirmed_at: None,
                    due: false,
                },
            );
        }
    }

    /// Record the first frame this node proposed leaving each draining
    /// worker's seat, and forget seats no longer Active on a draining worker
    /// (the leave landed, or the seat went otherwise).
    fn note_drain_leaves(
        &self,
        actions: &[LifecycleAction],
        draining_filters: &std::collections::HashSet<Vec<u8>>,
        active_filters: &[Vec<u8>],
        frame_number: u64,
    ) {
        let mut proposed = self
            .drain_leaves_proposed
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        proposed.retain(|filter, _| {
            draining_filters.contains(filter) && active_filters.contains(filter)
        });
        for action in actions {
            if let LifecycleAction::ProposeLeave { filters, .. } = action {
                for filter in filters.iter().filter(|f| draining_filters.contains(*f)) {
                    proposed.entry(filter.clone()).or_insert(frame_number);
                }
            }
        }
    }

    /// Why `allocation` joins, leaves or is about to, for the operator's view
    /// at `frame`: its pending join or leave's reason
    /// (`AllocationReasons::reason_or_inferred`), or `R` for an Active seat
    /// whose leave waits for the seat's renewal (`super::leave_waits`).
    pub fn allocation_reason(
        &self,
        allocation: &quil_types::consensus::ProverAllocationInfo,
        allocations: &[quil_types::consensus::ProverAllocationInfo],
        frame: u64,
        worker_capacity: usize,
    ) -> Option<String> {
        if allocation.effective_status(frame) == quil_types::consensus::EffectiveStatus::Active {
            let waits = self
                .leave_waits
                .since(&allocation.confirmation_filter, frame);
            return waits.map(|_| "R".to_string());
        }
        self.allocation_reasons
            .reason_or_inferred(allocation, allocations, frame, worker_capacity)
    }

    /// Log where each draining worker stands, once per epoch while any
    /// drains (`super::draining`).
    fn log_drain_summary(
        &self,
        frame_number: u64,
        worker_capacity: usize,
        workers: &[crate::worker::WorkerInfo],
        draining_cores: &std::collections::HashSet<u32>,
        prover: Option<&quil_types::consensus::ProverInfo>,
        selection: &SurplusSelection,
        descriptors: &[ShardDescriptor],
    ) {
        use super::draining::{DrainSeat, DrainSummary};
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        {
            let mut logged = self
                .drain_summary_epoch
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if logged.is_some_and(|last| last >= epoch) {
                return;
            }
            *logged = Some(epoch);
        }
        let proposed = self
            .drain_leaves_proposed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut seats: Vec<(u32, Vec<u8>, DrainSeat)> = workers
            .iter()
            .filter(|w| draining_cores.contains(&w.core_id))
            .map(|w| {
                let allocation = prover.and_then(|p| {
                    p.allocations
                        .iter()
                        .find(|a| !w.filter.is_empty() && a.confirmation_filter == w.filter)
                });
                let shield_active = ((selection.surplus > 0 || selection.idle_kept > 0)
                    && selection.shielded.contains(&w.filter))
                .then(|| {
                    descriptors
                        .iter()
                        .find(|d| d.filter == w.filter)
                        .map_or(0, |d| d.active_count)
                });
                let seat = DrainSeat::of(
                    &w.filter,
                    w.pending_filter_frame > 0,
                    allocation,
                    frame_number,
                    proposed.get(&w.filter).copied(),
                    shield_active,
                    selection.picks.contains(&w.filter),
                    self.leave_waits.since(&w.filter, frame_number),
                );
                (w.core_id, w.filter.clone(), seat)
            })
            .collect();
        seats.sort_by_key(|(core_id, ..)| *core_id);
        DrainSummary {
            configured: worker_capacity,
            running: workers.len(),
            surplus: selection.surplus,
            eligible: selection.eligible,
            shielded: selection.shielded.len(),
            idle_kept: selection.idle_kept,
            seats,
        }
        .log(frame_number);
    }

    /// Snapshot every lifecycle gate at once, returning a single
    /// `LifecycleReadiness` struct that branches in `evaluate` can
    /// consult uniformly. Centralizing gate logic here keeps "why
    /// didn't I propose this frame" answerable from one place — no
    /// more `Option<&'static str>` ↔ `(bool, &'static str)` jumble.
    pub fn readiness_for(&self, frame_number: u64) -> LifecycleReadiness {
        let last_attempt = self.allocator.last_join_attempt();
        let join_cooldown_ok = last_attempt == 0
            || (frame_number > last_attempt
                && frame_number - last_attempt >= crate::worker_allocator::JOIN_COOLDOWN_FRAMES);
        LifecycleReadiness {
            frame_number,
            frame_seen: self.current_frame.is_ready(),
            initial_sync_complete: self.initial_sync_complete.load(Ordering::Relaxed),
            tree_verified: {
                let verified = self.prover_root_verified_frame.load(Ordering::Relaxed);
                verified > 0 && verified >= frame_number
            },
            shard_info_loaded: self.shard_info_loaded(),
            join_cooldown_ok,
            identity_known: !self.prover_address.is_empty(),
            proof_idle: !self.proof_in_progress.load(Ordering::Relaxed),
        }
    }

    /// Evaluate the current frame and determine what lifecycle actions
    /// to take. Mirrors Go's `evaluateForProposals` at
    /// `worker_allocator.go:161-345`, which can emit multiple actions
    /// in a single cycle (a ProposeJoin, DecideJoins, ProposeLeave and
    /// DecideLeaves may all fire together). The caller dispatches each;
    /// per-address locks in the submission path ensure only one takes
    /// effect per affected prover address per frame.
    ///
    /// `difficulty` must be the current frame's difficulty (used in PoMW basis).
    ///
    /// Logs an outage while evaluations keep failing.
    pub fn evaluate(
        &self,
        frame_number: u64,
        difficulty: u64,
        registry: &dyn ProverRegistry,
        worker_manager: &dyn WorkerManager,
    ) -> Result<Vec<LifecycleAction>> {
        use crate::outage::OutageEvent;
        let result = self.evaluate_frame(frame_number, difficulty, registry, worker_manager);
        let event = self
            .evaluation_outage
            .lock()
            .map(|mut outage| outage.observe(std::time::Instant::now(), result.is_ok()))
            .unwrap_or(None);
        let error = result
            .as_ref()
            .err()
            .map(ToString::to_string)
            .unwrap_or_default();
        match event {
            Some(OutageEvent::Began) => tracing::warn!(frame = frame_number, error = %error,
                scope = "local", action = "report",
                "prover lifecycle evaluation failing; no joins, confirms or leaves are decided until it succeeds"),
            Some(OutageEvent::Continues { secs, failures }) => {
                tracing::warn!(frame = frame_number, secs,
                failures, error = %error, scope = "local", action = "report",
                "prover lifecycle evaluation still failing")
            }
            Some(OutageEvent::Ended { secs, failures }) => tracing::info!(
                frame = frame_number,
                secs,
                failures,
                "prover lifecycle evaluation recovered"
            ),
            None => {}
        }
        result
    }

    fn evaluate_frame(
        &self,
        frame_number: u64,
        difficulty: u64,
        registry: &dyn ProverRegistry,
        worker_manager: &dyn WorkerManager,
    ) -> Result<Vec<LifecycleAction>> {
        // Reject bogus zero-frame inputs. Mainnet genesis is frame
        // 244200, never 0; a `frame_number == 0` arriving here means
        // the caller resolved a malformed header (e.g. archive
        // returned a frame with no header or header.frame_number=0)
        // or read a cold-start `last_received_frame` that hasn't
        // been populated yet. Either way, propose-path cooldown
        // logic compares `frame_number <= last_join_attempt` and a
        // zero input shifts the comparison into "always cooldown
        // active," silently blocking every join proposal. Bail
        // before doing any work.
        if frame_number == 0 {
            tracing::debug!("skipping lifecycle evaluation — frame_number is 0 (degenerate input)");
            return Ok(Vec::new());
        }

        // The message loop's GLOBAL frame path also evaluates, so this wait
        // can hold that task.
        let _evaluation = {
            let _wait = quil_types::thread_probe::section(
                quil_types::thread_probe::Section::LifecycleEvaluationLockWait,
            );
            self.evaluation_lock.lock().map_err(|_| {
                quil_types::error::QuilError::Internal("lifecycle evaluation lock poisoned".into())
            })?
        };

        // Between frames, before any gate: a draining worker that holds no
        // seat and no join stops.
        retire_drained_workers(worker_manager);

        // `CurrentFrame` is advanced upstream by the BlossomSub
        // recv path / archive poller / materializer — every
        // reachable production caller of `evaluate` has already
        // observed `frame_number`. Tests seed `current_frame`
        // explicitly in their lifecycle constructor.

        // Take a single snapshot of every gate up-front and consult
        // it via the readiness helpers below. This collapses what
        // used to be 3+ independent atomic reads scattered through
        // the function into one consistent view per call.
        let readiness = self.readiness_for(frame_number);
        if let Err(reason) = readiness.baseline_ready() {
            tracing::debug!(
                frame = frame_number,
                reason,
                "skipping lifecycle evaluation — baseline gate"
            );
            return Ok(Vec::new());
        }

        // Gather inputs
        let registry_view = {
            let _read = quil_types::thread_probe::section(
                quil_types::thread_probe::Section::LifecycleRegistryView,
            );
            registry.get_lifecycle_view(&self.prover_address, frame_number)?
        };
        let summaries = registry_view.summaries;
        let prover_info = registry_view.prover;
        let membership = registry_view.members;
        let reward_rings = registry_view.reward_rings;
        let workers = worker_read(|| worker_manager.range_workers())?;
        let worker_view = WorkerView::from_workers(workers.clone());
        // Allocations the node may hold. Not `workers.len()`: records left
        // from a larger configuration still finish their obligations but add
        // no capacity.
        let worker_capacity = worker_read(|| worker_manager.allocation_capacity())?;
        // Workers above the configured count, and the seats they hold.
        let draining_cores = worker_read(|| worker_manager.draining_workers());
        let draining_filters: std::collections::HashSet<Vec<u8>> = workers
            .iter()
            .filter(|w| draining_cores.contains(&w.core_id) && !w.filter.is_empty())
            .map(|w| w.filter.clone())
            .collect();

        // Discover shard filters from the local `ShardsStore`.
        // Mainnet seeds many shards at genesis (per
        // `genesis.go:177-194`) and Go's `worker_allocator.go:599`
        // iterates them via `RangeAppShards()` to surface filters
        // that have no allocations yet. Without this step the
        // proposer would never see those shards because
        // `get_prover_shard_summaries` only includes filters with
        // at least one allocation. The filter for each entry is
        // `shard_key || prefix.byte()` (Go: `shardInfo.L2 ||
        // byte(p)` for each `p` in `shard.Prefix`).
        //
        // The same read tells which shards are current; see `CurrentShards`.
        if let (Ok(remote), Ok(mut lacking)) = (
            self.remote_shard_sizes.read(),
            self.unsized_live_shards.write(),
        ) {
            *lacking = unsized_live_filters(&summaries, &remote);
        }
        let current = self.current_shards_of(&summaries);
        let shards_store_filters = &current.grid;
        let remote_shards = &current.remote;
        let retired = &current.retired;

        // Joining / Leaving allocations past the 720-frame grace are
        // implicitly rejected on-chain. The buckets helper filters
        // them out — see `AllocationBuckets::from_allocations`.
        let buckets = prover_info
            .as_ref()
            .map(|p| AllocationBuckets::from_allocations(&p.allocations, frame_number))
            .unwrap_or_default();
        // Join candidates skip the seats still inside their rejoin window as
        // well as those we hold; only the held ones count against capacity.
        let join_excluded_filters = buckets.join_excluded();
        let joining_filters = buckets.joining;
        let active_filters = buckets.active;
        let leaving_filters = buckets.leaving;
        let all_our_filters = buckets.all_ours;
        let own_allocations: &[quil_types::consensus::ProverAllocationInfo] = prover_info
            .as_ref()
            .map(|p| p.allocations.as_slice())
            .unwrap_or_default();
        self.release_refused_joins(own_allocations, frame_number);
        crate::storage_registration_landed::log_observed(own_allocations, frame_number);
        // What each held seat's storage slot earns, for the capacity sheds.
        let slot_tiers: HashMap<Vec<u8>, SlotTier> = all_our_filters
            .iter()
            .map(|f| {
                let tier = SlotTier::of(registry, &self.prover_address, f, frame_number);
                (f.clone(), tier)
            })
            .collect();
        let confirmed_joins = own_allocations
            .iter()
            .filter(|a| {
                !a.confirmation_filter.is_empty()
                    && a.phase(frame_number)
                        == Some(quil_types::consensus::AllocationPhase::Activating)
            })
            .count();
        // Draining seats lent to kept workers, as the allowance, the confirm
        // cap and the sheds below read them.
        let lends = self.refresh_seat_lends(
            own_allocations,
            &draining_filters,
            &slot_tiers,
            frame_number,
        );
        // Cloned because the re-confirm path below consumes the original and
        // the orphan-leave sweep needs it again: an ExpiredEpoch allocation is
        // still on-chain Active, so it is a valid Leave target when nothing is
        // working it.
        let expired_epoch_filters = buckets.expired_epoch;
        let allocations = prover_info
            .as_ref()
            .map(|p| p.allocations.len())
            .unwrap_or(0);
        let allocation_epochs = prover_info.as_ref().map(|p| {
            p.allocations
                .iter()
                .map(|a| (a.epoch, a.status, a.confirmation_filter.len()))
                .collect::<Vec<_>>()
        });
        let contents = format!(
            "{:?}",
            (
                prover_info.is_some(),
                allocations,
                joining_filters.len(),
                active_filters.len(),
                leaving_filters.len(),
                expired_epoch_filters.len(),
                &allocation_epochs
            )
        );
        let due = self
            .buckets_logged
            .lock()
            .map(|mut last| buckets_line_due(&mut last, contents, std::time::Instant::now()))
            .unwrap_or(true);
        if due {
            tracing::info!(
                frame = frame_number,
                epoch = quil_types::consensus::epoch_for_frame(frame_number),
                have_prover_info = prover_info.is_some(),
                allocations,
                joining = joining_filters.len(),
                active = active_filters.len(),
                leaving = leaving_filters.len(),
                expired_epoch = expired_epoch_filters.len(),
                allocation_epochs = ?allocation_epochs,
                "lifecycle allocation buckets"
            );
        }
        self.report_unlanded_operator_leaves(
            prover_info.as_ref().map_or(&[][..], |p| &p.allocations),
            frame_number,
        );
        // Seniority penalties (#976): warn about a fall of this prover's
        // committed seniority no executed penalty explains (the aggregated
        // per-epoch warning reports those), and tell the operator once when a
        // pending manual leave will cost the halt-risk leave penalty. Inert
        // until the penalty epoch.
        if let (Some(prover), Ok(mut guard)) = (prover_info.as_ref(), self.seniority_guard.lock()) {
            guard.observe_seniority(
                frame_number,
                prover.seniority,
                quil_execution::seniority_penalty_log::own_charged_at(),
            );
            let manual = manually_managed_filters(&workers);
            for a in prover.allocations.iter().filter(|a| {
                a.status == ProverStatus::Leaving && manual.contains(&a.confirmation_filter)
            }) {
                if let Some(departure) = penalised_departure(
                    a,
                    frame_number,
                    membership.get(&a.confirmation_filter),
                    &self.prover_address,
                ) {
                    guard.manual_notice(
                        frame_number,
                        "pending",
                        &a.confirmation_filter,
                        a.leave_frame_number,
                        departure,
                    );
                }
            }
        }

        // A missed renewal or rejected leave needs bounded recovery before
        // cleanup, even if reconciliation has not restored the worker yet.
        // Sweep only the seats the allocator gives up, by the rule it
        // releases workers and withholds archive recovery by, so releasing a
        // worker cannot turn a recoverable registration into an orphan in
        // the same cycle, and no worker recovers a seat this sweep leaves.
        let expired_epoch_for_orphan_sweep: Vec<Vec<u8>> = expired_epoch_filters
            .iter()
            .filter(|f| {
                prover_info
                    .as_ref()
                    .and_then(|p| {
                        self.allocator
                            .given_up_among(&p.allocations, f, frame_number)
                    })
                    .is_some_and(|seat| seat.cause == crate::worker_allocator::GivenUp::Lapsed)
            })
            .cloned()
            .collect();

        // Build separate descriptor views.
        //
        // - `proposal_descriptors`: shards *we are not on* scored with the
        //   joiner ring (predicted ring after we join). Used for
        //   ProposeJoin + as the base for the decide_candidates set.
        // - `decide_all_descriptors`: every shard scored with its current
        //   ring — used only to splice in pending-to-decide entries.
        // - `allocated_descriptors`: shards we are *Active* on, scored
        //   with the current ring — used for plan_leaves. Joining
        //   shards must NOT be in here: plan_leaves treats them as
        //   real allocations and may pick the just-joined shard as
        //   the worst-scoring one to shed, immediately proposing
        //   Leave for it. Observed in the wild as: ProposeJoin
        //   accepted by archive → status flips Rejected→Joining in
        //   local registry → next evaluate() cycle plan_leaves picks
        //   the same filter to leave → archive eventually rejects
        //   the unconfirmed Joining → operator-visible symptom is
        //   "joins never confirm."
        // Merged view: remote sizes (authoritative for shards we're
        // not on) overlaid by measured local sizes (authoritative for
        // shards we hold data for). See `merged_shard_sizes` for the rule.
        let shard_metrics = self.merged_shard_metrics();
        let shard_sizes_snapshot: HashMap<Vec<u8>, u64> = shard_metrics
            .iter()
            .map(|(f, (bytes, _))| (f.clone(), *bytes))
            .collect();
        // Allocations left on a retired shard neither make it a shard nor its
        // ancestors split parents, and our own are left.
        let current_summaries: Vec<ProverShardSummary> = summaries
            .iter()
            .filter(|s| !retired.contains(&s.filter))
            .cloned()
            .collect();
        let known_shards = known_shard_filters(
            &current_summaries,
            &shard_sizes_snapshot,
            shards_store_filters,
        );
        // A leave cannot be undone, so proposing one off a split-away parent,
        // or confirming one regardless of score, needs every view to agree
        // the parent is split away.
        let settled_split_away = |filter: &Vec<u8>| {
            !current.awaiting_refresh.contains(filter)
                && is_settled_split_parent(
                    filter,
                    &known_shards,
                    shards_store_filters,
                    remote_shards,
                    &current.arriving,
                )
        };
        let proposal_grid =
            proposal_grid_filters(shards_store_filters, &current_summaries, remote_shards);
        let mut candidate_drops = CandidateDrops::default();
        let mut proposal_descriptors = build_proposal_descriptors_counted(
            &current_summaries,
            &join_excluded_filters,
            &shard_sizes_snapshot,
            &proposal_grid,
            &mut candidate_drops,
        );
        candidate_drops.built = proposal_descriptors.len();
        // Recently-rejected join backoff: drop any shard that rejected our
        // join within the last `JOIN_REJECT_BACKOFF_FRAMES`. A Rejected
        // allocation is terminal so it's excluded from `join_excluded_filters`
        // and would otherwise reappear as a join candidate immediately —
        // producing the Joining↔Rejected oscillation that saturates
        // workers with never-confirming pending joins. Backing it off
        // steers the proposer to other (less contested) unallocated
        // shards. Also keeps these out of the plan_leaves comparison set
        // (they're not realistically available to us right now).
        let reject_backoff: std::collections::HashSet<Vec<u8>> = prover_info
            .as_ref()
            .map(|p| {
                p.allocations
                    .iter()
                    .filter(|a| {
                        a.status == ProverStatus::Rejected
                            && a.join_reject_frame_number > 0
                            && frame_number
                                < a.join_reject_frame_number
                                    .saturating_add(JOIN_REJECT_BACKOFF_FRAMES)
                    })
                    .map(|a| a.confirmation_filter.clone())
                    .collect()
            })
            .unwrap_or_default();
        if !reject_backoff.is_empty() {
            let before = proposal_descriptors.len();
            proposal_descriptors.retain(|d| !reject_backoff.contains(&d.filter));
            candidate_drops.reject_backoff = before - proposal_descriptors.len();
        }
        // A shard the operator left: a free auto worker would otherwise rejoin
        // it at the next cycle. Local to this node's own proposals: no other
        // planner's view changes, and a shard short of provers is joined anyway.
        let operator_left = operator_left_holds(
            prover_info.as_ref().map_or(&[][..], |p| &p.allocations),
            frame_number,
            &self.allocation_reasons,
        );
        if !operator_left.is_empty() {
            let before = proposal_descriptors.len();
            proposal_descriptors.retain(|d| {
                !operator_left.iter().any(|h| h.filter == d.filter)
                    || proposer::halt_risk_unstaffed(d)
            });
            candidate_drops.operator_left = before - proposal_descriptors.len();
        }
        self.report_operator_left_holds(frame_number, &operator_left);
        // A shard a pending split or merge has frozen: the chain refuses the
        // whole join if it names one, taking the other shards with it.
        if let Ok(frozen) = self.frozen_shards.read() {
            if !frozen.is_empty() {
                let before = proposal_descriptors.len();
                proposal_descriptors.retain(|d| !frozen.contains(&d.filter));
                candidate_drops.frozen = before - proposal_descriptors.len();
            }
        }
        for descriptor in &mut proposal_descriptors {
            descriptor.shards = shard_metrics
                .get(&descriptor.filter)
                .map_or(0, |(_, shards)| *shards);
            if let Some(estimate) = reward_rings.get(&descriptor.filter) {
                descriptor.ring = estimate.ring;
                descriptor.active_on_ring = estimate.provers_on_ring as u64;
            }
        }
        // Missing reward metadata cannot establish a profitable destination.
        let before = proposal_descriptors.len();
        proposal_descriptors.retain(|d| self.strategy != Strategy::RewardGreedy || d.shards > 0);
        candidate_drops.no_data_shards = before - proposal_descriptors.len();
        let mut decide_all_descriptors =
            build_decide_descriptors(&summaries, &shard_sizes_snapshot);
        for descriptor in &mut decide_all_descriptors {
            descriptor.shards = shard_metrics
                .get(&descriptor.filter)
                .map_or(0, |(_, shards)| *shards);
            if let Some(estimate) = reward_rings.get(&descriptor.filter) {
                descriptor.ring = estimate.ring;
                descriptor.active_on_ring = estimate.provers_on_ring as u64;
            }
        }
        // Use the same membership estimate as shard-info and issuance's
        // immutable ordering. A decoded ring zero may be an absent field.
        let mut held_descriptors = decide_all_descriptors.clone();
        held_descriptors.retain_mut(|descriptor| {
            let allocation = prover_info.as_ref().and_then(|p| {
                p.allocations.iter().find(|a| {
                    a.confirmation_filter == descriptor.filter
                        && (a.is_live(frame_number)
                            || self.allocator.renewal_recovering(a, frame_number))
                })
            });
            if let Some(estimate) = reward_rings.get(&descriptor.filter) {
                if allocation.is_some() && estimate.source == "new_join_projection" {
                    return false;
                }
                descriptor.ring = estimate.ring;
            } else if allocation.is_some() {
                return false;
            }
            true
        });
        let allocated_descriptors: Vec<ShardDescriptor> = held_descriptors
            .iter()
            .filter(|d| {
                active_filters.contains(&d.filter)
                    && (self.strategy != Strategy::RewardGreedy || d.shards > 0)
            })
            .cloned()
            .collect();

        // Count byte sizes once per current filter, excluding settled retired
        // shards and split-away parents. Summary total_size is a prover count,
        // not a byte-size denominator.
        let world_bytes: BigInt = shard_metrics
            .iter()
            .filter(|(filter, _)| !retired.contains(*filter) && !settled_split_away(filter))
            .map(|(_, (size, _))| BigInt::from(*size))
            .sum();

        // A worker counts as free only when:
        //   * its filter slot is empty,
        //   * it isn't manually-managed,
        //   * and it has no in-flight proposal (`pending_filter_frame`
        //     stays set until the registry commits the join and the
        //     reconciler installs the filter, or until 10 frames pass
        //     and the proposal times out).
        // The third condition prevents over-proposing while a join is
        // still in flight: between `submit_join` (which records the
        // pending frame) and registry confirmation, the worker has an
        // empty filter but a non-zero pending frame.
        let mut free_worker_ids: Vec<u32> = worker_view.free_auto().map(|w| w.core_id).collect();

        // ...but "free" is a statement about the worker, not about the
        // slot. `free_auto` reads worker state only, so it cannot see a
        // slot already owed to an allocation we hold that nothing has
        // bound yet. After a restart every worker starts with an empty
        // filter while the registry still holds every allocation from
        // before, and those filters are only installed when the
        // allocator's reconcile next runs. A join cycle that clears its
        // readiness gates first sees a fully idle fleet, proposes a
        // second full set of joins on top of the set we already own,
        // and the reconcile then has nowhere to put the surplus.
        //
        // Observed on mainnet 2026-09-09: the first cycle to clear the
        // gates after a restart logged `free_workers=15
        // total_workers=15` while the prover held 13 Active
        // allocations, proposed a 14-filter join, and 14 seconds later
        // the allocator reported `orphan_count=35`. Twelve of those
        // allocations never received a worker and were shed at the next
        // epoch boundary — four of them on the best-paying ring the
        // node held.
        //
        // `JOIN_FILTER_COOLDOWN_FRAMES` does not cover this: it guards
        // against the *same* filter being proposed by overlapping
        // cycles, and here a single cycle proposed fourteen filters it
        // had never proposed before.
        //
        // Departing allocations still owe service through their effective
        // departure boundary, so their unbound slots are reserved too.
        let worker_bound_filters: std::collections::HashSet<Vec<u8>> =
            worker_view.filter_set().map(|w| w.filter.clone()).collect();
        // Whether each bound seat's worker hosts the committee session that
        // counts this prover, for the renewal below. Seats whose worker is
        // seen unable to host now are kept for the leave decision too.
        let mut unable_seats: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        if let Some(prover) = prover_info.as_ref() {
            let bound: Vec<(u32, Vec<u8>)> = worker_view
                .filter_set()
                .map(|w| (w.core_id, w.filter.clone()))
                .collect();
            let filters: Vec<Vec<u8>> = bound.iter().map(|(_, filter)| filter.clone()).collect();
            let read = self
                .allocator
                .session_member_filters(&filters, &prover.public_key);
            // While a GLOBAL state sync withholds the committed view, which
            // sessions count this prover is unknown, not "none": the seats
            // are still classified as outside them for the leave decision,
            // as for unreadable state, but their hosting is not observed, so
            // no run is ended, started over or lifted on that reading.
            let membership_known = read.is_some();
            let members = read.unwrap_or_default();
            let lapsed: std::collections::HashSet<&[u8]> = prover
                .allocations
                .iter()
                .filter(|a| {
                    a.effective_status(frame_number)
                        == quil_types::consensus::EffectiveStatus::ExpiredEpoch
                })
                .map(|a| a.confirmation_filter.as_slice())
                .collect();
            // A worker stopped to reopen its store cannot host its seat.
            let executions = crate::worker_execution::with_held_stores(
                worker_read(|| worker_manager.worker_execution()),
                &bound,
            );
            let unanswered = worker_read(|| worker_manager.unanswered_workers());
            // Seats whose worker reports an archive replay while it cannot
            // host them, for `observe_replay` below.
            let mut replays = Vec::new();
            let now = crate::worker_execution::now_ms();
            let mut hosting = self
                .session_hosting
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let epoch_frames = quil_types::consensus::epoch_length_frames();
            // Member seats whose worker hosts the session, for the record a
            // restart reads (`hosted_sessions`).
            let mut hosted_now: Vec<(Vec<u8>, u32, [u8; 32])> = Vec::new();
            for (core_id, filter) in &bound {
                use super::session_hosting::{classify, Hosting, Seat};
                let report = executions
                    .iter()
                    .find(|(id, reported, _)| id == core_id && reported == filter)
                    .map(|(_, _, execution)| execution);
                // The committee's spare voters, for the restart verdict on
                // the pipeline and leaf lines.
                crate::restart_readiness::note_committee(
                    filter,
                    report.unwrap_or(&Default::default()),
                    now,
                );
                let seat = if members.contains_key(filter) {
                    Seat::Member
                } else if lapsed.contains(filter.as_slice()) {
                    Seat::Lapsed
                } else {
                    Seat::Outside
                };
                let observed = match classify(report, now) {
                    Hosting::Unknown => unanswered
                        .iter()
                        .find(|(id, reported, _)| id == core_id && reported == filter)
                        .map_or(Hosting::Unknown, |(_, _, reason)| {
                            super::session_hosting::unanswered(reason)
                        }),
                    observed => observed,
                };
                let observed = hosting.stopped_voting(filter, report, observed, now);
                // A seat withheld for silence: its worker may be refused only
                // for the seat, but the leave must stand, or the seat comes
                // back silent.
                if observed.seen_unable(seat) || hosting.withheld_for_silence(filter) {
                    unable_seats.insert(filter.clone());
                }
                if !membership_known {
                    continue;
                }
                let hosts = matches!(
                    observed,
                    Hosting::Hosting | Hosting::Voting | Hosting::Silent { .. }
                );
                let session = members.get(filter);
                if let Some(session) = session.filter(|_| observed.able(seat)) {
                    hosted_now.push((filter.clone(), *core_id, *session));
                }
                hosting.resume(frame_number, epoch_frames, filter, *core_id, session);
                let instance = super::session_hosting::Instance::of(report);
                let events = hosting.observe_votes(
                    frame_number,
                    epoch_frames,
                    filter,
                    *core_id,
                    seat,
                    &observed,
                    instance,
                );
                for event in events {
                    use super::session_hosting::VoteEvent;
                    match event {
                        VoteEvent::Lifted { run, how } => tracing::info!(frame = frame_number,
                            filter = hex::encode(filter), core_id, withheld_since = run.since, how, scope = "local",
                            "seat renewal resumes: it was withheld while its worker sent no vote in its committee \
                             session"),
                        VoteEvent::Released { core_id, held, how } => tracing::info!(frame = frame_number, core_id,
                            filter = hex::encode(&held.filter), held_back_since = held.since, how, scope = "local",
                            "worker takes new seats again: it was held back after its seat was withheld for sending \
                             no vote"),
                    }
                }
                let ended =
                    hosting.observe(frame_number, epoch_frames, filter, *core_id, seat, observed);
                let able = if hosts {
                    "hosts its committee session"
                } else {
                    "passed its shard state checks; only its seat keeps it out of the session"
                };
                match ended {
                    Some(run) if run.core_id != *core_id => {
                        log_unhosted_left(frame_number, filter, &run, Some(*core_id));
                    }
                    Some(run) if run.was_withheld() => tracing::info!(
                        frame = frame_number,
                        filter = hex::encode(filter),
                        core_id,
                        withheld_since = run.since,
                        scope = "local",
                        able,
                        "seat renewal resumes: its worker can host the committee session again"
                    ),
                    Some(run) => tracing::info!(
                        frame = frame_number,
                        filter = hex::encode(filter),
                        core_id,
                        unhosted_since = run.since,
                        deferred_since = run.deferred,
                        able,
                        outcome = "its worker recovered; the seat renews as usual",
                        scope = "local",
                        "seat renewal deferral ends: its worker can host the committee session"
                    ),
                    None => {}
                }
                let replayed = report
                    .and_then(|report| report.recovery.as_ref())
                    .is_some_and(|recovery| {
                        crate::prover_tree_syncer::replayed_to(&recovery.last_outcome).is_some()
                    });
                if replayed && hosting.counts_replay(filter, *core_id) {
                    replays.push((*core_id, filter, report));
                }
            }
            // The frame this node's GLOBAL state committed each of those
            // shards to: the head its replay gains on, even when the worker's
            // own view lags. Read only for them, outside the lock: a worker's
            // last outcome names its replay long after the replay ended.
            if !replays.is_empty() {
                drop(hosting);
                let filters: Vec<Vec<u8>> = replays
                    .iter()
                    .map(|(_, filter, _)| (*filter).clone())
                    .collect();
                let committed_tips = self.allocator.committed_tips(&filters);
                hosting = self
                    .session_hosting
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for (core_id, filter, report) in replays {
                    hosting.observe_replay(
                        frame_number,
                        filter,
                        core_id,
                        report,
                        committed_tips.get(filter).copied(),
                    );
                }
            }
            for (filter, run) in hosting.take_resumed() {
                tracing::info!(frame = frame_number, filter = hex::encode(&filter), core_id = run.core_id,
                    hosted_until = run.since, frames_since = frame_number.saturating_sub(run.since),
                    state = %run.state, blocker = %run.blocker, scope = "local",
                    reason = "its worker hosted the session that counts it until this node stopped",
                    "seat renewal skips the settle period after this start: its worker is not hosting yet, \
                     and the seat is withheld only if its worker cannot host for an epoch from the frame \
                     named, as without the restart");
            }
            for (filter, run) in hosting.retain_bound(&worker_bound_filters) {
                log_unhosted_left(frame_number, &filter, &run, None);
            }
            hosting.expire_restored(frame_number, epoch_frames);
            drop(hosting);
            if membership_known {
                self.hosted_sessions.note(
                    frame_number,
                    epoch_frames,
                    &hosted_now,
                    &worker_bound_filters,
                );
            }
        }
        // A worker whose seat was withheld for sending no vote takes no new
        // seats until it votes, restarts on that seat or the hold expires
        // (decided 2026-10-22): its seat lapses and is left, and joining
        // again would repeat the cycle. The allocator binds it last.
        let held_back = {
            let mut hosting = self
                .session_hosting
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (core_id, held) in
                hosting.expire_held_back(frame_number, quil_types::consensus::epoch_length_frames())
            {
                tracing::info!(frame = frame_number, core_id, filter = hex::encode(&held.filter),
                    held_back_since = held.since, how = "the hold expired", scope = "local",
                    "worker takes new seats again: it was held back after its seat was withheld for sending no \
                     vote; if it still sends none, its next seat is withheld again after an epoch");
            }
            hosting.held_back()
        };
        self.allocator.set_held_back(held_back.clone());
        // A worker whose store stopped writing cannot host a new seat either:
        // a join for it would only expire, its confirm left out, and repeat.
        // Nor does a draining worker: it is above the configured count.
        free_worker_ids.retain(|core_id| {
            !held_back.contains(core_id)
                && !crate::worker_execution::store_stopped(*core_id)
                && !draining_cores.contains(core_id)
        });
        let mut held_back_cores: Vec<u32> = held_back.iter().copied().collect();
        held_back_cores.sort_unstable();
        // A seat reading expired by a registry that may not show its confirm
        // yet keeps its slot: spent on a join here, the view can then show the
        // seat Active (`WorkerAllocator::expiry_awaits_view`).
        let expiry_held: Vec<&Vec<u8>> = own_allocations
            .iter()
            .filter(|a| self.allocator.expiry_awaits_view(a, frame_number).is_some())
            .map(|a| &a.confirmation_filter)
            .collect();
        // A seat the allocator gives up is owed no worker: it binds none to
        // it, and its committee does not seat it (`WorkerAllocator::gives_up`).
        // Counted as owed one, seats lapsed over a node's downtime held every
        // free worker until their leaves ended, two epochs (2026-11-10, an
        // operator's node: 5 of 6 workers idle).
        let held_filters: Vec<&Vec<u8>> = all_our_filters
            .iter()
            .filter(|f| {
                self.allocator
                    .given_up_among(own_allocations, f, frame_number)
                    .is_none()
            })
            .collect();
        let unbound_held_count = held_filters
            .iter()
            .copied()
            .chain(expiry_held.iter().copied())
            .filter(|f| !worker_bound_filters.contains(*f))
            .collect::<std::collections::HashSet<_>>()
            .len();
        // Bound seats whose renewal has not landed and whose storage for it
        // is being encoded or is encoded: the capacity shed spares them
        // until the renewal lands or its grace frame passes.
        let storage_protected = self.storage_renewals_under_way(
            expired_epoch_filters
                .iter()
                .filter(|f| worker_bound_filters.contains(*f)),
            frame_number,
        );
        self.end_storage_spares(frame_number, &storage_protected, &expired_epoch_filters);
        let renewing: std::collections::HashSet<Vec<u8>> =
            expired_epoch_filters.iter().cloned().collect();
        // Nor may joins take the node past its capacity: every filter held or
        // bound occupies a slot, whichever worker record serves it. A join
        // published but not yet in the registry is not counted: after the
        // count is lowered, a record above it still awaiting its join can let
        // one join too many through. The confirm cap normally rejects the
        // excess, but it does not count confirmations still in flight, so a
        // re-ranking between evaluations can confirm it too; the surplus leave
        // path then sheds it unless the halt-risk shield protects that shard.
        let occupied_filters = held_filters
            .iter()
            .copied()
            .chain(&worker_bound_filters)
            .chain(expiry_held.iter().copied())
            .collect::<std::collections::HashSet<_>>();
        let occupied = occupied_filters.len();
        // A draining seat lends its slot to a kept worker idle at the count
        // (`lendable_seats`): the kept worker joins past the count, and once
        // its join is due the surplus leave takes the draining seat
        // (`lend_due`). The node serves its count meanwhile, and one more
        // seat from the activation to the departure, about an epoch. A lent
        // seat lends once (`SeatLend`); once its replacement is in the
        // registry, the replacement occupies the slot it lent.
        let manual_filters = manually_managed_filters(&workers);
        let shed_shielded = surplus_shielded(
            &allocated_descriptors,
            &worker_bound_filters,
            &manual_filters,
        );
        let mut lend_offers: Vec<Vec<u8>> = lendable_seats(
            &allocated_descriptors,
            &draining_filters,
            &shed_shielded,
            &manual_filters,
            &storage_protected,
        )
        .into_iter()
        .filter(|f| !lends.replacements.contains_key(f))
        .collect();
        lend_offers.sort_by(|a, b| {
            let tier = |f: &Vec<u8>| slot_tiers.get(f).copied().unwrap_or_default();
            tier(a).cmp(&tier(b)).then_with(|| a.cmp(b))
        });
        let lent_occupied = lends
            .replacements
            .values()
            .filter(|r| occupied_filters.contains(r))
            .count();
        // `freed`: workers about to be freed with their slots, which a seat
        // owed a worker takes first (`freed_by_rejected_joins`).
        let slots = |lent: usize, freed: usize| {
            (free_worker_ids.len() + freed)
                .saturating_sub(unbound_held_count)
                .min(worker_capacity.saturating_sub(occupied.saturating_sub(lent + freed)))
        };
        // Joins past these are lent (`lend_offers`, in order).
        let unlent_slots = slots(lent_occupied, 0);
        let all_lent = lent_occupied + lend_offers.len();
        let assignable_worker_ids: Vec<u32> = free_worker_ids
            .iter()
            .copied()
            .take(slots(all_lent, 0))
            .collect();
        lend_offers.truncate(assignable_worker_ids.len().saturating_sub(unlent_slots));
        // (draining seat, replacement) pairs of the joins proposed past
        // `unlent_slots`, recorded once the plan is accepted.
        let mut offered_lends: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        // Kept workers the capacity leaves idle: free, owed no held seat, and
        // past the slots left, those lent included.
        let idle_kept = free_worker_ids
            .len()
            .saturating_sub(unbound_held_count)
            .saturating_sub(assignable_worker_ids.len());
        let allow_proposals = !assignable_worker_ids.is_empty();
        let note = self
            .capacity_wait
            .lock()
            .map(|mut state| {
                capacity_wait_note(
                    &mut state,
                    &CapacityCounts {
                        frame: frame_number,
                        free_workers: free_worker_ids.len(),
                        assignable_workers: assignable_worker_ids.len(),
                        occupied,
                        unbound_held: unbound_held_count,
                        worker_capacity,
                    },
                    std::time::Instant::now(),
                )
            })
            .unwrap_or(None);
        if let Some(note) = note {
            log_capacity_wait(&note);
        }

        // Go's canPropose (cooldown + readiness + halt). The
        // readiness snapshot was captured at the top of evaluate;
        // both propose paths see the same decision.
        let propose_check = readiness.propose_ready();
        let can_propose = propose_check.is_ok();
        let skip_reason = propose_check.err().unwrap_or("");

        // Remote `GetAppShards` gate. Auto-pick decisions (join,
        // surplus-leave, score-leave) require shard size data sourced
        // from an archive — local registry summaries and the local
        // shards-store are NOT authoritative for this purpose. Until
        // we've consumed at least one successful `GetAppShards`
        // refresh, all auto-pick paths short-circuit. Confirm/leave-
        // confirm and seniority-merge paths run regardless since
        // they depend on local pending state, not shard sizes.
        let shard_info_ready = readiness.shard_info_loaded;
        if shard_info_ready {
            // Publish this frame's ranking for the worker allocator.
            // Scoring needs archive-sourced sizes, the world-byte
            // total and the frame difficulty, none of which the
            // allocator can reach — and its reconcile also runs from
            // the archive poller and the frame-receive path, outside
            // this function. Without the snapshot it binds workers in
            // registry order, which decides arbitrarily which shards
            // go unbound when we hold more allocations than workers.
            let halt_risk_by_filter: HashMap<Vec<u8>, bool> = decide_all_descriptors
                .iter()
                .map(|d| {
                    (
                        d.filter.clone(),
                        d.size > 0
                            && d.active_count <= proposer::HALT_RISK_PROVER_COUNT
                            && !current.is_split_away(&d.filter),
                    )
                })
                .collect();
            let priority_entries: Vec<(Vec<u8>, bool, BigInt)> =
                proposer::rank_allocated_by_score_ascending(
                    &held_descriptors,
                    difficulty,
                    &world_bytes,
                    self.units,
                    self.strategy,
                    &std::collections::HashSet::new(),
                )
                .into_iter()
                .map(|(filter, score)| {
                    let halt_risk = halt_risk_by_filter.get(&filter).copied().unwrap_or(false);
                    (filter, halt_risk, score)
                })
                .collect();
            let evidence = held_descriptors
                .iter()
                .map(|d| {
                    let summary = summaries.iter().find(|s| s.filter == d.filter);
                    let allocation = prover_info.as_ref().and_then(|p| {
                        p.allocations
                            .iter()
                            .find(|a| a.confirmation_filter == d.filter)
                    });
                    (
                        d.filter.clone(),
                        priority_evidence(
                            d,
                            summary,
                            allocation,
                            frame_number,
                            difficulty,
                            &world_bytes,
                            reward_rings.get(&d.filter),
                        ),
                    )
                })
                .collect();
            // Workers bind seats in the order the sheds keep them: by
            // storage slot below halt risk (`SlotTier`), then by score.
            let slot_ranks = slot_tiers
                .iter()
                .map(|(f, tier)| (f.clone(), *tier as u8))
                .collect();
            self.allocator.publish_allocation_priority_ranked(
                frame_number,
                priority_entries,
                evidence,
                slot_ranks,
            );
        }
        if !shard_info_ready {
            tracing::debug!(
                frame = frame_number,
                "deferring auto-allocation: no remote GetAppShards data yet"
            );
        }

        let mut actions: Vec<LifecycleAction> = Vec::new();
        let mut proposal_reasons: Vec<(Vec<u8>, bool, &str)> = Vec::new();
        let mut join_proposed_this_cycle = false;
        let mut forced_rejection = false;

        // PoRep epoch rotation: any Active allocation whose recorded storage
        // epoch is not registered ahead must confirm leaf roots for the next
        // epoch — otherwise the global storage audit evicts it. Gate behind the
        // per-filter cooldown so the confirm isn't re-published every frame
        // while the round-trip is in flight. This runs regardless of coverage
        // halts: a prover maintaining its own storage commitment is never the
        // cause of a halt and must not be evicted for one.
        //
        // Only a filter a worker is bound to renews (decided 2026-10-17). A
        // seat nothing serves casts no votes and submits no openings. An
        // unbound seat due for renewal is already left by the orphan sweep
        // below, but one recovering from a missed renewal or a rejected leave
        // was renewed unbound from the master's own store, and a leave the
        // chain rejected put it back into recovery, so it could stay eligible
        // for committees it never voted in (2026-10-17, sessions whose silent
        // members exceeded a third). It lapses to `ExpiredEpoch` instead,
        // which removes it from committee eligibility. The allocator binds
        // free workers to recovering allocations, which then renew here; one
        // still unbound after the grace is left by the orphan sweep.
        //
        // Nor does a bound seat whose worker has gone an epoch without
        // hosting the committee session that counts it, or answering the
        // node (decided 2026-10-18, `session_hosting`): workers refused their
        // predecessor's state for hours while their seats renewed, so their
        // committees stayed below quorum. Hosting again renews it, late if
        // need be (through the recovery epoch); otherwise it lapses, the
        // allocator releases the worker and the orphan sweep leaves it.
        // Lapsing does not lift it (2026-10-21), and after a restart a worker
        // seen unable to host is given a settle period, not a fresh epoch.
        // A seat a split or merge moved off the shard its worker still serves
        // renews unbound (decided 2026-11-03, `held_over_seats`): the worker
        // closes the committee session there until the epoch ends and then
        // binds to the seat. Skipped, every member of a splitting shard's
        // closing committee lapsed at the boundary, its new shard starting
        // without them.
        // Nor does a seat whose worker's host has been seen an epoch sending
        // no vote in that session while the other members vote (decided
        // 2026-10-22): it renews once the worker votes or its engine restarts,
        // or under a shield, and until then the worker takes no new seats.
        let epoch_frames = quil_types::consensus::epoch_length_frames();
        let mut settling: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut withheld_renewals = Vec::new();
        let held_over = held_over_seats(own_allocations, &worker_bound_filters, frame_number);
        let mut held_over_renewals: Vec<Vec<u8>> = Vec::new();
        let renewal_filters: Vec<Vec<u8>> = {
            use super::session_hosting::Hold;
            let (bound_due, unbound_due): (Vec<Vec<u8>>, Vec<Vec<u8>>) = expired_epoch_filters
                .into_iter()
                .partition(|f| worker_bound_filters.contains(f));
            for filter in unbound_due {
                let from = held_over.get(&filter).map(Vec::as_slice);
                self.note_unbound_renewal(frame_number, own_allocations, &filter, from);
                if from.is_some() && !self.renewal_awaits_leave(&filter, frame_number) {
                    held_over_renewals.push(filter);
                }
            }
            let mut hosting = self
                .session_hosting
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let renewals = bound_due.into_iter()
                .filter(|f| !self.renewal_awaits_leave(f, frame_number))
                .filter(|f| {
                    let shield = self.silence_shield(f, &workers, &decide_all_descriptors);
                    let hold = hosting.withhold(f, frame_number, epoch_frames, shield);
                    // The seat's worker names this decision, not a failed
                    // confirmation, when its lapsed seat refuses its start.
                    if let Some(why) = hold.as_ref().and_then(super::session_hosting::RenewalWithheld::of) {
                        withheld_renewals.push((f.clone(), why));
                    }
                    match hold {
                    None => true,
                    Some(Hold::Settling { until }) => {
                        settling.push((f.clone(), until));
                        false
                    }
                    Some(Hold::Shielded { run, why }) => {
                        self.report_silence_shield(frame_number, f, &run, why);
                        true
                    }
                    Some(Hold::Deferred(deferred)) => {
                        if deferred.first {
                            let replay = deferred.run.replay.as_ref();
                            tracing::info!(frame = frame_number, filter = hex::encode(f), core_id = deferred.run.core_id,
                                unhosted_since = deferred.run.since, state = %deferred.run.state,
                                blocker = %deferred.run.blocker, replayed_to = replay.map(|r| r.reached),
                                shard_head = replay.map(|r| r.head), behind_frames = replay.map(|r| r.behind()),
                                gained_at = replay.and_then(|r| r.gained_at),
                                reaches_head_at = replay.and_then(|r| r.reaches_head_at(frame_number)), withheld_from = deferred.until,
                                scope = "local",
                                "seat renewal deferred: its worker cannot host the committee session yet, but its \
                                 archive replay is gaining on the shard's head at a pace that reaches it before the \
                                 frame named; the seat renews and its committee \
                                 counts a member that does not vote until the worker hosts; it is withheld if the \
                                 replay stalls (no gain within the pace window, then a counted recovery failure or \
                                 a replay reaching no further than the one before) or the worker still cannot host at the frame named \
                                 ('seat renewal deferral ends' names the outcome)");
                        }
                        true
                    }
                    Some(Hold::Withheld(withheld)) => {
                        if let (true, Some(end)) = (withheld.first, withheld.deferral) {
                            let replay = withheld.run.replay.as_ref();
                            tracing::warn!(frame = frame_number, filter = hex::encode(f), core_id = withheld.run.core_id,
                                unhosted_since = withheld.run.since, deferred_since = withheld.run.deferred,
                                state = %withheld.run.state, blocker = %withheld.run.blocker,
                                replayed_to = replay.map(|r| r.reached), shard_head = replay.map(|r| r.head),
                                behind_frames = replay.map(|r| r.behind()), gained_at = replay.and_then(|r| r.gained_at),
                                recovery_failing = replay.map(|r| r.failing), replay_idle = replay.map(|r| r.idle),
                                outcome = end.describe(), scope = "local", action = "check",
                                "seat renewal deferral ends: its worker still cannot host the committee session, so \
                                 the renewal is withheld; renewed once the worker hosts or, if the seat lapsed, passes \
                                 its shard state checks; otherwise the seat stays lapsed and is left");
                        } else if withheld.first {
                            let basis = if withheld.run.from_start { "not seen hosting since this node started" }
                                else { "an epoch without hosting the session that counts it" };
                            let replay = withheld.run.replay.as_ref();
                            tracing::warn!(frame = frame_number, filter = hex::encode(f), core_id = withheld.run.core_id,
                                unhosted_since = withheld.run.since, basis, state = %withheld.run.state,
                                blocker = %withheld.run.blocker, replayed_to = replay.map(|r| r.reached),
                                behind_frames = replay.map(|r| r.behind()), gained_at = replay.and_then(|r| r.gained_at),
                                reaches_head_at = replay.and_then(|r| r.reaches_head_at(frame_number)), scope = "local", action = "check",
                                "seat renewal withheld: its worker cannot host the committee session; renewed once \
                                 the worker hosts or, if the seat lapsed, passes its shard state checks; otherwise \
                                 the seat stays lapsed and is left");
                        }
                        false
                    }
                    Some(Hold::Unvoted(withheld)) => {
                        if withheld.first {
                            tracing::warn!(frame = frame_number, filter = hex::encode(f), core_id = withheld.run.core_id,
                                silent_since = withheld.run.since, silent_frames = withheld.run.silent_frames,
                                silent_secs = withheld.run.silent_ms / 1000, peer_votes = withheld.run.peer_votes,
                                scope = "local", action = "check",
                                "seat renewal withheld: its worker hosts the committee session that counts this \
                                 prover but has sent no vote for an epoch while the other members voted; the seat \
                                 renews once the worker votes, its engine restarts on it or four epochs pass, otherwise it \
                                 lapses and is left. The worker takes no new seats until it votes, restarts while \
                                 still on this seat, or four epochs pass (see the worker's warning that this member \
                                 has sent no consensus vote)");
                        }
                        false
                    }
                }})
                .collect();
            super::session_hosting::note_renewals_withheld(
                frame_number,
                withheld_renewals.iter().cloned(),
            );
            if let Some((_, until)) = settling.first() {
                if hosting.report_settling() {
                    tracing::info!(frame = frame_number, seats = settling.len(), settle_until = until,
                        filters = ?settling.iter().map(|(f, _)| hex::encode(f)).collect::<Vec<_>>(), scope = "local",
                        "seat renewals wait for workers seen unable to host after this start: each renews once \
                         its worker can host; one still unable when the settle period ends is withheld");
                }
            }
            renewals
        };
        // Where each seat's renewal stands, for the leaves that wait for it.
        let renewal_of = |filter: &Vec<u8>| {
            if !active_filters.contains(filter) {
                if renewing.contains(filter) {
                    Renewal::Lapsed
                } else {
                    Renewal::Gone
                }
            } else if !held_over.contains_key(filter)
                && !workers
                    .iter()
                    .any(|w| !w.manually_managed && &w.filter == filter)
            {
                Renewal::Unserved
            } else if withheld_renewals.iter().any(|(f, _)| f == filter) {
                Renewal::Withheld
            } else if renewing.contains(filter) {
                Renewal::Due
            } else {
                Renewal::Landed
            }
        };
        let mut leave_cycle = LeaveCycle::default();
        // Seats a worker served at startup keep it until this decision,
        // which waits for the settle period's seats.
        if settling.is_empty() {
            self.allocator.note_renewals_offered();
        }
        if !renewal_filters.is_empty() {
            // Never renew an abandoned orphan we may propose leaving below.
            // The pipeline reserves filters before spawning; failed preparation
            // is retried without claiming registration or valid storage.
            actions.push(LifecycleAction::ReconfirmEpoch {
                filters: renewal_filters,
                frame_number,
            });
        }
        // In a confirm of their own: an unbound seat's storage is prepared
        // from the master's store, and a seat whose preparation fails holds
        // off every seat of its confirm.
        if !held_over_renewals.is_empty() {
            actions.push(LifecycleAction::ReconfirmEpoch {
                filters: held_over_renewals,
                frame_number,
            });
        }

        // Seniority-merge check — matches Go's `checkAndSubmitSeniorityMerge`
        // at worker_allocator.go:963-1011. When our on-chain seniority
        // trails the config-derived estimate (from
        // `compat::GetAggregatedSeniority` across own + enrolled peer
        // IDs) and both the join- and seniority-merge cooldowns (10
        // frames each) have elapsed, emit a `ProposeSeniorityMerge`
        // action. The pipeline owns the multisig Ed448 signer set and
        // produces the signed `ProverSeniorityMerge` message from this
        // trigger.
        //
        // From the seniority succession epoch a merge proposal also covers
        // successions, which can raise a prover whose accrual already passes
        // the estimate; the pipeline holds proposals for the rest of the
        // epoch when its keys can make nothing GLOBAL would apply.
        let config_estimate = self.allocator.config_seniority_estimate();
        let current_seniority = prover_info.as_ref().map(|p| p.seniority).unwrap_or(0);
        // A prover the registry hides (all its allocations left) can still
        // succeed another under the succession rules.
        let succession_rules = quil_types::consensus::seniority_succession_active(frame_number);
        if (config_estimate > current_seniority || succession_rules)
            && (prover_info.is_some() || succession_rules)
            && !self.allocator.seniority_merge_held(frame_number)
        {
            let last_merge = self.allocator.last_seniority_merge_attempt();
            let last_join = self.allocator.last_join_attempt();
            const MERGE_COOLDOWN: u64 = 10;
            let merge_cd_ok =
                last_merge == 0 || frame_number.saturating_sub(last_merge) >= MERGE_COOLDOWN;
            let join_cd_ok =
                last_join == 0 || frame_number.saturating_sub(last_join) >= MERGE_COOLDOWN;
            if merge_cd_ok && join_cd_ok {
                if config_estimate > current_seniority {
                    info!(
                        frame = frame_number,
                        current_seniority,
                        config_estimate,
                        delta = config_estimate - current_seniority,
                        "emitting ProverSeniorityMerge to raise on-chain seniority"
                    );
                } else {
                    // Only a succession could raise it; the pipeline submits
                    // one (and says so) when GLOBAL would apply it.
                    tracing::debug!(
                        frame = frame_number,
                        current_seniority,
                        "checking for seniority successions"
                    );
                }
                // Record attempt eagerly so duplicate evaluates within
                // the cooldown don't re-emit; the pipeline will log if
                // the actual submission fails.
                actions.push(LifecycleAction::ProposeSeniorityMerge { frame_number });
            }
        }

        // 0) Excess-pending-joins check — matches Go's
        //    `checkExcessPendingJoins` / `selectExcessPendingFilters` /
        //    `rejectExcessPending` (worker_allocator.go:1024-1436).
        //    When the number of non-expired Joining allocations exceeds
        //    (worker_capacity - active_allocations), force-reject the
        //    excess so the prover's pending filters don't grow unbounded
        //    after a shard freeze. Has its own cooldown separate from the
        //    join cooldown (4 frames between reject batches).
        let excess_rejects =
            self.select_excess_pending_filters(&active_filters, &joining_filters, worker_capacity);
        if !excess_rejects.is_empty() {
            let last_reject = self.allocator.last_reject_attempt();
            let cooldown_ok = last_reject == 0
                || (frame_number > last_reject
                    && frame_number - last_reject >= crate::worker_allocator::JOIN_COOLDOWN_FRAMES);
            if cooldown_ok {
                let mut filters = excess_rejects;
                if filters.len() > MAX_PROPOSALS_PER_CYCLE {
                    filters.truncate(MAX_PROPOSALS_PER_CYCLE);
                }
                let reject_summary: Vec<String> = filters.iter().map(hex::encode).collect();
                let allowed = worker_capacity.saturating_sub(active_filters.len());
                info!(
                    frame = frame_number,
                    active_count = active_filters.len(),
                    pending_count = joining_filters.len(),
                    worker_capacity,
                    allowed_pending = allowed,
                    rejections = filters.len(),
                    ?reject_summary,
                    reason = "pending join count exceeds remaining worker capacity",
                    "forced rejection of excess pending joins"
                );
                forced_rejection = true;
                actions.push(LifecycleAction::RejectJoins {
                    filters,
                    frame_number,
                });
            } else {
                tracing::debug!(
                    frame = frame_number,
                    last_reject,
                    "deferring forced join rejections — cooldown"
                );
            }
        }

        // Surplus-active leave: proactively shed the worst-scoring
        // active filters when count exceeds auto-managed worker
        // capacity. Shares the join cooldown.
        let surplus_selection = self.select_excess_active_filters(
            &active_filters,
            &workers,
            worker_capacity,
            &allocated_descriptors,
            difficulty,
            &world_bytes,
            &DrainingSeats {
                filters: &draining_filters,
                idle_kept,
                tiers: &slot_tiers,
                confirmed_joins,
                lends: &lends,
            },
            &storage_protected,
        );
        if shard_info_ready && !active_filters.is_empty() {
            self.report_capacity_view(
                frame_number,
                &active_filters,
                &leaving_filters,
                &workers,
                worker_capacity,
                &surplus_selection,
            );
        }
        if shard_info_ready && !active_filters.is_empty() && !join_proposed_this_cycle {
            self.report_storage_spared(
                frame_number,
                "surplus actives",
                &surplus_selection.spared,
                &storage_protected,
                surplus_selection.picks.len(),
            );
            // A pick whose seat has not renewed waits (`super::leave_waits`),
            // but one on a shard that is gone. A wait is no surplus leave:
            // it holds off neither joins nor the sweep below.
            let (held, surplus): (Vec<Vec<u8>>, Vec<Vec<u8>>) =
                surplus_selection.picks.iter().cloned().partition(|f| {
                    !retired.contains(f)
                        && !settled_split_away(f)
                        && self.leave_waits.holds(f, renewal_of(f), frame_number)
                });
            leave_cycle.picked.extend(surplus_selection.picks.clone());
            leave_cycle
                .held
                .extend(held.into_iter().map(|f| (f, "surplus")));
            if !surplus.is_empty() {
                let last_join = self.allocator.last_join_attempt();
                let cooldown_ok = last_join == 0
                    || (frame_number > last_join
                        && frame_number - last_join
                            >= crate::worker_allocator::JOIN_COOLDOWN_FRAMES);
                if cooldown_ok {
                    let mm_count = workers
                        .iter()
                        .filter(|w| w.manually_managed && !w.filter.is_empty())
                        .count();
                    let leave_summary: Vec<String> = surplus.iter().map(hex::encode).collect();
                    let draining_leaves = surplus
                        .iter()
                        .filter(|f| draining_filters.contains(*f))
                        .count();
                    let reason = if surplus.iter().any(|f| lends.due.contains(f)) {
                        "the kept workers' joins in draining seats' place are due: those \
                         draining seats leave (lend_due)"
                    } else if active_filters.len() > worker_capacity {
                        "capacity reduction (active count exceeds worker count)"
                    } else {
                        "confirmed joins take the node past its worker count"
                    };
                    info!(
                        frame = frame_number,
                        active_count = active_filters.len(),
                        worker_capacity,
                        manually_managed_pinned = mm_count,
                        surplus = surplus.len(),
                        eligible = surplus_selection.eligible,
                        shielded = surplus_selection.shielded.len(),
                        draining_leaves,
                        idle_kept_workers = surplus_selection.idle_kept,
                        ?leave_summary,
                        reason,
                        "proposing leaves for surplus actives"
                    );
                    proposal_reasons.extend(surplus.iter().cloned().map(|f| (f, false, "C")));
                    actions.push(LifecycleAction::ProposeLeave {
                        filters: surplus,
                        frame_number,
                    });
                    // Don't propose joins or score-driven leaves in
                    // the same cycle as a surplus-active leave.
                    join_proposed_this_cycle = true;
                } else {
                    tracing::debug!(
                        frame = frame_number,
                        last_join,
                        "deferring surplus-active leaves — cooldown"
                    );
                }
            }
        }

        // The candidate snapshot below logs only a non-empty list: free
        // workers with every shard filtered out need their own line.
        self.report_empty_candidates(
            frame_number,
            (shard_info_ready && allow_proposals && proposal_descriptors.is_empty())
                .then_some(&candidate_drops),
            free_worker_ids.len(),
            assignable_worker_ids.len(),
        );

        // 1) ProposeJoin — gated on allowProposals && canPropose.
        //    Mirrors worker_allocator.go:210-247. Pure score-driven —
        //    Go has no halt-risk override; coverage halts are handled
        //    upstream by the coverage monitor's halt-grace logic.
        if shard_info_ready && !proposal_descriptors.is_empty() && allow_proposals {
            // Operator-visibility pass: the proposer only sees what
            // ends up in `proposal_descriptors`. Halt-risk shards we
            // are already on (skipped in `build_proposal_descriptors`
            // because `our_filters` matches) or shards with no size
            // data both look identical to "not picked" downstream.
            // This log makes the candidate-side picture explicit so a
            // missing prioritization can be traced to the right
            // cause: candidate filtering vs. picker output.
            let proposal_halt_risk = proposal_descriptors
                .iter()
                .filter(|d| d.size > 0 && d.active_count <= proposer::HALT_RISK_PROVER_COUNT)
                .count();
            let our_halt_risk = summaries
                .iter()
                .filter(|s| {
                    if !all_our_filters.contains(&s.filter) {
                        return false;
                    }
                    let raw_size = shard_sizes_snapshot.get(&s.filter).copied().unwrap_or(0);
                    if raw_size == 0 {
                        return false;
                    }
                    let active = s
                        .status_counts
                        .get(&ProverStatus::Active)
                        .copied()
                        .unwrap_or(0);
                    active as u64 <= proposer::HALT_RISK_PROVER_COUNT
                        && !current.is_split_away(&s.filter)
                })
                .count();
            let no_size_count = summaries
                .iter()
                .filter(|s| {
                    !s.filter.is_empty()
                        && !join_excluded_filters.contains(&s.filter)
                        && shard_sizes_snapshot.get(&s.filter).copied().unwrap_or(0) == 0
                })
                .count();
            // Registry-health signals. `summaries_count == 0` together
            // with a non-zero `candidates` is the smoking gun for an
            // empty/clobbered prover registry: every descriptor in
            // that case came from `build_proposal_descriptors`'
            // shards-store fallback (loop 2) which writes
            // `total_active_joining: 0` — so the proposer treats every
            // shard as halt-risk-eligible. `phantom_descriptors` is
            // the count of descriptors carrying that
            // shards-store-only `total_active_joining == 0` marker.
            let summaries_count = summaries.len();
            let phantom_descriptors = proposal_descriptors
                .iter()
                .filter(|d| d.total_active_joining == 0)
                .count();
            info!(
                frame = frame_number,
                free_workers = free_worker_ids.len(),
                assignable_workers = assignable_worker_ids.len(),
                unbound_held = unbound_held_count,
                held_back = held_back_cores.len(),
                held_back_cores = ?held_back_cores,
                total_workers = workers.len(),
                candidates = proposal_descriptors.len(),
                halt_risk_among_candidates = proposal_halt_risk,
                halt_risk_among_our_shards = our_halt_risk,
                summaries_skipped_no_size = no_size_count,
                summaries_count,
                phantom_descriptors,
                can_propose,
                skip_reason,
                strategy = ?self.strategy,
                "auto-allocation candidate snapshot"
            );

            let recovery_wait = (*self.recovery_wait.lock().unwrap_or_else(|e| e.into_inner()))();
            let backlogged = joins_wait_for_recovery(recovery_wait);
            if self.joins_held.swap(backlogged, Ordering::Relaxed) != backlogged {
                if backlogged {
                    tracing::warn!(
                        frame = frame_number,
                        longest_wait_secs = recovery_wait.as_secs(),
                        scope = "this node",
                        action = "none: joins resume as waiting seats recover or lapse; a node that \
                                  stays here holds more seats than its archive recovery turns serve",
                        "new joins held: a worker has waited over an epoch for an archive recovery \
                         turn, so a new seat could not host its session within the epoch that \
                         renews it"
                    );
                } else {
                    info!(
                        frame = frame_number,
                        "new joins resume: archive recovery turns caught up"
                    );
                }
            }
            if can_propose && !backlogged {
                // Per-filter Join hold: exclude any filter we've
                // already proposed Join for while that join may still
                // land (`join_hold_ended`). Closes the orphan-
                // Joining gap where the worker-level
                // `PROPOSAL_TIMEOUT_FRAMES` (10) frees a worker for
                // re-use after 10 frames but the prior bundle is still
                // in flight on the wire — both eventually land, and
                // the registry ends up with more Joining allocs than
                // worker slots. See `JOIN_FILTER_COOLDOWN_FRAMES`
                // docstring for the production trace.
                let inflight_filters =
                    self.filters_with_inflight_join(frame_number, own_allocations);
                let pre_cooldown_candidates = proposal_descriptors.len();
                let proposal_descriptors_filtered: Vec<proposer::ShardDescriptor> =
                    proposal_descriptors
                        .iter()
                        .filter(|d| !inflight_filters.contains(&d.filter))
                        .cloned()
                        .collect();
                let join_cooldown_suppressed =
                    pre_cooldown_candidates.saturating_sub(proposal_descriptors_filtered.len());

                let proposals = proposer::plan_and_allocate(
                    &proposal_descriptors_filtered,
                    difficulty,
                    &world_bytes,
                    self.units,
                    &assignable_worker_ids,
                    MAX_PROPOSALS_PER_CYCLE,
                    self.strategy,
                    Some(&self.prover_address),
                );

                if !proposals.is_empty() {
                    // Cooldown set in `ProverPipeline::submit_join`
                    // AFTER `publish_prover_message` succeeds. Setting
                    // here would burn the 4-frame cooldown on every
                    // transient archive/VDF failure, matching Go's
                    // post-success semantics at worker_allocator.go:224
                    // (where the bump is gated on `err == nil &&
                    // len(proposals) > 0`).
                    let prev_attempt = self.allocator.last_join_attempt();
                    join_proposed_this_cycle = true;

                    let worker_ids: Vec<u32> = proposals.iter().map(|p| p.worker_id).collect();
                    let filters: Vec<Vec<u8>> = proposals.into_iter().map(|p| p.filter).collect();
                    offered_lends = lend_offers
                        .iter()
                        .cloned()
                        .zip(filters.iter().skip(unlent_slots).cloned())
                        .collect();

                    // The accepted plan commits per-filter cooldowns. Keep
                    // this cycle's candidates explicit until compilation.

                    info!(
                        filters = filters.len(),
                        frame = frame_number,
                        prev_join_attempt = prev_attempt,
                        cooldown_frames = crate::worker_allocator::JOIN_COOLDOWN_FRAMES,
                        join_cooldown_suppressed,
                        strategy = ?self.strategy,
                        "proposing join for shards"
                    );

                    for filter in &filters {
                        let reason = if proposal_descriptors_filtered.iter().any(|d| {
                            &d.filter == filter
                                && d.size > 0
                                && d.active_count <= proposer::HALT_RISK_PROVER_COUNT
                        }) {
                            "H"
                        } else if self.strategy == Strategy::RewardGreedy {
                            "$"
                        } else {
                            "D"
                        };
                        proposal_reasons.push((filter.clone(), true, reason));
                    }
                    actions.push(LifecycleAction::ProposeJoin {
                        filters,
                        worker_ids,
                        frame_number,
                    });
                } else if join_cooldown_suppressed > 0 {
                    tracing::debug!(
                        frame = frame_number,
                        join_cooldown_suppressed,
                        "no join candidates after applying per-filter cooldown",
                    );
                }
            } else {
                tracing::debug!(
                    frame = frame_number,
                    reason = if backlogged {
                        "recovery backlog"
                    } else {
                        skip_reason
                    },
                    "skipping join proposals"
                );
            }
        }

        // 2) DecideJoins — independent of cooldown. Matches
        //    worker_allocator.go:268-297.
        //
        // Bucketed by mode: filters bound to manually_managed workers
        // are confirmed at window-maturity regardless of score; if
        // there are more manual-bound pending allocs than available
        // workers, the excess is rejected on capacity grounds only
        // (no score-based reject). Filters bound to auto workers or
        // currently unbound flow through the existing score-driven
        // `decide_joins` against the remaining capacity.
        // Epoch-aligned: a join proposed in epoch E is confirmed in EXACTLY
        // epoch E+1 (the chain rejects confirms outside that slot). We emit the
        // confirm anywhere within E+1; dedup/cooldown handles repeats.
        let cur_epoch = quil_types::consensus::epoch_for_frame(frame_number);
        let ready_join_filters: Vec<Vec<u8>> = joining_filters
            .iter()
            .filter(|(_, jf)| cur_epoch == quil_types::consensus::epoch_for_frame(*jf) + 1)
            .map(|(f, _)| f.clone())
            .collect();

        let mut planner_rejects: HashMap<Vec<u8>, PlannerJoinReject> = HashMap::new();
        // Workers this pass's rejects free that could take a halt-risk shard:
        // see `freed_by_rejected_joins`.
        let mut rejected_join_workers = 0;
        if !ready_join_filters.is_empty() {
            // Judge split-away joins by the proposals' shard view. A regular
            // node keeps its genesis grid, so the raw grid still names the
            // children of a parent the archives report; proposals drop those
            // rows, and every join they proposed for such a parent was
            // rejected here at the next epoch.
            let known_shards =
                known_shard_filters(&current_summaries, &shard_sizes_snapshot, &proposal_grid);
            // A pending join on a shard that has since split, or has retired,
            // is rejected: the chain no longer confirms it, and it holds a
            // worker until it lapses.
            let (split_away, ready_join_filters): (Vec<Vec<u8>>, Vec<Vec<u8>>) = ready_join_filters
                .into_iter()
                .partition(|f| is_split_parent(f, &known_shards) || retired.contains(f));
            let manual_bound_filters = manually_managed_filters(&workers);

            let (manual_ready, auto_ready): (Vec<Vec<u8>>, Vec<Vec<u8>>) = ready_join_filters
                .iter()
                .cloned()
                .partition(|f| manual_bound_filters.contains(f));

            // Cap confirmations at unallocated worker count
            // (Go `proposer.go:518-531`). `unallocatedWorkerCount` =
            // count(workers where !allocated). Mirrors Go's gate so a
            // node with more pending confirms than free workers doesn't
            // commit to allocations it can't service.
            //
            // Less the workers owed to allocations we already hold that no
            // worker serves (a lost worker, a binding not yet made): an Active
            // or Paused seat, a notice period, a recovering renewal and a
            // confirmed join stay or become committee members whatever a
            // pending join does, so a pending join must not take the worker
            // one of them needs. Pending joins are what this cap decides.
            //
            // And never past capacity: those same held allocations, served or
            // not, already occupy slots a confirmed join would need.
            let held: Vec<&quil_types::consensus::ProverAllocationInfo> = prover_info
                .iter()
                .flat_map(|p| &p.allocations)
                .filter(|a| !a.confirmation_filter.is_empty())
                .filter(|a| match a.phase(frame_number) {
                    Some(quil_types::consensus::AllocationPhase::Joining) => false,
                    Some(_) => true,
                    None => self.allocator.renewal_recovering(a, frame_number),
                })
                // Nor a seat the allocator gives up, unless a worker still
                // serves it: it binds none to it.
                .filter(|a| {
                    worker_bound_filters.contains(&a.confirmation_filter)
                        || self.allocator.gives_up(a, frame_number).is_none()
                })
                .collect();
            let owed_workers = held
                .iter()
                .filter(|a| !worker_bound_filters.contains(&a.confirmation_filter))
                .count();
            // A lent seat's replacement confirms past the count: its
            // draining seat leaves once it is due (`lend_due`).
            let lent_ready = lends
                .replacements
                .values()
                .filter(|r| auto_ready.contains(r))
                .count();
            let available_workers = workers
                .iter()
                .filter(|w| !w.allocated)
                .count()
                .saturating_sub(owed_workers)
                .min(worker_capacity.saturating_sub(held.len().saturating_sub(lent_ready)));

            // Manual bucket: confirm up to capacity, reject excess
            // (capacity-only, deterministic lexicographic order so
            // ties resolve identically across nodes).
            let (manual_confirm, manual_reject): (Vec<Vec<u8>>, Vec<Vec<u8>>) = {
                let mut sorted = manual_ready;
                sorted.sort();
                if sorted.len() <= available_workers {
                    (sorted, Vec::new())
                } else {
                    let confirms: Vec<Vec<u8>> =
                        sorted.iter().take(available_workers).cloned().collect();
                    let rejects: Vec<Vec<u8>> =
                        sorted.into_iter().skip(available_workers).collect();
                    (confirms, rejects)
                }
            };

            // Auto bucket: existing score-driven decide_joins with
            // capacity reduced by manual confirms already committed.
            let auto_capacity = available_workers.saturating_sub(manual_confirm.len());
            let mut decide_candidates = proposal_descriptors.clone();
            let pending_set: std::collections::HashSet<Vec<u8>> =
                auto_ready.iter().cloned().collect();
            for d in &decide_all_descriptors {
                if pending_set.contains(&d.filter) {
                    decide_candidates.push(d.clone());
                }
            }
            for d in &mut decide_candidates {
                d.activating_count = membership
                    .get(&d.filter)
                    .map_or(0, |m| m.activating.len() as u64);
            }
            let proposer::JoinDecision {
                below_score,
                above_cap,
                confirm: auto_confirm,
            } = proposer::decide_joins_by_reason(
                &decide_candidates,
                &auto_ready,
                difficulty,
                &world_bytes,
                self.units,
                self.strategy,
                auto_capacity,
            );
            let mut note_rejects = |filters: &[Vec<u8>], reason, worker_cap, pending| {
                for filter in filters {
                    // The copy decide_joins_by_reason scored: it keeps a filter's last
                    // copy. Without a ring estimate the copies differ: the proposal
                    // copy carries the dampened joiner ring, the decide copy the
                    // shard's current ring.
                    let scored = decide_candidates.iter().rev().find(|d| &d.filter == filter);
                    planner_rejects.insert(
                        filter.clone(),
                        PlannerJoinReject {
                            reason,
                            ring: scored.map(|d| d.ring),
                            ring_source: match (scored, reward_rings.get(filter)) {
                                (None, _) => "no_candidate",
                                (Some(_), Some(estimate)) => estimate.source,
                                (Some(_), None) => "shard_count",
                            },
                            worker_cap,
                            pending,
                            active: active_filters.len(),
                            joining: joining_filters.len(),
                            workers: workers.len(),
                            owed_workers,
                        },
                    );
                }
            };
            note_rejects(
                &below_score,
                "it scores below the threshold, or its shard is no candidate",
                auto_capacity,
                auto_ready.len(),
            );
            note_rejects(
                &above_cap,
                "more pending joins pass than workers free for them",
                auto_capacity,
                auto_ready.len(),
            );
            note_rejects(
                &manual_reject,
                "more pending joins on manual workers than workers free for them",
                available_workers,
                manual_confirm.len() + manual_reject.len(),
            );
            // Rejected for their own reason, not for want of a worker.
            let own_reason: std::collections::HashSet<Vec<u8>> =
                split_away.iter().chain(&below_score).cloned().collect();
            let mut auto_reject = below_score;
            auto_reject.extend(above_cap);

            for filter in &split_away {
                info!(filter = %hex::encode(filter), retired = retired.contains(filter),
                    "join decision: pending join rejected, its shard has split or retired");
            }
            let mut combined_reject = split_away;
            combined_reject.extend(manual_reject);
            combined_reject.extend(auto_reject);
            let mut combined_confirm = manual_confirm;
            combined_confirm.extend(auto_confirm);

            // Per-message cap: each LifecycleAction maps 1:1 to a
            // submitted canonical-bytes message, which is single-type
            // (ConfirmJoins or RejectJoins) and capped at 100
            // filters. Manual entries are placed first so they
            // survive truncation; truncated filters stay Joining and
            // re-enter the decision on the next frame.
            if combined_reject.len() > MAX_PROPOSALS_PER_CYCLE {
                combined_reject.truncate(MAX_PROPOSALS_PER_CYCLE);
            }
            if combined_confirm.len() > MAX_PROPOSALS_PER_CYCLE {
                combined_confirm.truncate(MAX_PROPOSALS_PER_CYCLE);
            }
            rejected_join_workers =
                freed_by_rejected_joins(&workers, &combined_reject, &own_reason, &|core_id| {
                    !held_back.contains(&core_id)
                        && !crate::worker_execution::store_stopped(core_id)
                        && !draining_cores.contains(&core_id)
                });

            if !combined_reject.is_empty() {
                actions.push(LifecycleAction::RejectJoins {
                    filters: combined_reject,
                    frame_number,
                });
            }
            if !combined_confirm.is_empty() {
                actions.push(LifecycleAction::ConfirmJoins {
                    filters: combined_confirm,
                    frame_number,
                });
            }
        }

        // A worker or recent submission already reserves its destination even
        // before the allocation appears in the registry. It cannot fund a leave.
        let mut inflight = self.filters_with_inflight_join(frame_number, own_allocations);
        for action in &actions {
            if let LifecycleAction::ProposeJoin { filters, .. } = action {
                inflight.extend(filters.iter().cloned());
            }
        }
        let open_replacements: Vec<ShardDescriptor> = proposal_descriptors
            .iter()
            .filter(|d| {
                !inflight.contains(&d.filter) && !workers.iter().any(|w| w.filter == d.filter)
            })
            .cloned()
            .collect();
        // Whether to give up a held seat, at filing and at decision, reads a
        // shard's undecided leavers as members: when a whole committee asks to
        // leave, most of the leaves are rejected and the members stay, yet
        // every other node read the shard as unstaffed and gave up a healthy
        // seat for it. Not one that had lapsed before it asked: no committee
        // seats it, so it holds nothing. The joins above keep the plain
        // count: a free worker costs no other shard a member, and a join
        // waits for nothing.
        let undecided_leavers = |filter: &Vec<u8>| {
            membership
                .get(filter)
                .map_or(0, |members| members.leaving_counted as u64)
        };
        let available_replacements: Vec<ShardDescriptor> = open_replacements
            .iter()
            .map(|d| {
                counting_undecided_leavers(
                    d.clone(),
                    undecided_leavers(&d.filter),
                    reward_rings.contains_key(&d.filter),
                )
            })
            .collect();
        // The shards only their undecided leavers keep out of the swap demand,
        // with how many those are.
        let leaver_held: Vec<(&Vec<u8>, u64)> = open_replacements
            .iter()
            .zip(&available_replacements)
            .filter(|(plain, counted)| {
                proposer::halt_risk_unstaffed(plain) && !proposer::halt_risk_unstaffed(counted)
            })
            .map(|(plain, _)| (&plain.filter, undecided_leavers(&plain.filter)))
            .collect();

        // 3) ProposeLeave — score-driven (Go-aligned, mirrors
        //    worker_allocator.go:299-316) plus empty-allocated leaves
        //    (intentionally divergent from Go). The divergent branch
        //    frees workers that ended up on shards with zero data:
        //    Go's worker_allocator.go:821-824 and proposer.go:333 both
        //    `continue` on `size == 0`, so neither plan_leaves nor the
        //    surplus-active path can ever surface an empty allocated
        //    shard as a leave candidate. The worker sits stuck until
        //    network coverage-halt eviction (slow) or operator action.
        //    Surfacing empty allocated filters directly here is safe
        //    because `decide_leaves` auto-confirms any pending leave
        //    whose filter isn't in the scored list — and size==0
        //    shards aren't, by the same rule.
        // Do NOT propose leaves while in degraded-coverage / prover-only
        // mode: coverage data is stale/unreliable there, so the halt-risk
        // counts that drive `plan_leaves` (and its swap path) are false
        // positives. A node stuck in prover-only mode was observed
        // proposing swap leaves against a phantom halt-risk shard for
        // hours. Halt-risk swaps are still wanted — but only
        // off a trustworthy coverage view, i.e. when not halted.
        // `expired_epoch` counts toward "we hold something worth evaluating"
        // alongside `active`: a prover whose every allocation went ExpiredEpoch
        // (all of them orphaned, e.g. after losing its workers) would otherwise
        // skip the leave sweep entirely and never shed anything.
        if shard_info_ready
            && can_propose
            && !join_proposed_this_cycle
            && !(active_filters.is_empty() && expired_epoch_for_orphan_sweep.is_empty())
            && !self.halt_state.any_halted()
        {
            let manually_managed_filters = manually_managed_filters(&workers);
            let pending_leave_filters: std::collections::HashSet<Vec<u8>> =
                leaving_filters.iter().map(|(f, _)| f.clone()).collect();
            // Filters that any worker is currently bound to (pending
            // joins included, since `worker.filter` is set at submit
            // time before the alloc activates). An Active filter NOT
            // in this set is an orphan — the prover still owns the
            // allocation but nothing is doing the work. Used only to
            // break score ties below; being an orphan is no longer by
            // itself a reason to leave.
            let bound_filters: std::collections::HashSet<Vec<u8>> = workers
                .iter()
                .filter(|w| !w.filter.is_empty())
                .map(|w| w.filter.clone())
                .collect();

            // Empty-allocated filters: `Some(0)` means the size map has
            // a real "shard is empty" data point, distinct from `None`
            // (no data yet → decision deferred). Exclude operator-
            // pinned filters and filters already mid-Leave.
            let empty_allocated_filters: Vec<Vec<u8>> = active_filters
                .iter()
                .filter(|f| !manually_managed_filters.contains(*f))
                .filter(|f| !pending_leave_filters.contains(*f))
                .filter(|f| matches!(shard_sizes_snapshot.get(*f), Some(0)))
                .cloned()
                .collect();

            // Unrecoverable orphans: on-chain allocations with no worker
            // bound that nothing can ever staff. Always propose leave
            // regardless of shard score — there is no useful work to
            // retain and no path back.
            //
            // ExpiredEpoch allocations MUST be candidates here, not just
            // `active` ones. Being orphaned is precisely what makes an
            // allocation expire: no worker means no proofs, so it misses the
            // per-epoch re-confirm at the next boundary and drops out of
            // `active`. Sweeping only `active` therefore gave the orphan path a
            // one-epoch window and no way back — an orphan that survived a
            // single boundary became permanently unsheddable, which is how a
            // node ends up holding far more allocations than it has workers with
            // no automatic way out. Observed in the wild: 35 allocations against
            // 15 workers, the 20 unbound ones all reading `re-confirm!`, and
            // zero Leave proposals for as long as they stayed that way.
            //
            // They stay OUT of `active` itself — that set is coverage
            // accounting, and an unconfirmed allocation genuinely does not
            // count. This only widens who may be shed.
            //
            // Ranking cannot rescue these, which is why they stay a
            // score-blind sweep while Active orphans do not:
            // Priority binding promotes only a *steady*
            // `Active`/`Paused` orphan, so an ExpiredEpoch one can
            // neither be staffed nor score its way back into
            // contention. Retaining a high-scoring one would rebuild
            // the same deadlock this sweep exists to break. An Active
            // orphan is recoverable, so it is ranked with everything
            // else below instead of being shed on sight.
            let unrecoverable_orphan_filters = orphaned_allocation_filters(
                &[],
                &expired_epoch_for_orphan_sweep,
                &bound_filters,
                &manually_managed_filters,
                &pending_leave_filters,
            );
            // Over-capacity filters: allocations this prover cannot
            // staff, draining workers' seats first, then worst-scoring.
            //
            // Rank the whole held set, including unbound allocations: a
            // crash or delayed join can leave the valuable holding unstaffed.
            // Propose a protocol departure for the worst surplus holdings;
            // priority review never frees a serving worker prematurely.
            // With enough capacity, an unbound allocation waits for binding.
            let sheddable_filters: Vec<Vec<u8>> = active_filters
                .iter()
                .filter(|f| !manually_managed_filters.contains(*f))
                .filter(|f| !pending_leave_filters.contains(*f))
                .cloned()
                .collect();
            // Capacity for auto-managed allocations is the worker count
            // less the workers bound to the operator's pins, matching the
            // set above. An idle manual worker still counts, as in
            // `select_excess_active_filters`: the allocator binds an unbound
            // allocation to it first, so subtracting it found a surplus of
            // one per idle manual worker and left a holding it could serve.
            let auto_worker_capacity =
                auto_worker_capacity(&workers, worker_capacity, manually_managed_filters.len());
            // Lends not due take the node one seat past its count each
            // (`lend_due`).
            let overcapacity = sheddable_filters
                .len()
                .saturating_sub(auto_worker_capacity + lends.pending());
            let overcapacity_filters: Vec<Vec<u8>> = if overcapacity == 0 {
                Vec::new()
            } else {
                let sheddable: std::collections::HashSet<&Vec<u8>> =
                    sheddable_filters.iter().collect();
                // Excluded from the ranking: anything not sheddable, and
                // the halt-risk shield from `plan_leaves` — `active_count`
                // includes us, so a shard at or below
                // `HALT_RISK_PROVER_COUNT + 1` drops into halt risk the
                // moment we go. As in `select_excess_active_filters`, the
                // shield covers bound allocations only: an unbound one
                // contributes no proofs, so our leaving costs the shard
                // no coverage it was really getting, and holding it only
                // waits for the possession audit to evict us. Nor a lent
                // seat's replacement, as there.
                let excluded: std::collections::HashSet<Vec<u8>> = allocated_descriptors
                    .iter()
                    .filter(|d| {
                        !sheddable.contains(&d.filter)
                            || lends.is_replacement(&d.filter)
                            || (d.size > 0
                                && d.active_count <= proposer::HALT_RISK_PROVER_COUNT + 1
                                && bound_filters.contains(&d.filter))
                    })
                    .map(|d| d.filter.clone())
                    .collect();
                let mut ranked = proposer::rank_allocated_by_score_ascending(
                    &allocated_descriptors,
                    difficulty,
                    &world_bytes,
                    self.units,
                    self.strategy,
                    &excluded,
                );
                // As the surplus leave picks and spares (`ShedOrder`).
                let order = ShedOrder {
                    tiers: &slot_tiers,
                    draining: &draining_filters,
                    bound: &bound_filters,
                    lends: &lends,
                };
                order.sort(&mut ranked);
                let wanted =
                    overcapacity.saturating_sub(order.held_back_due(&sheddable_filters, &ranked));
                let (picks, spared) = order.pick(&ranked, wanted, &storage_protected);
                self.report_storage_spared(
                    frame_number,
                    "overcapacity",
                    &spared,
                    &storage_protected,
                    picks.len(),
                );
                picks
            };

            // SPLIT-PARENT filters — an Active filter that has been
            // SPLIT, i.e. some registered shard is a strict bit-path DESCENDANT of
            // it. A deep split REMOVES the parent, so its shard no longer exists and
            // the worker is stuck on a phantom (the E+2 reassignment that should
            // have moved it does not survive re-materialization — see #127).
            // Propose leave so `decide_joins` re-covers a real child via ProverJoin
            // (canonical, persists). Detected purely from the shard-filter set, so
            // it does not depend on the reassignment landing. A leaf has no
            // descendants → not flagged → stable, no churn.
            //
            // Operator pins are included here and below: the seat they
            // protect no longer exists, so no worker can serve it, and a
            // prover kept on a split-away parent is counted by the split
            // proposer as if it still ran there. The manual decide bucket
            // confirms the leave at maturity, and the operator is told
            // below that the worker idles once it departs.
            let split_parent_filters: Vec<Vec<u8>> = active_filters
                .iter()
                .filter(|f| !pending_leave_filters.contains(*f))
                .filter(|f| settled_split_away(f))
                .cloned()
                .collect();
            // Active allocations on a retired shard: the chain credits none
            // of its frames, and the worker can cover a real shard.
            let retired_filters: Vec<Vec<u8>> = active_filters
                .iter()
                .filter(|f| !pending_leave_filters.contains(*f))
                .filter(|f| retired.contains(*f))
                .cloned()
                .collect();
            let gone: Vec<Vec<u8>> = split_parent_filters
                .iter()
                .chain(&retired_filters)
                .cloned()
                .collect();
            let (gone_ready, gone_waiting) = self.gone_shard_leaves_ready(&gone, frame_number);
            let split_parent_filters: Vec<Vec<u8>> = split_parent_filters
                .into_iter()
                .filter(|f| gone_ready.contains(f))
                .collect();
            let retired_filters: Vec<Vec<u8>> = retired_filters
                .into_iter()
                .filter(|f| gone_ready.contains(f))
                .collect();

            // Min-hold dwell: allocations confirmed within the last
            // `SCORE_LEAVE_MIN_HOLD_FRAMES` are exempt from pure-score
            // leaves so a freshly-established, producing holding isn't
            // churned to chase a marginally-better unallocated shard.
            // (Halt-risk swap, empty, and orphan leaves ignore this.)
            let min_hold_filters: std::collections::HashSet<Vec<u8>> = prover_info
                .as_ref()
                .map(|p| {
                    p.allocations
                        .iter()
                        .filter(|a| {
                            a.join_confirm_frame_number > 0
                                && frame_number
                                    < a.join_confirm_frame_number
                                        .saturating_add(SCORE_LEAVE_MIN_HOLD_FRAMES)
                        })
                        .map(|a| a.confirmation_filter.clone())
                        .collect()
                })
                .unwrap_or_default();

            // Score-driven candidates — only meaningful when there are
            // unallocated alternatives to compare against.
            // A halt-risk swap sheds only an allocation whose shard would
            // release this node; see `proposer::releasable_member`.
            let releasable = |filter: &[u8]| {
                let members = membership.get(filter).cloned().unwrap_or_default();
                let addresses: Vec<_> = members
                    .active
                    .into_iter()
                    .chain(members.activating)
                    .chain(members.leaving)
                    .collect();
                proposer::releasable_member(&self.prover_address, filter, &addresses)
            };
            // The pending-confirm bucket excludes confirmed leaves serving
            // notice, so inspect effective allocation status instead. This
            // only gates discretionary replacements; cleanup and confirmation
            // below retain their own eligibility and security checks.
            let departures = self.pending_departures(prover_info.as_ref(), &workers, frame_number);
            let replacement_pending = !departures.is_empty();
            self.note_deferred_replacements(frame_number, &departures, proposal_descriptors.len());
            let replacement_descriptors = if replacement_pending {
                &[][..]
            } else {
                available_replacements.as_slice()
            };
            // Exclude operator pins before ranking so score replacements and
            // halt-risk swaps can only propose leaving auto-managed holdings.
            let auto_allocated_descriptors: Vec<_> = allocated_descriptors
                .iter()
                .filter(|d| !manually_managed_filters.contains(&d.filter))
                .cloned()
                .collect();
            // As the capacity shed does, the replacement plan leaves a seat
            // whose storage renewal is under way (`storage_protected`) alone
            // until the renewal lands or its grace frame passes: its leave
            // would skip the renewal and throw the encoding away. A
            // replacement is paired with the next eligible seat of its tier
            // instead, or waits; one for a halt-risk shard takes the next
            // eligible seat of any tier
            // (`proposer::plan_leaves_releasing_spread`). Both the
            // replacements and the halt-risk swap leave seats by storage
            // slot first, as the capacity sheds do (`ShedOrder`).
            let slot_tier = |f: &[u8]| slot_tiers.get(f).copied().unwrap_or_default();
            let plan_leaves = |renewing: &dyn Fn(&[u8]) -> bool| {
                proposer::plan_leaves_releasing_spread(
                    &auto_allocated_descriptors,
                    replacement_descriptors,
                    difficulty,
                    &world_bytes,
                    self.units,
                    self.strategy,
                    slots(all_lent, rejected_join_workers),
                    &min_hold_filters,
                    renewing,
                    &releasable,
                    Some(&self.prover_address),
                    &slot_tier,
                )
            };
            let leave_plan = if proposal_descriptors.is_empty() {
                proposer::LeavePlan::default()
            } else if storage_protected.is_empty() {
                plan_leaves(&|_| false)
            } else {
                let plan = plan_leaves(&|filter| storage_protected.contains_key(filter));
                let spared: Vec<Vec<u8>> = plan_leaves(&|_| false)
                    .filters
                    .into_iter()
                    .filter(|f| storage_protected.contains_key(f))
                    .collect();
                self.report_storage_spared(
                    frame_number,
                    "replacement",
                    &spared,
                    &storage_protected,
                    plan.filters.len(),
                );
                plan
            };
            if !replacement_pending {
                let free = slots(all_lent, rejected_join_workers);
                let swap_demand_withheld =
                    proposer::halt_risk_swap_demand(&open_replacements, free).saturating_sub(
                        proposer::halt_risk_swap_demand(&available_replacements, free),
                    );
                self.report_leaver_held(frame_number, swap_demand_withheld, &leaver_held);
            }
            let score_driven_count = leave_plan.filters.len();

            let mut leave_candidates = leave_plan.filters.clone();
            for f in &empty_allocated_filters {
                if !leave_candidates.contains(f) {
                    leave_candidates.push(f.clone());
                }
            }
            let empty_shard_count = leave_candidates.len() - score_driven_count;
            for f in &unrecoverable_orphan_filters {
                if !leave_candidates.contains(f) {
                    leave_candidates.push(f.clone());
                }
            }
            let unrecoverable_orphan_count =
                leave_candidates.len() - score_driven_count - empty_shard_count;
            for f in &overcapacity_filters {
                if !leave_candidates.contains(f) {
                    leave_candidates.push(f.clone());
                }
            }
            let overcapacity_count = leave_candidates.len()
                - score_driven_count
                - empty_shard_count
                - unrecoverable_orphan_count;
            for f in &split_parent_filters {
                if !leave_candidates.contains(f) {
                    leave_candidates.push(f.clone());
                }
            }
            let split_parent_count = leave_candidates.len()
                - score_driven_count
                - empty_shard_count
                - unrecoverable_orphan_count
                - overcapacity_count;
            if split_parent_count > 0 {
                tracing::info!(
                    split_parent_count,
                    frame = frame_number,
                    "lifecycle: proposing leave off split-away parent shard(s) → workers re-cover children"
                );
            }
            for f in &retired_filters {
                if !leave_candidates.contains(f) {
                    leave_candidates.push(f.clone());
                }
            }
            let retired_count = leave_candidates.len()
                - score_driven_count
                - empty_shard_count
                - unrecoverable_orphan_count
                - overcapacity_count
                - split_parent_count;
            if retired_count > 0 {
                tracing::info!(
                    retired_count,
                    frame = frame_number,
                    "lifecycle: proposing leave off retired shard(s) the archives and local grid no longer list"
                );
            }

            // Per-filter Leave cooldown: drop any filter we already
            // proposed Leave on within the last `LEAVE_COOLDOWN_FRAMES`
            // frames. Until that window elapses we don't know whether
            // the prior bundle landed at the archive, materialized, or
            // round-tripped back into our local registry. Re-publishing
            // the same Leave bundle every 4-frame `JOIN_COOLDOWN_FRAMES`
            // tick is the wire-side symptom of this: an identical
            // 3-filter Leave action re-emitted ~every 4 frames for
            // 30+ minutes on a single node.
            let pre_cooldown_count = leave_candidates.len();
            leave_candidates = self.filter_recent_leave_attempts(leave_candidates, frame_number);
            let cooldown_suppressed = pre_cooldown_count.saturating_sub(leave_candidates.len());

            // Halt-risk leave penalty (#976): never propose an automatic
            // leave whose departure would leave its shard at halt risk and
            // cost this prover seniority. Operator pins go ahead.
            let mut penalty_withheld = Vec::new();
            leave_candidates.retain(|f| {
                if manually_managed_filters.contains(f) {
                    return true;
                }
                let departure = prover_info
                    .as_ref()
                    .and_then(|p| {
                        p.allocations.iter().find(|a| {
                            &a.confirmation_filter == f && a.status == ProverStatus::Active
                        })
                    })
                    .and_then(|a| {
                        penalised_departure(
                            a,
                            frame_number,
                            membership.get(f),
                            &self.prover_address,
                        )
                    });
                match departure {
                    Some(departure) => {
                        penalty_withheld.push((f.clone(), departure));
                        false
                    }
                    None => true,
                }
            });
            if let Ok(mut guard) = self.seniority_guard.lock() {
                guard.withheld(frame_number, "proposal", &penalty_withheld);
            }

            // The score, swap and overcapacity leaves wait for their seats'
            // renewals (`super::leave_waits`), all while any of them or a
            // surplus leave does: one sent alone would hold off the rest's
            // replacements until it departs. Seats left for another cause
            // too go now.
            let may_wait = |f: &Vec<u8>| {
                (leave_plan.filters.contains(f) || overcapacity_filters.contains(f))
                    && !empty_allocated_filters.contains(f)
                    && !unrecoverable_orphan_filters.contains(f)
                    && !split_parent_filters.contains(f)
                    && !retired_filters.contains(f)
            };
            for f in leave_candidates.iter().filter(|f| may_wait(f)) {
                if self.leave_waits.holds(f, renewal_of(f), frame_number)
                    && !leave_cycle.held.iter().any(|(held, _)| held == f)
                {
                    let cause = if leave_plan.halt_risk_swaps.contains(f) {
                        "halt_risk_swap"
                    } else if leave_plan.filters.contains(f) {
                        "score"
                    } else {
                        "overcapacity"
                    };
                    leave_cycle.held.push((f.clone(), cause));
                }
            }
            leave_cycle.picked.extend(leave_candidates.iter().cloned());
            leave_cycle.complete = true;
            if !leave_cycle.held.is_empty() {
                leave_candidates.retain(|f| !may_wait(f));
            }

            if leave_candidates.len() > MAX_PROPOSALS_PER_CYCLE {
                leave_candidates.truncate(MAX_PROPOSALS_PER_CYCLE);
            }

            // Only a gone shard can put an operator pin here; the per-filter
            // cooldown above bounds this to one line per proposal.
            for f in leave_candidates
                .iter()
                .filter(|f| manually_managed_filters.contains(*f))
            {
                let reason = if split_parent_filters.contains(f) {
                    "split_parent"
                } else {
                    "retired"
                };
                for w in workers
                    .iter()
                    .filter(|w| w.manually_managed && &w.filter == f)
                {
                    tracing::warn!(
                        core_id = w.core_id,
                        filter = %hex::encode(f),
                        frame = frame_number,
                        reason,
                        "lifecycle: proposing leave off a manual worker's shard, which no longer exists; \
                         the worker idles once the leave departs: join it to a live shard or switch it to auto"
                    );
                }
            }

            if !leave_candidates.is_empty() {
                // Each proposed leave by the first cause that picked it, for
                // counting how many leaves a node proposes and why (a new
                // shard drew leaves off several healthy ones on every node).
                let mut by_cause = [0usize; 7];
                for f in &leave_candidates {
                    let cause = if leave_plan.halt_risk_swaps.contains(f) {
                        1
                    } else if leave_plan.filters.contains(f) {
                        0
                    } else if empty_allocated_filters.contains(f) {
                        2
                    } else if unrecoverable_orphan_filters.contains(f) {
                        3
                    } else if overcapacity_filters.contains(f) {
                        4
                    } else if split_parent_filters.contains(f) {
                        5
                    } else {
                        6
                    };
                    by_cause[cause] += 1;
                    let reason = if cause == 6
                        && remote_shards
                            .iter()
                            .any(|parent| is_split_parent(parent, std::iter::once(f)))
                    {
                        "G"
                    } else if cause == 0 && self.strategy == Strategy::DataGreedy {
                        "D"
                    } else {
                        ["$", "H", "E", "O", "C", "S", "T"][cause]
                    };
                    proposal_reasons.push((f.clone(), false, reason));
                }
                let leave_summary: Vec<String> = leave_candidates.iter().map(hex::encode).collect();
                info!(
                    frame = frame_number,
                    allocated = allocated_descriptors.len(),
                    unallocated_candidates = proposal_descriptors.len(),
                    leave_proposals = leave_candidates.len(),
                    score = by_cause[0],
                    halt_risk_swap = by_cause[1],
                    empty = by_cause[2],
                    unrecoverable_orphan = by_cause[3],
                    overcapacity = by_cause[4],
                    split_parent = by_cause[5],
                    retired = by_cause[6],
                    leaver_held_shards = leaver_held.len(),
                    undecided_leavers = leaver_held.iter().map(|(_, n)| n).sum::<u64>(),
                    auto_worker_capacity,
                    gone_waiting,
                    cooldown_suppressed,
                    ?leave_summary,
                    "proposing leaves"
                );
                actions.push(LifecycleAction::ProposeLeave {
                    filters: leave_candidates,
                    frame_number,
                });
            } else if cooldown_suppressed > 0 {
                tracing::debug!(
                    frame = frame_number,
                    cooldown_suppressed,
                    "all leave candidates suppressed by per-filter cooldown",
                );
            }
        }

        // 4) DecideLeaves — independent of cooldown. Matches
        //    worker_allocator.go:318-344.
        //
        // Bucketed by mode: filters bound to manually_managed workers
        // confirm at window-maturity unconditionally (operator drove
        // the leave via gRPC, so the registry-side score should not
        // veto). Auto-bound and unbound leaves flow through the
        // existing score-driven `decide_leaves`.
        // Epoch-aligned: a leave proposed in epoch E is confirmed in EXACTLY
        // epoch E+1 (departs at the E+2 boundary).
        let ready_leave_filters: Vec<Vec<u8>> = leaving_filters
            .iter()
            .filter(|(_, lf)| cur_epoch == quil_types::consensus::epoch_for_frame(*lf) + 1)
            .map(|(f, _)| f.clone())
            .collect();
        // Leaves rejected for the seniority penalty, for their operator line.
        let mut penalised_rejections: Vec<Vec<u8>> = Vec::new();

        if !ready_leave_filters.is_empty() {
            let manual_bound_filters = manually_managed_filters(&workers);
            // Filters any worker is currently bound to — used to
            // identify orphans (leaves with no worker). Orphans skip
            // the score-driven decide because there's nothing to
            // retain; they confirm unconditionally. Without this the
            // orphan leave gets rejected when the shard score is
            // healthy (≥ 67% of best), looping forever and never
            // clearing the stale allocation.
            let bound_filters: std::collections::HashSet<Vec<u8>> = workers
                .iter()
                .filter(|w| !w.filter.is_empty())
                .map(|w| w.filter.clone())
                .collect();

            // Four-way partition: manual-pinned, orphan (no worker
            // bound, or a split-away parent), lapsed, and auto-bound. Manual,
            // orphan and lapsed always confirm; auto-bound goes through
            // score-driven decide.
            //
            // A split-away parent no longer exists as a shard, so its score
            // means nothing. Scoring it rejected the very leave the lifecycle
            // proposed to re-cover the children: once rejects took effect,
            // provers stayed on the dead parent, the split proposer counted
            // them and staged a second root split, and every session retired.
            let mut manual_ready: Vec<Vec<u8>> = Vec::new();
            let mut orphan_ready: Vec<Vec<u8>> = Vec::new();
            // A seat that had lapsed (missed its epoch renewal) before its
            // leave was proposed: the orphan sweep left it because no worker
            // served it. A worker the allocator binds to it afterwards does
            // not make it current, and the score rule would reject the leave
            // when no better destination exists: the seat then reads raw
            // Active at its stale epoch, its renewal fails when the worker
            // cannot host, the worker is released and the sweep leaves it
            // again, every two epochs, while the leaving seat keeps a
            // committee place it never votes in. Let the leave stand when the
            // bound worker is seen unable to host, by `session_hosting`'s
            // test: one that hosts, or passed its shard state checks and is
            // refused only for its seat, is able and would renew the seat, so
            // the score rule decides as before; an unknown report (stale, or
            // a build without the call) is never held against the seat. A
            // worker still syncing or recovering the shard is unable: a
            // lapsed seat stays lapsed until its worker passes those checks,
            // so its leave stands too. Same lapse test as the registry's
            // `left_current`.
            let lapsed_when_left = |f: &Vec<u8>| {
                prover_info.as_ref().is_some_and(|p| {
                    p.allocations.iter().any(|a| {
                        &a.confirmation_filter == f
                            && a.status == quil_types::consensus::ProverStatus::Leaving
                            && a.leave_frame_number > 0
                            && a.epoch
                                < quil_types::consensus::epoch_for_frame(a.leave_frame_number)
                    })
                })
            };
            let mut lapsed_ready: Vec<Vec<u8>> = Vec::new();
            let mut auto_ready: Vec<Vec<u8>> = Vec::new();
            let mut retained_rejections = Vec::new();
            for f in &ready_leave_filters {
                let leave_frame = leaving_filters
                    .iter()
                    .find(|(filter, _)| filter == f)
                    .map(|(_, frame)| *frame)
                    .expect("ready leave has a request");
                if self
                    .leave_decisions
                    .rejected(f, leave_frame, frame_number)?
                {
                    retained_rejections.push(f.clone());
                } else if manual_bound_filters.contains(f) {
                    manual_ready.push(f.clone());
                } else if !bound_filters.contains(f)
                    || settled_split_away(f)
                    || retired.contains(f)
                    || shard_sizes_snapshot.get(f) == Some(&0)
                {
                    orphan_ready.push(f.clone());
                } else if lapsed_when_left(f) && unable_seats.contains(f) {
                    lapsed_ready.push(f.clone());
                } else if !held_descriptors.iter().any(|d| &d.filter == f) {
                    // Unknown current rank cannot justify an economic departure.
                    // Keep its worker and reject rather than confirm at score zero.
                    retained_rejections.push(f.clone());
                } else {
                    auto_ready.push(f.clone());
                }
            }

            // Serving more shards than the configured worker count (only after
            // the count was lowered) must be able to shrink: the score rule
            // below rejects a leave when no better shard is open, so the
            // surplus leave would be proposed and rejected every epoch.
            // Confirm, lowest score first, the leaves that bring the served
            // holdings down to the count. Departures in notice no longer
            // count, nor do bound leaves confirmed above; the score rule's
            // halt-risk shield still applies.
            //
            // Every held seat counts, bound or not: after a restart the
            // allocator may bind leaving seats while Active ones wait for a
            // worker, and counting only bound seats then hid the surplus, so
            // the score rule rejected the leaves of a lowered count. Each
            // orphan, lapsed or manual leave confirmed above is one of them.
            let serving = prover_info
                .iter()
                .flat_map(|p| &p.allocations)
                .filter(|a| {
                    super::draining::holds_seat(a, frame_number, false)
                        || (a.phase(frame_number).is_none()
                            && bound_filters.contains(&a.confirmation_filter)
                            && self.allocator.renewal_recovering(a, frame_number))
                })
                .count()
                .saturating_sub(orphan_ready.len() + lapsed_ready.len() + manual_ready.len());
            // The halt-risk shield, as the surplus leave applies it: a shard
            // is shielded when our departure would leave it at the halt-risk
            // count or below. Every seat decided here is ours and Leaving, and
            // the registry's Active count leaves a Leaving seat out, so that
            // count already is the shard's after our departure. The surplus
            // leave counted our seat Active and shielded at one over the
            // halt-risk count; doing the same here read our departure twice.
            // The boundary then rejected the leave the surplus had proposed
            // off a shard one over the threshold, the seat came back lapsed,
            // and once it renewed the leave was proposed again, every other
            // epoch, skipping the seat's renewal each time (devnet,
            // 2026-10-29).
            let shielded: std::collections::HashSet<Vec<u8>> = held_descriptors
                .iter()
                .filter(|d| d.size > 0 && d.active_count <= proposer::HALT_RISK_PROVER_COUNT)
                .map(|d| d.filter.clone())
                .collect();
            // As the surplus leave picks (`ShedOrder`): a lent seat whose
            // replacement is due first, then by storage slot, then a draining
            // worker's seat, then lowest score. As it counts, too
            // (`shed_count`): a lend not due takes the node one seat past its
            // count, and the leave the surplus proposed for a due one goes
            // through here, as its replacement serves by now.
            let mut capacity_ranked = proposer::rank_allocated_by_score_ascending(
                &held_descriptors,
                difficulty,
                &world_bytes,
                self.units,
                self.strategy,
                &shielded,
            );
            ShedOrder {
                tiers: &slot_tiers,
                draining: &draining_filters,
                bound: &bound_filters,
                lends: &lends,
            }
            .sort(&mut capacity_ranked);
            let capacity_needed = shed_count(serving, worker_capacity + lends.pending());
            let capacity_ready: Vec<Vec<u8>> = capacity_ranked
                .into_iter()
                .map(|(f, _)| f)
                .filter(|f| auto_ready.contains(f))
                .take(capacity_needed)
                .collect();
            auto_ready.retain(|f| !capacity_ready.contains(f));
            // Leaves the shield keeps although the node serves more seats
            // than its worker count: reported below if they are rejected.
            let capacity_shielded: Vec<Vec<u8>> = if capacity_ready.len() < capacity_needed {
                auto_ready
                    .iter()
                    .filter(|f| shielded.contains(*f))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };

            // Confirmed notice-period departures already provide future slots.
            // Count only workers actually serving them, once per worker; local
            // publication is not an authenticated confirmation.
            let confirmed_departure_workers: std::collections::HashSet<u32> = workers
                .iter()
                .filter(|w| !w.manually_managed && !w.filter.is_empty())
                .filter(|w| {
                    prover_info.as_ref().is_some_and(|p| {
                        p.allocations.iter().any(|a| {
                            a.confirmation_filter == w.filter
                                && a.leave_confirm_frame_number > 0
                                && a.effective_status(frame_number)
                                    == quil_types::consensus::EffectiveStatus::Leaving
                        })
                    })
                })
                .map(|w| w.core_id)
                .collect();

            // Auto bucket: score-driven decide_leaves on auto-bound, by
            // storage slot first as the plan paired them.
            let slot_tier = |f: &[u8]| slot_tiers.get(f).copied().unwrap_or_default();
            let (mut auto_reject, auto_confirm) = proposer::decide_leaves_with_reserved_capacity(
                &held_descriptors,
                &available_replacements,
                &auto_ready,
                difficulty,
                &world_bytes,
                self.units,
                self.strategy,
                confirmed_departure_workers.len(),
                Some(&self.prover_address),
                &slot_tier,
            );

            // Halt-risk swap: `plan_leaves` sheds healthy allocations to
            // free workers for halt-risk shards no free worker can cover,
            // and the score rule above rejects every leave off a healthy
            // shard, so a swap never completed: the regular nodes proposed
            // and rejected the same leaves each epoch while data shards had
            // no prover. While the demand
            // stands, confirm the leaves the shard can spare.
            let mut swap_demand = proposer::halt_risk_swap_demand(
                &available_replacements,
                slots(all_lent, rejected_join_workers),
            )
            .saturating_sub(confirmed_departure_workers.len())
            .saturating_sub(auto_confirm.len());
            // Coverage may override reward, but spend the least valuable
            // eligible holdings first rather than registry iteration order:
            // by storage slot, then by score, as the swap was planned.
            let ranked = proposer::rank_allocated_by_score_ascending(
                &held_descriptors,
                difficulty,
                &world_bytes,
                self.units,
                self.strategy,
                &std::collections::HashSet::new(),
            );
            auto_reject.sort_by_key(|filter| {
                let position = ranked
                    .iter()
                    .position(|(f, _)| f == filter)
                    .unwrap_or(usize::MAX);
                (slot_tier(filter), position)
            });
            let mut swap_confirm: Vec<Vec<u8>> = Vec::new();
            auto_reject.retain(|filter| {
                if swap_demand == 0 {
                    return true;
                }
                let members = membership.get(filter).cloned().unwrap_or_default();
                if !proposer::chosen_to_depart(
                    &self.prover_address,
                    filter,
                    members.staying(),
                    &members.leaving,
                ) {
                    return true;
                }
                swap_confirm.push(filter.clone());
                swap_demand -= 1;
                false
            });

            // Halt-risk leave penalty (#976, rule 2): reject, rather than
            // confirm, an automatic leave whose departure would leave its
            // shard at halt risk and cost this prover seniority. Left
            // undecided it would expire and depart at the same boundary,
            // costing the same; rejected, the allocation stays and keeps the
            // shard covered. An operator's manual leave is confirmed, with a
            // notice.
            let mut penalty_withheld = Vec::new();
            let mut withhold = |bucket: Vec<Vec<u8>>| -> Vec<Vec<u8>> {
                bucket
                    .into_iter()
                    .filter(|f| {
                        let departure = prover_info
                            .as_ref()
                            .and_then(|p| {
                                p.allocations.iter().find(|a| {
                                    &a.confirmation_filter == f
                                        && a.status == ProverStatus::Leaving
                                        && a.leave_confirm_frame_number == 0
                                })
                            })
                            .and_then(|a| {
                                penalised_departure(
                                    a,
                                    frame_number,
                                    membership.get(f),
                                    &self.prover_address,
                                )
                            });
                        match departure {
                            Some(departure) => {
                                penalty_withheld.push((f.clone(), departure));
                                false
                            }
                            None => true,
                        }
                    })
                    .collect()
            };
            let auto_confirm = withhold(auto_confirm);
            let capacity_ready = withhold(capacity_ready);
            let swap_confirm = withhold(swap_confirm);
            let orphan_ready = withhold(orphan_ready);
            let lapsed_ready = withhold(lapsed_ready);
            if let Ok(mut guard) = self.seniority_guard.lock() {
                guard.withheld(frame_number, "confirm", &penalty_withheld);
                for f in &manual_ready {
                    let Some(a) = prover_info.as_ref().and_then(|p| {
                        p.allocations.iter().find(|a| {
                            &a.confirmation_filter == f
                                && a.status == ProverStatus::Leaving
                                && a.leave_confirm_frame_number == 0
                        })
                    }) else {
                        continue;
                    };
                    if let Some(departure) = penalised_departure(
                        a,
                        frame_number,
                        membership.get(f),
                        &self.prover_address,
                    ) {
                        guard.manual_notice(
                            frame_number,
                            "confirm",
                            f,
                            a.leave_frame_number,
                            departure,
                        );
                    }
                }
            }
            auto_reject.extend(penalty_withheld.iter().map(|(f, _)| f.clone()));
            penalised_rejections.extend(penalty_withheld.iter().map(|(f, _)| f.clone()));

            auto_reject.extend(retained_rejections);
            let kept: Vec<&Vec<u8>> = capacity_shielded
                .iter()
                .filter(|f| auto_reject.contains(*f))
                .collect();
            self.report_capacity_shield(
                frame_number,
                &kept,
                &held_descriptors,
                serving,
                worker_capacity,
            );
            let causes = [
                auto_confirm.len(),
                capacity_ready.len(),
                swap_confirm.len(),
                orphan_ready.len(),
                lapsed_ready.len(),
                manual_ready.len(),
                auto_reject.len(),
                penalty_withheld.len(),
                confirmed_departure_workers.len(),
            ];
            if self
                .plan_repeats
                .lock()
                .is_ok_and(|mut repeats| repeats.causes_changed(causes))
            {
                info!(
                    frame = frame_number,
                    score = auto_confirm.len(),
                    capacity = capacity_ready.len(),
                    halt_risk_swap = swap_confirm.len(),
                    orphan = orphan_ready.len(),
                    lapsed = lapsed_ready.len(),
                    manual = manual_ready.len(),
                    reject = auto_reject.len(),
                    penalty_withheld = penalty_withheld.len(),
                    confirmed_departure_workers = confirmed_departure_workers.len(),
                    "lifecycle leave decision causes"
                );
            }
            if !lapsed_ready.is_empty() {
                info!(frame = frame_number, lapsed = lapsed_ready.len(), scope = "local",
                    reason = "seat had missed its epoch renewal when its leave was proposed, and its rebound worker is seen unable to host its session",
                    "confirming leaves of lapsed seats rather than rejecting them for their score");
            }

            // Manual, orphan and lapsed: always confirm at window, no
            // auto-reject. Order: auto confirms, then capacity, then swaps, then orphans,
            // then lapsed, then manuals — stable per-frame ordering for the
            // log.
            let mut combined_confirm = auto_confirm;
            combined_confirm.extend(capacity_ready);
            combined_confirm.extend(swap_confirm);
            combined_confirm.extend(orphan_ready);
            combined_confirm.extend(lapsed_ready);
            combined_confirm.extend(manual_ready);

            // Per-message cap: each LifecycleAction maps 1:1 to a
            // submitted canonical-bytes message (single-type, 100
            // filters max). Truncated filters stay Leaving and
            // re-enter the decision on the next frame.
            if auto_reject.len() > MAX_PROPOSALS_PER_CYCLE {
                auto_reject.truncate(MAX_PROPOSALS_PER_CYCLE);
            }
            if combined_confirm.len() > MAX_PROPOSALS_PER_CYCLE {
                combined_confirm.truncate(MAX_PROPOSALS_PER_CYCLE);
            }

            if !auto_reject.is_empty() {
                actions.push(LifecycleAction::RejectLeaves {
                    filters: auto_reject,
                    frame_number,
                });
            }
            if !combined_confirm.is_empty() {
                actions.push(LifecycleAction::ConfirmLeaves {
                    filters: combined_confirm,
                    frame_number,
                });
            }
        }

        // Compile independent policy candidates into a single compatible
        // intent per shard before asynchronous dispatch. Unexpected conflicts
        // fail closed for this cycle; no partial batch is published.
        match super::plan::LifecyclePlan::compile(frame_number, actions) {
            Ok(plan) => {
                let actions = plan.into_actions();
                let rejected: Vec<(Vec<u8>, u64)> = actions
                    .iter()
                    .filter_map(|a| match a {
                        LifecycleAction::RejectLeaves { filters, .. } => Some(filters),
                        _ => None,
                    })
                    .flatten()
                    .filter_map(|filter| leaving_filters.iter().find(|(f, _)| f == filter).cloned())
                    .collect();
                let new_rejections = self.leave_decisions.commit(&rejected, frame_number)?;
                log_leave_rejections(
                    frame_number,
                    &new_rejections,
                    &held_descriptors,
                    self.strategy,
                    &penalised_rejections,
                    own_allocations,
                );
                for (filter, joining, reason) in proposal_reasons {
                    let accepted = actions.iter().any(|a| match a {
                        LifecycleAction::ProposeJoin { filters, .. } if joining => {
                            filters.contains(&filter)
                        }
                        LifecycleAction::ProposeLeave { filters, .. } if !joining => {
                            filters.contains(&filter)
                        }
                        _ => false,
                    });
                    if accepted {
                        self.allocation_reasons
                            .record(&[filter], joining, frame_number, reason)?;
                    }
                }
                self.report_rejected_joins(
                    &actions,
                    &joining_filters,
                    &planner_rejects,
                    frame_number,
                );
                self.commit_plan_attempts(&actions, frame_number, forced_rejection);
                let sent: Vec<Vec<u8>> = actions
                    .iter()
                    .filter_map(|a| match a {
                        LifecycleAction::ProposeLeave { filters, .. } => Some(filters),
                        _ => None,
                    })
                    .flatten()
                    .cloned()
                    .collect();
                self.leave_waits
                    .settle(frame_number, &leave_cycle, &sent, renewal_of);
                self.commit_seat_lends(&actions, &offered_lends, frame_number);
                if !draining_cores.is_empty() {
                    self.note_drain_leaves(
                        &actions,
                        &draining_filters,
                        &active_filters,
                        frame_number,
                    );
                    self.log_drain_summary(
                        frame_number,
                        worker_capacity,
                        &workers,
                        &draining_cores,
                        prover_info.as_ref(),
                        &surplus_selection,
                        &held_descriptors,
                    );
                }
                let new_work = self.report_plan_repeats(&actions, &held_descriptors, frame_number);
                if new_work && tracing::enabled!(tracing::Level::INFO) {
                    let inputs: Vec<_> = held_descriptors.iter().map(|d| {
                        let summary = summaries.iter().find(|s| s.filter == d.filter);
                        let allocation = prover_info.as_ref().and_then(|p| p.allocations.iter()
                            .find(|a| a.confirmation_filter == d.filter));
                        let workers: Vec<_> = workers.iter().filter(|w| w.filter == d.filter)
                            .map(|w| w.core_id).collect();
                        serde_json::json!({"filter": hex::encode(&d.filter), "workers": workers,
                            "inputs": priority_evidence(d, summary, allocation,
                                frame_number, difficulty, &world_bytes, reward_rings.get(&d.filter))})
                    }).collect();
                    info!(frame = frame_number,
                        epoch = quil_types::consensus::epoch_for_frame(frame_number),
                        strategy = ?self.strategy,
                        root_verified_frame_at_log = self.prover_root_verified_frame.load(Ordering::Relaxed),
                        actions = ?actions,
                        halt_risk_threshold = proposer::HALT_RISK_PROVER_COUNT,
                        inputs = %serde_json::json!(inputs),
                        "lifecycle plan prepared; submission and authenticated outcome still pending");
                }
                Ok(actions)
            }
            Err(error) => {
                tracing::warn!(frame = frame_number, %error,
                    "lifecycle plan rejected before dispatch");
                Err(error)
            }
        }
    }
}

/// Why the node rejected a leave it decides itself: not a manual worker's.
/// `held` is the seat's descriptor, absent while its current rank is unknown;
/// `penalised` comes first, as it rejects the leave whatever else holds.
fn leave_rejection_reason(
    held: Option<&ShardDescriptor>,
    strategy: Strategy,
    penalised: bool,
) -> &'static str {
    if penalised {
        return "seniority_penalty";
    }
    match held {
        None => "unknown_rank",
        Some(d) if strategy == Strategy::RewardGreedy && d.shards == 0 => "unknown_rank",
        Some(d) if d.size > 0 && d.active_count <= proposer::HALT_RISK_PROVER_COUNT => "halt_risk",
        Some(_) => "no_better_shard",
    }
}

/// One line per leave the node has just rejected: nothing else tells the
/// operator, whose seat only reads Active again. `new_rejections` holds each
/// leave once (`LeaveDecisions::commit`), so a leave logs once however often
/// the plan repeats its rejection, including across a restart. With the epoch
/// the seat is registered through, and whether it lapses until it renews.
fn log_leave_rejections(
    frame_number: u64,
    new_rejections: &[(Vec<u8>, u64)],
    held: &[ShardDescriptor],
    strategy: Strategy,
    penalised: &[Vec<u8>],
    allocations: &[quil_types::consensus::ProverAllocationInfo],
) {
    for (filter, leave_frame) in new_rejections {
        let registered_epoch = allocations
            .iter()
            .find(|a| &a.confirmation_filter == filter)
            .map(|a| a.epoch);
        let lapsed_until_renewal = registered_epoch
            .map(|epoch| epoch < quil_types::consensus::epoch_for_frame(frame_number));
        let reason = leave_rejection_reason(
            held.iter().find(|d| &d.filter == filter),
            strategy,
            penalised.contains(filter),
        );
        let action = if reason == "seniority_penalty" {
            "none needed: the node keeps the seat until its shard keeps more than 3 provers after \
             it leaves; a manual worker's leave goes ahead and costs the halt-risk leave penalty"
        } else {
            "to leave anyway, switch the worker to manual (qclient node prover manage, Ctrl+O) \
             and send the leave again"
        };
        info!(frame = frame_number, filter = %hex::encode(filter), leave_frame, reason, action,
            registered_epoch, lapsed_until_renewal, scope = "local",
            "lifecycle: rejecting a leave, not a manual worker's; the seat returns to Active");
    }
}

/// Report the end of `run`, a seat's run without hosting that withheld its
/// renewal or deferred withholding it, as its worker no longer holds the
/// seat: worker `bound` holds it now, or none does. A worker bound to it
/// later is counted afresh.
fn log_unhosted_left(
    frame: u64,
    filter: &[u8],
    run: &super::session_hosting::Unhosted,
    bound: Option<u32>,
) {
    let how = if bound.is_some() {
        "another worker is bound to the seat; its hosting is counted afresh"
    } else {
        "no worker is bound to the seat; one bound to it later is counted afresh"
    };
    if run.was_withheld() {
        info!(frame, filter = %hex::encode(filter), core_id = run.core_id, bound_core_id = bound,
            withheld_since = run.since, how, scope = "local",
            "seat renewal no longer withheld: the worker that could not host its committee session \
             left the seat");
    } else {
        info!(frame, filter = %hex::encode(filter), core_id = run.core_id, bound_core_id = bound,
            unhosted_since = run.since, deferred_since = run.deferred, how,
            outcome = "the deferral and its cap end with the run", scope = "local",
            "seat renewal deferral ends: the worker that could not host its committee session left \
             the seat");
    }
}

/// Retire each draining worker that holds no seat and no pending join
/// (`WorkerManager::retire_worker`); its store stays on disk.
fn retire_drained_workers(worker_manager: &dyn WorkerManager) {
    let draining = worker_read(|| worker_manager.draining_workers());
    if draining.is_empty() {
        return;
    }
    let Ok(workers) = worker_read(|| worker_manager.range_workers()) else {
        return;
    };
    for worker in workers.iter().filter(|w| draining.contains(&w.core_id)) {
        if !worker.filter.is_empty() || worker.pending_filter_frame != 0 {
            continue;
        }
        if let Err(error) = worker_manager.retire_worker(worker.core_id) {
            tracing::warn!(core_id = worker.core_id, %error, scope = "this node",
                action = "the next lifecycle tick retries; report it if this repeats",
                "draining worker could not be retired");
        }
    }
}

/// Run one worker manager read as a marked section: the node's managers
/// answer each from their worker table's lock, so an evaluation can wait
/// there (`draining_workers` and `allocation_capacity` default to a range
/// read).
fn worker_read<T>(read: impl FnOnce() -> T) -> T {
    let _read =
        quil_types::thread_probe::section(quil_types::thread_probe::Section::LifecycleWorkerRead);
    read()
}

/// Preserve the exact scoring inputs, without treating a decoded ring zero
/// as proof that the allocation occupies the first reward ring.
fn priority_evidence(
    descriptor: &ShardDescriptor,
    summary: Option<&ProverShardSummary>,
    allocation: Option<&quil_types::consensus::ProverAllocationInfo>,
    frame_number: u64,
    difficulty: u64,
    world_bytes: &BigInt,
    estimate: Option<&quil_types::reward_ring::RewardRingEstimate>,
) -> crate::worker_allocator::AllocationPriorityEvidence {
    let count = |status| {
        summary
            .and_then(|s| s.status_counts.get(&status))
            .copied()
            .unwrap_or(0)
    };
    let holding = allocation.is_some_and(|a| {
        a.is_live(frame_number)
            || crate::worker_allocator::epoch_renewal_recovery_pending(a, frame_number)
    });
    crate::worker_allocator::AllocationPriorityEvidence {
        frame_number,
        active: count(ProverStatus::Active),
        joining: count(ProverStatus::Joining),
        paused: count(ProverStatus::Paused),
        leaving: count(ProverStatus::Leaving),
        scoring_ring: descriptor.ring,
        ring_source: estimate.map(|r| r.source).unwrap_or(if holding {
            "unknown_membership_rank"
        } else {
            "summary_tail"
        }),
        ring_member_count: estimate.map(|r| r.member_count),
        ring_target_frame: estimate.map(|r| r.target_frame),
        size_bytes: descriptor.size,
        data_shards: descriptor.shards,
        difficulty,
        world_bytes_input: world_bytes.to_string(),
        world_bytes_source: "shard_size_snapshot",
        allocation_epoch: allocation.map(|a| a.epoch),
        stored_ring: allocation.map(|a| a.ring),
        allocation_status: allocation.map(|a| format!("{:?}", a.effective_status(frame_number))),
        allocation_raw_status: allocation.map(|a| format!("{:?}", a.status)),
        join_confirm_frame: allocation.map(|a| a.join_confirm_frame_number),
        leave_frame: allocation.map(|a| a.leave_frame_number),
        leave_confirm_frame: allocation.map(|a| a.leave_confirm_frame_number),
        leave_reject_frame: allocation.map(|a| a.leave_reject_frame_number),
    }
}

/// Build descriptors for shards we are NOT currently allocated to,
/// scored with the joiner ring (predicted ring after we join).
///
/// Mirrors Go's `proposalDescriptors` at `worker_allocator.go:857-868`.
/// `shard_sizes` overrides the registry's `total_size` (which is just a
/// prover-count proxy) with real shard byte sizes from the shards
/// store.
/// Some registered shard is a strict bit-path descendant of `filter`: the
/// filter has been split and no longer exists as a shard.
/// How long a live shard stays current after an archive refresh last
/// reported it. Refreshes rotate across the archives every few minutes, so
/// an hour spans several of them.
const RETIRE_UNREPORTED_AFTER: std::time::Duration = std::time::Duration::from_secs(3600);

/// Records that a refresh at `now` reported `filters`, and forgets reports
/// older than [`RETIRE_UNREPORTED_AFTER`].
fn note_reported<'a>(
    reported: &mut HashMap<Vec<u8>, std::time::Instant>,
    filters: impl IntoIterator<Item = &'a Vec<u8>>,
    now: std::time::Instant,
) {
    reported.retain(|_, at| now.saturating_duration_since(*at) < RETIRE_UNREPORTED_AFTER);
    for filter in filters {
        reported.insert(filter.clone(), now);
    }
}

/// Whether a refresh reported `filter` within [`RETIRE_UNREPORTED_AFTER`].
fn reported_recently(
    reported: &HashMap<Vec<u8>, std::time::Instant>,
    filter: &[u8],
    now: std::time::Instant,
) -> bool {
    reported
        .get(filter)
        .is_some_and(|at| now.saturating_duration_since(*at) < RETIRE_UNREPORTED_AFTER)
}

/// Logs the shards an archive refresh adds to or drops from the previous
/// refresh's list, as full filters. Archives that disagree about the grid
/// show up as the same shards flipping between refreshes; the preceding
/// `shard_info refresh: success` line names the archive.
fn log_shard_list_change<V>(previous: &HashMap<Vec<u8>, V>, current: &HashMap<Vec<u8>, V>) {
    if previous.is_empty() {
        return;
    }
    let changed = |from: &HashMap<Vec<u8>, V>, to: &HashMap<Vec<u8>, V>| {
        let mut filters: Vec<String> = to
            .keys()
            .filter(|f| !from.contains_key(*f))
            .map(hex::encode)
            .collect();
        filters.sort();
        filters
    };
    let (added, removed) = (changed(previous, current), changed(current, previous));
    if added.is_empty() && removed.is_empty() {
        return;
    }
    info!(
        shards = current.len(),
        previous = previous.len(),
        ?added,
        ?removed,
        "archive shard list changed since the previous refresh"
    );
}

pub(crate) fn is_split_parent<'a>(
    filter: &[u8],
    shards: impl IntoIterator<Item = &'a Vec<u8>>,
) -> bool {
    let Some((fa, fb)) = quil_forest::decode_shard_filter_or_root(filter, 32) else {
        return false;
    };
    shards.into_iter().any(|g| {
        matches!(
            quil_forest::decode_shard_filter_or_root(g, 32),
            Some((ga, gb))
                if ga == fa
                    && gb.len() > fb.len()
                    && quil_forest::bit_path_starts_with(&gb, &fb)
        )
    })
}

/// An archive-reported ancestor replaces a grid-only child after a merge.
/// Regular nodes can retain their genesis grid indefinitely. A child still
/// reported by an archive or holding live allocations remains split evidence;
/// an empty stale grid row alone must not hide the current merged parent.
fn proposal_grid_filters(
    grid: &[Vec<u8>],
    summaries: &[ProverShardSummary],
    remote: &std::collections::HashSet<Vec<u8>>,
) -> Vec<Vec<u8>> {
    grid.iter()
        .filter(|filter| {
            remote.contains(*filter)
                || summaries
                    .iter()
                    .any(|s| s.filter == **filter && has_live_allocation(s))
                || !remote
                    .iter()
                    .any(|parent| is_split_parent(parent, std::iter::once(*filter)))
        })
        .cloned()
        .collect()
}

/// Filters known to be current shards, for telling a split-away parent:
/// the local grid, the sizes the archives report, and every filter holding
/// a live allocation in the synced registry. A split moves the parent's live
/// allocations to its children, so the registry shows the children as soon
/// as it syncs. A regular node's own grid never flips, and the archives'
/// sizes refresh on a cadence; a join to a split-away root can land in that
/// gap. Only live allocations count: a merge leaves the children's
/// allocations Historic, and the merged parent is a shard again.
fn known_shard_filters(
    summaries: &[ProverShardSummary],
    shard_sizes: &HashMap<Vec<u8>, u64>,
    grid: &[Vec<u8>],
) -> Vec<Vec<u8>> {
    let live = summaries.iter().filter(|s| has_live_allocation(s));
    live.map(|s| s.filter.clone())
        .chain(shard_sizes.keys().cloned())
        .chain(grid.iter().cloned())
        .collect()
}

pub(crate) fn has_live_allocation(summary: &ProverShardSummary) -> bool {
    [
        ProverStatus::Active,
        ProverStatus::Joining,
        ProverStatus::Paused,
        ProverStatus::Leaving,
    ]
    .iter()
    .any(|status| summary.status_counts.get(status).copied().unwrap_or(0) > 0)
}

/// Shards with live allocations in the synced registry that the archive
/// sizes do not include. See `ProverLifecycle::unsized_live_shards`. A
/// merged parent looks split away until the sizes refresh (the old sizes
/// still name its children), so it asks for the refresh like any other; a
/// refresh that comes back without a filter settles it.
fn unsized_live_filters<V>(
    summaries: &[ProverShardSummary],
    remote_sizes: &HashMap<Vec<u8>, V>,
) -> std::collections::HashSet<Vec<u8>> {
    summaries
        .iter()
        .filter(|s| !s.filter.is_empty() && has_live_allocation(s))
        .filter(|s| !remote_sizes.contains_key(&s.filter))
        .map(|s| s.filter.clone())
        .collect()
}

/// A split-away parent the lifecycle may leave: a known shard descends from
/// it, and no view still holds it as a shard. The local grid, the latest
/// archive sizes, and a recorded merge not yet applied each say it is one.
/// Otherwise, when the registry syncs the merged parent's allocations a few
/// frames before the local grid flips, while the grid and the sizes still
/// name the children, every member leaves the merged shard.
pub(crate) fn is_settled_split_parent(
    filter: &Vec<u8>,
    known: &[Vec<u8>],
    grid: &[Vec<u8>],
    remote_shards: &std::collections::HashSet<Vec<u8>>,
    arriving_shards: &std::collections::HashSet<Vec<u8>>,
) -> bool {
    !grid.contains(filter)
        && !remote_shards.contains(filter)
        && !arriving_shards.contains(filter)
        && is_split_parent(filter, known)
}

/// This node's views of the shard grid at one registry read, for telling a
/// current shard from one a split or merge replaced. Built by
/// [`ProverLifecycle::current_shards`].
#[derive(Debug, Clone, Default)]
pub struct CurrentShards {
    /// Shards holding live allocations, without the retired ones.
    pub(crate) live: Vec<Vec<u8>>,
    /// Shards with live allocations left on them that an archive refresh has
    /// come back without and no other view names. A legacy merge moves only
    /// committee members, so its retired children keep such allocations.
    pub(crate) retired: std::collections::HashSet<Vec<u8>>,
    /// The local shards store's shards.
    pub(crate) grid: Vec<Vec<u8>>,
    /// Whether the local grid follows the chain's splits and merges: a
    /// regular node's keeps naming a split parent.
    pub(crate) grid_follows_chain: bool,
    /// The latest archive refresh's shards; empty before the first.
    pub(crate) remote: std::collections::HashSet<Vec<u8>>,
    /// Shards that topology changes this node has recorded but not applied
    /// yet will create: merge targets and split children. The synced registry
    /// shows the moved allocations a few frames before the local grid flips,
    /// while the grid and the archive sizes still name the old shards.
    pub(crate) arriving: std::collections::HashSet<Vec<u8>>,
    /// Live shards the archive sizes lack, awaiting the refresh they asked
    /// for.
    pub(crate) awaiting_refresh: std::collections::HashSet<Vec<u8>>,
}

impl CurrentShards {
    /// A shard not retired holds live allocations below `filter`.
    pub fn has_live_descendant(&self, filter: &[u8]) -> bool {
        is_split_parent(filter, &self.live)
    }

    /// A split replaced `filter`, so no shard condition applies to it: the
    /// archives list a live shard below it, and no view that follows the
    /// chain still names it. In any doubt (no refresh yet, a refresh
    /// pending, a change recorded, allocations only on children the archives
    /// do not list) it is not split away and stays judged.
    pub fn is_split_away(&self, filter: &[u8]) -> bool {
        let may_be_current = self.remote.contains(filter)
            || self.arriving.contains(filter)
            || self.awaiting_refresh.contains(filter)
            || (self.grid_follows_chain && self.grid.iter().any(|f| f == filter));
        !may_be_current
            && is_split_parent(
                filter,
                self.live.iter().filter(|f| self.remote.contains(*f)),
            )
    }
}

/// A departed seat this node's planner stays off for now.
#[derive(Debug, PartialEq, Eq)]
struct OperatorLeftHold {
    filter: Vec<u8>,
    leave_frame: u64,
    /// The first epoch the planner may rejoin.
    until_epoch: u64,
}

/// Seats that departed on a leave the planner did not propose: the planner
/// records its own reason for each leave it proposes, and an operator's reads
/// `M` (sent through this node) or has no record. A leave whose record is
/// missing (a store reset, a proposal that landed an epoch later, a leave sent
/// through another node) reads as an operator's; it costs only this bounded
/// hold. Read from committed state, so it survives a restart.
fn operator_left_holds(
    allocations: &[quil_types::consensus::ProverAllocationInfo],
    frame_number: u64,
    reasons: &super::allocation_reasons::AllocationReasons,
) -> Vec<OperatorLeftHold> {
    use quil_types::consensus::{epoch_for_frame, EffectiveStatus};
    let epoch = epoch_for_frame(frame_number);
    allocations
        .iter()
        .filter(|a| {
            a.status == ProverStatus::Leaving
                && a.leave_frame_number > 0
                && a.effective_status(frame_number) == EffectiveStatus::ExpiredLeaving
        })
        .filter_map(|a| {
            // A leave proposed in epoch E departs at the E+2 boundary.
            let until_epoch =
                epoch_for_frame(a.leave_frame_number) + 2 + OPERATOR_LEAVE_HOLD_EPOCHS;
            let reason = reasons.reason(&a.confirmation_filter, false, a.leave_frame_number);
            (epoch < until_epoch && reason.as_deref().is_none_or(|r| r == "M")).then(|| {
                OperatorLeftHold {
                    filter: a.confirmation_filter.clone(),
                    leave_frame: a.leave_frame_number,
                    until_epoch,
                }
            })
        })
        .collect()
}

/// What the join-candidate filters dropped in one evaluation, for the line
/// that explains an empty candidate list. The first four count live shards
/// (registry summaries); the rest count descriptors after `built`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct CandidateDrops {
    live_shards: usize,
    held_or_rejoin_blocked: usize,
    split_parent: usize,
    no_size: usize,
    built: usize,
    reject_backoff: usize,
    operator_left: usize,
    frozen: usize,
    no_data_shards: usize,
}

#[cfg(test)]
fn build_proposal_descriptors(
    summaries: &[ProverShardSummary],
    our_filters: &[Vec<u8>],
    shard_sizes: &HashMap<Vec<u8>, u64>,
    shards_store_filters: &[Vec<u8>],
) -> Vec<ShardDescriptor> {
    build_proposal_descriptors_counted(
        summaries,
        our_filters,
        shard_sizes,
        shards_store_filters,
        &mut CandidateDrops::default(),
    )
}

/// Join candidates: shards we are not on, scored with the joiner ring.
/// Records in `drops` why each live shard was left out.
fn build_proposal_descriptors_counted(
    summaries: &[ProverShardSummary],
    our_filters: &[Vec<u8>],
    shard_sizes: &HashMap<Vec<u8>, u64>,
    shards_store_filters: &[Vec<u8>],
    drops: &mut CandidateDrops,
) -> Vec<ShardDescriptor> {
    let mut out: Vec<ShardDescriptor> = Vec::new();
    let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let known = known_shard_filters(summaries, shard_sizes, shards_store_filters);
    for s in summaries {
        if s.filter.is_empty() {
            continue;
        }
        drops.live_shards += 1;
        if our_filters.contains(&s.filter) {
            drops.held_or_rejoin_blocked += 1;
            continue;
        }
        // A split-away parent keeps its old allocations (and possibly a size
        // entry) but is not a shard any more; joining it strands a worker.
        // See `known_shard_filters` for why the reported sizes alone lag.
        if is_split_parent(&s.filter, &known) {
            drops.split_parent += 1;
            continue;
        }
        // Skip shards we don't have real byte-size data for. The
        // registry's `total_size` is a prover-count proxy (sum of
        // status_counts; see `prover_registry.rs:450`), NOT bytes —
        // falling back to it lets joins fire on shards that have
        // provers but zero actual data, exactly the symptom users
        // report. Only consider a shard a join candidate when
        // `shard_sizes` has a real entry > 0. Mirrors Go's
        // `worker_allocator.go` which uses
        // `new(big.Int).SetBytes(shard.Size)` from the shards-store
        // and `continue`s on zero.
        let raw_size = match shard_sizes.get(&s.filter).copied() {
            Some(n) if n > 0 => n,
            _ => {
                drops.no_size += 1;
                continue;
            }
        };
        let active = s
            .status_counts
            .get(&ProverStatus::Active)
            .copied()
            .unwrap_or(0);
        let joining = s
            .status_counts
            .get(&ProverStatus::Joining)
            .copied()
            .unwrap_or(0);
        let total = (active + joining) as usize;
        let ri = proposer::compute_shard_ring_info(total);
        out.push(ShardDescriptor {
            filter: s.filter.clone(),
            size: raw_size,
            // Contention-dampened joiner ring (see JOIN_CONTENTION_MARGIN):
            // score as if a few other provers also pile onto this shard,
            // so near-ring-boundary shards aren't over-proposed.
            ring: proposer::dampened_joiner_ring(total),
            shards: 1,
            active_on_ring: ri.active_on_joiner_ring,
            total_active_joining: total as u64,
            active_count: active as u64,
            activating_count: 0,
        });
        seen.insert(s.filter.clone());
    }
    // Surface shards with no allocations yet as empty-ring
    // descriptors. Mirrors Go's worker allocator at
    // `worker_allocator.go:763-868` where `proverRegistry.GetProvers(bp)`
    // returns an empty list for unallocated shards but the descriptor
    // is still built (with active=joining=0, ring=0) so the proposer
    // can score and pick it. Skip when no real size is known — Go's
    // `if size == 0 { continue }` applies here too. Both the local grid
    // and the sizes the archives report name them: a regular node's own
    // grid never flips, so a split's children that got no allocation
    // appear only in the archive sizes.
    let mut sized: Vec<&Vec<u8>> = shard_sizes.keys().collect();
    sized.sort();
    for filter in shards_store_filters.iter().chain(sized) {
        if filter.is_empty() {
            continue;
        }
        if seen.contains(filter) || is_split_parent(filter, &known) {
            continue;
        }
        if our_filters.contains(filter) {
            continue;
        }
        let raw_size = shard_sizes.get(filter).copied().unwrap_or(0);
        if raw_size == 0 {
            continue;
        }
        seen.insert(filter.clone());
        let ri = proposer::compute_shard_ring_info(0);
        out.push(ShardDescriptor {
            filter: filter.clone(),
            size: raw_size,
            ring: ri.joiner_ring,
            shards: 1,
            active_on_ring: ri.active_on_joiner_ring,
            // 0 active+joining → halt-risk-eligible. The proposer's
            // bucket-by-halt-risk pass picks these first.
            total_active_joining: 0,
            active_count: 0,
            activating_count: 0,
        });
    }
    out
}

/// Build descriptors for every shard scored with its *current* ring.
/// Used both as the base for decide operations (where pending-matching
/// entries are spliced in) and for plan_leaves (allocated view).
///
/// Mirrors Go's `decideDescriptors` at `worker_allocator.go:884-893`.
/// See `build_proposal_descriptors` doc for `shard_sizes`.
fn build_decide_descriptors(
    summaries: &[ProverShardSummary],
    shard_sizes: &HashMap<Vec<u8>, u64>,
) -> Vec<ShardDescriptor> {
    summaries
        .iter()
        .filter_map(|s| {
            if s.filter.is_empty() {
                return None;
            }
            // Same byte-size requirement as `build_proposal_descriptors`.
            // `s.total_size` is a prover-count proxy, not bytes — using
            // it as a fallback would let `plan_leaves` and `decide_joins`
            // score shards on phantom data and emit incorrect
            // leave/reject decisions.
            let raw_size = match shard_sizes.get(&s.filter).copied() {
                Some(n) if n > 0 => n,
                _ => return None,
            };
            let active = s
                .status_counts
                .get(&ProverStatus::Active)
                .copied()
                .unwrap_or(0);
            let joining = s
                .status_counts
                .get(&ProverStatus::Joining)
                .copied()
                .unwrap_or(0);
            let total = (active + joining) as usize;
            let ri = proposer::compute_shard_ring_info(total);
            Some(ShardDescriptor {
                filter: s.filter.clone(),
                size: raw_size,
                ring: ri.current_ring,
                shards: 1,
                active_on_ring: ri.active_on_current_ring,
                total_active_joining: total as u64,
                active_count: active as u64,
                activating_count: 0,
            })
        })
        .collect()
}

/// `candidate` as a node counts it when deciding whether to give up a held
/// seat for it: its `undecided` leavers
/// ([`quil_types::consensus::LifecycleMembers::leaving_counted`]) are members
/// still. Confirmed leavers, leaves that expired undecided and leavers that had
/// lapsed before they asked are not among them.
/// `ring_estimated`: the candidate's ring is a reward-ring estimate, which
/// counts leavers already; otherwise it follows the new total.
fn counting_undecided_leavers(
    mut candidate: ShardDescriptor,
    undecided: u64,
    ring_estimated: bool,
) -> ShardDescriptor {
    if undecided == 0 {
        return candidate;
    }
    candidate.active_count += undecided;
    candidate.total_active_joining += undecided;
    if !ring_estimated {
        let total = candidate.total_active_joining as usize;
        candidate.ring = proposer::dampened_joiner_ring(total);
        candidate.active_on_ring = proposer::compute_shard_ring_info(total).active_on_joiner_ring;
    }
    candidate
}

/// How many shards the line on withheld halt-risk swap leaves lists.
const LEAVER_HELD_LISTED: usize = 8;

/// The first [`LEAVER_HELD_LISTED`] of `held`, with their undecided leavers.
fn listed_leaver_held(held: &[(&Vec<u8>, u64)]) -> Vec<String> {
    held.iter()
        .take(LEAVER_HELD_LISTED)
        .map(|(filter, undecided)| format!("{}:undecided={undecided}", hex::encode(filter)))
        .collect()
}

/// How often a continuing capacity wait is logged again.
const CAPACITY_WAIT_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(600);

/// A wait in progress: free workers but no join may be proposed, or a
/// replacement wave held back by pending leaves.
#[derive(Debug)]
struct CapacityWait {
    since_frame: u64,
    since: std::time::Instant,
    logged: std::time::Instant,
}

/// The counts one evaluation saw when deciding whether joins may be proposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CapacityCounts {
    frame: u64,
    free_workers: usize,
    assignable_workers: usize,
    occupied: usize,
    unbound_held: usize,
    worker_capacity: usize,
}

#[derive(Debug, PartialEq, Eq)]
enum CapacityWaitNote {
    Began(CapacityWaitDetail),
    Continues(CapacityWaitDetail, u64),
    Ended {
        secs: u64,
        frames: u64,
        outcome: &'static str,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct CapacityWaitDetail {
    counts: CapacityCounts,
    reason: &'static str,
    expected: &'static str,
}

/// Whether the planner has free workers yet may propose no join, and the line
/// to log: one on entering the wait, a repeat every [`CAPACITY_WAIT_LOG_EVERY`]
/// while it lasts, one when it ends.
fn capacity_wait_note(
    state: &mut Option<CapacityWait>,
    c: &CapacityCounts,
    now: std::time::Instant,
) -> Option<CapacityWaitNote> {
    let waiting = c.free_workers > 0 && c.assignable_workers == 0;
    if !waiting {
        return state.take().map(|w| CapacityWaitNote::Ended {
            secs: now.duration_since(w.since).as_secs(),
            frames: c.frame.saturating_sub(w.since_frame),
            outcome: if c.free_workers == 0 {
                "no worker is free any more"
            } else {
                "free workers may take joins again"
            },
        });
    }
    let (reason, expected) = if c.unbound_held >= c.free_workers {
        (
            "seats we hold with no worker bound to them take every free worker",
            "the free workers are bound to those seats; joins resume once a held seat ends \
             or the worker count rises",
        )
    } else {
        (
            "every worker slot is occupied by a seat we hold or a worker's bound shard",
            "joins resume once a held seat ends or the worker count rises",
        )
    };
    let detail = CapacityWaitDetail {
        counts: *c,
        reason,
        expected,
    };
    match state {
        None => {
            *state = Some(CapacityWait {
                since_frame: c.frame,
                since: now,
                logged: now,
            });
            Some(CapacityWaitNote::Began(detail))
        }
        Some(w) if now.duration_since(w.logged) >= CAPACITY_WAIT_LOG_EVERY => {
            w.logged = now;
            Some(CapacityWaitNote::Continues(
                detail,
                now.duration_since(w.since).as_secs(),
            ))
        }
        Some(_) => None,
    }
}

fn log_capacity_wait(note: &CapacityWaitNote) {
    let (d, waited) = match note {
        CapacityWaitNote::Began(d) => (d, 0),
        CapacityWaitNote::Continues(d, secs) => (d, *secs),
        CapacityWaitNote::Ended {
            secs,
            frames,
            outcome,
        } => {
            info!(
                secs,
                frames,
                outcome,
                scope = "local",
                "free workers no longer wait for capacity"
            );
            return;
        }
    };
    let c = &d.counts;
    info!(
        frame = c.frame,
        free_workers = c.free_workers,
        occupied = c.occupied,
        unbound_held = c.unbound_held,
        worker_capacity = c.worker_capacity,
        waited_secs = waited,
        scope = "local",
        action = "wait",
        reason = d.reason,
        expected = d.expected,
        "no join is proposed: free workers wait for capacity"
    );
}

/// A pending leave of an auto-bound worker's seat, which holds a replacement
/// wave back until it releases the worker ([`ProverLifecycle::pending_departures`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingDeparture {
    filter: Vec<u8>,
    /// The frame its leave was proposed at.
    proposed: u64,
    stage: &'static str,
    /// The frame by which it releases its worker, when known.
    release: Option<u64>,
}

/// What a deferred replacement wave waits for, as its line reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DeferredReplacements {
    pending_leaves: usize,
    /// The pending leaves by the cause that proposed them, with counts.
    causes: String,
    oldest_shard: String,
    oldest_stage: &'static str,
    oldest_waited_frames: u64,
    resumes_by: Option<u64>,
    candidates: usize,
}

#[derive(Debug, PartialEq, Eq)]
enum DeferredReplacementsNote {
    Began(DeferredReplacements),
    Continues(DeferredReplacements, u64),
    Ended {
        secs: u64,
        frames: u64,
        outcome: &'static str,
    },
}

/// The line, if any, a replacement wave deferred by pending leaves logs at
/// `frame` (`deferred` the wait's detail, none once it is over): one on
/// entering the wait, a repeat every [`CAPACITY_WAIT_LOG_EVERY`] while it
/// lasts, one when it ends (`released`: no leave is pending any more).
fn deferred_replacements_note(
    state: &mut Option<CapacityWait>,
    frame: u64,
    deferred: Option<DeferredReplacements>,
    released: bool,
    now: std::time::Instant,
) -> Option<DeferredReplacementsNote> {
    let Some(detail) = deferred else {
        return state.take().map(|w| DeferredReplacementsNote::Ended {
            secs: now.duration_since(w.since).as_secs(),
            frames: frame.saturating_sub(w.since_frame),
            outcome: if released {
                "the pending leaves released their workers"
            } else {
                "no better shard waits for a replacement any more"
            },
        });
    };
    match state {
        None => {
            *state = Some(CapacityWait {
                since_frame: frame,
                since: now,
                logged: now,
            });
            Some(DeferredReplacementsNote::Began(detail))
        }
        Some(w) if now.duration_since(w.logged) >= CAPACITY_WAIT_LOG_EVERY => {
            w.logged = now;
            Some(DeferredReplacementsNote::Continues(
                detail,
                now.duration_since(w.since).as_secs(),
            ))
        }
        Some(_) => None,
    }
}

fn log_deferred_replacements(frame: u64, note: &DeferredReplacementsNote) {
    let (d, waited) = match note {
        DeferredReplacementsNote::Began(d) => (d, 0),
        DeferredReplacementsNote::Continues(d, secs) => (d, *secs),
        DeferredReplacementsNote::Ended {
            secs,
            frames,
            outcome,
        } => {
            info!(
                frame,
                secs,
                frames,
                outcome,
                scope = "local",
                "replacement leaves no longer wait for this node's pending leaves"
            );
            return;
        }
    };
    info!(
        frame,
        pending_leaves = d.pending_leaves,
        causes = %d.causes,
        oldest_shard = %d.oldest_shard,
        oldest_stage = d.oldest_stage,
        oldest_waited_frames = d.oldest_waited_frames,
        resumes_by = ?d.resumes_by,
        candidates = d.candidates,
        waited_secs = waited,
        scope = "local",
        action = "wait",
        "replacement leaves wait: this node's pending leaves, proposed for the causes named, \
         still hold their workers; a score replacement or halt-risk swap is proposed once \
         they release them, by frame resumes_by (logged at the start, every 10 min while it \
         lasts, and at its end)"
    );
}

/// Capacity for auto-managed allocations: the worker count less the workers
/// bound to the operator's pins. An idle manual worker still counts, as in
/// `select_excess_active_filters`: the allocator binds an unbound allocation
/// to it first, so subtracting it found a surplus of one per idle manual
/// worker and left a holding it could serve.
fn auto_worker_capacity(
    workers: &[crate::worker::WorkerInfo],
    worker_capacity: usize,
    manual_pins: usize,
) -> usize {
    workers
        .iter()
        .filter(|w| !w.manually_managed || w.filter.is_empty())
        .count()
        .min(worker_capacity.saturating_sub(manual_pins))
}

/// How often an unchanged `lifecycle allocation buckets` line repeats.
const BUCKETS_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(600);

/// Whether the buckets line is due: its contents differ from the last line's,
/// or that line is [`BUCKETS_LOG_EVERY`] old. Records `contents` when due.
fn buckets_line_due(
    last: &mut Option<(String, std::time::Instant)>,
    contents: String,
    now: std::time::Instant,
) -> bool {
    let due = last.as_ref().is_none_or(|(logged, at)| {
        *logged != contents || now.duration_since(*at) >= BUCKETS_LOG_EVERY
    });
    if due {
        *last = Some((contents, now));
    }
    due
}

/// Why the planner rejects a join it proposed, and what it judged that on,
/// for the line `report_rejected_joins` gives it.
struct PlannerJoinReject {
    reason: &'static str,
    /// The ring the join was scored at; `None` when its shard was no candidate.
    ring: Option<u8>,
    /// Where that ring came from: a reward-ring estimate's source, or
    /// `shard_count` (the shard's whole Active+Joining count).
    ring_source: &'static str,
    worker_cap: usize,
    pending: usize,
    active: usize,
    joining: usize,
    workers: usize,
    owed_workers: usize,
}

#[cfg(test)]
mod buckets_tests {
    use super::*;
    use quil_types::consensus::{ProverAllocationInfo, ProverStatus};

    fn alloc(filter: u8, status: ProverStatus, join: u64, leave: u64) -> ProverAllocationInfo {
        ProverAllocationInfo {
            status,
            confirmation_filter: vec![filter],
            rejection_filter: Vec::new(),
            join_frame_number: join,
            leave_frame_number: leave,
            pause_frame_number: 0,
            resume_frame_number: 0,
            kick_frame_number: 0,
            join_confirm_frame_number: 0,
            join_reject_frame_number: 0,
            leave_confirm_frame_number: 0,
            leave_reject_frame_number: 0,
            last_active_frame_number: 0,
            last_signed_frame_number: 0,
            epoch: 0,
            ring: 0,
            vertex_address: Vec::new(),
        }
    }

    /// A swap keeps the halt-risk floor whatever the shard's other leaves
    /// did: a confirmed leaver departs anyway and a departed or stale-epoch
    /// allocation is no member, so neither frees a spare, while a confirmed
    /// join is a member the shard will have. Of two undecided leavers on a
    /// shard with two Active members and one confirmed join, one may depart.
    #[test]
    fn swap_departures_spare_only_members_the_shard_keeps() {
        use quil_types::consensus::LifecycleMembers;
        let _epoch = epoch_length_guard();
        let e = quil_types::consensus::EPOCH_LENGTH_FRAMES;
        let frame = 10 * e + 5;
        let current = |mut a: ProverAllocationInfo| {
            a.epoch = 10;
            a
        };
        let activating = {
            let mut a = current(alloc(7, ProverStatus::Active, 9 * e, 0));
            a.join_confirm_frame_number = 10 * e + 1;
            a
        };
        let stale_epoch = {
            let mut a = alloc(7, ProverStatus::Active, 0, 0);
            a.epoch = 8;
            a
        };
        let departing = {
            let mut a = alloc(7, ProverStatus::Leaving, 0, 9 * e);
            a.leave_confirm_frame_number = 10 * e + 2;
            a
        };
        let entries = [
            (1u8, current(alloc(7, ProverStatus::Active, 0, 0))),
            (2, current(alloc(7, ProverStatus::Active, 0, 0))),
            (3, activating),
            (4, stale_epoch),
            (5, departing),
            (6, alloc(7, ProverStatus::Leaving, 0, 2 * e)),
            (7, alloc(7, ProverStatus::Leaving, 0, 9 * e + 3)),
            (8, alloc(7, ProverStatus::Leaving, 0, 9 * e + 4)),
        ];
        let mut members = LifecycleMembers::default();
        for (id, a) in &entries {
            members.add(vec![*id; 32], a, frame);
        }
        members.sort();
        assert_eq!(members.staying(), 3);
        assert_eq!(members.leaving, vec![vec![7u8; 32], vec![8u8; 32]]);
        let chosen = members
            .leaving
            .iter()
            .filter(|me| proposer::chosen_to_depart(me, &[7], members.staying(), &members.leaving))
            .count();
        assert_eq!(chosen, 1, "the shard keeps four members");
    }

    /// Serializes every test whose expectations depend on the process-global
    /// epoch length: `an_expired_join_the_chain_still_blocks_is_not_re_proposed`
    /// overrides it, and the rest compute their frames from the 720 default, so
    /// without one lock they race.
    static EPOCH_LENGTH: std::sync::Mutex<()> = std::sync::Mutex::new(());
    pub(super) fn epoch_length_guard() -> std::sync::MutexGuard<'static, ()> {
        EPOCH_LENGTH.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn buckets_partition_by_effective_status_at_frame() {
        let _epoch = epoch_length_guard();
        let allocations = vec![
            alloc(0x01, ProverStatus::Joining, 100, 0),
            alloc(0x02, ProverStatus::Active, 50, 0),
            alloc(0x03, ProverStatus::Leaving, 50, 500),
            alloc(0x04, ProverStatus::Paused, 50, 0),
        ];
        let b = AllocationBuckets::from_allocations(&allocations, 600);
        assert_eq!(b.joining.len(), 1, "1 joining within grace");
        assert_eq!(b.active.len(), 1);
        assert_eq!(b.leaving.len(), 1, "1 leaving within grace");
        // joining + active + leaving + paused all owned
        assert_eq!(b.all_ours.len(), 4);
    }

    /// An expired join the NETWORK still blocks must not be re-proposed.
    ///
    /// Expiry is epoch-relative (`effective_status`) while the chain's refusal
    /// is a fixed `REJOIN_WINDOW_FRAMES` from JoinFrameNumber, so with short
    /// epochs an allocation reads ExpiredJoining here long before the network
    /// will accept a re-join. Proposing one anyway is dropped as `0x0312
    /// existing allocation still active`, and the node spends its free workers
    /// re-proposing that same filter instead of joining a shard it can have —
    /// which is how split/merge churn left whole nodes carrying no shard.
    /// (At the mainnet epoch length the window has always passed by the time a
    /// join expires, so this only bites on short-epoch networks.)
    #[test]
    fn an_expired_join_the_chain_still_blocks_is_not_re_proposed() {
        let _epoch = epoch_length_guard();
        let window = quil_execution::global_intrinsic::verify::REJOIN_WINDOW_FRAMES;
        let previous = quil_types::consensus::epoch_length_frames();
        quil_types::consensus::set_epoch_length_frames(60);
        let join_frame = 100u64;
        // Two epochs past the join: expired locally.
        let expired_at = 60 * (quil_types::consensus::epoch_for_frame(join_frame) + 2);
        let allocation = alloc(0x09, ProverStatus::Joining, join_frame, 0);
        assert_eq!(
            allocation.effective_status(expired_at),
            quil_types::consensus::EffectiveStatus::ExpiredJoining
        );

        // Inside the chain's window: no join candidate, so the proposer
        // leaves it alone.
        assert!(
            expired_at < join_frame + window,
            "fixture must sit inside the window"
        );
        let blocked = AllocationBuckets::from_allocations(&[allocation.clone()], expired_at);
        assert_eq!(
            blocked.join_excluded(),
            vec![vec![0x09]],
            "an expired join the chain still blocks is no join candidate"
        );
        assert_eq!(blocked.rejoin_blocked, vec![vec![0x09]]);
        // ...nor a seat we hold: no worker serves it, so it takes no slot.
        assert!(blocked.all_ours.is_empty());
        // ...but it is not an ACTION: no re-confirm, no Leave for something the
        // chain already treats as gone.
        assert!(blocked.joining.is_empty());
        assert!(blocked.active.is_empty());
        assert!(blocked.leaving.is_empty());

        // Past the window the network accepts a re-join, so it becomes a
        // candidate again.
        let free = AllocationBuckets::from_allocations(&[allocation], join_frame + window);
        assert!(
            free.join_excluded().is_empty(),
            "past the window the shard is re-joinable"
        );

        quil_types::consensus::set_epoch_length_frames(previous);
    }

    /// The end the expired-join fix exists for: while the chain still refuses a
    /// re-join, that shard must not be offered to the proposer at all, so the
    /// node's free worker goes to one it CAN join. Before it, the proposer
    /// re-picked the blocked filter every cycle, the archive dropped each join
    /// as `0x0312 existing allocation still active`, and the worker sat idle
    /// while shards ran under quorum.
    #[test]
    fn a_free_worker_goes_to_a_joinable_shard_not_the_blocked_one() {
        use crate::provers::proposer::{plan_and_allocate, Strategy};
        use quil_types::consensus::ProverShardSummary;
        let _epoch = epoch_length_guard();
        let window = quil_execution::global_intrinsic::verify::REJOIN_WINDOW_FRAMES;
        let previous = quil_types::consensus::epoch_length_frames();
        quil_types::consensus::set_epoch_length_frames(60);

        let blocked_filter = vec![0x0Au8];
        let open_filter = vec![0x0Bu8];
        let join_frame = 100u64;
        let blocked = alloc(0x0A, ProverStatus::Joining, join_frame, 0);
        // Two epochs on: expired by this node's reckoning, still inside the
        // chain's re-join window.
        let at = 60 * (quil_types::consensus::epoch_for_frame(join_frame) + 2);
        assert!(
            at < join_frame + window,
            "fixture must sit inside the window"
        );

        let summary = |filter: &Vec<u8>| {
            let mut status_counts = std::collections::HashMap::new();
            status_counts.insert(ProverStatus::Active, 3u32);
            ProverShardSummary {
                filter: filter.clone(),
                status_counts,
                total_size: 3,
            }
        };
        let summaries = vec![summary(&blocked_filter), summary(&open_filter)];
        let shard_sizes: std::collections::HashMap<Vec<u8>, u64> = [
            (blocked_filter.clone(), 500_000u64),
            (open_filter.clone(), 500_000u64),
        ]
        .into_iter()
        .collect();

        let ours = AllocationBuckets::from_allocations(&[blocked.clone()], at).join_excluded();
        let descriptors = super::build_proposal_descriptors(&summaries, &ours, &shard_sizes, &[]);
        assert!(
            descriptors.iter().all(|d| d.filter != blocked_filter),
            "a shard the chain would refuse must not be a candidate"
        );
        assert!(descriptors.iter().any(|d| d.filter == open_filter));
        let proposals = plan_and_allocate(
            &descriptors,
            50_000,
            &num_bigint::BigInt::from(20_000_000u64),
            1_000_000,
            &[0],
            1,
            Strategy::RewardGreedy,
            None,
        );
        assert_eq!(proposals.len(), 1, "the free worker is still spent");
        assert_eq!(
            proposals[0].filter, open_filter,
            "it goes to the shard this node can actually join"
        );

        // Past the window the network accepts a re-join, so it is a candidate
        // again and nothing is permanently forfeited.
        let later = join_frame + window;
        let ours_later = AllocationBuckets::from_allocations(&[blocked], later).join_excluded();
        assert!(ours_later.is_empty());
        let reopened =
            super::build_proposal_descriptors(&summaries, &ours_later, &shard_sizes, &[]);
        assert!(
            reopened.iter().any(|d| d.filter == blocked_filter),
            "past the window the shard is offered again"
        );

        quil_types::consensus::set_epoch_length_frames(previous);
    }

    // After a split, provers still held allocations on the parent and it
    // kept a size entry, so joins targeted a shard that no longer existed.
    #[test]
    fn a_split_away_parent_is_not_a_join_candidate() {
        let app = [0x11u8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[]);
        let left = quil_forest::encode_shard_bit_path(&app, &[false]);
        let right = quil_forest::encode_shard_bit_path(&app, &[true]);
        let summary = |filter: &Vec<u8>| {
            let mut status_counts = std::collections::HashMap::new();
            status_counts.insert(ProverStatus::Active, 4u32);
            ProverShardSummary {
                filter: filter.clone(),
                status_counts,
                total_size: 4,
            }
        };
        let summaries = vec![summary(&parent), summary(&left), summary(&right)];
        let shard_sizes: std::collections::HashMap<Vec<u8>, u64> = [
            (parent.clone(), 900_000u64),
            (left.clone(), 500_000u64),
            (right.clone(), 400_000u64),
        ]
        .into_iter()
        .collect();
        assert!(super::is_split_parent(&parent, shard_sizes.keys()));
        assert!(!super::is_split_parent(&left, shard_sizes.keys()));
        let descriptors =
            super::build_proposal_descriptors(&summaries, &[], &shard_sizes, &[parent.clone()]);
        assert!(
            descriptors.iter().all(|d| d.filter != parent),
            "the split-away parent is not a join candidate"
        );
        assert_eq!(descriptors.len(), 2, "both children are");
    }

    // Seconds after the root splits, the sizes the archives report can still
    // name only the root, so every regular would propose a join to it and the
    // chain would confirm them. The local grid already has the children.
    #[test]
    fn the_grid_marks_a_split_away_parent_before_the_reported_sizes_do() {
        let app = [0x12u8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[]);
        let children = [false, true]
            .map(|bit| quil_forest::encode_shard_bit_path(&app, &[bit]))
            .to_vec();
        let mut status_counts = std::collections::HashMap::new();
        status_counts.insert(ProverStatus::Active, 0u32);
        let summaries = vec![ProverShardSummary {
            filter: parent.clone(),
            status_counts,
            total_size: 0,
        }];
        let stale_sizes: std::collections::HashMap<Vec<u8>, u64> =
            [(parent.clone(), 2552u64)].into_iter().collect();
        let before_grid = super::build_proposal_descriptors(&summaries, &[], &stale_sizes, &[]);
        assert!(
            before_grid.iter().any(|d| d.filter == parent),
            "without the grid the root looks joinable"
        );
        let descriptors =
            super::build_proposal_descriptors(&summaries, &[], &stale_sizes, &children);
        assert!(
            descriptors.iter().all(|d| d.filter != parent),
            "the grid shows the root is split away"
        );
    }

    // The next width run: a regular node's own grid never flips, so it
    // still held only the root, and the archives' sizes had not refreshed.
    // The synced registry already showed the moved allocations on the
    // children.
    #[test]
    fn live_allocations_on_children_mark_a_split_away_parent() {
        let app = [0x14u8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[]);
        let children = [false, true]
            .map(|bit| quil_forest::encode_shard_bit_path(&app, &[bit]))
            .to_vec();
        let summary = |filter: &Vec<u8>, status: ProverStatus| {
            let mut status_counts = std::collections::HashMap::new();
            status_counts.insert(status, 2u32);
            ProverShardSummary {
                filter: filter.clone(),
                status_counts,
                total_size: 2,
            }
        };
        let stale_sizes: std::collections::HashMap<Vec<u8>, u64> =
            [(parent.clone(), 2552u64)].into_iter().collect();
        let stale_grid = vec![parent.clone()];

        let split = vec![
            summary(&parent, ProverStatus::Historic),
            summary(&children[0], ProverStatus::Active),
            summary(&children[1], ProverStatus::Active),
        ];
        let descriptors = super::build_proposal_descriptors(&split, &[], &stale_sizes, &stale_grid);
        assert!(
            descriptors.iter().all(|d| d.filter != parent),
            "the registry shows the root is split away"
        );

        // After a merge the children's allocations are Historic and the
        // parent is a shard again.
        let merged = vec![
            summary(&parent, ProverStatus::Active),
            summary(&children[0], ProverStatus::Historic),
            summary(&children[1], ProverStatus::Historic),
        ];
        let descriptors =
            super::build_proposal_descriptors(&merged, &[], &stale_sizes, &stale_grid);
        assert!(
            descriptors.iter().any(|d| d.filter == parent),
            "a merged parent stays joinable"
        );
    }

    // Three shards split at frame 304 and each moves its one active prover
    // to one child. The other three children hold data but no allocation,
    // and the regular nodes' grids still hold only the old shards, so no
    // regular would ever propose a join to them.
    #[test]
    fn a_split_child_with_no_allocation_is_a_join_candidate() {
        let app = [0x16u8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[false]);
        let staffed = quil_forest::encode_shard_bit_path(&app, &[false, false]);
        let empty = quil_forest::encode_shard_bit_path(&app, &[false, true]);
        let summary = |filter: &Vec<u8>, status: ProverStatus| {
            let mut status_counts = std::collections::HashMap::new();
            status_counts.insert(status, 1u32);
            ProverShardSummary {
                filter: filter.clone(),
                status_counts,
                total_size: 1,
            }
        };
        let summaries = vec![
            summary(&parent, ProverStatus::Historic),
            summary(&staffed, ProverStatus::Active),
        ];
        let archive_sizes: std::collections::HashMap<Vec<u8>, u64> =
            [(staffed.clone(), 64u64), (empty.clone(), 64u64)]
                .into_iter()
                .collect();
        let descriptors =
            super::build_proposal_descriptors(&summaries, &[], &archive_sizes, &[parent.clone()]);
        let unallocated = descriptors
            .iter()
            .find(|d| d.filter == empty)
            .expect("the empty child is a candidate");
        assert_eq!(unallocated.total_active_joining, 0);
        assert!(descriptors.iter().any(|d| d.filter == staffed));
        assert!(descriptors.iter().all(|d| d.filter != parent));
        assert_eq!(descriptors.len(), 2, "each shard is described once");

        let ours = super::build_proposal_descriptors(
            &summaries,
            &[empty.clone()],
            &archive_sizes,
            &[parent.clone()],
        );
        assert!(
            ours.iter().all(|d| d.filter != empty),
            "not a shard we already hold"
        );
        let flipped = super::build_proposal_descriptors(
            &summaries,
            &[],
            &archive_sizes,
            &[staffed.clone(), empty.clone()],
        );
        assert_eq!(
            flipped.len(),
            2,
            "a grid that has flipped names the same shards once"
        );
    }

    // The same run: the registry synced the moved allocations at once, but
    // the archive sizes waited for their cadence. The children the registry
    // shows ask for an early refresh; the parent the sizes still name does not.
    #[test]
    fn live_shards_the_archive_sizes_lack_are_reported_unsized() {
        let app = [0x17u8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[true]);
        let child = quil_forest::encode_shard_bit_path(&app, &[true, true]);
        let summary = |filter: &Vec<u8>, status: ProverStatus| {
            let mut status_counts = std::collections::HashMap::new();
            status_counts.insert(status, 1u32);
            ProverShardSummary {
                filter: filter.clone(),
                status_counts,
                total_size: 1,
            }
        };
        let stale: std::collections::HashMap<Vec<u8>, u64> =
            [(parent.clone(), 128u64)].into_iter().collect();
        let summaries = vec![
            summary(&parent, ProverStatus::Active),
            summary(&child, ProverStatus::Active),
        ];
        let lacking = super::unsized_live_filters(&summaries, &stale);
        assert_eq!(lacking, std::collections::HashSet::from([child.clone()]));

        let historic = vec![summary(&child, ProverStatus::Historic)];
        assert!(
            super::unsized_live_filters(&historic, &stale).is_empty(),
            "only live allocations count"
        );
        let fresh: std::collections::HashMap<Vec<u8>, u64> =
            [(child.clone(), 64u64)].into_iter().collect();
        assert_eq!(
            super::unsized_live_filters(&summaries, &fresh),
            std::collections::HashSet::from([parent.clone()]),
            "a split-away parent still holding live allocations asks once; the refresh that omits it settles it",
        );
    }

    /// Deferred activation: an allocation whose RAW byte is Active but whose
    /// effective_status is `Joining` (confirmed, awaiting the E+2 activation
    /// boundary) is OWNED (`all_ours`) but must NOT be re-confirmed (`joining`
    /// bucket, gated on the raw Joining byte) nor counted `active` yet — the
    /// committee stays frozen until activation. Guards against re-confirm storms.
    #[test]
    fn deferred_active_is_owned_but_not_reconfirmed_or_counted() {
        let _epoch = epoch_length_guard();
        let e = 720u64;
        let deferred = ProverAllocationInfo {
            status: ProverStatus::Active,
            join_confirm_frame_number: 2 * e + 100, // confirmed epoch 2 → activation epoch 3
            epoch: 100,                             // high → not epoch-expired
            ..alloc(0x07, ProverStatus::Active, 0, 0)
        };
        // Evaluate in epoch 2 (before activation epoch 3) → effective = Joining.
        let b = AllocationBuckets::from_allocations(&[deferred], 2 * e + 500);
        assert_eq!(b.all_ours.len(), 1, "deferred-active allocation is owned");
        assert!(
            b.joining.is_empty(),
            "no re-confirm for an already-confirmed (deferred) join"
        );
        assert!(
            b.active.is_empty(),
            "not counted active until the E+2 boundary"
        );
    }

    #[test]
    fn confirmed_leave_is_owned_until_departure_without_reconfirming() {
        let _epoch = epoch_length_guard();
        let e = quil_types::consensus::EPOCH_LENGTH_FRAMES;
        let leaving = ProverAllocationInfo {
            leave_confirm_frame_number: 2 * e + 10,
            ..alloc(0x07, ProverStatus::Leaving, 1, e + 1)
        };
        let before = AllocationBuckets::from_allocations(&[leaving.clone()], 2 * e + 20);
        assert_eq!(before.all_ours.len(), 1);
        assert!(before.leaving.is_empty());
        let after = AllocationBuckets::from_allocations(&[leaving], 3 * e);
        assert!(after.all_ours.is_empty());
        assert!(after.leaving.is_empty());
    }

    #[test]
    fn expired_joining_and_leaving_are_excluded_from_all_ours() {
        let _epoch = epoch_length_guard();
        // Epoch-aligned: a join/leave proposed in epoch 0 must settle in epoch 1;
        // by epoch 2 (current_epoch > proposed_epoch + 1) it's implicitly expired.
        // By then the chain's `REJOIN_WINDOW_FRAMES` has long passed (epoch 2 is
        // frame 1441, the window ended at 721), so these really are re-joinable —
        // see `an_expired_join_the_chain_still_blocks_is_not_re_proposed` for the
        // short-epoch case where it has not.
        let allocations = vec![
            alloc(0x01, ProverStatus::Joining, 1, 0),
            alloc(0x02, ProverStatus::Leaving, 1, 2),
        ];
        let b = AllocationBuckets::from_allocations(
            &allocations,
            2 * quil_types::consensus::EPOCH_LENGTH_FRAMES + 1, // epoch 2
        );
        assert!(b.joining.is_empty(), "expired joining excluded");
        assert!(b.leaving.is_empty(), "expired leaving excluded");
        assert!(b.all_ours.is_empty(), "expired allocs not in all_ours");
    }

    #[test]
    fn rejected_and_kicked_excluded() {
        let _epoch = epoch_length_guard();
        let allocations = vec![
            alloc(0x01, ProverStatus::Rejected, 100, 0),
            alloc(0x02, ProverStatus::Kicked, 100, 0),
        ];
        let b = AllocationBuckets::from_allocations(&allocations, 200);
        assert!(b.all_ours.is_empty());
        assert!(b.joining.is_empty());
        assert!(b.active.is_empty());
        assert!(b.leaving.is_empty());
    }

    #[test]
    fn stale_epoch_active_alloc_buckets_into_reconfirm() {
        let _epoch = epoch_length_guard();
        // Storage attestation is always-on: an Active alloc recorded at epoch 0,
        // evaluated at frame 1000 (epoch 1 > 0), is ExpiredEpoch.
        let b =
            AllocationBuckets::from_allocations(&[alloc(0x02, ProverStatus::Active, 50, 0)], 1000);
        assert_eq!(
            b.expired_epoch,
            vec![vec![0x02]],
            "stale-epoch active alloc must queue for re-confirm",
        );
        assert!(
            b.active.is_empty(),
            "an expired-epoch alloc must NOT count as active coverage",
        );
        assert_eq!(
            b.all_ours,
            vec![vec![0x02]],
            "still owned — don't re-propose a join for it",
        );
    }

    #[test]
    fn current_epoch_active_alloc_queues_proactive_reconfirm() {
        let _epoch = epoch_length_guard();
        // Registered only for the current epoch (1), evaluated during epoch 1.
        // Still Active (counts for coverage), but must re-confirm NOW to register
        // epoch 2 — otherwise it flips ExpiredEpoch at the next boundary and the
        // storage audit finds no registration for epoch 2. Proactive per-epoch
        // re-confirm (not the old ExpiredEpoch-only, every-other-epoch cadence).
        let mut a = alloc(0x02, ProverStatus::Active, 50, 0);
        a.epoch = 1;
        let b = AllocationBuckets::from_allocations(&[a], 1000);
        assert_eq!(b.active, vec![vec![0x02]], "still counts for coverage");
        assert_eq!(
            b.expired_epoch,
            vec![vec![0x02]],
            "current-epoch alloc must proactively re-confirm for next epoch",
        );
    }

    #[test]
    fn alloc_registered_ahead_does_not_reconfirm() {
        let _epoch = epoch_length_guard();
        // Already re-confirmed this epoch: registered for epoch 2 (current+1)
        // while evaluated during epoch 1. No further re-confirm this epoch.
        let mut a = alloc(0x02, ProverStatus::Active, 50, 0);
        a.epoch = 2;
        let b = AllocationBuckets::from_allocations(&[a], 1000);
        assert_eq!(b.active, vec![vec![0x02]]);
        assert!(
            b.expired_epoch.is_empty(),
            "an alloc already registered for next epoch must not re-confirm again",
        );
    }

    #[test]
    fn global_empty_filter_alloc_never_reconfirms() {
        let _epoch = epoch_length_guard();
        // Global (empty ConfirmationFilter) allocations do no storage attestation
        // and are exempt from epoch expiry — they must never queue a re-confirm.
        let mut a = alloc(0x02, ProverStatus::Active, 50, 0);
        a.confirmation_filter = Vec::new();
        a.epoch = 0;
        let b = AllocationBuckets::from_allocations(&[a], 1000);
        assert!(
            b.expired_epoch.is_empty(),
            "global empty-filter alloc must never re-confirm",
        );
    }

    fn capacity_counts(
        frame: u64,
        free_workers: usize,
        assignable_workers: usize,
        unbound_held: usize,
    ) -> CapacityCounts {
        CapacityCounts {
            frame,
            free_workers,
            assignable_workers,
            occupied: 2,
            unbound_held,
            worker_capacity: 2,
        }
    }

    /// Seats we hold that no worker serves yet take every free worker, so no
    /// join may be proposed. The planner says so once with the counts, repeats
    /// on a bound, and logs the end when the workers are bound to the seats.
    #[test]
    fn a_free_worker_owed_to_a_held_seat_is_logged_as_a_capacity_wait() {
        let start = std::time::Instant::now();
        let later = |s| start + std::time::Duration::from_secs(s);
        let mut state = None;
        let Some(CapacityWaitNote::Began(d)) =
            capacity_wait_note(&mut state, &capacity_counts(100, 1, 0, 1), start)
        else {
            panic!("entering the wait logs");
        };
        assert_eq!(d.counts, capacity_counts(100, 1, 0, 1));
        assert!(d.reason.contains("no worker bound"), "{}", d.reason);
        assert!(d.expected.contains("joins resume"), "{}", d.expected);
        assert_eq!(
            capacity_wait_note(&mut state, &capacity_counts(105, 1, 0, 1), later(599)),
            None,
            "quiet inside the interval"
        );
        assert!(matches!(
            capacity_wait_note(&mut state, &capacity_counts(160, 1, 0, 1), later(600)),
            Some(CapacityWaitNote::Continues(_, 600))
        ));
        assert_eq!(
            capacity_wait_note(&mut state, &capacity_counts(170, 0, 0, 0), later(660)),
            Some(CapacityWaitNote::Ended {
                secs: 660,
                frames: 70,
                outcome: "no worker is free any more",
            })
        );
        assert!(state.is_none());
        assert_eq!(
            capacity_wait_note(&mut state, &capacity_counts(180, 0, 0, 0), later(670)),
            None,
            "nothing more once the wait is over"
        );
    }

    /// At the worker count with every seat served, a free worker (one above
    /// the count) gets no join: the slots are full. The line names that, and
    /// its end says joins may be proposed again.
    #[test]
    fn a_free_worker_at_a_full_worker_count_is_logged_until_a_slot_opens() {
        let start = std::time::Instant::now();
        let mut state = None;
        let Some(CapacityWaitNote::Began(d)) =
            capacity_wait_note(&mut state, &capacity_counts(100, 1, 0, 0), start)
        else {
            panic!("entering the wait logs");
        };
        assert!(d.reason.contains("every worker slot"), "{}", d.reason);
        assert_eq!(
            capacity_wait_note(
                &mut state,
                &capacity_counts(130, 1, 1, 0),
                start + std::time::Duration::from_secs(300)
            ),
            Some(CapacityWaitNote::Ended {
                secs: 300,
                frames: 30,
                outcome: "free workers may take joins again",
            })
        );
        assert_eq!(
            capacity_wait_note(
                &mut state,
                &capacity_counts(0, 0, 0, 0),
                start + std::time::Duration::from_secs(310)
            ),
            None,
            "a node with nothing free logs nothing"
        );
    }

    fn deferred(pending_leaves: usize) -> DeferredReplacements {
        DeferredReplacements {
            pending_leaves,
            causes: "planner: capacity shed (2)".into(),
            oldest_shard: "aa".into(),
            oldest_stage: "proposed, awaiting its confirm",
            oldest_waited_frames: 30,
            resumes_by: Some(1440),
            candidates: 4,
        }
    }

    /// A replacement wave held back by pending leaves logs its start, a
    /// repeat every ten minutes while it lasts, and its end with why it
    /// ended; nothing in between or after.
    #[test]
    fn a_deferred_replacement_wave_logs_its_start_a_bounded_repeat_and_its_end() {
        println!("REACH deferred-note");
        let start = std::time::Instant::now();
        let later = |s| start + std::time::Duration::from_secs(s);
        let mut state = None;
        assert_eq!(
            deferred_replacements_note(&mut state, 100, Some(deferred(2)), false, start),
            Some(DeferredReplacementsNote::Began(deferred(2))),
            "DEFER-START-UNLOGGED: entering the wait logs"
        );
        for (frame, secs) in [(101, 1), (150, 300), (199, 599)] {
            assert_eq!(
                deferred_replacements_note(
                    &mut state,
                    frame,
                    Some(deferred(2)),
                    false,
                    later(secs)
                ),
                None,
                "DEFER-REPEATED: quiet inside the interval, at {secs} s"
            );
        }
        assert_eq!(
            deferred_replacements_note(&mut state, 200, Some(deferred(1)), false, later(600)),
            Some(DeferredReplacementsNote::Continues(deferred(1), 600)),
            "DEFER-NOT-REPEATED: a repeat every ten minutes, with the current count"
        );
        assert_eq!(
            deferred_replacements_note(&mut state, 260, None, true, later(900)),
            Some(DeferredReplacementsNote::Ended {
                secs: 900,
                frames: 160,
                outcome: "the pending leaves released their workers",
            }),
            "DEFER-END-UNLOGGED: the end logs once, with why"
        );
        assert_eq!(
            deferred_replacements_note(&mut state, 261, None, true, later(910)),
            None,
            "DEFER-END-REPEATED: nothing once the wait is over"
        );
        deferred_replacements_note(&mut state, 300, Some(deferred(2)), false, later(1000));
        assert!(matches!(
            deferred_replacements_note(&mut state, 301, None, false, later(1010)),
            Some(DeferredReplacementsNote::Ended {
                outcome: "no better shard waits for a replacement any more",
                ..
            })
        ));
    }

    /// The buckets line logs a change at once and repeats unchanged contents
    /// only every ten minutes, instead of at every evaluation.
    #[test]
    fn the_buckets_line_logs_changes_and_a_bounded_heartbeat() {
        let start = std::time::Instant::now();
        let mut last = None;
        let at = |secs| start + std::time::Duration::from_secs(secs);
        assert!(super::buckets_line_due(
            &mut last,
            "15 active".into(),
            at(0)
        ));
        assert!(!super::buckets_line_due(
            &mut last,
            "15 active".into(),
            at(10)
        ));
        assert!(
            super::buckets_line_due(&mut last, "14 active".into(), at(20)),
            "a change logs at once"
        );
        assert!(!super::buckets_line_due(
            &mut last,
            "14 active".into(),
            at(619)
        ));
        assert!(
            super::buckets_line_due(&mut last, "14 active".into(), at(620)),
            "unchanged repeats after ten minutes"
        );
        assert!(!super::buckets_line_due(
            &mut last,
            "14 active".into(),
            at(630)
        ));
    }
}

#[cfg(test)]
mod shard_size_cache_tests {
    use super::*;
    use std::sync::Arc;

    use crate::halt_state::HaltState;
    use crate::test_support::{TestProverRegistry, TestWorkerManager};
    use crate::worker_allocator::WorkerAllocator;

    fn make_lifecycle() -> ProverLifecycle {
        let wm = Arc::new(TestWorkerManager::new());
        let reg = Arc::new(TestProverRegistry::new());
        let allocator = Arc::new(WorkerAllocator::new(wm, reg, vec![0xAA; 32]));
        let halt = Arc::new(HaltState::new());
        let cf = crate::current_frame::CurrentFrame::new();
        ProverLifecycle::new(vec![0xAA; 32], allocator, halt, cf, Strategy::RewardGreedy)
    }

    // An unsized live shard asks for a refresh once. A refresh that
    // reports it settles it; one that does not report it (a stale husk
    // the archives never list) settles it too, so it cannot keep the
    // refresh off its cadence.
    #[test]
    fn an_unsized_live_shard_asks_for_one_refresh() {
        let lc = make_lifecycle();
        let set_unsized = |filters: &[&[u8]]| {
            *lc.unsized_live_shards.write().unwrap() = filters.iter().map(|f| f.to_vec()).collect();
        };
        assert!(!lc.wants_shard_info_refresh());
        set_unsized(&[b"child"]);
        assert!(lc.wants_shard_info_refresh());
        lc.set_remote_shard_sizes(HashMap::from([(b"child".to_vec(), 64u64)]));
        assert!(!lc.wants_shard_info_refresh(), "the refresh reported it");

        set_unsized(&[b"husk"]);
        assert!(lc.wants_shard_info_refresh());
        lc.set_remote_shard_sizes(HashMap::new());
        set_unsized(&[b"husk"]);
        assert!(
            !lc.wants_shard_info_refresh(),
            "a refresh already came back without it"
        );
        set_unsized(&[b"husk", b"new child"]);
        assert!(lc.wants_shard_info_refresh(), "a new one still asks");
    }

    /// The bug this split fixes: a per-frame local writer used to
    /// clobber the periodic remote writer's data. The split caches
    /// + merged-read guarantee that calling `set_local_shard_sizes` (per
    /// frame) cannot evict remote-sourced entries the lifecycle
    /// needs for proposal scoring.
    #[test]
    fn local_writer_does_not_clobber_remote_entries() {
        let lc = make_lifecycle();
        // Remote refresh: sizes for shards A, B, C, D (we hold
        // none of them — typical fresh-node state).
        let mut remote = HashMap::new();
        remote.insert(b"shard-A".to_vec(), 1000);
        remote.insert(b"shard-B".to_vec(), 2000);
        remote.insert(b"shard-C".to_vec(), 3000);
        remote.insert(b"shard-D".to_vec(), 4000);
        lc.set_remote_shard_sizes(remote);
        assert!(lc.shard_info_loaded(), "gate flips on first remote refresh");

        // Per-frame local writer: we only hold data for shard A.
        // In the old single-cache design, this would have shrunk
        // the cache from 4 entries to 1, losing B/C/D.
        let mut local = HashMap::new();
        local.insert(b"shard-A".to_vec(), 1500); // newer, larger local value
        lc.set_local_shard_sizes(local);

        let merged = lc.merged_shard_sizes();
        assert_eq!(merged.len(), 4, "remote entries B/C/D must survive");
        assert_eq!(
            merged.get(b"shard-A".as_ref()),
            Some(&1500),
            "local value wins for shards we hold"
        );
        assert_eq!(merged.get(b"shard-B".as_ref()), Some(&2000));
        assert_eq!(merged.get(b"shard-C".as_ref()), Some(&3000));
        assert_eq!(merged.get(b"shard-D".as_ref()), Some(&4000));
    }

    #[test]
    fn remote_replace_drops_stale_remote_entries() {
        let lc = make_lifecycle();
        let mut remote1 = HashMap::new();
        remote1.insert(b"A".to_vec(), 100);
        remote1.insert(b"B".to_vec(), 200);
        lc.set_remote_shard_sizes(remote1);

        // A subsequent remote fetch shouldn't carry stale B.
        let mut remote2 = HashMap::new();
        remote2.insert(b"A".to_vec(), 150);
        lc.set_remote_shard_sizes(remote2);

        let merged = lc.merged_shard_sizes();
        assert_eq!(merged.len(), 1);
        assert_eq!(merged.get(b"A".as_ref()), Some(&150));
        assert!(
            merged.get(b"B".as_ref()).is_none(),
            "stale remote entries are dropped on the next replace"
        );
    }

    #[test]
    fn local_only_data_is_available_before_remote_refresh() {
        let lc = make_lifecycle();
        // No remote yet (fresh-startup state). The gate stays
        // closed but the lifecycle still has access to local
        // sizes for its own held shards.
        let mut local = HashMap::new();
        local.insert(b"shard-A".to_vec(), 500);
        lc.set_local_shard_sizes(local);

        assert!(
            !lc.shard_info_loaded(),
            "local writer must not flip the gate"
        );
        let merged = lc.merged_shard_sizes();
        assert_eq!(merged.get(b"shard-A".as_ref()), Some(&500));
    }

    /// A local row without data shards is the nominal size of a shard this
    /// node stores no data for (`reported_shard_size`): the archive's row
    /// for that shard stands. A measured local row still overrides.
    #[test]
    fn a_nominal_local_row_keeps_the_archive_row() {
        let lc = make_lifecycle();
        lc.set_remote_shard_metrics(HashMap::from([
            (b"unheld".to_vec(), (1_600_000_000, 4)),
            (b"held".to_vec(), (3_000, 1)),
        ]));
        lc.set_local_shard_metrics(HashMap::from([
            (b"unheld".to_vec(), (90 * 4096, 0)),
            (b"held".to_vec(), (5_000, 2)),
        ]));
        let merged = lc.merged_shard_metrics();
        assert_eq!(
            merged.get(b"unheld".as_ref()),
            Some(&(1_600_000_000, 4)),
            "a nominal local row replaced the archive row of a join candidate (archive-row-kept)"
        );
        assert_eq!(
            merged.get(b"held".as_ref()),
            Some(&(5_000, 2)),
            "a measured local row overrides the archive row"
        );
    }

    /// Any local row fills in a filter the archives did not report.
    #[test]
    fn a_local_row_fills_a_filter_the_archive_lacks() {
        let lc = make_lifecycle();
        lc.set_remote_shard_metrics(HashMap::from([(b"reported".to_vec(), (1_000, 1))]));
        lc.set_local_shard_metrics(HashMap::from([(b"unreported".to_vec(), (8_192, 0))]));
        let merged = lc.merged_shard_metrics();
        assert_eq!(
            merged.get(b"unreported".as_ref()),
            Some(&(8_192, 0)),
            "a local row fills in a filter the archive lacks (local-row-fills-in)"
        );
        assert_eq!(merged.get(b"reported".as_ref()), Some(&(1_000, 1)));
    }
}

#[cfg(test)]
mod proposal_loop_tests {
    use super::*;

    use quil_types::consensus::{
        ProverAllocationInfo, ProverInfo, ProverShardSummary, ProverStatus,
    };

    use crate::halt_state::HaltState;
    use crate::test_support::TestProverRegistry;
    use crate::worker::{WorkerInfo, WorkerManager};
    use crate::worker_allocator::{WorkerAllocator, JOIN_COOLDOWN_FRAMES};

    /// Local alias — `TestProverRegistry` is the shared crate-wide
    /// mock; the existing tests refer to it by this name.
    type ConfigurableRegistry = TestProverRegistry;

    /// Local alias — `TestWorkerManager` is the shared mock.
    type ConfigurableWorkerManager = crate::test_support::TestWorkerManager;

    fn make_lifecycle(
        prover_address: Vec<u8>,
        wm: Arc<dyn WorkerManager>,
        reg: Arc<dyn ProverRegistry>,
    ) -> Arc<ProverLifecycle> {
        let allocator = Arc::new(WorkerAllocator::new(
            wm,
            reg.clone(),
            prover_address.clone(),
        ));
        let halt = Arc::new(HaltState::new());
        let current_frame = crate::current_frame::CurrentFrame::new();
        // Seed `frame_seen` for the test harness — production
        // advances current_frame via the BlossomSub recv path
        // before any `evaluate` call lands. Tests bypass that
        // path, so we observe a sentinel here to keep the gate
        // open. Subsequent test-driven evaluates advance it
        // naturally inside `CurrentFrame`'s monotonic `fetch_max`.
        current_frame.observe(1);
        let lifecycle = Arc::new(ProverLifecycle::new(
            prover_address,
            allocator,
            halt,
            current_frame,
            Strategy::RewardGreedy,
        ));
        lifecycle.set_confirm_window_frames(2);
        lifecycle.set_sync_complete();
        // Seed byte-sizes from the registry's summaries. Tests
        // typically `set_summaries` before constructing the
        // lifecycle, so this captures their intent.
        seed_sizes_from_registry(&lifecycle, reg.as_ref());
        lifecycle
    }

    /// Seed the lifecycle's per-filter byte-size map from the
    /// registry's summaries. Production wires this from the local
    /// hypergraph each frame; tests call it after `set_summaries`
    /// so the proposer's size-zero skip doesn't drop every shard.
    /// Each summary's `total_size` is reused as the byte-size hint
    /// (in tests it's just whatever the test wrote — fine).
    fn seed_sizes_from_registry(lc: &ProverLifecycle, reg: &dyn ProverRegistry) {
        use std::collections::HashMap;
        // Test helper — test `ConfigurableRegistry` ignores
        // frame_number for summaries.
        let _ = lc; // keep parameter used for future test-side gating
        let summaries = reg.get_prover_shard_summaries(0).unwrap_or_default();
        let sizes: HashMap<Vec<u8>, u64> = summaries
            .iter()
            .filter(|s| !s.filter.is_empty() && s.total_size > 0)
            .map(|s| (s.filter.clone(), s.total_size))
            .collect();
        // Use `set_remote_shard_sizes` (not `set_local_shard_sizes`) so the
        // `shard_info_loaded` gate flips to true. Tests simulate a
        // fully-synced node that has already consumed a GetAppShards
        // refresh; without this, every propose path short-circuits.
        lc.set_remote_shard_sizes(sizes);
    }

    fn idle_worker(core_id: u32) -> WorkerInfo {
        WorkerInfo {
            core_id,
            filter: vec![],
            available_storage: 0,
            total_storage: 0,
            manually_managed: false,
            pending_filter_frame: 0,
            allocated: false,
        }
    }

    fn allocated_worker(core_id: u32, filter: Vec<u8>) -> WorkerInfo {
        WorkerInfo {
            core_id,
            filter,
            available_storage: 0,
            total_storage: 0,
            manually_managed: false,
            pending_filter_frame: 0,
            allocated: true,
        }
    }

    fn alloc(filter: Vec<u8>, status: ProverStatus, join_frame: u64) -> ProverAllocationInfo {
        ProverAllocationInfo {
            status,
            confirmation_filter: filter,
            rejection_filter: vec![],
            join_frame_number: join_frame,
            leave_frame_number: 0,
            pause_frame_number: 0,
            resume_frame_number: 0,
            kick_frame_number: 0,
            // join_confirm 0 = genesis/no deferred-activation: an Active alloc
            // reads Active immediately (these tests run in epoch 0 and exercise
            // active/leave/surplus decisions, not the deferred-activation gate).
            join_confirm_frame_number: 0,
            join_reject_frame_number: 0,
            leave_confirm_frame_number: 0,
            leave_reject_frame_number: 0,
            // Far-future epoch = never epoch-expires. These tests isolate
            // join/leave/surplus/cooldown decisions from the orthogonal storage
            // re-confirm cycle, so an Active alloc reads Active at any eval frame.
            epoch: u64::MAX,
            last_active_frame_number: 0,
            last_signed_frame_number: 0,
            ring: 0,
            vertex_address: vec![],
        }
    }

    fn prover(address: Vec<u8>, allocations: Vec<ProverAllocationInfo>) -> ProverInfo {
        ProverInfo {
            public_key: vec![0xAA; 74],
            address,
            status: ProverStatus::Active,
            kick_frame_number: 0,
            allocations,
            available_storage: 1 << 30,
            seniority: 0,
            delegate_address: vec![],
        }
    }

    fn shard_summary(filter: Vec<u8>, active: u32) -> ProverShardSummary {
        let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
        if active > 0 {
            counts.insert(ProverStatus::Active, active);
        }
        ProverShardSummary {
            filter,
            status_counts: counts,
            total_size: 1_000_000,
        }
    }

    fn filter_bytes(byte: u8) -> Vec<u8> {
        vec![byte; 8]
    }

    fn count_proposed_joins(actions: &[LifecycleAction]) -> usize {
        actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeJoin { filters, .. } => Some(filters.len()),
                _ => None,
            })
            .sum()
    }

    fn count_rejects(actions: &[LifecycleAction]) -> usize {
        actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::RejectJoins { filters, .. } => Some(filters.len()),
                _ => None,
            })
            .sum()
    }

    fn count_proposed_leaves(actions: &[LifecycleAction]) -> usize {
        actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters.len()),
                _ => None,
            })
            .sum()
    }

    /// Collect the distinct shard filters a single `evaluate` cycle proposed
    /// joins for (across all `ProposeJoin` actions).
    fn proposed_join_filters(actions: &[LifecycleAction]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for a in actions {
            if let LifecycleAction::ProposeJoin { filters, .. } = a {
                out.extend(filters.iter().cloned());
            }
        }
        out
    }

    #[test]
    fn decision_evidence_distinguishes_coverage_from_membership_and_ring_defaults() {
        let frame = quil_types::consensus::epoch_length_frames();
        let filter = filter_bytes(0xA1);
        let mut allocation = alloc(filter.clone(), ProverStatus::Active, 1);
        allocation.epoch = quil_types::consensus::epoch_for_frame(frame);
        allocation.ring = 0;
        let summary = ProverShardSummary {
            filter: filter.clone(),
            total_size: 30,
            status_counts: HashMap::from([
                (ProverStatus::Active, 3),
                (ProverStatus::Joining, 20),
                (ProverStatus::Leaving, 7),
            ]),
        };
        let descriptor = ShardDescriptor {
            filter,
            size: 1000,
            ring: 0,
            shards: 2,
            active_on_ring: 3,
            total_active_joining: 23,
            active_count: 3,
            activating_count: 0,
        };
        let evidence = priority_evidence(
            &descriptor,
            Some(&summary),
            Some(&allocation),
            frame,
            10,
            &30.into(),
            None,
        );
        assert_eq!(evidence.active, 3);
        assert_eq!(evidence.joining, 20);
        assert_eq!(evidence.leaving, 7);
        assert_eq!(evidence.allocation_status.as_deref(), Some("Active"));
        assert_eq!(evidence.ring_source, "unknown_membership_rank");
        assert_eq!(evidence.world_bytes_source, "shard_size_snapshot");
        let missing = priority_evidence(&descriptor, None, None, frame, 10, &30.into(), None);
        assert!(missing.stored_ring.is_none());
        assert!(missing.allocation_epoch.is_none());
        assert_eq!(missing.ring_source, "summary_tail");
    }

    /// A leave confirm planned frame after frame logs its plan, action
    /// decision and repeat once, with the reason, and its end, not per frame.
    #[test]
    fn a_repeated_leave_confirm_logs_once_with_its_reason() {
        let held = filter_bytes(0xA1);
        let address = vec![0xCD; 32];
        for (active, reason) in [
            (2, "keeps at most 4 active provers"),
            (53, "does not show its outcome yet"),
        ] {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(manual_worker(1, held.clone()));
            let reg = Arc::new(ConfigurableRegistry::new());
            let mut leaving = alloc(held.clone(), ProverStatus::Leaving, 10);
            leaving.leave_frame_number = 10;
            reg.set_prover(prover(address.clone(), vec![leaving]));
            reg.set_summaries(vec![shard_summary(held.clone(), active)]);
            let lc = make_lifecycle(
                address.clone(),
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            let mut logged = String::new();
            for frame in 720..730 {
                lc.set_prover_root_verified_frame(frame);
                let (actions, lines) = evaluate_logged(&lc, frame, reg.as_ref(), wm.as_ref());
                assert!(
                    actions.iter().any(|a| matches!(a, LifecycleAction::ConfirmLeaves { filters, .. } if filters.contains(&held))),
                    "{actions:?}"
                );
                let planned = actions
                    .iter()
                    .find(|a| matches!(a, LifecycleAction::ConfirmLeaves { .. }))
                    .unwrap();
                assert_eq!(lc.action_is_new(planned), frame == 720, "{frame}");
                assert_eq!(
                    lc.plan_repeats_filters(std::slice::from_ref(&held)),
                    frame > 720
                );
                logged.push_str(&lines);
            }
            let count = |text: &str| logged.matches(text).count();
            assert_eq!(count("lifecycle plan prepared"), 1, "{logged}");
            assert_eq!(count("lifecycle leave decision causes"), 1, "{logged}");
            assert_eq!(count("the plan repeats until"), 1, "{logged}");
            let began = logged
                .lines()
                .find(|l| l.contains("the plan repeats until"))
                .unwrap();
            assert!(began.contains(" INFO "), "{began}");
            assert!(began.contains(reason), "{reason} in {began}");
            assert!(began.contains(&hex::encode(&held)), "{began}");

            reg.set_prover(prover(
                address.clone(),
                vec![alloc(held.clone(), ProverStatus::Active, 10)],
            ));
            lc.set_prover_root_verified_frame(730);
            let (_, lines) = evaluate_logged(&lc, 730, reg.as_ref(), wm.as_ref());
            assert_eq!(
                lines.matches("the plan no longer repeats").count(),
                1,
                "{lines}"
            );
        }
    }

    /// A worker manager whose workers cannot be listed, so every evaluation
    /// fails once past its readiness gates.
    struct UnlistableWorkers;

    impl WorkerManager for UnlistableWorkers {
        fn set_worker_filter(&self, _: u32, _: &[u8], _: bool) -> Result<()> {
            Ok(())
        }
        fn deallocate_worker(&self, _: u32) -> Result<()> {
            Ok(())
        }
        fn check_workers_connected(&self) -> Result<Vec<u32>> {
            Ok(Vec::new())
        }
        fn range_workers(&self) -> Result<Vec<WorkerInfo>> {
            Err(quil_types::error::QuilError::Store(
                "workers unreadable".into(),
            ))
        }
        fn respawn_worker(&self, _: u32, _: &[u8]) -> Result<()> {
            Ok(())
        }
    }

    /// A worker manager whose workers cannot be listed until `gate` is free.
    /// It keeps the default `draining_workers`, which lists the workers, as
    /// the node's managers do.
    struct GatedWorkers {
        gate: std::sync::Mutex<()>,
    }

    impl WorkerManager for GatedWorkers {
        fn set_worker_filter(&self, _: u32, _: &[u8], _: bool) -> Result<()> {
            Ok(())
        }
        fn deallocate_worker(&self, _: u32) -> Result<()> {
            Ok(())
        }
        fn check_workers_connected(&self) -> Result<Vec<u32>> {
            Ok(Vec::new())
        }
        fn range_workers(&self) -> Result<Vec<WorkerInfo>> {
            let _wait = self.gate.lock().unwrap_or_else(|e| e.into_inner());
            Err(quil_types::error::QuilError::Store("unreadable".into()))
        }
        fn respawn_worker(&self, _: u32, _: &[u8]) -> Result<()> {
            Ok(())
        }
    }

    /// Run one evaluation on a thread carrying a master-task probe while the
    /// caller holds what it waits on. Returns the section the watchdog would
    /// name once it shows `expected` (else the last seen, after 10 s) and the
    /// evaluation's thread; the caller releases the wait, joins, then
    /// asserts, so a failed assertion poisons nothing the thread waits on.
    fn section_named_while_blocked(
        lc: Arc<ProverLifecycle>,
        wm: Arc<dyn WorkerManager>,
        reg: Arc<TestProverRegistry>,
        expected: &str,
    ) -> (Option<&'static str>, std::thread::JoinHandle<()>) {
        use quil_types::thread_probe::{install, ThreadProbe};
        lc.set_prover_root_verified_frame(100);
        let probe = ThreadProbe::new();
        let on_thread = probe.clone();
        let worker = std::thread::spawn(move || {
            let _installed = install(on_thread);
            let _ = lc.evaluate(100, 50_000, reg.as_ref(), wm.as_ref());
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut seen = None;
        while std::time::Instant::now() < deadline {
            seen = probe.snapshot().section.map(|m| m.section.label());
            if seen == Some(expected) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        (seen, worker)
    }

    /// An evaluation waiting for the evaluation lock another thread holds is
    /// marked as that wait, not as the unmarked evaluation around it.
    #[test]
    fn an_evaluation_waiting_for_its_lock_is_marked() {
        let address = vec![0xCD; 32];
        let wm: Arc<dyn WorkerManager> = Arc::new(UnlistableWorkers);
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(address.clone(), Vec::new()));
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        let expected = "prover lifecycle evaluation lock wait";
        let held = lc.evaluation_lock.lock().unwrap();
        let (seen, worker) = section_named_while_blocked(lc.clone(), wm, reg, expected);
        drop(held);
        worker.join().unwrap();
        assert_eq!(
            seen,
            Some(expected),
            "the blocked evaluation names its wait"
        );
    }

    /// An evaluation waiting for the registry's lifecycle view is marked.
    #[test]
    fn an_evaluation_waiting_for_the_registry_view_is_marked() {
        let address = vec![0xCD; 32];
        let wm: Arc<dyn WorkerManager> = Arc::new(UnlistableWorkers);
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(address.clone(), Vec::new()));
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        let expected = "prover registry lifecycle view";
        let held = reg.hold_provers();
        let (seen, worker) = section_named_while_blocked(lc, wm, reg.clone(), expected);
        drop(held);
        worker.join().unwrap();
        assert_eq!(
            seen,
            Some(expected),
            "the blocked evaluation names its wait"
        );
    }

    /// An evaluation waiting for the worker manager is marked. Its first
    /// read is the drained-worker retirement's, before any gate.
    #[test]
    fn an_evaluation_waiting_for_the_worker_read_is_marked() {
        let address = vec![0xCD; 32];
        let gated = Arc::new(GatedWorkers {
            gate: std::sync::Mutex::new(()),
        });
        let wm: Arc<dyn WorkerManager> = gated.clone();
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(address.clone(), Vec::new()));
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        let expected = "worker manager read";
        let held = gated.gate.lock().unwrap();
        let (seen, worker) = section_named_while_blocked(lc, wm, reg, expected);
        drop(held);
        worker.join().unwrap();
        assert_eq!(
            seen,
            Some(expected),
            "the blocked evaluation names its wait"
        );
    }

    /// Evaluations that keep failing decide no joins, confirms or leaves; the
    /// operator sees one warning once three frames in a row failed, with the
    /// frame and the error, not one line per frame.
    #[test]
    fn failing_evaluations_warn_once_after_three_frames() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _guard = logs.install();
        let address = vec![0xCD; 32];
        let wm: Arc<dyn WorkerManager> = Arc::new(UnlistableWorkers);
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(address.clone(), Vec::new()));
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        for frame in 100..106 {
            lc.set_prover_root_verified_frame(frame);
            assert!(lc
                .evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                .is_err());
        }
        let warns = logs.lines_with("prover lifecycle evaluation failing");
        assert_eq!(warns.len(), 1, "{warns:?}");
        assert!(
            warns[0].contains("frame=102") && warns[0].contains("workers unreadable"),
            "{}",
            warns[0]
        );
        assert!(
            warns[0].contains("scope") && warns[0].contains("report"),
            "{}",
            warns[0]
        );
    }

    #[test]
    fn confirmed_ring_protects_an_early_high_reward_holding() {
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let alternative = filter_bytes(0xA2);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut holding = alloc(held.clone(), ProverStatus::Active, 10);
        holding.ring = 1;
        reg.set_prover(prover(address.clone(), vec![holding]));
        reg.set_summaries(vec![
            shard_summary(held.clone(), 53),
            shard_summary(alternative.clone(), 8),
        ]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        lc.set_remote_shard_metrics(HashMap::from([
            (held, (1_000_000, 100)),
            (alternative, (1_000_000, 100)),
        ]));
        lc.set_prover_root_verified_frame(100);
        let actions = lc.evaluate(100, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
        assert_eq!(
            count_proposed_leaves(&actions),
            0,
            "our ring 1 earns as much as the alternative; actions={actions:?}"
        );
    }

    #[test]
    fn data_shard_counts_prevent_a_false_reward_upgrade() {
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let alternative = filter_bytes(0xA2);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(held.clone(), ProverStatus::Active, 10)],
        ));
        reg.set_summaries(vec![
            shard_summary(held.clone(), 8),
            shard_summary(alternative.clone(), 8),
        ]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        lc.set_remote_shard_metrics(HashMap::from([
            (held, (1_000_000, 1)),
            (alternative, (100_000_000, 1_000_000)),
        ]));
        lc.set_prover_root_verified_frame(100);
        let actions = lc.evaluate(100, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
        assert_eq!(
            count_proposed_leaves(&actions),
            0,
            "larger bytes do not imply higher per-worker rewards; actions={actions:?}"
        );
    }

    /// One held seat and one free worker; `unheld` is a live shard the node
    /// is not on.
    fn one_free_worker_beside_a_held_seat(
        held: &[u8],
        unheld: &[u8],
    ) -> (
        Arc<ConfigurableWorkerManager>,
        Arc<ConfigurableRegistry>,
        Arc<ProverLifecycle>,
    ) {
        let address = vec![0xCD; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.to_vec()));
        wm.add(idle_worker(2));
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(held.to_vec(), ProverStatus::Active, 10)],
        ));
        reg.set_summaries(vec![
            shard_summary(held.to_vec(), 8),
            shard_summary(unheld.to_vec(), 8),
        ]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        (wm, reg, lc)
    }

    /// A shard this node stores no data for has a local row of nominal size
    /// and no data shards. The archive's row for it decides: otherwise the
    /// reward-greedy filter drops the shard and the free worker stays idle.
    #[test]
    fn a_nominal_local_row_keeps_an_unheld_shard_a_join_candidate() {
        let held = filter_bytes(0xA1);
        let unheld = filter_bytes(0xA2);
        let (wm, reg, lc) = one_free_worker_beside_a_held_seat(&held, &unheld);
        lc.set_remote_shard_metrics(HashMap::from([
            (held, (1_000_000, 1)),
            (unheld.clone(), (100_000_000, 4)),
        ]));
        lc.set_local_shard_metrics(HashMap::from([(unheld.clone(), (90 * 4096, 0))]));
        lc.set_prover_root_verified_frame(100);
        let actions = lc.evaluate(100, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
        assert_eq!(
            proposed_join_filters(&actions),
            vec![unheld],
            "the unheld shard stays a join candidate (unheld-candidate-kept); actions={actions:?}"
        );
    }

    /// Free workers with every candidate filtered out log one line with the
    /// count each filter dropped (the candidate snapshot logs only a
    /// non-empty list); an unchanged state does not repeat it.
    #[test]
    fn free_workers_without_a_join_candidate_log_why() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _guard = logs.install();
        let held = filter_bytes(0xA1);
        let unheld = filter_bytes(0xA2);
        let (wm, reg, lc) = one_free_worker_beside_a_held_seat(&held, &unheld);
        lc.set_remote_shard_metrics(HashMap::from([
            (held, (1_000_000, 1)),
            (unheld, (100_000_000, 0)),
        ]));
        let line = "no join candidate: free workers stay idle";
        lc.set_prover_root_verified_frame(100);
        let actions = lc.evaluate(100, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
        assert!(proposed_join_filters(&actions).is_empty(), "{actions:?}");
        let lines = logs.lines_with(line);
        assert_eq!(
            lines.len(),
            1,
            "free workers with no join candidate log why (empty-candidates-line): {lines:?}"
        );
        for field in [
            "free_workers=1",
            "live_shards=2",
            "held_or_rejoin_blocked=1",
            "built=1",
            "no_data_shards=1",
        ] {
            assert!(lines[0].contains(field), "{field} missing: {}", lines[0]);
        }
        lc.set_prover_root_verified_frame(101);
        lc.evaluate(101, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
        assert_eq!(
            logs.lines_with(line).len(),
            1,
            "an unchanged state logs no second line (empty-candidates-bounded)"
        );
    }

    #[test]
    fn a_join_reserved_this_cycle_cannot_also_fund_a_leave() {
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let alternative = filter_bytes(0xA2);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        wm.add(idle_worker(2));
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(held.clone(), ProverStatus::Active, 10)],
        ));
        reg.set_summaries(vec![
            shard_summary(held.clone(), 8),
            shard_summary(alternative.clone(), 8),
        ]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        lc.set_remote_shard_metrics(HashMap::from([
            (held, (1_000_000, 1)),
            (alternative.clone(), (100_000_000, 1)),
        ]));
        for frame in [100, 101] {
            lc.set_prover_root_verified_frame(frame);
            let actions = lc
                .evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap();
            if frame == 100 {
                assert_eq!(proposed_join_filters(&actions), vec![alternative.clone()]);
            }
            assert_eq!(
                count_proposed_leaves(&actions),
                0,
                "pending join already reserves the reward opportunity; actions={actions:?}"
            );
        }
        // Without the reserved destination, a genuinely superior alternative
        // must still justify leaving when no worker is free to take it.
        wm.set_worker_filter(2, &filter_bytes(0xA3), true).unwrap();
        let frame = 100 + JOIN_FILTER_COOLDOWN_FRAMES;
        lc.set_prover_root_verified_frame(frame);
        let actions = lc
            .evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(
            count_proposed_leaves(&actions),
            1,
            "expired reservation releases the destination; actions={actions:?}"
        );
    }

    #[test]
    fn a_favorable_pending_leave_is_rejected_at_its_window() {
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let better_held = filter_bytes(0xA2);
        let available = filter_bytes(0xA3);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        wm.add(allocated_worker(2, better_held.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut leaving = alloc(held.clone(), ProverStatus::Leaving, 10);
        leaving.ring = 1;
        leaving.leave_frame_number = 10;
        reg.set_prover(prover(
            address.clone(),
            vec![
                leaving,
                alloc(better_held.clone(), ProverStatus::Active, 10),
            ],
        ));
        reg.set_summaries(vec![
            shard_summary(held.clone(), 53),
            shard_summary(better_held.clone(), 59),
            shard_summary(available.clone(), 8),
        ]);
        let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
        lc.set_remote_shard_metrics(HashMap::from([
            (held.clone(), (1_000_000, 1)),
            (better_held, (100_000_000, 1)),
            (available.clone(), (100_000, 1)),
        ]));
        lc.set_prover_root_verified_frame(720);
        let actions = lc.evaluate(720, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
        assert!(actions.iter().any(|a| matches!(a, LifecycleAction::RejectLeaves { filters, .. } if filters.contains(&held))), "keep a profitable holding despite a richer shard we already hold; actions={actions:?}");
        assert!(!actions.iter().any(|a| matches!(a, LifecycleAction::ConfirmLeaves { filters, .. } if filters.contains(&held))));
        // A genuinely better, unreserved destination still confirms the leave.
        // A fresh lifecycle without this request's saved rejection provides
        // the upgrade control; an accepted rejection is now stable.
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        lc.set_prover_root_verified_frame(720);
        lc.set_remote_shard_metrics(HashMap::from([
            (held.clone(), (1_000_000, 1)),
            (available, (100_000_000, 1)),
        ]));
        let actions = lc.evaluate(720, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
        assert!(actions.iter().any(|a| matches!(a, LifecycleAction::ConfirmLeaves { filters, .. } if filters.contains(&held))), "genuine upgrades remain possible; actions={actions:?}");
    }

    /// A seat the orphan sweep left after it missed its epoch renewal can
    /// have a free worker bound to it before its leave's confirm window. The
    /// score rule must not reject that leave for want of a better
    /// destination: rejection restores a stale seat whose renewal the
    /// worker cannot make. Only a worker seen unable to host lets the leave
    /// stand: a seat that was current when it left is still kept for its
    /// score, and so is one whose worker is able to host (refused only for
    /// its seat) or not observed.
    #[test]
    fn a_lapsed_seats_leave_is_confirmed_though_a_worker_rebinds() {
        use quil_types::proto::node::WorkerExecution;

        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let better_held = filter_bytes(0xA2);
        let available = filter_bytes(0xA3);
        // A worker's answer: its report, made `age_ms` ago, or why it gave none.
        let reported = |state: &str, blocker: &str, age_ms: u64| {
            Ok::<_, &'static str>(Some(WorkerExecution {
                state: state.into(),
                blocker: blocker.into(),
                observed_unix_ms: crate::worker_execution::now_ms() - age_ms,
                ..Default::default()
            }))
        };
        // (leaving seat's registered epoch, its worker's answer, confirmed)
        // The leave was proposed at frame 730, in epoch 1.
        for (epoch, answer, confirmed) in [
            (u64::MAX, Ok(None), false),
            (1, Ok(None), false),
            (0, Err("worker does not answer"), true),
            (0, reported("blocked", "state unavailable", 0), true),
            (0, reported("syncing", "staging shard data", 0), true),
            (
                0,
                reported("blocked", "committee admission unavailable", 0),
                false,
            ),
            (0, Ok(None), false),
            (
                0,
                reported("blocked", "state unavailable", 10 * 60 * 1000),
                false,
            ),
        ] {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(allocated_worker(1, held.clone()));
            wm.add(allocated_worker(2, better_held.clone()));
            match &answer {
                Err(reason) => wm.set_unanswered(1, &held, *reason),
                Ok(Some(execution)) => wm.set_execution(1, &held, execution.clone()),
                Ok(None) => {}
            }
            let reg = Arc::new(ConfigurableRegistry::new());
            let mut leaving = alloc(held.clone(), ProverStatus::Leaving, 10);
            leaving.ring = 1;
            leaving.leave_frame_number = 730;
            leaving.epoch = epoch;
            reg.set_prover(prover(
                address.clone(),
                vec![
                    leaving,
                    alloc(better_held.clone(), ProverStatus::Active, 10),
                ],
            ));
            reg.set_summaries(vec![
                shard_summary(held.clone(), 53),
                shard_summary(better_held.clone(), 59),
                shard_summary(available.clone(), 8),
            ]);
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.set_remote_shard_metrics(HashMap::from([
                (held.clone(), (1_000_000, 1)),
                (better_held.clone(), (100_000_000, 1)),
                (available.clone(), (100_000, 1)),
            ]));
            lc.set_prover_root_verified_frame(1440);
            let actions = lc
                .evaluate(1440, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap();
            let rejects = actions.iter().any(|a| matches!(a, LifecycleAction::RejectLeaves { filters, .. } if filters.contains(&held)));
            let confirms = actions.iter().any(|a| matches!(a, LifecycleAction::ConfirmLeaves { filters, .. } if filters.contains(&held)));
            assert_eq!(
                (confirms, rejects),
                (confirmed, !confirmed),
                "epoch {epoch}, answer {answer:?}: actions={actions:?}"
            );
        }
    }

    #[test]
    fn rejected_plan_does_not_consume_retry_cooldowns() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut active = alloc(held.clone(), ProverStatus::Active, 10);
        active.epoch = 1;
        // Inconsistent observation: the same filter is also a pending join.
        // The complete plan must reject this instead of publishing a leave
        // alongside a join decision. Then a corrected observation must retry
        // immediately, not wait on attempts that were never dispatched.
        reg.set_prover(prover(
            address.clone(),
            vec![
                active.clone(),
                alloc(held.clone(), ProverStatus::Joining, 10),
            ],
        ));
        reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
        let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
        lc.set_remote_shard_metrics(HashMap::from([(held.clone(), (0, 0))]));
        lc.set_prover_root_verified_frame(725);
        assert!(lc.evaluate(725, 50_000, reg.as_ref(), wm.as_ref()).is_err());
        assert_eq!(lc.allocator.last_join_attempt(), 0);
        assert_eq!(lc.allocator.last_reject_attempt(), 0);
        assert!(lc.last_leave_attempt.read().unwrap().is_empty());
        assert!(lc.last_join_attempt.read().unwrap().is_empty());
        reg.set_prover(prover(address, vec![active]));
        let actions = lc.evaluate(725, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
        assert_eq!(count_proposed_leaves(&actions), 1, "{actions:?}");
        assert_eq!(lc.allocator.last_join_attempt(), 725);
        assert_eq!(lc.last_leave_attempt.read().unwrap().get(&held), Some(&725));
    }

    /// A seat whose worker has gone an epoch without hosting the committee
    /// session that counts it, or without answering the node, is not renewed
    /// (decided 2026-10-18), nor one whose worker hosts it but has sent no
    /// vote for an epoch while the other members voted (decided 2026-10-22);
    /// a hosting worker, one that voted only a nullify, one silent while
    /// nobody votes, one whose build does not report its votes, one that
    /// gives no report, and a seat its session does not count renew as
    /// before.
    #[test]
    fn a_seat_whose_worker_never_hosts_its_session_is_not_renewed() {
        use quil_cw_consensus::handoff::Session;
        use quil_execution::global_intrinsic::handoff;
        use quil_execution::hypergraph_state::HypergraphState;
        use quil_types::crypto::Signer as _;
        use quil_types::proto::node::WorkerExecution;

        let _epoch = super::buckets_tests::epoch_length_guard();
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let global = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        global.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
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
        let signers: Vec<_> = (0..2)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let local_key = signers[0].public_key().to_vec();
        let mut members: Vec<Vec<u8>> = signers.iter().map(|s| s.public_key().to_vec()).collect();
        members.sort();
        let address = vec![0xCD; 32];
        // Sessions name full 32-byte shard filters.
        let held = vec![0xA1; 32];
        let outside = vec![0xA2; 32];
        let session = |filter: &Vec<u8>, members: Vec<Vec<u8>>| Session {
            chain_id: [7; 32],
            filter: filter.clone(),
            generation: 1,
            genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
            base_frame: 0,
            authorization: [0; 32],
            members,
        };
        commit(1);
        handoff::initialize(&state, 2, &session(&held, members)).unwrap();
        // `outside`'s session does not count this prover.
        handoff::initialize(
            &state,
            2,
            &session(&outside, vec![signers[1].public_key().to_vec()]),
        )
        .unwrap();
        commit(2);

        let report = |state: &str| WorkerExecution {
            state: state.into(),
            blocker: "predecessor state has not been recovered through its seal".into(),
            observed_unix_ms: crate::worker_execution::now_ms(),
            ..Default::default()
        };
        let renews = |actions: &[LifecycleAction], filter: &Vec<u8>| {
            actions.iter().any(|a|
            matches!(a, LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(filter)))
        };
        // A serving worker's own votes, whether the other members' reach it,
        // and how long its host has been silent by its own clock.
        let votes = |own: u64, others_voting: bool, silent_ms: u64| {
            let now = crate::worker_execution::now_ms();
            WorkerExecution {
                own_votes: Some(own),
                peer_votes: if others_voting { 90 } else { 0 },
                last_peer_vote_unix_ms: if others_voting { now } else { 0 },
                silent_ms,
                host_started_unix_ms: 2,
                engine_started_unix_ms: 1,
                ..report("serving")
            }
        };
        let epoch_ms =
            crate::provers::session_hosting::epoch_ms(quil_types::consensus::epoch_length_frames());
        // (worker report on `held`, whether `held` renews at 725); "serving"
        // is a build that does not report its votes.
        for (observed, renewed) in [
            (Some("blocked"), false),
            (Some("syncing"), false),
            (Some("serving"), true),
            (None, true),
            (Some("unanswered"), false),
            (Some("silent"), false),
            (Some("nullified once"), true),
            (Some("silent in an outage"), true),
            (Some("silent for minutes"), true),
        ] {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(allocated_worker(1, held.clone()));
            wm.add(allocated_worker(2, outside.clone()));
            match observed {
                Some("unanswered") => wm.set_unanswered(1, &held, "worker does not answer"),
                Some("silent") => wm.set_execution(1, &held, votes(0, true, epoch_ms)),
                Some("nullified once") => wm.set_execution(1, &held, votes(1, true, 0)),
                Some("silent in an outage") => {
                    wm.set_execution(1, &held, votes(0, false, epoch_ms))
                }
                // An epoch of GLOBAL frames observed in ten minutes of the
                // host's time: a catch-up, not an epoch of silence.
                Some("silent for minutes") => {
                    wm.set_execution(1, &held, votes(0, true, 10 * 60_000))
                }
                Some(state) => wm.set_execution(1, &held, report(state)),
                None => {}
            }
            wm.set_execution(2, &outside, report("blocked"));
            let reg = Arc::new(ConfigurableRegistry::new());
            // Confirmed for epoch 1: renewal for epoch 2 is due from frame 720.
            let due = |filter: &Vec<u8>| {
                let mut allocation = alloc(filter.clone(), ProverStatus::Active, 10);
                allocation.epoch = 1;
                allocation
            };
            reg.set_prover(ProverInfo {
                public_key: local_key.clone(),
                ..prover(address.clone(), vec![due(&held), due(&outside)])
            });
            reg.set_summaries(vec![
                shard_summary(held.clone(), 50),
                shard_summary(outside.clone(), 50),
            ]);
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.allocator.set_session_authority(global.clone());
            // Observed from frame 5 (not yet due) every settle period, then
            // when renewal is due, an epoch later.
            lc.set_prover_root_verified_frame(5);
            let early = lc.evaluate(5, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
            assert!(!renews(&early, &held), "{early:?}");
            for frame in (65..725).step_by(60) {
                lc.set_prover_root_verified_frame(frame);
                lc.evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                    .unwrap();
            }
            lc.set_prover_root_verified_frame(725);
            let actions = lc.evaluate(725, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
            assert_eq!(
                renews(&actions, &held),
                renewed,
                "{observed:?}: {actions:?}"
            );
            assert!(
                renews(&actions, &outside),
                "a seat its session does not count owes no hosting: {actions:?}"
            );
            assert_eq!(
                count_proposed_leaves(&actions),
                0,
                "a withheld renewal is not a leave: {actions:?}"
            );
            if !renewed {
                // Hosting again renews it; a silent worker's, once it votes.
                wm.set_execution(
                    1,
                    &held,
                    if observed == Some("silent") {
                        votes(1, true, 0)
                    } else {
                        report("serving")
                    },
                );
                lc.set_prover_root_verified_frame(730);
                let late = lc.evaluate(730, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
                assert!(renews(&late, &held), "{late:?}");
            }
        }
    }

    /// A member seat whose worker cannot host its committee session while
    /// it replays its shard from an archive and gains on the shard's head
    /// renews rather than lapsing, for one more epoch (decided 2026-11-14):
    /// renewed once more, it is withheld when the next renewal falls due. A
    /// replay that stalls, falls behind or would not reach the head within
    /// that epoch, or a start refused on anything but the shard state, is
    /// withheld when due as before.
    #[test]
    fn a_member_seat_whose_replay_catches_up_renews_for_one_more_epoch() {
        use quil_cw_consensus::handoff::Session;
        use quil_execution::global_intrinsic::handoff;
        use quil_execution::hypergraph_state::HypergraphState;
        use quil_types::crypto::Signer as _;
        use quil_types::proto::node::{ShardRecovery, WorkerExecution};

        let _epoch = super::buckets_tests::epoch_length_guard();
        let epoch = quil_types::consensus::epoch_length_frames();
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let global = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        global.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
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
        let signers: Vec<_> = (0..2)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let local_key = signers[0].public_key().to_vec();
        let mut members: Vec<Vec<u8>> = signers.iter().map(|s| s.public_key().to_vec()).collect();
        members.sort();
        let address = vec![0xCD; 32];
        let held = vec![0xA1; 32];
        commit(1);
        handoff::initialize(
            &state,
            2,
            &Session {
                chain_id: [7; 32],
                filter: held.clone(),
                generation: 1,
                genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
                base_frame: 0,
                authorization: [0; 32],
                members,
            },
        )
        .unwrap();
        commit(2);

        // The worker's report: its start refused on `blocker`, its last
        // archive replay at shard frame `reached` with the archive tip `tip`.
        let replaying = |blocker: &str, (reached, tip): (u64, u64)| {
            let now = crate::worker_execution::now_ms();
            WorkerExecution {
                state: "blocked".into(),
                blocker: blocker.into(),
                observed_unix_ms: now,
                recovery: Some(ShardRecovery {
                    last_outcome: format!(
                        "replayed to frame {reached} (archive tip {tip}, committed tip none)"
                    ),
                    last_outcome_unix_ms: now,
                    ..Default::default()
                }),
                ..Default::default()
            }
        };
        let renews = |actions: &[LifecycleAction]| {
            actions.iter().any(|a|
            matches!(a, LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(&held)))
        };
        let unrecovered = "predecessor state unrecovered";
        // Shard frames replayed and the archive tip at each GLOBAL frame.
        // Gaining half a frame a GLOBAL frame until the renewal falls due,
        // about 140 frames behind then, it would reach the head about 280
        // frames later, within the epoch the deferral may last; then it
        // creeps, still behind when the next renewal falls due.
        let due = epoch + 5;
        let tip = |frame: u64| 10_000 + epoch / 2 + 140 + frame / 2;
        let gaining = |frame: u64| match frame.checked_sub(due) {
            None | Some(0) => (10_000 + frame, tip(frame)),
            Some(since) => (10_000 + due + since / 10, tip(due) + since / 20),
        };
        let slow = |frame: u64| (10_000 + frame, 11_000 + frame / 2);
        let stalled = |_: u64| (10_000, 11_000);
        let falling = |frame: u64| (10_000 + frame, 11_000 + 2 * frame);
        type Pace<'a> = &'a dyn Fn(u64) -> (u64, u64);
        let cases: [(&str, &str, Pace, bool); 6] = [
            ("gaining", unrecovered, &gaining, true),
            ("too slow for the cap", unrecovered, &slow, false),
            ("stalled", unrecovered, &stalled, false),
            ("falling", unrecovered, &falling, false),
            (
                "refused otherwise",
                crate::worker_execution::STORAGE_WRITE_FAILED,
                &gaining,
                false,
            ),
            (
                "refused on no named wait",
                "consensus startup unavailable",
                &gaining,
                false,
            ),
        ];
        for (case, blocker, pace, deferred) in cases {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(allocated_worker(1, held.clone()));
            let reg = Arc::new(ConfigurableRegistry::new());
            // Confirmed for `confirmed`: the next renewal is due from the
            // first frame of that epoch.
            let confirm = |confirmed: u64| {
                let mut allocation = alloc(held.clone(), ProverStatus::Active, 10);
                allocation.epoch = confirmed;
                reg.set_prover(ProverInfo {
                    public_key: local_key.clone(),
                    ..prover(address.clone(), vec![allocation])
                });
            };
            confirm(1);
            reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.allocator.set_session_authority(global.clone());
            let evaluate = |frame: u64| {
                wm.set_execution(1, &held, replaying(blocker, pace(frame)));
                lc.set_prover_root_verified_frame(frame);
                lc.evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                    .unwrap()
            };
            // Observed from frame 5 every settle period; renewal is due from
            // frame `epoch`.
            for frame in (5..epoch).step_by(60) {
                evaluate(frame);
            }
            let at_due = evaluate(due);
            // The panic's first word names the expected outcome.
            let missed = if deferred {
                "deferral_not_applied"
            } else {
                "deferred_when_not_catching_up"
            };
            assert_eq!(renews(&at_due), deferred, "{missed}: {case}: {at_due:?}");
            assert_eq!(count_proposed_leaves(&at_due), 0, "{case}: {at_due:?}");
            if !deferred {
                continue;
            }
            // The renewal lands; the next falls due an epoch later.
            for frame in (epoch + 65..2 * epoch).step_by(60) {
                evaluate(frame);
            }
            confirm(2);
            let next = evaluate(2 * epoch + 5);
            assert!(
                !renews(&next),
                "cap_not_applied: {case}: renewed a second epoch: {next:?}"
            );
        }
    }

    /// The head a replay gains on is also the frame this node's GLOBAL
    /// state committed the shard to: a worker whose own view stopped at an
    /// old committed tip reports its replay gaining on a head that does not
    /// move, while the shard grows as fast as it replays. Its member seat
    /// is withheld when due, not deferred.
    #[test]
    fn a_member_seat_whose_worker_view_lags_is_withheld() {
        use quil_cw_consensus::handoff::{Checkpoint, Session};
        use quil_execution::global_intrinsic::handoff;
        use quil_execution::hypergraph_state::HypergraphState;
        use quil_types::crypto::Signer as _;
        use quil_types::proto::node::{ShardRecovery, WorkerExecution};

        let _epoch = super::buckets_tests::epoch_length_guard();
        let epoch = quil_types::consensus::epoch_length_frames();
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let global = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        global.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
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
        let signers: Vec<_> = (0..2)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let local_key = signers[0].public_key().to_vec();
        let mut members: Vec<Vec<u8>> = signers.iter().map(|s| s.public_key().to_vec()).collect();
        members.sort();
        let address = vec![0xCD; 32];
        let held = vec![0xA1; 32];
        commit(1);
        let session = Session {
            chain_id: [7; 32],
            filter: held.clone(),
            generation: 1,
            genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
            base_frame: 0,
            authorization: [0; 32],
            members,
        };
        handoff::initialize(&state, 2, &session).unwrap();
        commit(2);
        let id = session.id().unwrap();

        // Due at `due`, the replay would reach the worker's frozen head
        // half an epoch later, before the cap; this node's committed tip
        // stays as far ahead of the replay as at the first report.
        let due = epoch + 5;
        let reached = |frame: u64| 10_000 + frame;
        let frozen = 10_000 + due + epoch / 2;
        let committed = |frame: u64| frozen + frame;
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut allocation = alloc(held.clone(), ProverStatus::Active, 10);
        allocation.epoch = 1;
        reg.set_prover(ProverInfo {
            public_key: local_key,
            ..prover(address.clone(), vec![allocation])
        });
        reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        lc.allocator.set_session_authority(global.clone());
        let evaluate = |frame: u64| {
            let tip = Checkpoint {
                frame: committed(frame),
                view: committed(frame),
                digest: [0; 32],
                state_roots: [[0; 32]; 4],
                history_root: [0; 32],
            };
            handoff::record_session_tip(&state, frame, &id, &tip).unwrap();
            commit(frame);
            let now = crate::worker_execution::now_ms();
            wm.set_execution(
                1,
                &held,
                WorkerExecution {
                    state: "blocked".into(),
                    blocker: "predecessor state unrecovered".into(),
                    observed_unix_ms: now,
                    recovery: Some(ShardRecovery {
                        last_outcome: format!(
                            "replayed to frame {} (archive tip none, committed tip {frozen})",
                            reached(frame)
                        ),
                        last_outcome_unix_ms: now,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
            lc.set_prover_root_verified_frame(frame);
            lc.evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap()
        };
        for frame in (5..epoch).step_by(60) {
            evaluate(frame);
        }
        let at_due = evaluate(due);
        assert!(
            !at_due.iter().any(|a| matches!(a,
                LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(&held))),
            "lagging_view_gain: deferred on a worker's lagging view: {at_due:?}"
        );
    }

    /// While a GLOBAL state sync withholds the committed view, a seat's
    /// membership is unknown, not "outside its session": a renewal withheld
    /// for a worker that cannot host stays withheld, even when the worker
    /// now reports a refusal that only a seat outside its session would
    /// count as able to host.
    #[test]
    fn a_withheld_renewal_is_not_lifted_while_a_global_sync_withholds_membership() {
        use quil_cw_consensus::handoff::Session;
        use quil_execution::global_intrinsic::handoff;
        use quil_execution::hypergraph_state::HypergraphState;
        use quil_types::crypto::Signer as _;
        use quil_types::proto::node::WorkerExecution;

        let _epoch = super::buckets_tests::epoch_length_guard();
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let global = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        global.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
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
        let signers: Vec<_> = (0..2)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let local_key = signers[0].public_key().to_vec();
        let mut members: Vec<Vec<u8>> = signers.iter().map(|s| s.public_key().to_vec()).collect();
        members.sort();
        let address = vec![0xCD; 32];
        let held = vec![0xA1; 32];
        commit(1);
        handoff::initialize(
            &state,
            2,
            &Session {
                chain_id: [7; 32],
                filter: held.clone(),
                generation: 1,
                genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
                base_frame: 0,
                authorization: [0; 32],
                members,
            },
        )
        .unwrap();
        commit(2);

        let report = |blocker: &str| WorkerExecution {
            state: "blocked".into(),
            blocker: blocker.into(),
            observed_unix_ms: crate::worker_execution::now_ms(),
            ..Default::default()
        };
        let renews = |actions: &[LifecycleAction]| {
            actions.iter().any(|a|
            matches!(a, LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(&held)))
        };
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        wm.set_execution(
            1,
            &held,
            report("predecessor state has not been recovered through its seal"),
        );
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut due = alloc(held.clone(), ProverStatus::Active, 10);
        due.epoch = 1;
        reg.set_prover(ProverInfo {
            public_key: local_key,
            ..prover(address.clone(), vec![due])
        });
        reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        lc.allocator.set_session_authority(global.clone());
        for frame in std::iter::once(5).chain((65..=725).step_by(60)) {
            lc.set_prover_root_verified_frame(frame);
            let actions = lc
                .evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap();
            if frame == 725 {
                assert!(
                    !renews(&actions),
                    "a worker unable to host withholds its renewal: {actions:?}"
                );
            }
        }

        // An archive state sync of GLOBAL has installed its first chunk only,
        // on a node that then kept no committed view from before it, as after
        // a restart.
        let archive_address = [0xff; 32];
        let archive = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        for byte in 1..=3u8 {
            let location = quil_hypergraph::Location {
                app_address: archive_address,
                data_address: [byte; 32],
            };
            archive.add_vertex(&location, &[byte; 48]).unwrap();
        }
        archive.commit(1).unwrap();
        let (version, root) = archive.serve_forest_head(&archive_address, 0).unwrap();
        let reader = quil_hypergraph::testing::CrdtTreeReader {
            source: archive,
            shard_id: archive_address.to_vec(),
            phase: 0,
        };
        let mut plan = global
            .prepare_phase_sync(
                &reader,
                version,
                &archive_address,
                0,
                &[],
                Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
                None,
            )
            .unwrap();
        let (key, leaf) = plan.remaining()[0].clone();
        global
            .apply_sync_chunk(
                &mut plan,
                &[if leaf.is_some() {
                    vec![key[0]; 48]
                } else {
                    Vec::new()
                }],
            )
            .unwrap();
        assert!(!plan.remaining().is_empty());
        global.forget_whole_views_for_test();
        let error = handoff::CommittedView::capture(&global)
            .err()
            .expect("the view is withheld");
        assert!(handoff::global_sync_in_progress(&error), "{error}");

        // Outside its session this refusal would count as able to host.
        wm.set_execution(1, &held, report("committee admission unavailable"));
        for frame in [730, 790] {
            lc.set_prover_root_verified_frame(frame);
            let actions = lc
                .evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap();
            assert!(
                !renews(&actions),
                "frame {frame}: membership unknown lifts nothing: {actions:?}"
            );
        }
    }

    /// New joins wait while a worker has waited an epoch for a recovery turn,
    /// with one line at each change, and resume once it has not.
    #[test]
    fn joins_wait_for_a_recovery_backlog_and_resume_after_it() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(idle_worker(1));
        reg.set_summaries(
            (1..=4)
                .map(|byte| shard_summary(filter_bytes(byte), 1))
                .collect(),
        );
        reg.set_prover(prover(address.clone(), vec![]));
        let lifecycle = |wait: fn() -> std::time::Duration| {
            let lc = make_lifecycle(
                address.clone(),
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            *lc.recovery_wait.lock().unwrap() = wait;
            lc.set_prover_root_verified_frame(100);
            lc
        };
        let joins = |lc: &ProverLifecycle| {
            count_proposed_joins(&lc.evaluate(100, 1, reg.as_ref(), wm.as_ref()).unwrap())
        };
        let epoch = || {
            std::time::Duration::from_millis(crate::provers::session_hosting::epoch_ms(
                quil_types::consensus::epoch_length_frames(),
            ))
        };
        assert!(
            joins(&lifecycle(|| std::time::Duration::ZERO)) > 0,
            "no backlog: the node joins"
        );
        let just_under = || {
            std::time::Duration::from_millis(
                crate::provers::session_hosting::epoch_ms(
                    quil_types::consensus::epoch_length_frames(),
                ) - 1,
            )
        };
        assert!(
            joins(&lifecycle(just_under)) > 0,
            "a wait under an epoch holds no join"
        );
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _guard = logs.install();
        let lc = lifecycle(epoch);
        assert_eq!(
            joins(&lc),
            0,
            "a worker waited an epoch for a recovery turn and the node still joined a shard it \
             could not host in time"
        );
        assert_eq!(joins(&lc), 0, "and stays held");
        assert_eq!(logs.lines_with("new joins held").len(), 1, "one line");
        *lc.recovery_wait.lock().unwrap() = || std::time::Duration::ZERO;
        assert!(joins(&lc) > 0, "the hold ended with the backlog");
        assert_eq!(logs.lines_with("new joins resume").len(), 1, "one line");
    }

    /// A worker whose seat was withheld for sending no vote takes no new
    /// seats until it votes, restarts on that seat or four epochs pass
    /// (decided 2026-10-22): the seat lapses and is left, and joining again
    /// would cycle join, silence, lapse and leave. Released by the allocator,
    /// it reports nothing, so the hold expires; a restart of this node also
    /// releases it, a new engine on another seat does not.
    #[test]
    fn a_worker_withheld_for_silence_does_not_join_until_it_votes_or_restarts() {
        use crate::provers::session_hosting::{
            epoch_ms, settle_frames, Hold, Hosting, Instance, Seat, HELD_BACK_EPOCHS,
        };
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(idle_worker(1));
        reg.set_summaries(
            (1..=4)
                .map(|byte| shard_summary(filter_bytes(byte), 1))
                .collect(),
        );
        reg.set_prover(prover(address.clone(), vec![]));
        let lifecycle = || {
            let lc = make_lifecycle(
                address.clone(),
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            lc.set_prover_root_verified_frame(100);
            lc
        };
        let joins_at = |lc: &ProverLifecycle, frame: u64| {
            lc.set_prover_root_verified_frame(frame);
            count_proposed_joins(&lc.evaluate(frame, 1, reg.as_ref(), wm.as_ref()).unwrap())
        };
        let joins = |lc: &ProverLifecycle| joins_at(lc, 100);
        let epoch = quil_types::consensus::epoch_length_frames();
        let instance = Instance { engine: 1, host: 2 };
        let lapsed = vec![0xEE; 32];
        let hold = |lc: &ProverLifecycle| {
            let mut hosting = lc.session_hosting.lock().unwrap();
            let silent = Hosting::Silent {
                peer_votes: 3,
                silent_ms: epoch_ms(epoch),
            };
            for frame in (0..=epoch).step_by(settle_frames(epoch) as usize) {
                hosting.observe_votes(frame, epoch, &lapsed, 1, Seat::Member, &silent, instance);
            }
            assert!(matches!(
                hosting.withhold(&lapsed, epoch, epoch, None),
                Some(Hold::Unvoted(_))
            ));
        };
        let lc = lifecycle();
        hold(&lc);
        assert_eq!(joins(&lc), 0, "held back once its seat lapsed and was left");
        assert_eq!(joins(&lc), 0, "and stays held back");
        assert!(joins(&lifecycle()) > 0, "this node restarted");
        // The worker, unbound once the seat lapsed, is never observed again.
        let expires = epoch + HELD_BACK_EPOCHS * epoch;
        assert_eq!(joins_at(&lc, expires - 1), 0, "held back for four epochs");
        assert!(joins_at(&lc, expires) > 0, "the hold expired");

        let restarted = Instance { engine: 9, host: 0 };
        let lc = lifecycle();
        hold(&lc);
        lc.session_hosting.lock().unwrap().observe_votes(
            epoch + 1,
            epoch,
            &[0xEF; 32],
            1,
            Seat::Member,
            &Hosting::Hosting,
            restarted,
        );
        assert_eq!(
            joins(&lc),
            0,
            "a new engine on another seat is no restart of the withheld one"
        );
        lc.session_hosting.lock().unwrap().observe_votes(
            epoch + 1,
            epoch,
            &lapsed,
            1,
            Seat::Lapsed,
            &Hosting::Hosting,
            restarted,
        );
        assert!(joins(&lc) > 0, "its engine restarted on the withheld seat");

        let lc = lifecycle();
        hold(&lc);
        lc.session_hosting.lock().unwrap().observe_votes(
            epoch + 1,
            epoch,
            &[0xEF; 32],
            1,
            Seat::Member,
            &Hosting::Voting,
            instance,
        );
        assert!(joins(&lc) > 0, "it votes");
    }

    /// A free worker whose store stopped writing, held for its reopening,
    /// takes no new seat: a join would expire with its confirm left out and
    /// repeat for as long as the disk stays full. Once released, it joins.
    #[test]
    fn a_worker_whose_store_stopped_does_not_join() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(idle_worker(1));
        reg.set_summaries(
            (1..=4)
                .map(|byte| shard_summary(filter_bytes(byte), 1))
                .collect(),
        );
        reg.set_prover(prover(address.clone(), vec![]));
        let joins = || {
            let lc = make_lifecycle(
                address.clone(),
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            lc.set_prover_root_verified_frame(100);
            count_proposed_joins(&lc.evaluate(100, 1, reg.as_ref(), wm.as_ref()).unwrap())
        };
        quil_forest::storage_health::hold_store(quil_forest::StoreRole::Worker(1));
        let while_held = joins();
        quil_forest::storage_health::release_store(quil_forest::StoreRole::Worker(1));
        assert_eq!(while_held, 0, "a worker held for its store takes no seat");
        assert!(joins() > 0, "it joins once its store is back");
    }

    /// Authenticated GLOBAL state in which each filter's committee session
    /// has the given members.
    fn session_authority(
        sessions: &[(&Vec<u8>, Vec<Vec<u8>>)],
    ) -> Arc<quil_hypergraph::HypergraphCrdt> {
        use quil_cw_consensus::handoff::Session;
        use quil_execution::global_intrinsic::handoff;
        use quil_execution::hypergraph_state::HypergraphState;

        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let global = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        global.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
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
        commit(1);
        for (filter, members) in sessions {
            let mut members = members.clone();
            members.sort();
            handoff::initialize(
                &state,
                2,
                &Session {
                    chain_id: [7; 32],
                    filter: filter.to_vec(),
                    generation: 1,
                    genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
                    base_frame: 0,
                    authorization: [0; 32],
                    members,
                },
            )
            .unwrap();
        }
        commit(2);
        global
    }

    /// The leave of a seat withheld for silence stands although its worker
    /// could host: the score rule rejected it, and the seat came back silent
    /// every four epochs. Without the withholding the same leave is rejected.
    #[test]
    fn a_silent_seats_leave_is_confirmed_though_its_worker_could_host() {
        use crate::provers::session_hosting::{epoch_ms, Hosting, Instance, Seat};
        use quil_types::proto::node::WorkerExecution;

        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let better_held = filter_bytes(0xA2);
        let available = filter_bytes(0xA3);
        for withheld in [false, true] {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(allocated_worker(1, held.clone()));
            wm.add(allocated_worker(2, better_held.clone()));
            wm.set_execution(
                1,
                &held,
                WorkerExecution {
                    state: "blocked".into(),
                    blocker: "committee admission unavailable".into(),
                    observed_unix_ms: crate::worker_execution::now_ms(),
                    ..Default::default()
                },
            );
            let reg = Arc::new(ConfigurableRegistry::new());
            let mut leaving = alloc(held.clone(), ProverStatus::Leaving, 10);
            leaving.ring = 1;
            leaving.leave_frame_number = 730;
            leaving.epoch = 0;
            reg.set_prover(prover(
                address.clone(),
                vec![
                    leaving,
                    alloc(better_held.clone(), ProverStatus::Active, 10),
                ],
            ));
            reg.set_summaries(vec![
                shard_summary(held.clone(), 53),
                shard_summary(better_held.clone(), 59),
                shard_summary(available.clone(), 8),
            ]);
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.set_remote_shard_metrics(HashMap::from([
                (held.clone(), (1_000_000, 1)),
                (better_held.clone(), (100_000_000, 1)),
                (available.clone(), (100_000, 1)),
            ]));
            if withheld {
                let epoch = quil_types::consensus::epoch_length_frames();
                let mut hosting = lc.session_hosting.lock().unwrap();
                let silent = Hosting::Silent {
                    peer_votes: 7,
                    silent_ms: epoch_ms(epoch),
                };
                for frame in (0..=epoch).step_by(60) {
                    hosting.observe_votes(
                        frame,
                        epoch,
                        &held,
                        1,
                        Seat::Member,
                        &silent,
                        Instance::default(),
                    );
                }
                assert!(hosting.withhold(&held, epoch, epoch, None).is_some());
            }
            lc.set_prover_root_verified_frame(1440);
            let actions = lc
                .evaluate(1440, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap();
            let rejects = actions.iter().any(|a| {
                matches!(a, LifecycleAction::RejectLeaves { filters, .. } if filters.contains(&held))
            });
            let confirms = actions.iter().any(|a| {
                matches!(a, LifecycleAction::ConfirmLeaves { filters, .. } if filters.contains(&held))
            });
            assert_eq!(
                (confirms, rejects),
                (withheld, !withheld),
                "withheld {withheld}: {actions:?}"
            );
        }
    }

    /// A seat of this prover and another, whose worker's hosts have sent no
    /// vote since each session's start, 15 frames after each boundary,
    /// evaluated through to the second boundary, GLOBAL frame 1440: no one
    /// host lasted an epoch by then, the silence has. Whether it renewed
    /// there, with the lifecycle and an evaluation for later frames.
    fn silent_across_hosts_to_the_second_boundary(
        pinned: bool,
        halted: bool,
        active: u32,
    ) -> (
        bool,
        Arc<ProverLifecycle>,
        Box<dyn Fn(&ProverLifecycle, u64) -> bool>,
    ) {
        use quil_types::crypto::Signer as _;
        use quil_types::proto::node::WorkerExecution;

        let signers: Vec<_> = (0..2)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let [local, other] = [0, 1].map(|i| signers[i].public_key().to_vec());
        let address = vec![0xCD; 32];
        let held = vec![0xB5; 32];
        let authority = session_authority(&[(&held, vec![local.clone(), other])]);
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(ProverInfo {
            public_key: local,
            ..prover(
                address.clone(),
                vec![ProverAllocationInfo {
                    // Due from the second boundary.
                    epoch: 2,
                    ..alloc(held.clone(), ProverStatus::Active, 10)
                }],
            )
        });
        reg.set_summaries(vec![shard_summary(held.clone(), active)]);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(crate::worker::WorkerInfo {
            manually_managed: pinned,
            ..allocated_worker(1, held.clone())
        });
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        lc.allocator.set_session_authority(authority);
        let evaluate = move |lc: &ProverLifecycle, frame: u64| {
            let frame_ms = crate::provers::session_hosting::epoch_ms(720) / 720;
            let started = if frame < 735 { 15 } else { 735 };
            let now = crate::worker_execution::now_ms();
            wm.set_execution(
                1,
                &held,
                WorkerExecution {
                    state: "serving".into(),
                    observed_unix_ms: now,
                    own_votes: Some(0),
                    peer_votes: 90,
                    last_peer_vote_unix_ms: now,
                    silent_ms: (frame - started) * frame_ms,
                    host_started_unix_ms: started,
                    engine_started_unix_ms: 1,
                    ..Default::default()
                },
            );
            lc.set_prover_root_verified_frame(frame);
            let actions = lc
                .evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap();
            actions.iter().any(|a| {
                matches!(a, LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(&held))
            })
        };
        for frame in (15..720).step_by(60).chain((735..1440).step_by(60)) {
            evaluate(&lc, frame);
        }
        if halted {
            lc.halt_state().mark_halted(vec![0xB5; 32]);
        }
        (evaluate(&lc, 1440), lc, Box::new(evaluate))
    }

    /// Silent across the hosts of its rotating sessions, a seat is withheld
    /// at the boundary where that has lasted an epoch, and its worker takes
    /// no new seats, also just above the halt-risk count.
    #[test]
    fn a_seat_silent_across_its_session_hosts_is_withheld() {
        use crate::provers::session_hosting::{renewal_withheld, RenewalWithheld};
        let _epoch = super::buckets_tests::epoch_length_guard();
        let (renewed, lc, _) = silent_across_hosts_to_the_second_boundary(false, false, 50);
        assert!(!renewed);
        assert_eq!(
            renewal_withheld(&[0xB5; 32], 1440),
            Some(RenewalWithheld::Unvoted)
        );
        assert_eq!(
            lc.session_hosting.lock().unwrap().held_back(),
            std::collections::HashSet::from([1])
        );
    }

    #[test]
    fn a_silent_seat_just_above_the_halt_risk_count_is_withheld() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        assert!(!silent_across_hosts_to_the_second_boundary(false, false, 5).0);
    }

    #[test]
    fn a_silent_seat_at_the_halt_risk_count_renews() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        assert!(silent_across_hosts_to_the_second_boundary(false, false, 4).0);
    }

    #[test]
    fn a_pinned_silent_seat_renews() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        assert!(silent_across_hosts_to_the_second_boundary(true, false, 50).0);
    }

    #[test]
    fn a_silent_seat_renews_during_a_coverage_halt() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        assert!(silent_across_hosts_to_the_second_boundary(false, true, 50).0);
    }

    /// A seat already withheld for silence renews once a shield applies, and
    /// its worker takes seats again.
    #[test]
    fn a_withheld_silent_seat_renews_once_a_coverage_halt_begins() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let (renewed, lc, evaluate) = silent_across_hosts_to_the_second_boundary(false, false, 50);
        assert!(!renewed);
        assert!(!evaluate(&lc, 1441), "still withheld");
        lc.halt_state().mark_halted(vec![0xB5; 32]);
        assert!(evaluate(&lc, 1442));
        assert!(lc.session_hosting.lock().unwrap().held_back().is_empty());
    }

    /// A restart at a renewal boundary: five frames past the snapshot
    /// frame, thirty before the grace frame, sixty before the epoch's end.
    /// A seat whose worker hosted the session that counts it until the node
    /// stopped renews at the first evaluation after the start while the
    /// worker is still starting. Without the saved record the seat waits the
    /// settle period, which sixty frames before the epoch's end leaves no
    /// renewal window; a record older than a settle period at the first
    /// observation waits too.
    #[test]
    fn a_seat_hosted_until_a_restart_at_a_boundary_renews_without_the_settle_period() {
        use quil_types::crypto::Signer as _;
        use quil_types::proto::node::WorkerExecution;

        let _epoch = super::buckets_tests::epoch_length_guard();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        let signers: Vec<_> = (0..2)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let [local, other] = [0, 1].map(|i| signers[i].public_key().to_vec());
        let address = vec![0xCD; 32];
        let held = vec![0xB1; 32];
        let seated = session_authority(&[(&held, vec![local.clone(), other.clone()])]);
        let report = |state: &str| WorkerExecution {
            state: state.into(),
            blocker: "shard catch-up after the restart".into(),
            observed_unix_ms: crate::worker_execution::now_ms(),
            ..Default::default()
        };
        let renews = |actions: &[LifecycleAction]| {
            actions.iter().any(|a|
            matches!(a, LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(&held)))
        };
        // Registered through epoch 1: it renews for epoch 2 in epoch 1.
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(ProverInfo {
            public_key: local.clone(),
            ..prover(address.clone(), vec![renewing(held.clone())])
        });
        reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
        let workers = |state: &str| {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(allocated_worker(1, held.clone()));
            wm.set_execution(1, &held, report(state));
            wm
        };
        let started = |wm: &Arc<ConfigurableWorkerManager>,
                       db: Option<&Arc<quil_store::RocksDb>>| {
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.allocator.set_session_authority(seated.clone());
            if let Some(db) = db {
                lc.configure_leave_decision_store(db.clone()).unwrap();
            }
            lc
        };
        let evaluate = |lc: &ProverLifecycle, wm: &ConfigurableWorkerManager, frame: u64| {
            lc.set_prover_root_verified_frame(frame);
            lc.evaluate(frame, 50_000, reg.as_ref(), wm).unwrap()
        };
        let snapshot = quil_types::consensus::storage_snapshot_frame(2);
        let grace = snapshot + quil_types::consensus::storage_snapshot_grace();
        let end = quil_types::consensus::epoch_length_frames() * 2;
        let settle = crate::provers::session_hosting::settle_frames(
            quil_types::consensus::epoch_length_frames(),
        );
        assert!(
            end - 60 + settle >= end,
            "the settle period outlasts the epoch"
        );
        for restart in [snapshot + 5, grace - 30, end - 60] {
            let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
            let serving = workers("serving");
            let before = started(&serving, Some(&db));
            evaluate(&before, &serving, restart - 3);

            let starting = workers("syncing");
            let after = started(&starting, Some(&db));
            let actions = evaluate(&after, &starting, restart);
            assert!(
                renews(&actions),
                "settle_hold_not_skipped at {restart}: {actions:?}"
            );

            let unsaved = started(&starting, None);
            assert!(
                !renews(&evaluate(&unsaved, &starting, restart)),
                "without the record the seat waits at {restart}"
            );
            let late = started(&starting, Some(&db));
            assert!(
                !renews(&evaluate(&late, &starting, restart - 3 + settle + 1)),
                "stale_record_skipped_the_hold at {restart}"
            );
        }
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// After a restart, a seat the allocator binds to its worker only after
    /// the first evaluation still skips the settle period, and its saved
    /// record survives that evaluation for the next start.
    #[test]
    fn a_seat_bound_after_the_first_evaluation_after_a_restart_skips_the_settle_period() {
        use quil_types::crypto::Signer as _;
        use quil_types::proto::node::WorkerExecution;

        let _epoch = super::buckets_tests::epoch_length_guard();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        let signers: Vec<_> = (0..2)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let [local, other] = [0, 1].map(|i| signers[i].public_key().to_vec());
        let address = vec![0xCD; 32];
        let held = vec![0xB2; 32];
        let seated = session_authority(&[(&held, vec![local.clone(), other.clone()])]);
        let report = |state: &str| WorkerExecution {
            state: state.into(),
            blocker: "shard catch-up after the restart".into(),
            observed_unix_ms: crate::worker_execution::now_ms(),
            ..Default::default()
        };
        let renews = |actions: &[LifecycleAction]| {
            actions.iter().any(|a|
            matches!(a, LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(&held)))
        };
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(ProverInfo {
            public_key: local.clone(),
            ..prover(address.clone(), vec![renewing(held.clone())])
        });
        reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
        let started = |wm: &Arc<ConfigurableWorkerManager>, db: &Arc<quil_store::RocksDb>| {
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.allocator.set_session_authority(seated.clone());
            lc.configure_leave_decision_store(db.clone()).unwrap();
            lc
        };
        let evaluate = |lc: &ProverLifecycle, wm: &ConfigurableWorkerManager, frame: u64| {
            lc.set_prover_root_verified_frame(frame);
            lc.evaluate(frame, 50_000, reg.as_ref(), wm).unwrap()
        };
        let snapshot = quil_types::consensus::storage_snapshot_frame(2);
        let restart = snapshot + quil_types::consensus::storage_snapshot_grace() - 30;
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let serving = Arc::new(ConfigurableWorkerManager::new());
        serving.add(allocated_worker(1, held.clone()));
        serving.set_execution(1, &held, report("serving"));
        evaluate(&started(&serving, &db), &serving, restart - 3);

        // The first evaluation after the start sees the worker unbound.
        let starting = Arc::new(ConfigurableWorkerManager::new());
        starting.add(idle_worker(1));
        let after = started(&starting, &db);
        evaluate(&after, &starting, restart);
        starting.add(allocated_worker(1, held.clone()));
        starting.set_execution(1, &held, report("syncing"));
        let again = started(&starting, &db);
        assert!(
            renews(&evaluate(&after, &starting, restart + 3)),
            "unbound_seat_record_dropped: the seat bound after the first evaluation waits"
        );
        assert!(
            renews(&evaluate(&again, &starting, restart + 3)),
            "unbound_seat_record_dropped: the saved record was dropped"
        );
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A seat whose renewal was withheld because its worker cannot host
    /// stays lapsed while the worker still fails its shard state checks, and
    /// renews once only its seat keeps the worker out (2026-10-21: a lapsed
    /// seat renewed three frames later). After a restart, a member or lapsed
    /// seat whose worker cannot host waits out the settle period and is then
    /// withheld, while a hosting worker, an unobservable one and a seat not
    /// yet seated renew at once.
    #[test]
    fn a_seat_its_worker_cannot_host_stays_lapsed_across_lapse_and_restart() {
        use quil_types::crypto::Signer as _;
        use quil_types::proto::node::WorkerExecution;

        let _epoch = super::buckets_tests::epoch_length_guard();
        let signers: Vec<_> = (0..2)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let [local, other] = [0, 1].map(|i| signers[i].public_key().to_vec());
        let address = vec![0xCD; 32];
        let held = vec![0xB1; 32];
        let unseated = vec![0xB2; 32];
        // `held`'s session counts this prover until the seat lapses; no
        // session seats it on `unseated`.
        let seated = session_authority(&[
            (&held, vec![local.clone(), other.clone()]),
            (&unseated, vec![other.clone()]),
        ]);
        let left_out = session_authority(&[
            (&held, vec![other.clone()]),
            (&unseated, vec![other.clone()]),
        ]);
        let report = |state: &str, blocker: &str| WorkerExecution {
            state: state.into(),
            blocker: blocker.into(),
            observed_unix_ms: crate::worker_execution::now_ms(),
            ..Default::default()
        };
        let unable = || report("blocked", "state unavailable");
        let seat_only = || report("blocked", "committee admission unavailable");
        let renews = |actions: &[LifecycleAction], filter: &Vec<u8>| {
            actions.iter().any(|a|
            matches!(a, LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(filter)))
        };
        // Confirmed for these epochs: renewal is due from the epoch's first
        // frame and the seat lapses in the next.
        let reg = Arc::new(ConfigurableRegistry::new());
        let register = |held_epoch: u64, unseated_epoch: u64| {
            let allocation = |filter: &Vec<u8>, epoch: u64| ProverAllocationInfo {
                epoch,
                ..alloc(filter.clone(), ProverStatus::Active, 10)
            };
            reg.set_prover(ProverInfo {
                public_key: local.clone(),
                ..prover(
                    address.clone(),
                    vec![
                        allocation(&held, held_epoch),
                        allocation(&unseated, unseated_epoch),
                    ],
                )
            });
        };
        reg.set_summaries(vec![
            shard_summary(held.clone(), 50),
            shard_summary(unseated.clone(), 50),
        ]);
        let workers = |held_report: Option<WorkerExecution>| {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(allocated_worker(1, held.clone()));
            wm.add(allocated_worker(2, unseated.clone()));
            if let Some(report) = held_report {
                wm.set_execution(1, &held, report);
            }
            wm.set_execution(2, &unseated, unable());
            wm
        };
        let started = |wm: &Arc<ConfigurableWorkerManager>,
                       authority: &Arc<quil_hypergraph::HypergraphCrdt>| {
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.allocator.set_session_authority(authority.clone());
            lc
        };
        let evaluate = |lc: &ProverLifecycle, wm: &ConfigurableWorkerManager, frame: u64| {
            lc.set_prover_root_verified_frame(frame);
            let actions = lc.evaluate(frame, 50_000, reg.as_ref(), wm).unwrap();
            assert_eq!(count_proposed_leaves(&actions), 0, "{frame}: {actions:?}");
            actions
        };
        let settle = crate::provers::session_hosting::settle_frames(
            quil_types::consensus::epoch_length_frames(),
        );

        // An epoch as a member whose worker never hosts withholds the renewal.
        register(1, 1);
        let wm = workers(Some(unable()));
        let lc = started(&wm, &seated);
        evaluate(&lc, &wm, 5);
        let actions = evaluate(&lc, &wm, 725);
        assert!(
            !renews(&actions, &held) && renews(&actions, &unseated),
            "{actions:?}"
        );
        // The seat's worker reads the decision when its start is refused.
        use crate::provers::session_hosting::{renewal_withheld, RenewalWithheld};
        assert_eq!(
            renewal_withheld(&held, 725),
            Some(RenewalWithheld::Unhosted)
        );
        assert_eq!(renewal_withheld(&unseated, 725), None);
        // The seat lapses and the next session leaves it out.
        lc.allocator.set_session_authority(left_out.clone());
        let actions = evaluate(&lc, &wm, 1_445);
        assert!(
            !renews(&actions, &held),
            "a lapsed seat whose worker cannot host stays lapsed: {actions:?}"
        );
        assert_eq!(
            renewal_withheld(&held, 1_445),
            Some(RenewalWithheld::Unhosted)
        );
        wm.set_execution(1, &held, seat_only());
        let actions = evaluate(&lc, &wm, 1_450);
        assert!(
            renews(&actions, &held),
            "only its seat keeps the worker out: {actions:?}"
        );
        assert_eq!(renewal_withheld(&held, 1_450), None, "renewed");

        // A restart in the recovery epoch, the worker still unable: the
        // lapsed seat waits, then is withheld; the unseated one renews.
        register(1, 2);
        let wm = workers(Some(unable()));
        let lc = started(&wm, &left_out);
        let actions = evaluate(&lc, &wm, 1_500);
        assert!(
            !renews(&actions, &held) && renews(&actions, &unseated),
            "{actions:?}"
        );
        let actions = evaluate(&lc, &wm, 1_500 + settle);
        assert!(
            !renews(&actions, &held),
            "still unable after the settle period: {actions:?}"
        );
        wm.set_execution(1, &held, seat_only());
        assert!(renews(&evaluate(&lc, &wm, 1_501 + settle), &held));

        // A restart with the seat a member and due: a worker that cannot host
        // waits, then is withheld until it hosts; a hosting or unobservable
        // one renews at once.
        register(1, 1);
        for (observed, at_start) in [
            (Some(unable()), false),
            (Some(report("serving", "")), true),
            (None, true),
        ] {
            let wm = workers(observed.clone());
            let lc = started(&wm, &seated);
            let actions = evaluate(&lc, &wm, 800);
            assert_eq!(
                renews(&actions, &held),
                at_start,
                "{observed:?}: {actions:?}"
            );
            if !at_start {
                assert!(!renews(&evaluate(&lc, &wm, 800 + settle), &held));
                wm.set_execution(1, &held, report("serving", ""));
                assert!(renews(&evaluate(&lc, &wm, 801 + settle), &held));
            }
        }
    }

    #[test]
    fn bootstrap_after_epoch_expiry_renews_without_shedding_allocations() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        for initially_bound in [false, true] {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(if initially_bound {
                allocated_worker(1, held.clone())
            } else {
                idle_worker(1)
            });
            let reg = Arc::new(ConfigurableRegistry::new());
            let mut recovering = alloc(held.clone(), ProverStatus::Active, 10);
            recovering.epoch = 0;
            reg.set_prover(prover(address.clone(), vec![recovering]));
            reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            for frame in [725, 1439] {
                lc.set_prover_root_verified_frame(frame);
                let actions = lc
                    .evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                    .unwrap();
                // Renewal waits for the allocator to bind a worker (an idle
                // one is bound to a recovering allocation); the grace holds
                // cleanup off either way.
                assert_eq!(
                    actions.iter().any(|a| matches!(a, LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(&held))),
                    initially_bound, "{actions:?}",
                );
                assert_eq!(
                    count_proposed_leaves(&actions),
                    0,
                    "a delayed bootstrap renewal must not race cleanup: {actions:?}"
                );
            }
        }
    }

    /// A seat lapsed past its recovery epoch whose leave is in flight gets
    /// no worker and no renewal, while one whose renewal is in flight keeps
    /// both (2026-10-22: an idle worker was bound to a seat being left, and
    /// the renewal planned for it sank the whole confirm once it was Leaving).
    #[test]
    fn a_seat_whose_leave_is_in_flight_is_not_rebound_or_renewed() {
        use crate::submission_attempts::OpKind;
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        for (kind, renewed) in [(OpKind::Confirm, true), (OpKind::Leave, false)] {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(idle_worker(1));
            let reg = Arc::new(ConfigurableRegistry::new());
            let mut lapsed = alloc(held.clone(), ProverStatus::Active, 10);
            lapsed.epoch = 0;
            reg.set_prover(prover(address.clone(), vec![lapsed]));
            reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.allocator.note_renewals_offered();
            let running = lc
                .submission_attempts
                .begin(std::slice::from_ref(&held), 1440, kind)
                .unwrap();
            lc.allocator.on_new_frame(1441).unwrap();
            assert_eq!(
                wm.range_workers().unwrap()[0].filter == held,
                renewed,
                "{kind:?} in flight"
            );
            lc.set_prover_root_verified_frame(1441);
            let actions = lc
                .evaluate(1441, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap();
            assert_eq!(actions.iter().any(|a| matches!(a, LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(&held))),
                renewed, "{kind:?} in flight: {actions:?}");
            drop(running);
        }
    }

    /// A bound seat this node proposed leaving is not renewed until the leave
    /// cooldown ends: a confirm naming it once the leave lands is refused,
    /// with every other seat of its message.
    #[test]
    fn renewal_skips_a_seat_with_a_recent_leave() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let other = filter_bytes(0xA2);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        wm.add(allocated_worker(2, other.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        let lapsed = |filter: &Vec<u8>| ProverAllocationInfo {
            epoch: 0,
            ..alloc(filter.clone(), ProverStatus::Active, 10)
        };
        reg.set_prover(prover(address.clone(), vec![lapsed(&held), lapsed(&other)]));
        reg.set_summaries(vec![
            shard_summary(held.clone(), 50),
            shard_summary(other.clone(), 50),
        ]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        let renewals = |frame: u64| {
            lc.set_prover_root_verified_frame(frame);
            let actions = lc
                .evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap();
            actions
                .into_iter()
                .find_map(|a| match a {
                    LifecycleAction::ReconfirmEpoch { filters, .. } => Some(filters),
                    _ => None,
                })
                .unwrap_or_default()
        };
        lc.record_leave_attempts(std::slice::from_ref(&held), 721);
        assert_eq!(
            renewals(725),
            vec![other.clone()],
            "the seat being left is skipped, the other renews"
        );
        assert_eq!(
            renewals(721 + LEAVE_COOLDOWN_FRAMES - 1),
            vec![other.clone()]
        );
        let mut both = renewals(721 + LEAVE_COOLDOWN_FRAMES);
        both.sort();
        assert_eq!(both, vec![held, other], "renewed once the cooldown ends");
    }

    /// A lapsed seat whose renewal this node published in the recovery epoch
    /// is not left as an unrecoverable orphan while a registry that follows
    /// prover-tree syncs may lack the renewal, and is once the ceiling passes
    /// without a sync (2026-11-03, a devnet: the sweep left the seat in the
    /// pass that released its worker, before the sync showed the renewal).
    #[test]
    fn the_orphan_sweep_spares_a_renewal_the_registry_may_lack_until_the_ceiling() {
        use crate::submission_attempts::OpKind;
        use crate::worker_allocator::PROPOSAL_SYNC_CEILING_FRAMES;
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(
            address.clone(),
            vec![ProverAllocationInfo {
                epoch: 0,
                ..alloc(held.clone(), ProverStatus::Active, 10)
            }],
        ));
        reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        lc.allocator.hold_pending_joins_for_registry_sync();
        lc.allocator.note_renewals_offered();
        lc.allocator.note_registry_sync_begun(1, 1420);
        lc.allocator.note_registry_synced(1);
        let published = 1430;
        lc.submission_attempts
            .begin(std::slice::from_ref(&held), published, OpKind::Confirm)
            .unwrap()
            .published(published);
        let evaluate = |frame: u64| {
            lc.allocator.on_new_frame(frame).unwrap();
            lc.set_prover_root_verified_frame(frame);
            lc.evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap()
        };
        let ceiling = published + PROPOSAL_SYNC_CEILING_FRAMES;
        for frame in [1440, ceiling] {
            let actions = evaluate(frame);
            assert!(
                !proposed_leaves(&actions).contains(&held),
                "frame {frame}: the seat renewed at {published} is left as an orphan before the \
                 registry can show the renewal: {actions:?}"
            );
            assert_eq!(wm.range_workers().unwrap()[0].filter, held);
        }
        let actions = evaluate(ceiling + 1);
        assert!(
            proposed_leaves(&actions).contains(&held),
            "past the ceiling the lapsed seat is left: {actions:?}"
        );
    }

    /// A seat no worker serves yet, renewed 9 frames before the boundary (a
    /// split's held-over seat renewed late in its recovery epoch), is not
    /// given up or left after it while the registry may lack the renewal,
    /// past the confirm's retry fence too: judged on a view synced before the
    /// renewal landed, it was left although GLOBAL had renewed it (2026-11-03,
    /// a devnet). A sync begun past the recovery epoch that still shows it
    /// lapsed gives it up.
    #[test]
    fn an_unbound_seat_renewed_before_the_boundary_is_kept_until_a_registry_sync_shows_it() {
        use crate::submission_attempts::OpKind;
        use crate::worker_allocator::GivenUp;
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA3);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(idle_worker(1));
        let reg = Arc::new(ConfigurableRegistry::new());
        let seat = ProverAllocationInfo {
            epoch: 0,
            ..alloc(held.clone(), ProverStatus::Active, 10)
        };
        reg.set_prover(prover(address.clone(), vec![seat.clone()]));
        reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        lc.hold_gone_shard_leaves_for_sync();
        lc.allocator.note_renewals_offered();
        lc.allocator.note_registry_sync_begun(1, 1420);
        lc.allocator.note_registry_synced(1);
        lc.submission_attempts
            .begin(std::slice::from_ref(&held), 1431, OpKind::Confirm)
            .unwrap()
            .published(1431);
        for frame in [1440, 1461] {
            assert_eq!(
                lc.allocator.gives_up(&seat, frame),
                None,
                "frame {frame}: the seat whose renewal was published at frame 1431, before the boundary, \
                 was given up on a registry that cannot show the renewal yet: it is left although GLOBAL \
                 renewed it"
            );
            lc.set_prover_root_verified_frame(frame);
            let actions = lc
                .evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap();
            assert_eq!(
                count_proposed_leaves(&actions),
                0,
                "frame {frame}: {actions:?}"
            );
        }
        lc.allocator.note_registry_sync_begun(2, 1462);
        lc.allocator.note_registry_synced(2);
        assert_eq!(
            lc.allocator.gives_up(&seat, 1463),
            Some(GivenUp::Lapsed),
            "a registry synced past the recovery epoch without the renewal gives the seat up"
        );
    }

    /// Past the leave cooldown, a seat whose leave this node saw included is
    /// neither renewed, nor proposed for leave again, nor counted out of the
    /// replacement wave, while a registry that follows prover-tree syncs may
    /// not show the leave yet (2026-11-03, a devnet: renewal resumed at the
    /// cooldown's end and a confirm went out for the seat being left). A
    /// sync begun after the inclusion that still shows the seat renewable
    /// resumes all three, as does the ceiling.
    #[test]
    fn renewal_waits_for_the_registry_to_show_an_included_leave() {
        use crate::worker_allocator::PROPOSAL_SYNC_CEILING_FRAMES;
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let skipped = "seat renewal stays skipped past the leave cooldown";
        for synced in [true, false] {
            // Filters no other test records an included leave for.
            let held = filter_bytes(if synced { 0xB1 } else { 0xB2 });
            let other = filter_bytes(0xA2);
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(allocated_worker(1, held.clone()));
            wm.add(allocated_worker(2, other.clone()));
            let reg = Arc::new(ConfigurableRegistry::new());
            let lapsed = |filter: &Vec<u8>| ProverAllocationInfo {
                epoch: 0,
                ..alloc(filter.clone(), ProverStatus::Active, 10)
            };
            let info = prover(address.clone(), vec![lapsed(&held), lapsed(&other)]);
            reg.set_prover(info.clone());
            reg.set_summaries(vec![
                shard_summary(held.clone(), 50),
                shard_summary(other.clone(), 50),
            ]);
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.allocator.hold_pending_joins_for_registry_sync();
            let renewals = |frame: u64| {
                lc.set_prover_root_verified_frame(frame);
                let (actions, logged) = evaluate_logged(&lc, frame, reg.as_ref(), wm.as_ref());
                (renewed(&actions), logged)
            };
            let workers = wm.range_workers().unwrap();
            let included = 722;
            lc.record_leave_attempts(std::slice::from_ref(&held), included - 1);
            crate::own_prover_ops::tracker()
                .note_leave_included(std::slice::from_ref(&held), included);
            let resume = included - 1 + LEAVE_COOLDOWN_FRAMES;
            let (renewing, logged) = renewals(resume);
            assert_eq!(
                renewing,
                vec![other.clone()],
                "synced={synced}: renewal of {} resumed at the cooldown's end although its leave was \
                 included at {included} and the registry may not show it",
                hex::encode(&held)
            );
            assert_eq!(logged.matches(skipped).count(), 1, "{logged}");
            assert!(
                lc.filter_recent_leave_attempts(vec![held.clone()], resume)
                    .is_empty(),
                "the included leave is not proposed again"
            );
            assert!(
                !lc.pending_departures(Some(&info), &workers, resume)
                    .is_empty(),
                "the included leave still counts as pending"
            );
            let back = if synced {
                // A sync begun after the inclusion still shows the seat
                // renewable: the leave did not take.
                lc.allocator.note_registry_sync_begun(1, included + 1);
                lc.allocator.note_registry_synced(1);
                resume + 1
            } else {
                let ceiling = included + PROPOSAL_SYNC_CEILING_FRAMES;
                let (renewing, logged) = renewals(ceiling);
                assert_eq!(renewing, vec![other.clone()], "held through the ceiling");
                assert!(!logged.contains(skipped), "reported once: {logged}");
                ceiling + 1
            };
            let mut both = vec![held.clone(), other.clone()];
            both.sort();
            let (renewing, _) = renewals(back);
            assert_eq!(renewing, both, "synced={synced}: renewal resumes");
            assert_eq!(
                lc.filter_recent_leave_attempts(vec![held.clone()], back),
                vec![held.clone()]
            );
            assert!(lc
                .pending_departures(Some(&info), &workers, back)
                .is_empty());
        }
    }

    #[test]
    fn current_epoch_empty_shard_leave_excludes_proactive_renewal() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut empty = alloc(held.clone(), ProverStatus::Active, 10);
        empty.epoch = 1;
        reg.set_prover(prover(address.clone(), vec![empty]));
        reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        lc.set_remote_shard_metrics(HashMap::from([(held.clone(), (0, 0))]));
        lc.set_prover_root_verified_frame(725);
        let actions = lc.evaluate(725, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
        assert_eq!(count_proposed_leaves(&actions), 1, "{actions:?}");
        assert!(!actions.iter().any(|a| matches!(a, LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(&held))), "{actions:?}");
    }

    #[test]
    fn abandoned_orphan_cleanup_does_not_publish_competing_renewal() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(idle_worker(1));
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut abandoned = alloc(held.clone(), ProverStatus::Active, 10);
        abandoned.epoch = 0;
        reg.set_prover(prover(address.clone(), vec![abandoned]));
        reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        lc.set_prover_root_verified_frame(1440);
        let actions = lc
            .evaluate(1440, 50_000, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(count_proposed_leaves(&actions), 1, "{actions:?}");
        assert!(!actions.iter().any(|a| matches!(a, LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(&held))),
            "cleanup must not race an opposite confirmation: {actions:?}");
    }

    /// An unbound seat still Active, registered only for the current epoch,
    /// is not an unrecoverable orphan: the allocator can bind a worker to
    /// it, so only the score and capacity ranking may shed it. The sweep
    /// took it with the lapsed seats, which share its renewal bucket.
    #[test]
    fn an_unbound_current_seat_is_not_swept_as_an_unrecoverable_orphan() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(idle_worker(1));
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(
            address.clone(),
            vec![ProverAllocationInfo {
                epoch: 2,
                ..alloc(held.clone(), ProverStatus::Active, 10)
            }],
        ));
        reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        lc.set_prover_root_verified_frame(1440);
        let actions = lc
            .evaluate(1440, 50_000, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(count_proposed_leaves(&actions), 0, "{actions:?}");
        assert_eq!(lc.allocator.given_up_seat(&held, 1440), None);
    }

    /// The planner leaves as unrecoverable orphans exactly the seats the
    /// recovery gate withholds archive recovery from, by one rule
    /// (`WorkerAllocator::gives_up`): no worker recovers a seat the planner
    /// leaves, and every seat it keeps, in its recovery epoch or with its
    /// renewal running, may still recover.
    #[test]
    fn the_planner_leaves_exactly_the_seats_the_recovery_gate_withholds() {
        use crate::submission_attempts::OpKind;
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let lapsed = filter_bytes(0xA1);
        let recovering = filter_bytes(0xA2);
        let renewing = filter_bytes(0xA3);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(idle_worker(1));
        let reg = Arc::new(ConfigurableRegistry::new());
        let seat = |filter: &Vec<u8>, epoch: u64| ProverAllocationInfo {
            epoch,
            ..alloc(filter.clone(), ProverStatus::Active, 10)
        };
        reg.set_prover(prover(
            address.clone(),
            vec![seat(&lapsed, 0), seat(&recovering, 1), seat(&renewing, 0)],
        ));
        reg.set_summaries(vec![
            shard_summary(lapsed.clone(), 50),
            shard_summary(recovering.clone(), 50),
            shard_summary(renewing.clone(), 50),
        ]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        let renewal = lc
            .submission_attempts
            .begin(std::slice::from_ref(&renewing), 1440, OpKind::Confirm)
            .unwrap();
        lc.set_prover_root_verified_frame(1440);
        let actions = lc
            .evaluate(1440, 50_000, reg.as_ref(), wm.as_ref())
            .unwrap();
        let left = proposed_leave_filters(&actions);
        assert_eq!(left, vec![lapsed.clone()], "{actions:?}");
        // The gate gives up lapsed seats once a reconcile has found which ones
        // a worker served at this start.
        lc.allocator.on_new_frame(1440).unwrap();
        for filter in [&lapsed, &recovering, &renewing] {
            assert_eq!(
                lc.allocator.given_up_seat(filter, 1440).is_some(),
                left.contains(filter),
                "{}",
                hex::encode(filter)
            );
        }
        drop(renewal);
    }

    /// Every seat the confirms planned at `frame` renew.
    fn renewed_at(
        lc: &ProverLifecycle,
        reg: &ConfigurableRegistry,
        wm: &ConfigurableWorkerManager,
        frame: u64,
    ) -> Vec<Vec<u8>> {
        lc.set_prover_root_verified_frame(frame);
        lc.evaluate(frame, 50_000, reg, wm)
            .unwrap()
            .into_iter()
            .filter_map(|a| match a {
                LifecycleAction::ReconfirmEpoch { filters, .. } => Some(filters),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// In epoch 1 a split moved this prover's seat off the shard worker 1
    /// serves, whose closing committee session keeps the worker there. The
    /// seat is registered for epoch 1 only.
    fn held_over_split(
        address: &[u8],
    ) -> (
        Vec<u8>,
        Arc<ConfigurableWorkerManager>,
        Arc<ConfigurableRegistry>,
    ) {
        let app = [0x11u8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[false]);
        let child = quil_forest::encode_shard_bit_path(&app, &[false, true]);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, parent.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        let seat = |filter: &Vec<u8>, status: ProverStatus| ProverAllocationInfo {
            epoch: 1,
            ..alloc(filter.clone(), status, 10)
        };
        reg.set_prover(prover(
            address.to_vec(),
            vec![
                seat(&parent, ProverStatus::Historic),
                seat(&child, ProverStatus::Active),
            ],
        ));
        reg.set_summaries(vec![shard_summary(child.clone(), 50)]);
        (child, wm, reg)
    }

    /// The seat a split moved off the shard its worker still serves renews
    /// in the epoch of the move, unbound: skipped, it lapsed at the boundary,
    /// outside its new shard's committee, and the planner left it (devnet,
    /// 2026-11-03).
    #[test]
    fn a_seat_a_split_moved_off_its_serving_worker_renews_unbound() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let (child, wm, reg) = held_over_split(&address);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        let renewed = renewed_at(&lc, &reg, &wm, 725);
        assert!(
            renewed.contains(&child),
            "the seat a split moved off the shard its worker still serves was not renewed in the \
             epoch of the move: it lapses at the boundary, outside its new shard's committee, and \
             the planner leaves it; renewed {renewed:?}"
        );
    }

    /// Bound: once the registration the move left behind has passed, a
    /// seat still held over renews no more without a worker, as any other.
    #[test]
    fn a_held_over_seat_renews_unbound_only_while_the_left_registration_lasts() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let (child, wm, reg) = held_over_split(&address);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        let renewed = renewed_at(&lc, &reg, &wm, 1445);
        assert!(
            !renewed.contains(&child),
            "a seat held over past the epoch its move left registered renewed unbound: {renewed:?}"
        );
    }

    /// Which seats count as held over: a split's or a merge's, off a bound
    /// worker's shard where this prover holds nothing live; not a seat on
    /// another app's shard, nor one beside a live seat on the worker's shard.
    #[test]
    fn held_over_seats_follow_splits_and_merges_off_a_bound_worker() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let app = [0x11u8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[true]);
        let child = quil_forest::encode_shard_bit_path(&app, &[true, false]);
        let elsewhere = quil_forest::encode_shard_bit_path(&[0x22u8; 32], &[true, false]);
        let seat = |filter: &Vec<u8>, status: ProverStatus| ProverAllocationInfo {
            epoch: 1,
            ..alloc(filter.clone(), status, 10)
        };
        let bound = |filter: &Vec<u8>| std::collections::HashSet::from([filter.clone()]);
        let split = [
            seat(&parent, ProverStatus::Historic),
            seat(&child, ProverStatus::Active),
        ];
        assert_eq!(
            held_over_seats(&split, &bound(&parent), 725),
            HashMap::from([(child.clone(), parent.clone())])
        );
        let merge = [
            seat(&child, ProverStatus::Historic),
            seat(&parent, ProverStatus::Active),
        ];
        assert_eq!(
            held_over_seats(&merge, &bound(&child), 725),
            HashMap::from([(parent.clone(), child.clone())])
        );
        let unrelated = [
            seat(&parent, ProverStatus::Historic),
            seat(&elsewhere, ProverStatus::Active),
        ];
        assert!(held_over_seats(&unrelated, &bound(&parent), 725).is_empty());
        let still_held = [
            seat(&parent, ProverStatus::Historic),
            seat(&parent, ProverStatus::Active),
            seat(&child, ProverStatus::Active),
        ];
        assert!(held_over_seats(&still_held, &bound(&parent), 725).is_empty());
        assert!(held_over_seats(&split, &std::collections::HashSet::new(), 725).is_empty());
    }

    #[test]
    fn rejected_leave_grace_holds_orphan_cleanup_and_is_bounded() {
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(idle_worker(1));
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut recovering = alloc(held.clone(), ProverStatus::Active, 10);
        recovering.epoch = 0;
        recovering.leave_frame_number = 10;
        recovering.leave_reject_frame_number = 721;
        reg.set_prover(prover(address.clone(), vec![recovering]));
        reg.set_summaries(vec![shard_summary(held.clone(), 50)]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        for frame in [725, 1439] {
            lc.set_prover_root_verified_frame(frame);
            let actions = lc
                .evaluate(frame, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap();
            // Unbound: no renewal until the allocator binds a worker, and the
            // grace holds cleanup off.
            assert!(!actions.iter().any(|a| matches!(a, LifecycleAction::ReconfirmEpoch { filters, .. } if filters.contains(&held))));
            assert_eq!(
                count_proposed_leaves(&actions),
                0,
                "renewal must not race orphan cleanup after rejecting a leave; actions={actions:?}"
            );
        }
        lc.set_prover_root_verified_frame(1440);
        let actions = lc
            .evaluate(1440, 50_000, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(count_proposed_leaves(&actions), 1,
            "a failed, unstaffed recovery remains eligible for bounded cleanup; actions={actions:?}");
    }

    /// REPRODUCTION of the "one prover ⇒ many allocations" multi-coverage that
    /// the static reassign/rekey/proposer reads could not explain (the field
    /// data showed 45/49/45 provers on three DIFFERENT-branch deep shards,
    /// |00∩01| = 45 — i.e. the same ~45 nodes each covering many distinct-branch
    /// shards at once). This is NOT reassignment and NOT a bug in any single
    /// path: it's the coverage model. A node runs `worker_count` data workers,
    /// and `decide_joins` greedily proposes a join for EVERY under-covered shard
    /// up to its free-worker count in a SINGLE cycle. Give one node enough idle
    /// workers and enough halt-risk shards spread across different top-of-tree
    /// branches, and it lays claim to all of them at once.
    #[test]
    fn one_prover_covers_many_distinct_branch_shards_in_one_cycle() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // A real multi-core data-worker node: many idle workers.
        for c in 1..=8u32 {
            wm.add(idle_worker(c));
        }

        // Eight halt-risk shards, one per distinct top-2-bit branch
        // (first byte 0x00, 0x20, .. 0xE0 → assign_child_index buckets
        // 0,1,..7). Each is under-covered (active = 1 ≤ HALT_RISK+1) so it is
        // a join target, and each has real size so the size>0 gate passes.
        let branch_bytes = [0x00u8, 0x20, 0x40, 0x60, 0x80, 0xA0, 0xC0, 0xE0];
        let summaries: Vec<_> = branch_bytes
            .iter()
            .map(|b| shard_summary(filter_bytes(*b), 1))
            .collect();
        reg.set_summaries(summaries);
        // The node starts with NO on-chain allocations — every join below is a
        // fresh allocation this single prover is about to acquire.
        reg.set_prover(prover(address.clone(), vec![]));

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let joined = proposed_join_filters(&actions);

        // THE REPRODUCTION: one prover, one cycle, MANY shards.
        assert!(
            joined.len() > 1,
            "expected one node to claim many shards at once, got {}",
            joined.len()
        );
        // Every claimed shard is distinct and on a different top-2-bit branch —
        // exactly the cross-branch overlap (|00∩01|) seen on mainnet.
        let mut branches: Vec<u8> = joined.iter().map(|f| f[0] >> 6).collect();
        branches.sort_unstable();
        branches.dedup();
        assert!(
            branches.len() > 1,
            "one prover should span multiple tree branches; spanned {:?}",
            branches
        );
        println!(
            "one prover proposed joins for {} shards across {} distinct branches \
             in a single cycle — this is the multi-allocation source",
            joined.len(),
            branches.len()
        );
    }

    // A split staged at frame 247 freezes three shards until it applies at
    // 304. The chain refuses a whole join that names one of them in that
    // window, so the other shards in it are never staffed either.
    #[test]
    fn a_shard_frozen_by_a_pending_split_is_not_proposed() {
        let address = vec![0xCEu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        for c in 1..=2u32 {
            wm.add(idle_worker(c));
        }
        let frozen = filter_bytes(0x00);
        let open = filter_bytes(0x80);
        reg.set_summaries(vec![
            shard_summary(frozen.clone(), 1),
            shard_summary(open.clone(), 1),
        ]);
        reg.set_prover(prover(address.clone(), vec![]));
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        lifecycle.set_frozen_shards(std::collections::HashSet::from([frozen.clone()]));

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(proposed_join_filters(&actions), vec![open]);
    }

    /// SURPLUS-WORKER regime = the cascade. `lifecycle`'s join path has NO
    /// crowding gate (the ≤ HALT_RISK+1 gate lives in the LEAVE/coverage path,
    /// not here): a node fills every FREE worker with any shard it isn't already
    /// on, however crowded. So a beefy multi-worker node re-covers post-split
    /// children even at a healthy ~22 active — splitting sheds NO coverage,
    /// per-shard count rebounds, the >32 trigger re-arms. This is mainnet
    /// (|00∩01| = 45: nodes with spare workers on many different-branch shards).
    #[test]
    fn surplus_worker_node_recovers_post_split_children() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // Spare workers — MORE free workers than candidate shards.
        for c in 1..=8u32 {
            wm.add(idle_worker(c));
        }

        // Realistic post-split children: ~22/23 active each (a 45-prover shard
        // halved). Not halt-risk, not crowded — the "healthy" band.
        let child_a = filter_bytes(0x00);
        let child_b = filter_bytes(0x40);
        reg.set_summaries(vec![
            shard_summary(child_a.clone(), 22),
            shard_summary(child_b.clone(), 23),
        ]);
        reg.set_prover(prover(address.clone(), vec![]));

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let joined = proposed_join_filters(&actions);

        // Re-covers BOTH — coverage does not shed across a split. Multiply over
        // every spare-worker node and each child rebounds toward node-count →
        // >32 → re-split → cascade.
        assert!(
            joined.iter().any(|f| f == &child_a) && joined.iter().any(|f| f == &child_b),
            "surplus node should re-cover both children (no join crowding gate); got {:?}",
            joined
        );
        println!(
            "surplus-worker node re-covered BOTH post-split children (22/23 active) — \
             no join crowding gate, coverage doesn't shed → cascade"
        );
    }

    /// WORKER-CONSTRAINED regime = convergence — this is your 40-nodes/1-worker
    /// case. The join cap is the FREE-WORKER count. Give the node fewer free
    /// workers than candidate shards and it can only take a subset: with 1 free
    /// worker and 2 post-split children it joins exactly ONE, leaving the other
    /// at its reduced count. Aggregate: 40 one-worker nodes split 40→20/20 and
    /// STAY there, because none has a spare worker to re-cover the sibling. The
    /// distinguishing variable between cascade and convergence is free workers,
    /// not any threshold.
    #[test]
    fn worker_constrained_node_covers_only_a_subset() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // Exactly ONE free worker — fewer than the candidate shards.
        wm.add(idle_worker(1));

        let child_a = filter_bytes(0x00);
        let child_b = filter_bytes(0x40);
        reg.set_summaries(vec![
            shard_summary(child_a.clone(), 22),
            shard_summary(child_b.clone(), 23),
        ]);
        reg.set_prover(prover(address.clone(), vec![]));

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let joined = proposed_join_filters(&actions);

        // Capped at the single free worker → covers exactly ONE child. The
        // sibling keeps its reduced post-split coverage → split converges.
        assert_eq!(
            joined.len(),
            1,
            "one free worker must cap joins at 1 (constrained → converges); got {:?}",
            joined
        );
        println!(
            "worker-constrained node (1 free worker) covered only 1 of 2 children — \
             free-worker cap is what makes 40→20/20 STICK (convergence)"
        );
    }

    fn count_seniority_merges(actions: &[LifecycleAction]) -> usize {
        actions
            .iter()
            .filter(|a| matches!(a, LifecycleAction::ProposeSeniorityMerge { .. }))
            .count()
    }

    /// After a merge found every target consumed, the lifecycle stops
    /// proposing merges for the rest of the epoch and checks again in the
    /// next one.
    #[test]
    fn a_held_seniority_merge_waits_for_the_next_epoch() {
        let address = vec![0xCEu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(address.clone(), vec![]));
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.allocator.set_config_seniority_estimate(100);
        let merges = |frame: u64| {
            lifecycle.set_prover_root_verified_frame(frame);
            count_seniority_merges(
                &lifecycle
                    .evaluate(frame, 1, reg.as_ref(), wm.as_ref())
                    .unwrap(),
            )
        };
        let epoch_frames = quil_types::consensus::epoch_length_frames();
        let first = 100;
        let next_epoch = (quil_types::consensus::epoch_for_frame(first) + 1) * epoch_frames;
        assert_eq!(merges(first), 1, "on-chain seniority trails the estimate");
        assert_eq!(merges(first + 10), 1, "proposed again after the cooldown");
        lifecycle.hold_seniority_merge(first + 10);
        assert_eq!(
            merges(first + 20),
            0,
            "held after a merge with no creditable target"
        );
        assert_eq!(merges(next_epoch - 1), 0, "held for the rest of the epoch");
        assert_eq!(merges(next_epoch), 1, "checked again in the next epoch");
    }

    /// From the seniority succession epoch the lifecycle proposes merges
    /// without a retro estimate above the prover's seniority: a succession
    /// can raise a prover whose accrual passed it.
    #[test]
    fn seniority_merges_are_proposed_for_successions_from_activation() {
        let address = vec![0xCFu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(address.clone(), vec![]));
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        let merges = |frame: u64| {
            lifecycle.set_prover_root_verified_frame(frame);
            count_seniority_merges(
                &lifecycle
                    .evaluate(frame, 1, reg.as_ref(), wm.as_ref())
                    .unwrap(),
            )
        };
        quil_types::consensus::set_seniority_succession_epoch_for_thread(Some(u64::MAX));
        assert_eq!(
            merges(100),
            0,
            "no estimate above the seniority, no succession rules"
        );
        quil_types::consensus::set_seniority_succession_epoch_for_thread(Some(0));
        assert_eq!(merges(110), 1, "a succession may raise it");
    }

    #[test]
    fn join_cooldown_blocks_then_releases() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(idle_worker(1));
        wm.add(idle_worker(2));
        reg.set_summaries(vec![
            shard_summary(filter_bytes(0x01), 1),
            shard_summary(filter_bytes(0x02), 1),
            shard_summary(filter_bytes(0x03), 1),
            shard_summary(filter_bytes(0x04), 1),
        ]);
        reg.set_prover(prover(address.clone(), vec![]));

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert!(
            count_proposed_joins(&actions) > 0,
            "expected joins on first cycle"
        );

        lifecycle.record_join_attempt(100);

        for offset in 1..JOIN_COOLDOWN_FRAMES {
            let f = 100 + offset;
            lifecycle.set_prover_root_verified_frame(f);
            let actions = lifecycle.evaluate(f, 1, reg.as_ref(), wm.as_ref()).unwrap();
            assert_eq!(
                count_proposed_joins(&actions),
                0,
                "join cooldown breached at frame {} (offset {})",
                f,
                offset
            );
        }

        let after_cd = 100 + JOIN_COOLDOWN_FRAMES;
        lifecycle.set_prover_root_verified_frame(after_cd);
        let actions = lifecycle
            .evaluate(after_cd, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert!(
            count_proposed_joins(&actions) > 0,
            "expected joins to resume past cooldown"
        );
    }

    /// A departed seat, left at `leave_frame` of epoch 0, with free workers and
    /// `active` provers on its shard.
    fn operator_left(
        active: u32,
    ) -> (
        Arc<ConfigurableWorkerManager>,
        Arc<ConfigurableRegistry>,
        Arc<ProverLifecycle>,
    ) {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(idle_worker(1));
        wm.add(idle_worker(2));
        wm.add(idle_worker(3));
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_summaries(vec![
            shard_summary(filter_bytes(0x01), active),
            shard_summary(filter_bytes(0x02), 8),
        ]);
        let mut left = alloc(filter_bytes(0x01), ProverStatus::Leaving, 50);
        left.leave_frame_number = 100;
        reg.set_prover(prover(address.clone(), vec![left]));
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        (wm, reg, lifecycle)
    }

    fn proposed_joins(actions: &[LifecycleAction]) -> Vec<Vec<u8>> {
        actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeJoin { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    fn evaluate_at(
        lifecycle: &ProverLifecycle,
        frame: u64,
        reg: &dyn ProverRegistry,
        wm: &dyn WorkerManager,
    ) -> Vec<LifecycleAction> {
        lifecycle.set_prover_root_verified_frame(frame);
        lifecycle.evaluate(frame, 1, reg, wm).unwrap()
    }

    /// The bound and its recovery: after the operator's leave departs, free
    /// auto workers stay off the shard through the hold and take it again at
    /// its end, while the planner goes on joining other shards.
    #[test]
    fn a_shard_the_operator_left_is_held_off_then_joinable() {
        let epoch = quil_types::consensus::epoch_length_frames();
        let (wm, reg, lifecycle) = operator_left(8);
        let during = epoch_end_of_hold(epoch) - 1;
        let p = proposed_joins(&evaluate_at(&lifecycle, during, reg.as_ref(), wm.as_ref()));
        assert!(!p.contains(&filter_bytes(0x01)), "held off: {p:?}");
        assert!(p.contains(&filter_bytes(0x02)), "others still join: {p:?}");

        let after = epoch_end_of_hold(epoch);
        let p = proposed_joins(&evaluate_at(&lifecycle, after, reg.as_ref(), wm.as_ref()));
        assert!(p.contains(&filter_bytes(0x01)), "joinable again: {p:?}");
    }

    /// The first frame the planner may rejoin the shard `operator_left` leaves
    /// in epoch 0.
    fn epoch_end_of_hold(epoch: u64) -> u64 {
        (2 + OPERATOR_LEAVE_HOLD_EPOCHS) * epoch
    }

    /// The network effect: the hold never costs a shard coverage. One at halt
    /// risk with nobody on the way is joined during the hold.
    #[test]
    fn a_held_shard_at_halt_risk_is_joined_anyway() {
        let epoch = quil_types::consensus::epoch_length_frames();
        let (wm, reg, lifecycle) = operator_left(1);
        let during = epoch_end_of_hold(epoch) - 1;
        let p = proposed_joins(&evaluate_at(&lifecycle, during, reg.as_ref(), wm.as_ref()));
        assert!(p.contains(&filter_bytes(0x01)), "at halt risk: {p:?}");
    }

    /// The record an operator's leave leaves when sent through this node (the
    /// send handler writes `M`) holds the shard as no record does.
    #[test]
    fn a_leave_recorded_as_manual_holds_the_shard() {
        let epoch = quil_types::consensus::epoch_length_frames();
        let (wm, reg, lifecycle) = operator_left(8);
        lifecycle
            .allocation_reasons
            .record(&[filter_bytes(0x01)], false, 90, "M")
            .unwrap();
        let during = epoch_end_of_hold(epoch) - 1;
        let p = proposed_joins(&evaluate_at(&lifecycle, during, reg.as_ref(), wm.as_ref()));
        assert!(!p.contains(&filter_bytes(0x01)), "held off: {p:?}");
    }

    /// A leave the planner proposed itself holds nothing: it records why, and
    /// it may want the shard back.
    #[test]
    fn a_shard_the_planner_left_is_not_held_off() {
        let epoch = quil_types::consensus::epoch_length_frames();
        let (wm, reg, lifecycle) = operator_left(8);
        lifecycle
            .allocation_reasons
            .record(&[filter_bytes(0x01)], false, 90, "$")
            .unwrap();
        let during = epoch_end_of_hold(epoch) - 1;
        let p = proposed_joins(&evaluate_at(&lifecycle, during, reg.as_ref(), wm.as_ref()));
        assert!(p.contains(&filter_bytes(0x01)), "not held: {p:?}");
    }

    /// A hold says so once, with the shard, the leave and its end.
    #[test]
    fn a_hold_logs_one_line_when_it_starts() {
        let epoch = quil_types::consensus::epoch_length_frames();
        let (wm, reg, lifecycle) = operator_left(8);
        let count = |logged: &str| {
            logged
                .matches("stays off a shard the operator left")
                .count()
        };
        let during = 2 * epoch + 1;
        lifecycle.set_prover_root_verified_frame(during);
        let (_, logged) = evaluate_logged(&lifecycle, during, reg.as_ref(), wm.as_ref());
        assert_eq!(count(&logged), 1, "{logged}");
        for text in [
            format!("filter={}", hex::encode(filter_bytes(0x01))),
            "leave_frame=100".to_string(),
            format!("until_epoch={}", 2 + OPERATOR_LEAVE_HOLD_EPOCHS),
        ] {
            assert!(logged.contains(&text), "{text} in {logged}");
        }
        lifecycle.set_prover_root_verified_frame(during + 1);
        let (_, logged) = evaluate_logged(&lifecycle, during + 1, reg.as_ref(), wm.as_ref());
        assert_eq!(count(&logged), 0, "{logged}");
    }

    /// Only a departed seat is held, and only until its bound; a seat still
    /// serving its notice is ours and no candidate anyway, and any other
    /// status is none of this.
    #[test]
    fn holds_cover_departed_operator_leaves_within_the_bound() {
        let epoch = quil_types::consensus::epoch_length_frames();
        let reasons = crate::provers::allocation_reasons::AllocationReasons::default();
        let mut left = alloc(filter_bytes(0x01), ProverStatus::Leaving, 50);
        left.leave_frame_number = 100;
        let holds = |a: &ProverAllocationInfo, frame| {
            operator_left_holds(std::slice::from_ref(a), frame, &reasons)
        };
        assert!(holds(&left, 2 * epoch - 1).is_empty(), "serving its notice");
        let until_epoch = 2 + OPERATOR_LEAVE_HOLD_EPOCHS;
        assert_eq!(
            holds(&left, 2 * epoch),
            vec![OperatorLeftHold {
                filter: filter_bytes(0x01),
                leave_frame: 100,
                until_epoch,
            }],
            "departed"
        );
        assert_eq!(holds(&left, until_epoch * epoch - 1).len(), 1, "last frame");
        assert!(holds(&left, until_epoch * epoch).is_empty(), "the bound");
        let rejected = alloc(filter_bytes(0x01), ProverStatus::Rejected, 50);
        assert!(holds(&rejected, 2 * epoch).is_empty());
    }

    #[test]
    fn rejected_join_is_backed_off_then_retried() {
        // A shard that recently rejected our join must NOT be re-proposed
        // until JOIN_REJECT_BACKOFF_FRAMES elapse — this breaks the
        // Joining↔Rejected oscillation that saturates workers with
        // never-confirming pending joins. After the backoff the shard is
        // eligible again.
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(idle_worker(1));
        wm.add(idle_worker(2));
        reg.set_summaries(vec![
            shard_summary(filter_bytes(0x01), 1),
            shard_summary(filter_bytes(0x02), 1),
        ]);
        // We hold a recently-Rejected allocation for 0x01 (rejected @ 90).
        let mut rejected = alloc(filter_bytes(0x01), ProverStatus::Rejected, 50);
        rejected.join_reject_frame_number = 90;
        reg.set_prover(prover(address.clone(), vec![rejected]));

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );

        let proposed = |actions: &[LifecycleAction]| -> Vec<Vec<u8>> {
            actions
                .iter()
                .filter_map(|a| match a {
                    LifecycleAction::ProposeJoin { filters, .. } => Some(filters.clone()),
                    _ => None,
                })
                .flatten()
                .collect()
        };

        // Within backoff (frame 100 < 90 + JOIN_REJECT_BACKOFF_FRAMES):
        // 0x01 must NOT be proposed.
        lifecycle.set_prover_root_verified_frame(100);
        let a = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let p = proposed(&a);
        assert!(
            !p.contains(&filter_bytes(0x01)),
            "recently-rejected shard 0x01 must be backed off; proposed={:?}",
            p
        );

        // Past the backoff: 0x01 is joinable again.
        let after = 90 + JOIN_REJECT_BACKOFF_FRAMES + 1;
        lifecycle.set_prover_root_verified_frame(after);
        let a = lifecycle
            .evaluate(after, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let p = proposed(&a);
        assert!(
            p.contains(&filter_bytes(0x01)),
            "shard 0x01 must be joinable again after the reject backoff; proposed={:?}",
            p
        );
    }

    /// The devnet's sequence (2026-11-05): a seat's confirm was included
    /// after the last pull before the boundary. At the activation frame the
    /// stale view still reads it Joining and expired: its worker must stay
    /// and the planner must propose no join with it. The next pull that shows
    /// the seat expired frees it for one.
    #[test]
    fn a_stale_view_at_the_activation_frame_keeps_the_worker_and_proposes_no_join() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCDu8; 32];
        let (seat, other) = (filter_bytes(0xC1), filter_bytes(0xC2));
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(WorkerInfo {
            allocated: false,
            ..allocated_worker(1, seat.clone())
        });
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(seat.clone(), ProverStatus::Joining, 100)],
        ));
        reg.set_summaries(vec![
            shard_summary(seat.clone(), 8),
            shard_summary(other.clone(), 1),
        ]);
        let lc = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lc.hold_gone_shard_leaves_for_sync();
        let sync = lc.begin_registry_sync();
        lc.note_registry_synced(sync);
        let expiry = crate::worker_allocator::join_expiry_frame(100);
        let evaluate = |frame: u64| {
            lc.allocator.on_new_frame(frame).unwrap();
            lc.set_prover_root_verified_frame(frame);
            lc.evaluate(frame, 1, reg.as_ref(), wm.as_ref()).unwrap()
        };
        for frame in [expiry, expiry + 1] {
            let actions = evaluate(frame);
            assert_eq!(
                wm.range_workers().unwrap()[0].filter,
                seat,
                "frame {frame}: worker core 1 released from seat {} on a stale view",
                hex::encode(&seat)
            );
            assert_eq!(
                proposed_joins(&actions),
                Vec::<Vec<u8>>::new(),
                "frame {frame}: spurious join proposed while the view may lack seat {}'s confirm",
                hex::encode(&seat)
            );
        }
    }

    /// The hold's recovery in the planner: a view past the expiry frame that
    /// still shows the join unconfirmed frees the worker for another shard.
    #[test]
    fn a_view_past_the_expiry_frame_frees_the_worker_for_a_join() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCDu8; 32];
        let (seat, other) = (filter_bytes(0xC7), filter_bytes(0xC8));
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(WorkerInfo {
            allocated: false,
            ..allocated_worker(1, seat.clone())
        });
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(seat.clone(), ProverStatus::Joining, 100)],
        ));
        reg.set_summaries(vec![
            shard_summary(seat.clone(), 8),
            shard_summary(other.clone(), 1),
        ]);
        let lc = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lc.hold_gone_shard_leaves_for_sync();
        let expiry = crate::worker_allocator::join_expiry_frame(100);
        lc.current_frame.observe(expiry + 1);
        let sync = lc.begin_registry_sync();
        lc.note_registry_view(expiry);
        lc.note_registry_synced(sync);
        let frame = expiry + 1;
        lc.allocator.on_new_frame(frame).unwrap();
        lc.set_prover_root_verified_frame(frame);
        let actions = lc.evaluate(frame, 1, reg.as_ref(), wm.as_ref()).unwrap();
        assert_ne!(wm.range_workers().unwrap()[0].filter, seat);
        assert_eq!(proposed_joins(&actions), vec![other], "{actions:?}");
    }

    /// A held seat no worker serves still takes a slot: after a restart its
    /// worker comes up idle, and spent on a join here the seat can then show
    /// Active with no worker for it.
    #[test]
    fn a_held_expiry_counts_against_the_free_workers() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCDu8; 32];
        let (seat, other) = (filter_bytes(0xC3), filter_bytes(0xC4));
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(idle_worker(1));
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(seat.clone(), ProverStatus::Joining, 100)],
        ));
        reg.set_summaries(vec![
            shard_summary(seat.clone(), 8),
            shard_summary(other, 1),
        ]);
        let lc = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lc.hold_gone_shard_leaves_for_sync();
        let sync = lc.begin_registry_sync();
        lc.note_registry_synced(sync);
        let expiry = crate::worker_allocator::join_expiry_frame(100);
        lc.set_prover_root_verified_frame(expiry + 1);
        let actions = lc
            .evaluate(expiry + 1, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(
            proposed_joins(&actions),
            Vec::<Vec<u8>>::new(),
            "spurious join proposed with the idle worker owed to held seat {}",
            hex::encode(&seat)
        );
    }

    /// A join of the planner's above the worker cap: one line says why and
    /// what it judged that on, once per join however often the plan repeats.
    #[test]
    fn a_rejected_planner_join_logs_its_reason_and_cap() {
        let address = vec![0xCDu8; 32];
        let held = filter_bytes(0xC5);
        let planner = filter_bytes(0xC6);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(allocated_worker(1, held.clone()));
        reg.set_prover(prover(
            address.clone(),
            vec![
                alloc(held.clone(), ProverStatus::Active, 50),
                alloc(planner.clone(), ProverStatus::Joining, 99),
            ],
        ));
        reg.set_summaries(vec![
            shard_summary(held, 8),
            shard_summary(planner.clone(), 1),
        ]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle
            .allocation_reasons
            .record(std::slice::from_ref(&planner), true, 99, "$")
            .unwrap();
        let line = "lifecycle: rejecting a join this node's planner proposed";
        let window = quil_types::consensus::epoch_length_frames();
        lifecycle.set_prover_root_verified_frame(window);
        let (actions, logged) = evaluate_logged(&lifecycle, window, reg.as_ref(), wm.as_ref());
        assert_eq!(count_rejects(&actions), 1, "{actions:?}");
        assert_eq!(logged.matches(line).count(), 1, "{logged}");
        let at = logged.lines().find(|l| l.contains(line)).unwrap();
        for text in [
            " INFO ".to_string(),
            format!("filter={}", hex::encode(&planner)),
            "join_frame=99".to_string(),
            "more pending joins pass than workers free for them".to_string(),
            "worker_cap=0".to_string(),
            "pending_joins=1".to_string(),
            "active=1".to_string(),
            "joining=1".to_string(),
            "workers=1".to_string(),
        ] {
            assert!(at.contains(&text), "{text} in {at}");
        }
        let next = window + JOIN_COOLDOWN_FRAMES;
        lifecycle.set_prover_root_verified_frame(next);
        let (_, logged) = evaluate_logged(&lifecycle, next, reg.as_ref(), wm.as_ref());
        assert_eq!(logged.matches(line).count(), 0, "{logged}");
    }

    /// The planner's joins and an operator's, pending and past their window on
    /// a node with no worker to give them: only the operator's says so, once per
    /// join however often the plan repeats its rejection, and a later join of
    /// the same shard speaks again.
    #[test]
    fn a_rejected_operator_join_logs_one_line_per_join() {
        let address = vec![0xCDu8; 32];
        let (operator, planner) = (filter_bytes(0xB2), filter_bytes(0xB3));
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        let seats = |frame| {
            vec![
                alloc(filter_bytes(0xA1), ProverStatus::Active, 50),
                alloc(operator.clone(), ProverStatus::Joining, frame),
                alloc(planner.clone(), ProverStatus::Joining, frame),
            ]
        };
        reg.set_prover(prover(address.clone(), seats(99)));
        reg.set_summaries(vec![
            shard_summary(filter_bytes(0xA1), 8),
            shard_summary(operator.clone(), 8),
            shard_summary(planner.clone(), 8),
        ]);
        let lifecycle = make_lifecycle(
            address.clone(),
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle
            .allocation_reasons
            .record(std::slice::from_ref(&operator), true, 99, "M")
            .unwrap();
        lifecycle
            .allocation_reasons
            .record(std::slice::from_ref(&planner), true, 99, "$")
            .unwrap();
        let line = "lifecycle: rejecting an operator's join";
        let window = quil_types::consensus::epoch_length_frames();
        lifecycle.set_prover_root_verified_frame(window);
        let (actions, logged) = evaluate_logged(&lifecycle, window, reg.as_ref(), wm.as_ref());
        assert!(count_rejects(&actions) >= 2, "{actions:?}");
        assert_eq!(logged.matches(line).count(), 1, "{logged}");
        let at = logged.lines().find(|l| l.contains(line)).unwrap();
        for text in [
            " INFO ".to_string(),
            format!("filter={}", hex::encode(&operator)),
            "join_frame=99".to_string(),
            "switch a free worker to manual".to_string(),
        ] {
            assert!(at.contains(&text), "{text} in {at}");
        }
        assert!(!at.contains(&hex::encode(&planner)), "{at}");

        let next = window + JOIN_COOLDOWN_FRAMES;
        lifecycle.set_prover_root_verified_frame(next);
        let (_, logged) = evaluate_logged(&lifecycle, next, reg.as_ref(), wm.as_ref());
        assert_eq!(logged.matches(line).count(), 0, "{logged}");

        reg.set_prover(prover(address, seats(101)));
        lifecycle
            .allocation_reasons
            .record(std::slice::from_ref(&operator), true, 101, "M")
            .unwrap();
        lifecycle
            .allocation_reasons
            .record(std::slice::from_ref(&planner), true, 101, "$")
            .unwrap();
        let later = next + JOIN_COOLDOWN_FRAMES;
        lifecycle.set_prover_root_verified_frame(later);
        let (_, logged) = evaluate_logged(&lifecycle, later, reg.as_ref(), wm.as_ref());
        assert_eq!(logged.matches(line).count(), 1, "{logged}");
        assert!(logged.contains("join_frame=101"), "{logged}");
    }

    /// The chain refuses a reject of a Joining allocation before the epoch
    /// after the join, so excess joins are rejected only then, by the
    /// decision: on mainnet a regular node re-sent such a refused reject every
    /// four frames for the rest of the join's epoch.
    #[test]
    fn excess_pending_joins_get_rejected_in_their_confirm_epoch() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // capacity=2, active=1, allowed_pending=1, pending=4 → 3 rejects.
        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        wm.add(allocated_worker(2, filter_bytes(0xB1)));

        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 50),
            alloc(filter_bytes(0xB2), ProverStatus::Joining, 99),
            alloc(filter_bytes(0xB3), ProverStatus::Joining, 99),
            alloc(filter_bytes(0xB4), ProverStatus::Joining, 99),
            alloc(filter_bytes(0xB5), ProverStatus::Joining, 99),
        ];
        reg.set_prover(prover(address.clone(), allocs));
        reg.set_summaries(vec![
            shard_summary(filter_bytes(0xA1), 1),
            shard_summary(filter_bytes(0xB2), 1),
            shard_summary(filter_bytes(0xB3), 1),
            shard_summary(filter_bytes(0xB4), 1),
            shard_summary(filter_bytes(0xB5), 1),
        ]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        lifecycle.current_frame.observe(100);
        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(
            count_rejects(&actions),
            0,
            "the chain refuses rejects in the join's own epoch: {actions:?}"
        );

        let confirm_epoch = quil_types::consensus::epoch_length_frames();
        lifecycle.set_prover_root_verified_frame(confirm_epoch);
        lifecycle.current_frame.observe(confirm_epoch);
        let actions = lifecycle
            .evaluate(confirm_epoch, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let rejected: std::collections::HashSet<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::RejectJoins { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            rejected.len() >= 3,
            "capacity=2, active=1, allowed=1, pending=4 → at least 3 rejected in the confirm epoch; got {rejected:?} in {actions:?}"
        );
    }

    /// `plan_leaves` is score-driven: leaves emit when an allocated
    /// shard scores < 67% of the best unallocated alternative.
    #[test]
    fn overcrowded_actives_get_leave_proposed() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        wm.add(allocated_worker(2, filter_bytes(0xA2)));
        wm.add(allocated_worker(3, filter_bytes(0xA3)));

        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA2), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA3), ProverStatus::Active, 10),
        ];
        reg.set_prover(prover(address.clone(), allocs));

        // Allocated 0xA1..0xA3 at ring 8 (very low score),
        // unallocated 0xC0/0xC1 at ring 0 (high score).
        let crowded = |filter: Vec<u8>, active: u32, size: u64| {
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, active);
            ProverShardSummary {
                filter,
                status_counts: counts,
                total_size: size,
            }
        };
        reg.set_summaries(vec![
            crowded(filter_bytes(0xA1), 64, 1_000_000),
            crowded(filter_bytes(0xA2), 64, 1_000_000),
            crowded(filter_bytes(0xA3), 64, 1_000_000),
            crowded(filter_bytes(0xC0), 1, 10_000_000),
            crowded(filter_bytes(0xC1), 1, 10_000_000),
        ]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        // Evaluate well past SCORE_LEAVE_MIN_HOLD_FRAMES (360) so the
        // anti-churn dwell doesn't exempt these allocations (join_confirm
        // = 11) from score-driven leaves.
        lifecycle.set_prover_root_verified_frame(500);

        let actions = lifecycle
            .evaluate(500, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let proposed = count_proposed_leaves(&actions);
        assert!(
            proposed > 0,
            "expected ProposeLeave when allocated shards score below the threshold of unallocated alternatives; got {:?}",
            actions
        );
    }

    /// Regression: in degraded-coverage / prover-only mode the coverage
    /// view is stale, so halt-risk counts are false positives. Leave
    /// proposals (incl. the halt-risk swap) must be suppressed entirely —
    /// the exact same setup that proposes a leave above must propose NONE
    /// once `halt_state` reports halted.
    #[test]
    fn leaves_suppressed_in_prover_only_mode() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        wm.add(allocated_worker(2, filter_bytes(0xA2)));
        wm.add(allocated_worker(3, filter_bytes(0xA3)));

        reg.set_prover(prover(
            address.clone(),
            vec![
                alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
                alloc(filter_bytes(0xA2), ProverStatus::Active, 10),
                alloc(filter_bytes(0xA3), ProverStatus::Active, 10),
            ],
        ));

        let crowded = |filter: Vec<u8>, active: u32, size: u64| {
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, active);
            ProverShardSummary {
                filter,
                status_counts: counts,
                total_size: size,
            }
        };
        reg.set_summaries(vec![
            crowded(filter_bytes(0xA1), 64, 1_000_000),
            crowded(filter_bytes(0xA2), 64, 1_000_000),
            crowded(filter_bytes(0xA3), 64, 1_000_000),
            crowded(filter_bytes(0xC0), 1, 10_000_000),
            crowded(filter_bytes(0xC1), 1, 10_000_000),
        ]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(500);
        // Degraded coverage → prover-only mode.
        lifecycle.halt_state().mark_halted(filter_bytes(0xC0));
        assert!(lifecycle.halt_state().any_halted());

        let actions = lifecycle
            .evaluate(500, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(
            count_proposed_leaves(&actions),
            0,
            "no leaves may be proposed while halted (stale coverage → phantom \
             halt-risk); got {:?}",
            actions
        );
    }

    // Exercise the public evaluator with the same candidate demand over
    // multiple registry snapshots, rather than only testing one planner call.
    fn pending_replacement_fixture(
        halt_risk: bool,
    ) -> (
        Arc<ProverLifecycle>,
        Arc<ConfigurableRegistry>,
        Arc<ConfigurableWorkerManager>,
        Vec<u8>,
        Vec<ProverAllocationInfo>,
    ) {
        let address = vec![0xCD; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut allocations = Vec::new();
        let mut summaries = Vec::new();
        for core in 1..=8 {
            let filter = filter_bytes(0xA0 + core as u8);
            wm.add(allocated_worker(core, filter.clone()));
            allocations.push(alloc(filter.clone(), ProverStatus::Active, 10));
            summaries.push(shard_summary(filter, 64));
        }
        // Tiny halt-risk destinations force the swap path, not score leaves.
        // Healthy, large destinations force score replacement instead.
        for byte in 0xC0..0xC4 {
            let mut summary = shard_summary(filter_bytes(byte), if halt_risk { 1 } else { 8 });
            summary.total_size = if halt_risk { 1 } else { 100_000_000 };
            summaries.push(summary);
        }
        let mut members = vec![prover(address.clone(), allocations.clone())];
        // The other provers hold the same shards, as the summaries count.
        for byte in 0..63 {
            members.push(prover(vec![byte; 32], allocations.clone()));
        }
        reg.set_provers(members);
        reg.set_summaries(summaries);
        let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
        (lc, reg, wm, address, allocations)
    }

    fn proposed_leave_filters(actions: &[LifecycleAction]) -> Vec<Vec<u8>> {
        actions
            .iter()
            .filter_map(|action| match action {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    #[test]
    fn pending_replacement_leaves_do_not_fund_the_same_demand_again() {
        for halt_risk in [false, true] {
            let (lc, reg, wm, address, mut allocations) = pending_replacement_fixture(halt_risk);
            lc.set_prover_root_verified_frame(500);
            let first =
                proposed_leave_filters(&lc.evaluate(500, 1, reg.as_ref(), wm.as_ref()).unwrap());
            assert!(
                !first.is_empty(),
                "control must propose replacements, halt_risk={halt_risk}"
            );
            assert!(first.len() < allocations.len());

            // Before registry publication, the submitted wave is in flight.
            lc.set_prover_root_verified_frame(504);
            assert!(
                proposed_leave_filters(&lc.evaluate(504, 1, reg.as_ref(), wm.as_ref()).unwrap())
                    .is_empty(),
                "publication lag must not cause a second replacement wave"
            );

            for a in &mut allocations {
                if first.contains(&a.confirmation_filter) {
                    a.status = ProverStatus::Leaving;
                    a.leave_frame_number = 500;
                }
            }
            reg.set_prover(prover(address.clone(), allocations.clone()));
            // Outlive the short publication cooldown: chain state must keep
            // the reservation alive, even after a process restart.
            let restarted = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            restarted.set_prover_root_verified_frame(530);
            assert!(
                proposed_leave_filters(
                    &restarted
                        .evaluate(530, 1, reg.as_ref(), wm.as_ref())
                        .unwrap()
                )
                .is_empty(),
                "registered pending leaves must prevent further shedding"
            );

            // Confirmed leaves serve notice through the next boundary. They
            // are absent from the leave-confirm bucket but still occupy cores.
            for a in &mut allocations {
                if first.contains(&a.confirmation_filter) {
                    a.leave_confirm_frame_number = 721;
                }
            }
            reg.set_prover(prover(address.clone(), allocations.clone()));
            restarted.set_prover_root_verified_frame(730);
            assert!(
                proposed_leave_filters(
                    &restarted
                        .evaluate(730, 1, reg.as_ref(), wm.as_ref())
                        .unwrap()
                )
                .is_empty(),
                "confirmed departures must remain reserved until the boundary"
            );

            // Reconciliation releases their workers at the departure boundary.
            for core in 1..=8 {
                if first.contains(&filter_bytes(0xA0 + core as u8)) {
                    wm.add(idle_worker(core));
                }
            }
            restarted.set_prover_root_verified_frame(1441);
            let actions = restarted
                .evaluate(1441, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            assert!(
                count_proposed_joins(&actions) > 0,
                "freed cores must join destinations"
            );
            assert_eq!(
                count_proposed_leaves(&actions),
                0,
                "join before shedding more holdings"
            );
        }
    }

    #[test]
    fn failed_replacement_leaves_release_the_reservation() {
        for registered in [false, true] {
            let (lc, reg, wm, address, mut allocations) = pending_replacement_fixture(false);
            lc.set_prover_root_verified_frame(500);
            let first =
                proposed_leave_filters(&lc.evaluate(500, 1, reg.as_ref(), wm.as_ref()).unwrap());
            assert!(!first.is_empty());
            if registered {
                for a in &mut allocations {
                    if first.contains(&a.confirmation_filter) {
                        // A rejected leave restores Active; it does not reject
                        // the allocation itself.
                        a.leave_frame_number = 500;
                        a.leave_reject_frame_number = 510;
                    }
                }
                reg.set_prover(prover(address.clone(), allocations));
            }
            lc.set_prover_root_verified_frame(530);
            assert!(
                count_proposed_leaves(&lc.evaluate(530, 1, reg.as_ref(), wm.as_ref()).unwrap()) > 0,
                "unpublished/rejected proposals must not reserve capacity forever"
            );
        }
    }

    /// A replacement wave held back by pending leaves is logged once as it
    /// begins, naming the cause the pending leaves were proposed for and the
    /// frame they release their workers by, and once as it ends, not at each
    /// frame it lasts (2026-11-29: 1,080 lines in 6.4 h on a regular node,
    /// for capacity-shed leaves the line called replacements).
    #[test]
    fn a_deferred_replacement_wave_names_its_pending_leaves_cause_on_a_bound() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let (lc, reg, wm, address, mut allocations) = pending_replacement_fixture(false);
        let shed: Vec<Vec<u8>> = allocations[..2]
            .iter()
            .map(|a| a.confirmation_filter.clone())
            .collect();
        for a in &mut allocations[..2] {
            a.status = ProverStatus::Leaving;
            a.leave_frame_number = 500;
        }
        reg.set_prover(prover(address.clone(), allocations.clone()));
        lc.allocation_reasons
            .record(&shed, false, 500, "C")
            .unwrap();
        println!("REACH deferred-replacements");
        let mut logged = String::new();
        for frame in 530..560 {
            lc.set_prover_root_verified_frame(frame);
            let (actions, log) = evaluate_logged(&lc, frame, reg.as_ref(), wm.as_ref());
            assert!(
                proposed_leave_filters(&actions).is_empty(),
                "DEFER-BROKEN: a replacement was proposed at {frame} while two leaves pend"
            );
            logged.push_str(&log);
        }
        let waits: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("replacement leaves"))
            .collect();
        assert!(
            waits.len() == 1,
            "DEFER-UNBOUNDED: {} deferral lines in 30 frames, not one:\n{logged}",
            waits.len()
        );
        assert!(
            waits[0].contains("planner: capacity shed (2)")
                && waits[0].contains("pending_leaves=2")
                && waits[0].contains("resumes_by=Some(1440)"),
            "DEFER-CAUSE-UNNAMED: the line does not name the pending leaves' cause and \
             release: {}",
            waits[0]
        );
        // Confirmed in epoch 0, the leaves depart at epoch 1: the wait ends,
        // once. The replacements then proposed at 720 open a wave of their
        // own by 724, which the fixture never includes.
        for a in &mut allocations[..2] {
            a.leave_confirm_frame_number = 600;
        }
        reg.set_prover(prover(address.clone(), allocations.clone()));
        let mut logged = String::new();
        for frame in 720..724 {
            lc.set_prover_root_verified_frame(frame);
            logged.push_str(&evaluate_logged(&lc, frame, reg.as_ref(), wm.as_ref()).1);
        }
        let ends: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("replacement leaves no longer wait"))
            .collect();
        assert!(
            ends.len() == 1 && ends[0].contains("released their workers"),
            "DEFER-END-UNLOGGED: the wait's end was not logged once:\n{logged}"
        );
    }

    #[test]
    fn pending_replacement_leaves_preserve_cleanup_and_manual_independence() {
        let (lc, reg, wm, address, mut allocations) = pending_replacement_fixture(false);
        allocations[0].status = ProverStatus::Leaving;
        allocations[0].leave_frame_number = 500;
        let empty_filter = allocations[1].confirmation_filter.clone();
        reg.set_prover(prover(address.clone(), allocations.clone()));
        lc.set_local_shard_sizes(HashMap::from([(empty_filter.clone(), 0)]));
        lc.set_prover_root_verified_frame(530);
        let leaves =
            proposed_leave_filters(&lc.evaluate(530, 1, reg.as_ref(), wm.as_ref()).unwrap());
        assert_eq!(
            leaves,
            vec![empty_filter],
            "independent empty-shard cleanup still runs"
        );

        // A manual worker's departure is not replacement capacity for the
        // auto-managed pool and must not stop that pool's decisions.
        let manual = WorkerInfo {
            manually_managed: true,
            ..allocated_worker(1, allocations[0].confirmation_filter.clone())
        };
        wm.add(manual);
        let restarted = make_lifecycle(address, wm.clone(), reg.clone());
        restarted.set_prover_root_verified_frame(530);
        assert!(
            count_proposed_leaves(
                &restarted
                    .evaluate(530, 1, reg.as_ref(), wm.as_ref())
                    .unwrap()
            ) > 0
        );
    }

    #[test]
    fn expired_replacement_leaves_do_not_block_the_remaining_workers() {
        let (lc, reg, wm, address, mut allocations) = pending_replacement_fixture(false);
        allocations[0].status = ProverStatus::Leaving;
        allocations[0].leave_frame_number = 500;
        reg.set_prover(prover(address, allocations));
        lc.set_prover_root_verified_frame(1441);
        assert!(
            count_proposed_leaves(&lc.evaluate(1441, 1, reg.as_ref(), wm.as_ref()).unwrap()) > 0,
            "an unconfirmed leave past its epoch window must not reserve capacity forever"
        );
    }

    /// Per-filter Leave cooldown: a filter we just proposed Leave on
    /// must not be re-proposed until LEAVE_COOLDOWN_FRAMES have
    /// elapsed. Without the cooldown, every cycle within the
    /// publish→archive-materialize→registry-sync round-trip
    /// re-emits an identical Leave bundle for the same filters —
    /// observed as a 30+-minute loop of the
    /// same 3-filter ProposeLeave being emitted every 4 frames.
    #[test]
    fn leave_cooldown_suppresses_repeat_proposal_within_window() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        wm.add(allocated_worker(2, filter_bytes(0xA2)));
        wm.add(allocated_worker(3, filter_bytes(0xA3)));

        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA2), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA3), ProverStatus::Active, 10),
        ];
        reg.set_prover(prover(address.clone(), allocs));

        // Same shape as `overcrowded_actives_get_leave_proposed`:
        // allocated 0xA1..0xA3 are deep-ring (low score), unallocated
        // 0xC0/0xC1 are ring 0 (high score). plan_leaves picks the
        // allocated below the 67% threshold.
        let crowded = |filter: Vec<u8>, active: u32, size: u64| {
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, active);
            ProverShardSummary {
                filter,
                status_counts: counts,
                total_size: size,
            }
        };
        reg.set_summaries(vec![
            crowded(filter_bytes(0xA1), 64, 1_000_000),
            crowded(filter_bytes(0xA2), 64, 1_000_000),
            crowded(filter_bytes(0xA3), 64, 1_000_000),
            crowded(filter_bytes(0xC0), 1, 10_000_000),
            crowded(filter_bytes(0xC1), 1, 10_000_000),
        ]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        // Past the score-leave dwell (360) so allocations (join_confirm
        // = 11) are eligible for score-driven leaves.
        lifecycle.set_prover_root_verified_frame(500);

        // First cycle proposes leaves.
        let actions = lifecycle
            .evaluate(500, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let first_leaves: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            !first_leaves.is_empty(),
            "expected first cycle to produce ProposeLeave; got {:?}",
            actions,
        );

        // Second cycle, 4 frames later (well within LEAVE_COOLDOWN_FRAMES=20)
        // — must NOT re-propose Leave on the same filters.
        // Bump prover_root_verified_frame so the readiness gate passes.
        lifecycle.set_prover_root_verified_frame(504);
        let actions = lifecycle
            .evaluate(504, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let repeat_leaves: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        for f in &first_leaves {
            assert!(
                !repeat_leaves.contains(f),
                "filter {} re-proposed Leave within cooldown window; \
                 first_leaves={:?} repeat_leaves={:?}",
                hex::encode(f),
                first_leaves,
                repeat_leaves,
            );
        }
    }

    /// Per-filter Leave cooldown expires after LEAVE_COOLDOWN_FRAMES:
    /// once enough frames have passed, the same filter is eligible
    /// for Leave again. (Without this, a stuck Leave that never
    /// materializes would lock the filter forever.)
    #[test]
    fn leave_cooldown_expires_after_window() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        wm.add(allocated_worker(2, filter_bytes(0xA2)));
        wm.add(allocated_worker(3, filter_bytes(0xA3)));

        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA2), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA3), ProverStatus::Active, 10),
        ];
        reg.set_prover(prover(address.clone(), allocs));

        let crowded = |filter: Vec<u8>, active: u32, size: u64| {
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, active);
            ProverShardSummary {
                filter,
                status_counts: counts,
                total_size: size,
            }
        };
        reg.set_summaries(vec![
            crowded(filter_bytes(0xA1), 64, 1_000_000),
            crowded(filter_bytes(0xA2), 64, 1_000_000),
            crowded(filter_bytes(0xA3), 64, 1_000_000),
            crowded(filter_bytes(0xC0), 1, 10_000_000),
            crowded(filter_bytes(0xC1), 1, 10_000_000),
        ]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        // Past the score-leave dwell (360) so the allocations (join_confirm
        // = 11) are score-leave eligible.
        lifecycle.set_prover_root_verified_frame(500);
        let _ = lifecycle
            .evaluate(500, 1, reg.as_ref(), wm.as_ref())
            .unwrap();

        // After the cooldown window, the same filters should be
        // eligible again. (Use frame 500 + LEAVE_COOLDOWN_FRAMES.)
        let later_frame = 500 + LEAVE_COOLDOWN_FRAMES;
        lifecycle.set_prover_root_verified_frame(later_frame);
        let actions = lifecycle
            .evaluate(later_frame, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let leaves: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            !leaves.is_empty(),
            "expected Leave to be proposed again after LEAVE_COOLDOWN_FRAMES elapsed; got {:?}",
            actions,
        );
    }

    /// Per-filter Join cooldown: a filter we just proposed Join on
    /// must NOT be re-picked by `plan_and_allocate` within
    /// `JOIN_FILTER_COOLDOWN_FRAMES`. Without this, the 10-frame
    /// `PROPOSAL_TIMEOUT_FRAMES` (which clears the worker-level
    /// pending marker) lets the same filter get re-proposed via a
    /// different worker while the prior bundle is still on the wire
    /// — both eventually materialize and the registry ends up with
    /// excess Joining allocs (one per cycle) but only one worker
    /// slot, producing orphan Joining allocs.
    #[test]
    fn join_cooldown_suppresses_repeat_proposal_within_window() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // Two idle workers to make joins possible.
        wm.add(idle_worker(1));
        wm.add(idle_worker(2));

        // Empty prover info — no allocations yet.
        reg.set_prover(prover(address.clone(), vec![]));

        // Two attractive unallocated shards (high score). Both halt-
        // risk so they're prioritized by the join-side bucket pass.
        let crowded = |filter: Vec<u8>, active: u32, size: u64| {
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, active);
            ProverShardSummary {
                filter,
                status_counts: counts,
                total_size: size,
            }
        };
        reg.set_summaries(vec![
            crowded(filter_bytes(0xC0), 1, 10_000_000),
            crowded(filter_bytes(0xC1), 1, 10_000_000),
        ]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        // First cycle proposes Joins.
        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let first_joins: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeJoin { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            !first_joins.is_empty(),
            "expected first cycle to produce ProposeJoin; got {:?}",
            actions,
        );

        // Second cycle 5 frames later (within JOIN_FILTER_COOLDOWN_FRAMES=30):
        // none of the just-proposed filters may be re-picked.
        // Bump prover_root_verified_frame so the readiness gate passes.
        lifecycle.set_prover_root_verified_frame(105);
        let actions = lifecycle
            .evaluate(105, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let repeat_joins: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeJoin { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        for f in &first_joins {
            assert!(
                !repeat_joins.contains(f),
                "filter {} re-proposed Join within cooldown window; \
                 first_joins={:?} repeat_joins={:?}",
                hex::encode(f),
                first_joins,
                repeat_joins,
            );
        }
    }

    /// Per-filter Join cooldown expires after JOIN_FILTER_COOLDOWN_FRAMES.
    /// If a published bundle never materializes (archive silently
    /// dropped it, network drop, etc.) we must eventually be able
    /// to re-attempt — otherwise the filter is locked out forever.
    #[test]
    fn join_cooldown_expires_after_window() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(idle_worker(1));
        reg.set_prover(prover(address.clone(), vec![]));

        let crowded = |filter: Vec<u8>, active: u32, size: u64| {
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, active);
            ProverShardSummary {
                filter,
                status_counts: counts,
                total_size: size,
            }
        };
        reg.set_summaries(vec![crowded(filter_bytes(0xC0), 1, 10_000_000)]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        let _ = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();

        // After the cooldown window, the same filter is eligible
        // again. Frame 100 + JOIN_FILTER_COOLDOWN_FRAMES = 130.
        let later_frame = 100 + JOIN_FILTER_COOLDOWN_FRAMES;
        lifecycle.set_prover_root_verified_frame(later_frame);
        let actions = lifecycle
            .evaluate(later_frame, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let joins: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeJoin { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            !joins.is_empty(),
            "expected Join to be proposed again after JOIN_FILTER_COOLDOWN_FRAMES elapsed; got {:?}",
            actions,
        );
    }

    /// A regular node with two idle workers and one joinable shard, whose
    /// join of the shard was proposed and published at `PROPOSED`. The
    /// prover-tree sync running then has ended without the join.
    struct LaggingJoin {
        lifecycle: Arc<ProverLifecycle>,
        wm: Arc<ConfigurableWorkerManager>,
        reg: Arc<ConfigurableRegistry>,
        shard: Vec<u8>,
        /// The worker the join was proposed for.
        core: u32,
    }

    impl LaggingJoin {
        const ADDRESS: [u8; 32] = [0xCD; 32];
        const PROPOSED: u64 = 100;

        fn new() -> Self {
            let shard = filter_bytes(0xC0);
            let wm = Arc::new(ConfigurableWorkerManager::new());
            let reg = Arc::new(ConfigurableRegistry::new());
            wm.add(idle_worker(1));
            wm.add(idle_worker(2));
            reg.set_prover(prover(Self::ADDRESS.to_vec(), vec![]));
            reg.set_summaries(vec![ProverShardSummary {
                filter: shard.clone(),
                status_counts: HashMap::from([(ProverStatus::Active, 1)]),
                total_size: 10_000_000,
            }]);
            let lifecycle = make_lifecycle(
                Self::ADDRESS.to_vec(),
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            lifecycle.hold_gone_shard_leaves_for_sync();
            lifecycle.set_prover_root_verified_frame(Self::PROPOSED);
            let actions = lifecycle
                .evaluate(Self::PROPOSED, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            let core = actions
                .iter()
                .find_map(|a| match a {
                    LifecycleAction::ProposeJoin {
                        filters,
                        worker_ids,
                        ..
                    } => filters
                        .iter()
                        .position(|f| *f == shard)
                        .map(|i| worker_ids[i]),
                    _ => None,
                })
                .expect("the shard's join is proposed");
            // Published: the pipeline marks the join's worker.
            lifecycle.record_join_attempt(Self::PROPOSED);
            wm.set_pending_filter_frame(core, Self::PROPOSED).unwrap();
            lifecycle.current_frame.observe(Self::PROPOSED + 1);
            let before = lifecycle.begin_registry_sync();
            lifecycle.note_registry_synced(before);
            Self {
                lifecycle,
                wm,
                reg,
                shard,
                core,
            }
        }

        /// Whether an evaluation at `frame` proposes a join of the shard.
        fn proposes_shard(&self, frame: u64) -> bool {
            self.lifecycle.set_prover_root_verified_frame(frame);
            let actions = self
                .lifecycle
                .evaluate(frame, 1, self.reg.as_ref(), self.wm.as_ref())
                .unwrap();
            proposed_join_filters(&actions).contains(&self.shard)
        }
    }

    /// A regular node's registry shows its own join only after a prover-tree
    /// sync begun after the join's inclusion, and such a sync can end more
    /// than `JOIN_FILTER_COOLDOWN_FRAMES` after the proposal. A free worker
    /// was then proposed for the same shard: GLOBAL refused that join
    /// (`existing allocation still active`), and its retry fence held the
    /// first join's confirm off the shard.
    #[test]
    fn reproduces_a_second_join_of_a_shard_the_registry_lags_on() {
        let node = LaggingJoin::new();
        // The next sync began after the join's inclusion and is still pulling.
        node.lifecycle
            .current_frame
            .observe(LaggingJoin::PROPOSED + 25);
        let _pulling = node.lifecycle.begin_registry_sync();
        let lagging = LaggingJoin::PROPOSED + JOIN_FILTER_COOLDOWN_FRAMES;
        node.lifecycle.allocator.on_new_frame(lagging).unwrap();
        let reserved = node
            .wm
            .range_workers()
            .unwrap()
            .into_iter()
            .find(|w| w.core_id == node.core)
            .map(|w| w.pending_filter_frame);
        assert_eq!(
            reserved,
            Some(LaggingJoin::PROPOSED),
            "the join's worker waits for the sync"
        );
        assert!(
            !node.proposes_shard(lagging),
            "a second worker is proposed for the shard whose join the registry lags on"
        );
    }

    /// The registry showing the join ends the hold, whatever it shows: the
    /// allocation then keeps the shard from new joins, and a rejection frees
    /// it after the usual backoff, not at the end of the join's window.
    #[test]
    fn a_join_the_registry_shows_hands_its_shard_to_the_allocation() {
        let node = LaggingJoin::new();
        let joined = LaggingJoin::PROPOSED + 1;
        let lagging = LaggingJoin::PROPOSED + JOIN_FILTER_COOLDOWN_FRAMES;
        node.reg.set_prover(prover(
            LaggingJoin::ADDRESS.to_vec(),
            vec![alloc(node.shard.clone(), ProverStatus::Joining, joined)],
        ));
        assert!(
            !node.proposes_shard(lagging),
            "the allocation holds the shard"
        );
        assert!(
            node.lifecycle.last_join_attempt.read().unwrap().is_empty(),
            "the join's hold has ended"
        );

        let mut rejected = alloc(node.shard.clone(), ProverStatus::Rejected, joined);
        rejected.join_reject_frame_number = joined + 1;
        node.reg
            .set_prover(prover(LaggingJoin::ADDRESS.to_vec(), vec![rejected]));
        let backoff_over = joined + 1 + JOIN_REJECT_BACKOFF_FRAMES;
        assert!(
            backoff_over
                < LaggingJoin::PROPOSED
                    + quil_execution::global_intrinsic::verify::REJOIN_WINDOW_FRAMES,
            "fixture must end the backoff inside the join's window"
        );
        assert!(
            node.proposes_shard(backoff_over),
            "a rejected join's shard is joinable again after the backoff"
        );
    }

    /// A join the registry never shows frees its shard once a sync begun
    /// after its inclusion has refreshed the registry without it, and at the
    /// latest when the chain's re-join window ends.
    #[test]
    fn a_join_the_registry_never_shows_frees_its_shard() {
        let lagging = LaggingJoin::PROPOSED + JOIN_FILTER_COOLDOWN_FRAMES;
        let synced = LaggingJoin::new();
        synced
            .lifecycle
            .current_frame
            .observe(LaggingJoin::PROPOSED + 25);
        let since = synced.lifecycle.begin_registry_sync();
        assert!(!synced.proposes_shard(lagging), "the sync is still pulling");
        synced.lifecycle.note_registry_synced(since);
        assert!(
            synced.proposes_shard(lagging + 1),
            "a sync begun since the join's inclusion does not show it"
        );

        let window = quil_execution::global_intrinsic::verify::REJOIN_WINDOW_FRAMES;
        let unsynced = LaggingJoin::new();
        assert!(
            !unsynced.proposes_shard(LaggingJoin::PROPOSED + window - 1),
            "no sync since: the join may still land"
        );
        assert!(
            unsynced.proposes_shard(LaggingJoin::PROPOSED + window),
            "until its window ends"
        );
    }

    /// GLOBAL includes a join until `JOIN_FRESHNESS_WINDOW` frames after it
    /// is signed, so a prover-tree sync begun between the proposal and a late
    /// inclusion completes without it. Ending the shard's hold there, the
    /// lifecycle proposed the shard again with a free worker, and GLOBAL
    /// refused that join (`existing allocation still active`; 2026-11-03).
    #[test]
    fn a_sync_begun_before_a_late_join_inclusion_keeps_the_shard_held() {
        use quil_execution::global_intrinsic::verify::JOIN_FRESHNESS_WINDOW;
        let node = LaggingJoin::new();
        let proposed = LaggingJoin::PROPOSED;
        let last_inclusion = proposed + JOIN_FRESHNESS_WINDOW;
        let early = proposed + 5;
        node.lifecycle.current_frame.observe(early);
        let sync = node.lifecycle.begin_registry_sync();
        node.lifecycle.note_registry_synced(sync);
        let lagging = proposed + JOIN_FILTER_COOLDOWN_FRAMES;
        assert!(
            !node.proposes_shard(lagging),
            "shard {} proposed again at frame {lagging}: GLOBAL can still include its join, proposed \
             at frame {proposed}, through frame {last_inclusion}, and the only registry sync completed \
             began at frame {early}, before then",
            hex::encode(&node.shard)
        );
        node.lifecycle.current_frame.observe(last_inclusion + 1);
        let since = node.lifecycle.begin_registry_sync();
        node.lifecycle.note_registry_synced(since);
        assert!(
            node.proposes_shard(lagging + 1),
            "a registry synced since the last inclusion frame without the join frees the shard"
        );
    }

    /// GLOBAL refuses a join of a shard while this prover's allocation there
    /// is inside its re-join window. Such a join, published before the
    /// registry showed the allocation, must not hold the allocation's own
    /// confirm off the shard.
    #[test]
    fn a_join_global_refuses_does_not_hold_off_the_confirm() {
        use crate::submission_attempts::OpKind;
        let node = LaggingJoin::new();
        let duplicate = LaggingJoin::PROPOSED + JOIN_FILTER_COOLDOWN_FRAMES;
        let attempts = &node.lifecycle.submission_attempts;
        attempts
            .begin(&[node.shard.clone()], duplicate, OpKind::Join)
            .unwrap()
            .published(duplicate);
        assert!(attempts.owned(&node.shard, duplicate + 1, OpKind::Confirm));
        node.reg.set_prover(prover(
            LaggingJoin::ADDRESS.to_vec(),
            vec![alloc(
                node.shard.clone(),
                ProverStatus::Joining,
                LaggingJoin::PROPOSED + 1,
            )],
        ));
        assert!(!node.proposes_shard(duplicate + 1));
        assert!(
            !attempts.owned(&node.shard, duplicate + 1, OpKind::Confirm),
            "the refused join no longer owns the shard"
        );
    }

    /// Regression: workers allocated to a shard with `Some(0)` in
    /// `merged_shard_sizes` (i.e. the size data is real and says the
    /// shard is empty) cannot leave via `plan_leaves` (score_shards
    /// skips size==0) or via the surplus-active path (no surplus when
    /// active count == worker count). The lifecycle's explicit
    /// empty-allocated leave path closes that gap. Go-divergent.
    #[test]
    fn empty_allocated_shard_triggers_leave_proposal() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(allocated_worker(1, filter_bytes(0xA1)));

        let allocs = vec![alloc(filter_bytes(0xA1), ProverStatus::Active, 10)];
        reg.set_prover(prover(address.clone(), allocs));
        // Summaries seed the cycle's size map via the test helper, but
        // we override remote sizes below so 0xA1 reads as Some(0).
        reg.set_summaries(vec![shard_summary(filter_bytes(0xA1), 1)]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        // Real "shard is empty" data point. The empty-allocated path
        // distinguishes this from `None` (no data yet, decision
        // deferred); the test would fail under the Go-aligned behavior
        // because score_shards would skip 0xA1 and plan_leaves would
        // emit nothing.
        let mut sizes = std::collections::HashMap::new();
        sizes.insert(filter_bytes(0xA1), 0u64);
        lifecycle.set_remote_shard_sizes(sizes);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let leave_filters: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            leave_filters.contains(&filter_bytes(0xA1)),
            "expected ProposeLeave for empty-allocated 0xA1; got {:?}",
            actions
        );
    }

    /// Inverse: `None` in the size map (no data yet) must NOT trigger
    /// the empty-allocated leave path. Only `Some(0)` does. This
    /// prevents a freshly-joined shard whose size hasn't arrived from
    /// the local size source yet from being prematurely abandoned.
    #[test]
    fn unknown_size_does_not_trigger_empty_leave() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(allocated_worker(1, filter_bytes(0xA1)));

        let allocs = vec![alloc(filter_bytes(0xA1), ProverStatus::Active, 10)];
        reg.set_prover(prover(address.clone(), allocs));
        reg.set_summaries(vec![shard_summary(filter_bytes(0xA1), 1)]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        // Replace the seeded remote sizes with an empty map so
        // `merged_shard_sizes.get(0xA1)` returns None.
        lifecycle.set_remote_shard_sizes(std::collections::HashMap::new());

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let leave_filters: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            !leave_filters.contains(&filter_bytes(0xA1)),
            "no leave should fire when size is None (no data yet); got {:?}",
            actions
        );
    }

    /// Halt-risk leave penalty (#976): the existing halt-risk shield spares
    /// only bound allocations on shards with data, so the empty-shard sweep
    /// proposes leaving a shard this prover alone serves. Once penalties
    /// apply at the departure's epoch, that automatic leave is withheld;
    /// before then it is proposed as before.
    #[test]
    fn an_automatic_leave_that_would_cost_the_halt_risk_penalty_is_withheld() {
        let address = vec![0xCDu8; 32];
        let empty = filter_bytes(0xA1);
        let proposes = |penalty_epoch: Option<u64>| {
            quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(
                penalty_epoch,
            );
            let wm = Arc::new(ConfigurableWorkerManager::new());
            let reg = Arc::new(ConfigurableRegistry::new());
            wm.add(allocated_worker(1, empty.clone()));
            reg.set_prover(prover(
                address.clone(),
                vec![alloc(empty.clone(), ProverStatus::Active, 10)],
            ));
            reg.set_summaries(vec![shard_summary(empty.clone(), 1)]);
            let lifecycle = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lifecycle.set_prover_root_verified_frame(100);
            lifecycle.set_remote_shard_sizes(HashMap::from([(empty.clone(), 0u64)]));
            let actions = lifecycle
                .evaluate(100, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
            actions.iter().any(|a| matches!(a, LifecycleAction::ProposeLeave { filters, .. } if filters.contains(&empty)))
        };
        assert!(
            proposes(None),
            "before the penalty epoch the empty-shard leave is proposed"
        );
        // Proposed in epoch 0, it would depart at epoch 2.
        assert!(
            proposes(Some(3)),
            "a departure before the penalty epoch is not withheld"
        );
        assert!(
            !proposes(Some(2)),
            "a departure that costs the penalty is withheld"
        );
    }

    /// Halt-risk leave penalty (#976): an orphan's pending leave (no worker
    /// bound) confirms at its window regardless of the halt-risk shield. Once
    /// penalties apply, the lifecycle rejects it instead when its shard would
    /// keep at most three provers; an operator's manual leave still confirms.
    #[test]
    fn a_pending_leave_that_would_cost_the_halt_risk_penalty_is_rejected_unless_manual() {
        let address = vec![0xCDu8; 32];
        let held = filter_bytes(0xA1);
        // (penalty epoch, manual, confirmed)
        for (penalty_epoch, manual, confirmed) in [
            (None, false, true),
            (Some(3), false, true),
            (Some(2), false, false),
            (Some(2), true, true),
        ] {
            quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(
                penalty_epoch,
            );
            let wm = Arc::new(ConfigurableWorkerManager::new());
            if manual {
                let mut worker = allocated_worker(1, held.clone());
                worker.manually_managed = true;
                wm.add(worker);
            } else {
                wm.add(idle_worker(1));
            }
            let reg = Arc::new(ConfigurableRegistry::new());
            let mut leaving = alloc(held.clone(), ProverStatus::Leaving, 10);
            leaving.leave_frame_number = 100;
            reg.set_prover(prover(address.clone(), vec![leaving]));
            reg.set_summaries(vec![shard_summary(held.clone(), 1)]);
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.set_prover_root_verified_frame(720);
            let actions = lc.evaluate(720, 1, reg.as_ref(), wm.as_ref()).unwrap();
            quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
            let rejects = actions.iter().any(|a| matches!(a, LifecycleAction::RejectLeaves { filters, .. } if filters.contains(&held)));
            let confirms = actions.iter().any(|a| matches!(a, LifecycleAction::ConfirmLeaves { filters, .. } if filters.contains(&held)));
            assert_eq!(
                (confirms, rejects),
                (confirmed, !confirmed),
                "penalty epoch {penalty_epoch:?}, manual {manual}: actions={actions:?}"
            );
        }
    }

    /// The leave sweep must stay reachable when epoch expiry empties the
    /// active bucket. The bound allocation can recover by re-confirming;
    /// only the unbound allocation should receive a Leave proposal.
    #[test]
    fn abandoned_expired_allocations_still_propose_leave_for_the_unbound_one() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let bound = filter_bytes(0xA1);
        let orphan = filter_bytes(0xA2);
        wm.add(allocated_worker(1, bound.clone()));
        let mut allocations = vec![
            alloc(bound.clone(), ProverStatus::Active, 10),
            alloc(orphan.clone(), ProverStatus::Active, 10),
        ];
        for allocation in &mut allocations {
            allocation.epoch = 5;
        }
        let frame = 7 * quil_types::consensus::EPOCH_LENGTH_FRAMES;
        let buckets = AllocationBuckets::from_allocations(&allocations, frame);
        assert!(buckets.active.is_empty());
        assert_eq!(buckets.expired_epoch.len(), 2);
        reg.set_prover(prover(address.clone(), allocations));
        reg.set_summaries(vec![
            shard_summary(bound.clone(), 10),
            shard_summary(orphan.clone(), 10),
        ]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(frame);
        let actions = lifecycle
            .evaluate(frame, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let leaves: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|action| match action {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(
            leaves,
            vec![orphan],
            "expired orphan must remain reachable; got {actions:?}"
        );
    }

    /// Over-capacity sheds by score, not by which allocation happens to
    /// hold a worker.
    ///
    /// User report: "extra allocation from earlier issues, in the TUI it
    /// shows as -1 for the worker id, never leaves successfully". The
    /// original fix shed every unbound Active filter unconditionally.
    /// That threw away value: bind order is decided by the allocator's
    /// arrival order, so the orphan is just as likely to be the best
    /// allocation the prover holds. Here 0xA3 is unbound *and* the
    /// highest-scoring of the three, so the worst-scoring 0xA1 goes
    /// instead; its worker becomes available after effective departure for
    /// 0xA3.
    #[test]
    fn overcapacity_sheds_the_worst_scoring_not_the_unbound() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // Two workers for three allocations. 0xA3 is the orphan.
        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        wm.add(allocated_worker(2, filter_bytes(0xA2)));

        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA2), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA3), ProverStatus::Active, 10),
        ];
        reg.set_prover(prover(address.clone(), allocs));

        // Same prover count on all three (so ring, and therefore the
        // halt-risk shield, are identical) and score ordered purely by
        // size: 0xA1 worst, 0xA3 best.
        let sized = |filter: Vec<u8>, active: u32, size: u64| {
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, active);
            ProverShardSummary {
                filter,
                status_counts: counts,
                total_size: size,
            }
        };
        reg.set_summaries(vec![
            sized(filter_bytes(0xA1), 10, 1_000_000),
            sized(filter_bytes(0xA2), 10, 5_000_000),
            sized(filter_bytes(0xA3), 10, 9_000_000),
        ]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let leave_filters: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            leave_filters.contains(&filter_bytes(0xA1)),
            "expected ProposeLeave for the worst-scoring 0xA1; got {:?}",
            actions
        );
        assert!(
            !leave_filters.contains(&filter_bytes(0xA3)),
            "must NOT shed the best-scoring allocation just because it is \
             unbound; got {:?}",
            actions
        );
    }

    /// Same shape, inverted: when the unbound allocation really is the
    /// worst one, it is the one shed. Without this the test above would
    /// pass for a rule that simply never sheds an orphan.
    #[test]
    fn overcapacity_sheds_the_unbound_when_it_is_the_worst() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        wm.add(allocated_worker(2, filter_bytes(0xA2)));

        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA2), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA3), ProverStatus::Active, 10),
        ];
        reg.set_prover(prover(address.clone(), allocs));

        let sized = |filter: Vec<u8>, active: u32, size: u64| {
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, active);
            ProverShardSummary {
                filter,
                status_counts: counts,
                total_size: size,
            }
        };
        reg.set_summaries(vec![
            sized(filter_bytes(0xA1), 10, 9_000_000),
            sized(filter_bytes(0xA2), 10, 5_000_000),
            sized(filter_bytes(0xA3), 10, 1_000_000),
        ]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let leave_filters: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            leave_filters.contains(&filter_bytes(0xA3)),
            "expected ProposeLeave for the worst-scoring (and unbound) 0xA3; \
             got {:?}",
            actions
        );
    }

    /// A seat's storage for the next epoch is noted as the confirm pipeline
    /// prepared it, at `frame` (`note_renewal_storage`).
    fn note_storage(lc: &ProverLifecycle, frame: u64, filter: &[u8], storage: RenewalStorage) {
        let seat = [filter.to_vec()];
        match storage {
            RenewalStorage::Encoding => lc.note_renewal_storage(frame, &[], &seat),
            RenewalStorage::Encoded => lc.note_renewal_storage(frame, &seat, &[]),
        }
    }

    fn proposed_leaves(actions: &[LifecycleAction]) -> Vec<Vec<u8>> {
        actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    fn renewed(actions: &[LifecycleAction]) -> Vec<Vec<u8>> {
        let mut filters: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ReconfirmEpoch { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        filters.sort();
        filters
    }

    /// Seats ordered worst first by size alone, ten provers each (no
    /// halt-risk shield).
    fn sized_summaries(filters: &[Vec<u8>]) -> Vec<ProverShardSummary> {
        filters
            .iter()
            .enumerate()
            .map(|(i, filter)| ProverShardSummary {
                filter: filter.clone(),
                status_counts: HashMap::from([(ProverStatus::Active, 10)]),
                total_size: 1_000_000 * (1 + 4 * i as u64),
            })
            .collect()
    }

    /// An allocation registered through epoch 1, renewing for epoch 2 in
    /// epoch 1 (frames 720..1440; its snapshot frame 736, grace frame 1056).
    fn renewing(filter: Vec<u8>) -> ProverAllocationInfo {
        ProverAllocationInfo {
            epoch: 1,
            ..alloc(filter, ProverStatus::Active, 10)
        }
    }

    /// The leaves that began to wait for their seats' renewals
    /// (`super::leave_waits`), as an evaluation logged them.
    fn waiting_leaves(logged: &str) -> Vec<Vec<u8>> {
        logged
            .lines()
            .filter(|line| line.contains("a leave waits for its seat's renewal"))
            .map(|line| {
                let filter = line.split(" filter=").nth(1).unwrap();
                hex::decode(filter.split(' ').next().unwrap()).unwrap()
            })
            .collect()
    }

    /// Oct28: the overcapacity shed picked the worst-scoring seat while its
    /// storage for the next epoch was encoding; the leave skipped the seat's
    /// renewal and it lost its storage registration for the epoch. A seat
    /// whose storage is encoding or encoded is spared while the renewal's
    /// grace frame is ahead; the next-worst seat goes instead. With no storage
    /// under way the worst seat is picked, and its leave waits for its renewal.
    #[test]
    fn overcapacity_sheds_another_seat_while_the_worst_ones_storage_renews() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        let address = vec![0xCDu8; 32];
        let (a1, a2, a3) = (filter_bytes(0xA1), filter_bytes(0xA2), filter_bytes(0xA3));
        for (storage, shed, waits) in [
            (None, Vec::new(), vec![a1.clone()]),
            (Some(RenewalStorage::Encoding), vec![a2.clone()], Vec::new()),
            (Some(RenewalStorage::Encoded), vec![a2.clone()], Vec::new()),
        ] {
            // Two workers and three seats with room for three: the surplus
            // path sheds nothing, the overcapacity shed one. 0xA3, the best,
            // is unbound; 0xA1, the worst, renews.
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(allocated_worker(1, a1.clone()));
            wm.add(allocated_worker(2, a2.clone()));
            wm.set_allocation_capacity(3);
            let reg = Arc::new(ConfigurableRegistry::new());
            reg.set_prover(prover(
                address.clone(),
                vec![
                    renewing(a1.clone()),
                    alloc(a2.clone(), ProverStatus::Active, 10),
                    alloc(a3.clone(), ProverStatus::Active, 10),
                ],
            ));
            reg.set_summaries(sized_summaries(&[a1.clone(), a2.clone(), a3.clone()]));
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            if let Some(storage) = storage {
                note_storage(&lc, 790, &a1, storage);
            }
            lc.set_prover_root_verified_frame(800);
            let (actions, logged) = evaluate_logged(&lc, 800, reg.as_ref(), wm.as_ref());
            assert_eq!(
                (proposed_leaves(&actions), waiting_leaves(&logged)),
                (shed, waits),
                "{storage:?}: (leaves sent, leaves that wait): {actions:?}"
            );
            assert_eq!(
                renewed(&actions),
                vec![a1.clone()],
                "{storage:?}: {actions:?}"
            );
        }
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// When every seat the capacity shed could take has its storage renewal
    /// under way, the shed waits, bounded: it takes the worst seat once that
    /// seat's renewal lands, or at the renewal's grace frame if it has not,
    /// when the leave waits for the renewal itself.
    /// Each spare is reported as it starts and as it ends.
    #[test]
    fn the_capacity_shed_waits_for_storage_renewals_until_they_land_or_the_grace_passes() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        let grace_frame = quil_types::consensus::storage_snapshot_frame(2)
            + crate::app_shard_metadata::storage_snapshot_grace();
        assert_eq!(grace_frame, 1056);
        let address = vec![0xCDu8; 32];
        let seats = vec![filter_bytes(0xA1), filter_bytes(0xA2), filter_bytes(0xA3)];
        let worst = seats[0].clone();
        let spares = "capacity shed spares seats whose storage";
        let spares_end = "capacity shed spares end";
        for landed in [true, false] {
            // Three bound seats, room for two: both the surplus path and the
            // overcapacity shed want one leave.
            let wm = Arc::new(ConfigurableWorkerManager::new());
            for (core, filter) in seats.iter().enumerate() {
                wm.add(allocated_worker(core as u32 + 1, filter.clone()));
            }
            wm.set_allocation_capacity(2);
            let reg = Arc::new(ConfigurableRegistry::new());
            reg.set_prover(prover(
                address.clone(),
                seats.iter().cloned().map(renewing).collect(),
            ));
            reg.set_summaries(sized_summaries(&seats));
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            for (i, filter) in seats.iter().enumerate() {
                let storage = if i == 1 {
                    RenewalStorage::Encoded
                } else {
                    RenewalStorage::Encoding
                };
                note_storage(&lc, 790, filter, storage);
            }
            let evaluate = |frame: u64| {
                lc.set_prover_root_verified_frame(frame);
                evaluate_logged(&lc, frame, reg.as_ref(), wm.as_ref())
            };
            let (actions, logged) = evaluate(800);
            assert!(
                proposed_leaves(&actions).is_empty(),
                "the shed waits: {actions:?}"
            );
            assert_eq!(renewed(&actions), seats, "every seat renews: {actions:?}");
            assert_eq!(logged.matches(spares).count(), 1, "{logged}");
            assert!(logged.contains(&hex::encode(&worst)), "{logged}");
            let (actions, logged) = evaluate(801);
            assert!(proposed_leaves(&actions).is_empty(), "{actions:?}");
            assert!(!logged.contains(spares), "reported once: {logged}");
            let frame = if landed {
                // The worst seat's renewal lands: it registered for epoch 2.
                let mut allocations: Vec<_> = seats.iter().cloned().map(renewing).collect();
                allocations[0].epoch = 2;
                reg.set_prover(prover(address.clone(), allocations));
                900
            } else {
                let (actions, _) = evaluate(grace_frame - 1);
                assert!(
                    proposed_leaves(&actions).is_empty(),
                    "still within the grace: {actions:?}"
                );
                grace_frame
            };
            let (actions, logged) = evaluate(frame);
            let picked = vec![worst.clone()];
            assert_eq!(
                (proposed_leaves(&actions), waiting_leaves(&logged)),
                if landed {
                    (picked, Vec::new())
                } else {
                    (Vec::new(), picked)
                },
                "landed {landed}: (leaves sent, leaves that wait), the worst seat once spared no \
                 more: {actions:?}"
            );
            assert_eq!(logged.matches(spares_end).count(), 1, "{logged}");
            let reason = if landed {
                "renewal landed"
            } else {
                "grace frame passed"
            };
            assert!(logged.contains(reason), "{logged}");
        }
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// While a kept worker idles at the count, a draining seat whose storage
    /// renewal is under way keeps its slot: the kept worker joins nothing in
    /// its place and no seat leaves. Once the renewal's grace frame passes,
    /// the kept worker joins in its place, and still no seat leaves before
    /// that join is confirmed.
    #[test]
    fn a_draining_seat_renewing_its_storage_lends_its_slot_after_the_grace() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        let grace_frame = quil_types::consensus::storage_snapshot_frame(2)
            + crate::app_shard_metadata::storage_snapshot_grace();
        let address = vec![0xCDu8; 32];
        let (kept, draining) = (filter_bytes(0xA1), filter_bytes(0xA2));
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, kept.clone()));
        wm.add(idle_worker(2));
        wm.add(allocated_worker(3, draining.clone()));
        wm.set_configured_count(2);
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(
            address.clone(),
            vec![
                alloc(kept.clone(), ProverStatus::Active, 10),
                renewing(draining.clone()),
            ],
        ));
        // A third shard, smaller than both held, is open to a join: no held
        // seat would move there.
        reg.set_summaries(sized_summaries(&[
            filter_bytes(0xA3),
            kept.clone(),
            draining.clone(),
        ]));
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        note_storage(&lc, 790, &draining, RenewalStorage::Encoding);
        let evaluate = |frame: u64| {
            lc.set_prover_root_verified_frame(frame);
            evaluate_logged(&lc, frame, reg.as_ref(), wm.as_ref())
        };
        let (actions, _) = evaluate(800);
        println!("REACH drain-yield");
        assert_eq!(
            (proposed_leaves(&actions), count_proposed_joins(&actions)),
            (Vec::<Vec<u8>>::new(), 0),
            "SPARE-KEPT: while the draining seat's storage renews it keeps its slot: {actions:?}"
        );
        let (actions, _) = evaluate(grace_frame);
        assert_eq!(
            (proposed_leaves(&actions), proposed_join_pairs(&actions)),
            (Vec::<Vec<u8>>::new(), vec![(filter_bytes(0xA3), 2)]),
            "SPARED-LEND: past the grace frame the kept worker joins in the draining seat's \
             place: {actions:?}"
        );
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// A renewal a leave skips while the seat's storage for the next epoch is
    /// encoding is warned of, once per seat per epoch, while the renewal's
    /// grace frame is ahead; past it, or for a seat whose storage is not
    /// under way, the skip is reported at info as before.
    #[test]
    fn a_renewal_a_leave_skips_while_its_storage_is_encoding_is_warned_once() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        let address = vec![0xCDu8; 32];
        let (held, other) = (filter_bytes(0xA1), filter_bytes(0xA2));
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        wm.add(allocated_worker(2, other.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(
            address.clone(),
            vec![renewing(held.clone()), renewing(other.clone())],
        ));
        reg.set_summaries(sized_summaries(&[held.clone(), other.clone()]));
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        note_storage(&lc, 790, &held, RenewalStorage::Encoding);
        let warning = "seat renewal skipped while its storage for the next epoch";
        let skipped = "seat renewal skipped: this node proposed leaving the seat";
        let evaluate = |frame: u64| {
            lc.set_prover_root_verified_frame(frame);
            evaluate_logged(&lc, frame, reg.as_ref(), wm.as_ref())
        };
        lc.record_leave_attempts(&[held.clone(), other.clone()], 800);
        lc.allocation_reasons
            .record(std::slice::from_ref(&held), false, 800, "$")
            .unwrap();
        let (actions, logged) = evaluate(801);
        assert!(renewed(&actions).is_empty(), "{actions:?}");
        let warned: Vec<&str> = logged.lines().filter(|l| l.contains(warning)).collect();
        assert_eq!(warned.len(), 1, "{logged}");
        assert!(
            warned[0].contains("WARN") && warned[0].contains(&hex::encode(&held)),
            "{logged}"
        );
        assert!(warned[0].contains("planner: score replacement"), "{logged}");
        let infos: Vec<&str> = logged.lines().filter(|l| l.contains(skipped)).collect();
        assert_eq!(infos.len(), 1, "{logged}");
        assert!(infos[0].contains(&hex::encode(&other)), "{logged}");
        let (_, logged) = evaluate(802);
        assert!(
            !logged.contains(warning),
            "once per seat per epoch: {logged}"
        );
        // Past the grace frame the skip loses no storage the seat could
        // still register: reported at info.
        lc.record_leave_attempts(&[held.clone()], 1050);
        let (actions, logged) = evaluate(1056);
        assert!(!renewed(&actions).contains(&held), "{actions:?}");
        assert!(!logged.contains(warning), "{logged}");
        assert!(
            logged.contains(skipped) && logged.contains(&hex::encode(&held)),
            "{logged}"
        );
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// Eight bound seats of equal score renewing for epoch 2, and four large
    /// shards the node does not hold: the score replacement plan proposes
    /// leaving some of the seats, worst first.
    fn replacement_fixture() -> (
        Arc<ProverLifecycle>,
        Arc<ConfigurableRegistry>,
        Arc<ConfigurableWorkerManager>,
    ) {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut seats = Vec::new();
        let mut summaries = Vec::new();
        for core in 1..=8u32 {
            let filter = filter_bytes(0xA0 + core as u8);
            wm.add(allocated_worker(core, filter.clone()));
            seats.push(renewing(filter.clone()));
            summaries.push(ProverShardSummary {
                filter,
                status_counts: HashMap::from([(ProverStatus::Active, 64)]),
                total_size: 1_000_000,
            });
        }
        for byte in 0xC0..0xC4u8 {
            summaries.push(ProverShardSummary {
                filter: filter_bytes(byte),
                status_counts: HashMap::from([(ProverStatus::Active, 8)]),
                total_size: 100_000_000,
            });
        }
        let mut members = vec![prover(address.clone(), seats.clone())];
        for byte in 0..63u8 {
            members.push(prover(vec![byte; 32], seats.clone()));
        }
        reg.set_provers(members);
        reg.set_summaries(summaries);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        (lc, reg, wm)
    }

    /// Nov4: after two shard splits the score replacement plan proposed
    /// leaving seats whose storage for the next epoch was encoding, on eight
    /// nodes, because the new shards outscored them: the leave skipped each
    /// renewal and the encoding was thrown away. The plan leaves such a seat
    /// alone and pairs the replacement with another; bounded by the grace
    /// frame, past which (or once the renewal landed) the seat is a source
    /// again.
    #[test]
    fn the_replacement_plan_spares_seats_whose_storage_is_encoding_until_the_grace_frame() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        let run = |frame: u64, storage: &[Vec<u8>]| {
            let (lc, reg, wm) = replacement_fixture();
            for filter in storage {
                note_storage(&lc, 790, filter, RenewalStorage::Encoding);
            }
            lc.set_prover_root_verified_frame(frame);
            evaluate_logged(&lc, frame, reg.as_ref(), wm.as_ref())
        };
        // Control: nothing encoding, the plan picks its sources. No seat has
        // renewed, so each pick's leave waits.
        let (actions, logged) = run(800, &[]);
        let sources = waiting_leaves(&logged);
        assert!(
            !sources.is_empty(),
            "control proposes replacements: {actions:?}"
        );

        // The same seats mid-encode are not sources; others go instead.
        let (actions, logged) = run(800, &sources);
        let spared = waiting_leaves(&logged);
        assert!(
            spared.iter().all(|f| !sources.contains(f)),
            "replacement plan picked a seat whose next-epoch storage is encoding as its source: \
             {spared:?} of encoding {sources:?}"
        );
        assert_eq!(spared.len(), sources.len(), "{actions:?}");
        assert!(
            logged.contains("capacity shed spares seats whose storage")
                && logged.contains("path=\"replacement\""),
            "{logged}"
        );
        assert_eq!(renewed(&actions).len(), 8, "{actions:?}");

        // Every seat encoding: no source, no leave, until the grace frame.
        let all: Vec<Vec<u8>> = (1..=8u8).map(|c| filter_bytes(0xA0 + c)).collect();
        let (actions, logged) = run(800, &all);
        assert!(proposed_leaves(&actions).is_empty(), "{actions:?}");
        assert!(waiting_leaves(&logged).is_empty(), "{logged}");

        // At the grace frame the replacement proceeds as in the control.
        let (_, control) = run(1056, &[]);
        let (actions, logged) = run(1056, &all);
        assert!(!waiting_leaves(&control).is_empty(), "{control}");
        assert_eq!(
            waiting_leaves(&logged),
            waiting_leaves(&control),
            "past the grace frame the encoding spares nothing: {actions:?}"
        );
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// The warn names who proposed the leave, so no other line is needed.
    #[test]
    fn the_leave_cause_names_the_planner_or_the_operator() {
        let (lc, ..) = replacement_fixture();
        let seat = filter_bytes(0xA1);
        assert_eq!(lc.leave_cause(&seat, 800), "unknown");
        lc.allocation_reasons
            .record(std::slice::from_ref(&seat), false, 800, "$")
            .unwrap();
        assert_eq!(lc.leave_cause(&seat, 801), "planner: score replacement");
        lc.allocation_reasons
            .record(std::slice::from_ref(&seat), false, 802, "M")
            .unwrap();
        assert_eq!(lc.leave_cause(&seat, 803), "operator");
    }

    /// Oct29 devnet: a node restarted with fewer workers shed, at its first
    /// evaluation, the seat whose storage for the next epoch was encoding:
    /// the note of it lived only in memory and the confirm pipeline had not
    /// prepared the seat again yet. The note is kept in the node's store, so
    /// the first shed after a restart spares the seat and the next-worst one
    /// goes; with nothing noted the worst one goes, as before.
    #[test]
    fn the_first_shed_after_a_restart_spares_a_seat_whose_storage_was_encoding() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        let address = vec![0xCDu8; 32];
        let (a1, a2, a3) = (filter_bytes(0xA1), filter_bytes(0xA2), filter_bytes(0xA3));
        // As in `overcapacity_sheds_another_seat_while_the_worst_ones_storage_renews`:
        // the overcapacity shed takes one of the two bound seats, worst first.
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, a1.clone()));
        wm.add(allocated_worker(2, a2.clone()));
        wm.set_allocation_capacity(3);
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(
            address.clone(),
            vec![
                renewing(a1.clone()),
                alloc(a2.clone(), ProverStatus::Active, 10),
                alloc(a3.clone(), ProverStatus::Active, 10),
            ],
        ));
        reg.set_summaries(sized_summaries(&[a1.clone(), a2.clone(), a3.clone()]));
        let store = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let before = make_lifecycle(address.clone(), wm.clone(), reg.clone());
        before
            .configure_leave_decision_store(store.clone())
            .unwrap();
        note_storage(&before, 790, &a1, RenewalStorage::Encoding);
        drop(before);
        let first_shed = |db: Arc<quil_store::RocksDb>| {
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.configure_leave_decision_store(db).unwrap();
            lc.set_prover_root_verified_frame(800);
            evaluate_logged(&lc, 800, reg.as_ref(), wm.as_ref())
        };
        let (actions, logged) = first_shed(store);
        assert_eq!(proposed_leaves(&actions), vec![a2.clone()], "{actions:?}");
        assert_eq!(renewed(&actions), vec![a1.clone()], "{actions:?}");
        assert!(
            logged.contains("capacity shed spares seats whose storage")
                && logged.contains(&format!("{}:encoding", hex::encode(&a1))),
            "{logged}"
        );
        // Control: a store with no note picks the worst seat, whose leave
        // waits for its renewal.
        let (_, logged) = first_shed(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()));
        assert_eq!(waiting_leaves(&logged), vec![a1], "{logged}");
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// The leaves an evaluation decided: (confirmed, rejected).
    fn decided_leaves(actions: &[LifecycleAction]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let of = |confirm: bool| {
            actions
                .iter()
                .flat_map(|a| match a {
                    LifecycleAction::ConfirmLeaves { filters, .. } if confirm => filters.clone(),
                    LifecycleAction::RejectLeaves { filters, .. } if !confirm => filters.clone(),
                    _ => Vec::new(),
                })
                .collect::<Vec<_>>()
        };
        (of(true), of(false))
    }

    /// Oct29 devnet: after the worker count was lowered, the surplus leave
    /// took a seat off a shard of six provers, a second node left the same
    /// shard, and at the boundary this node rejected its own leave: the
    /// registry's Active count (four) leaves the Leaving seats out, and the
    /// shield applied one-over-the-threshold to it as if our seat were still
    /// in it. The seat came back lapsed and the leave was proposed again once
    /// it renewed, every other epoch. The boundary shields the shard only
    /// when the count after our departure is at the halt-risk count or below,
    /// as the surplus leave does, and reports that once per seat per epoch.
    #[test]
    fn a_capacity_leave_is_rejected_only_if_the_shard_is_left_at_halt_risk() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCDu8; 32];
        let (keep, shed) = (filter_bytes(0xA1), filter_bytes(0xA2));
        let summary = |filter: &Vec<u8>, active: u32, leaving: u32, size: u64| {
            let mut status_counts = HashMap::from([(ProverStatus::Active, active)]);
            if leaving > 0 {
                status_counts.insert(ProverStatus::Leaving, leaving);
            }
            ProverShardSummary {
                filter: filter.clone(),
                status_counts,
                total_size: size,
            }
        };
        let rejected_line = "capacity leave rejected";
        // `others`: the shard's Active provers besides this node.
        let run = |others: u32| {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(allocated_worker(1, keep.clone()));
            wm.add(allocated_worker(2, shed.clone()));
            wm.set_allocation_capacity(1);
            let reg = Arc::new(ConfigurableRegistry::new());
            reg.set_summaries(vec![
                summary(&keep, 10, 0, 5_000_000),
                summary(&shed, others + 1, 0, 1_000_000),
            ]);
            let mut allocations = vec![
                alloc(keep.clone(), ProverStatus::Active, 10),
                alloc(shed.clone(), ProverStatus::Active, 10),
            ];
            reg.set_prover(prover(address.clone(), allocations.clone()));
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.set_prover_root_verified_frame(100);
            let proposed =
                proposed_leaves(&lc.evaluate(100, 1, reg.as_ref(), wm.as_ref()).unwrap());
            // Our leave of `shed` in its decision epoch; the registry counts
            // our seat Leaving, no longer Active.
            allocations[1].status = ProverStatus::Leaving;
            allocations[1].leave_frame_number = 100;
            reg.set_prover(prover(address.clone(), allocations));
            reg.set_summaries(vec![
                summary(&keep, 10, 0, 5_000_000),
                summary(&shed, others, 1, 1_000_000),
            ]);
            let mut decisions = Vec::new();
            let mut lines = 0;
            for frame in [800, 801] {
                lc.set_prover_root_verified_frame(frame);
                let (actions, logged) = evaluate_logged(&lc, frame, reg.as_ref(), wm.as_ref());
                decisions.push(decided_leaves(&actions));
                lines += logged.matches(rejected_line).count();
            }
            (proposed, decisions, lines)
        };
        let threshold = proposer::HALT_RISK_PROVER_COUNT as u32;
        // One over the threshold once we go: proposed, and confirmed.
        let (proposed, decisions, lines) = run(threshold + 1);
        assert_eq!(proposed, vec![shed.clone()]);
        assert_eq!(
            decisions[0],
            (vec![shed.clone()], Vec::new()),
            "{decisions:?}"
        );
        assert_eq!(lines, 0);
        // At the threshold once we go: shielded, so the surplus leave takes
        // the other seat, and a leave of it (say proposed before another
        // node's leave of the shard) is rejected, reported once.
        let (proposed, decisions, lines) = run(threshold);
        assert_eq!(proposed, vec![keep.clone()]);
        for decision in &decisions {
            assert_eq!(decision, &(Vec::new(), vec![shed.clone()]), "{decisions:?}");
        }
        assert_eq!(lines, 1);
    }

    /// An unbound allocation that fits inside worker capacity is a
    /// transient — the allocator's next reconcile binds a worker to it.
    /// Shedding it would throw away a live allocation to fix nothing.
    #[test]
    fn an_unbound_allocation_within_capacity_is_not_shed() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // Three workers, two allocations: 0xA2 is unbound but there is
        // an idle worker waiting for it.
        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        wm.add(idle_worker(2));
        wm.add(idle_worker(3));

        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA2), ProverStatus::Active, 10),
        ];
        reg.set_prover(prover(address.clone(), allocs));

        let sized = |filter: Vec<u8>, active: u32, size: u64| {
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, active);
            ProverShardSummary {
                filter,
                status_counts: counts,
                total_size: size,
            }
        };
        reg.set_summaries(vec![
            sized(filter_bytes(0xA1), 10, 1_000_000),
            sized(filter_bytes(0xA2), 10, 1_000_000),
        ]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(
            count_proposed_leaves(&actions),
            0,
            "an orphan inside capacity must wait for a free worker, not be shed; \
             got {:?}",
            actions
        );
    }

    /// The halt-risk shield covers coverage we actually provide, so it
    /// applies to bound allocations only. 0xA1 is the worst-scoring
    /// allocation the prover holds and sits on a halt-risk shard, but a
    /// worker is running it, so it is protected; 0xA3 is on an equally
    /// thin shard with no worker, contributes no proofs, and goes.
    #[test]
    fn halt_risk_shield_covers_bound_allocations_only() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        wm.add(allocated_worker(2, filter_bytes(0xA2)));

        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA2), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA3), ProverStatus::Active, 10),
        ];
        reg.set_prover(prover(address.clone(), allocs));

        let sized = |filter: Vec<u8>, active: u32, size: u64| {
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, active);
            ProverShardSummary {
                filter,
                status_counts: counts,
                total_size: size,
            }
        };
        reg.set_summaries(vec![
            sized(filter_bytes(0xA1), 3, 1_000),
            sized(filter_bytes(0xA2), 10, 50_000_000),
            sized(filter_bytes(0xA3), 3, 1_000),
        ]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let leave_filters: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            !leave_filters.contains(&filter_bytes(0xA1)),
            "a bound allocation on a halt-risk shard keeps the shield even as \
             the worst scorer; got {:?}",
            actions
        );
        assert!(
            leave_filters.contains(&filter_bytes(0xA3)),
            "an unbound allocation on a halt-risk shard provides no coverage \
             and is sheddable; got {:?}",
            actions
        );
    }

    /// Orphan filters reaching the decide window must auto-confirm
    /// regardless of shard score. Without this they cycle propose →
    /// reject forever because `decide_leaves` rejects when the shard
    /// scores ≥ 67% of best alternative, which leaves a healthy-shard
    /// orphan stuck.
    #[test]
    fn orphan_leaving_filter_auto_confirms_at_window() {
        use quil_types::consensus::ProverAllocationInfo;
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // One worker bound to 0xA1 (kept healthy). Filter 0xA2 is an
        // orphan that's already Leaving and has matured past the
        // confirm window.
        wm.add(allocated_worker(1, filter_bytes(0xA1)));

        let leaving_alloc = ProverAllocationInfo {
            status: ProverStatus::Leaving,
            confirmation_filter: filter_bytes(0xA2),
            rejection_filter: vec![],
            join_frame_number: 10,
            leave_frame_number: 90,
            pause_frame_number: 0,
            resume_frame_number: 0,
            kick_frame_number: 0,
            join_confirm_frame_number: 11,
            join_reject_frame_number: 0,
            leave_confirm_frame_number: 0,
            leave_reject_frame_number: 0,
            last_active_frame_number: 0,
            last_signed_frame_number: 0,
            epoch: 0,
            ring: 0,
            vertex_address: vec![],
        };
        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
            leaving_alloc,
        ];
        reg.set_prover(prover(address.clone(), allocs));

        // Make 0xA2 look healthy — same summary as 0xA1 + an even
        // better unallocated alternative. Without the orphan exception,
        // score-driven decide_leaves would reject the leave (0xA2's
        // score ≥ 67% of the best).
        reg.set_summaries(vec![
            shard_summary(filter_bytes(0xA1), 1),
            shard_summary(filter_bytes(0xA2), 1),
            shard_summary(filter_bytes(0xB0), 1),
        ]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(800);
        // Epoch-aligned: leave_frame=90 is epoch 0, so the leave confirms in
        // epoch 1 — evaluate at frame 800 (epoch 1).
        let actions = lifecycle
            .evaluate(800, 1, reg.as_ref(), wm.as_ref())
            .unwrap();

        let confirm_filters: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ConfirmLeaves { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        let reject_filters: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::RejectLeaves { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            confirm_filters.contains(&filter_bytes(0xA2)),
            "orphan leave must auto-confirm; got confirms={:?} rejects={:?}",
            confirm_filters,
            reject_filters
        );
        assert!(
            !reject_filters.contains(&filter_bytes(0xA2)),
            "orphan leave must NOT be rejected; got {:?}",
            actions
        );
    }

    /// A leave an operator sent that never reached the registry is reported
    /// once, after the next epoch's refresh, and not before; one that landed or
    /// the planner's own is not, and old records do not speak after a restart.
    #[test]
    fn an_operator_leave_that_never_landed_warns_once() {
        let line = "an operator's leave never landed";
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(held.clone(), ProverStatus::Active, 10)],
        ));
        reg.set_summaries(vec![shard_summary(held.clone(), 53)]);
        let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
        lc.allocation_reasons
            .record(std::slice::from_ref(&held), false, 100, "M")
            .unwrap();
        let logged_at = |lc: &ProverLifecycle, frame| {
            lc.set_prover_root_verified_frame(frame);
            evaluate_logged(lc, frame, reg.as_ref(), wm.as_ref()).1
        };
        // Until the registry has refreshed for the boundary it may not show one.
        let length = quil_types::consensus::epoch_length_frames();
        let last_chance = length + OPERATOR_LEAVE_SETTLE_FRAMES - 1;
        let logged = logged_at(&lc, 200);
        assert_eq!(logged.matches(line).count(), 0, "same epoch: {logged}");
        let logged = logged_at(&lc, last_chance);
        assert_eq!(logged.matches(line).count(), 0, "too early: {logged}");
        let logged = logged_at(&lc, last_chance + 1);
        assert_eq!(logged.matches(line).count(), 1, "{logged}");
        let at = logged.lines().find(|l| l.contains(line)).unwrap();
        for text in [
            " WARN ".to_string(),
            format!("filter={}", hex::encode(&held)),
            "signed_frame=100".to_string(),
            "update qclient".to_string(),
        ] {
            assert!(at.contains(&text), "{text} in {at}");
        }
        let logged = logged_at(&lc, last_chance + 2);
        assert_eq!(logged.matches(line).count(), 0, "once: {logged}");

        // Past the bounded span a fresh start says nothing of it.
        let restarted = make_lifecycle(address.clone(), wm.clone(), reg.clone());
        restarted
            .allocation_reasons
            .record(std::slice::from_ref(&held), false, 100, "M")
            .unwrap();
        let far = length + 2 * OPERATOR_LEAVE_SETTLE_FRAMES;
        let logged = logged_at(&restarted, far);
        assert_eq!(logged.matches(line).count(), 0, "old record: {logged}");

        // Landed, even if later rejected: the seat keeps the frame.
        let landed = make_lifecycle(address.clone(), wm.clone(), reg.clone());
        landed
            .allocation_reasons
            .record(std::slice::from_ref(&held), false, 100, "M")
            .unwrap();
        let mut seat = alloc(held.clone(), ProverStatus::Active, 10);
        seat.leave_frame_number = 103;
        reg.set_prover(prover(address.clone(), vec![seat]));
        let logged = logged_at(&landed, last_chance + 1);
        assert_eq!(logged.matches(line).count(), 0, "landed: {logged}");

        // The planner's own leave has its own reason and its own lines.
        let planner = make_lifecycle(address, wm.clone(), reg.clone());
        planner
            .allocation_reasons
            .record(std::slice::from_ref(&held), false, 100, "$")
            .unwrap();
        let logged = logged_at(&planner, last_chance + 1);
        assert_eq!(logged.matches(line).count(), 0, "planner: {logged}");
    }

    #[test]
    fn rejection_stays_fixed_after_archive_refresh_and_lifecycle_restart() {
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let waiting = filter_bytes(0xB0);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, held.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut leaving = alloc(held.clone(), ProverStatus::Leaving, 10);
        leaving.leave_frame_number = 90;
        let mut peers: Vec<_> = (1u8..=5)
            .map(|id| {
                prover(
                    vec![id; 32],
                    vec![alloc(held.clone(), ProverStatus::Active, 10)],
                )
            })
            .collect();
        let mut ours = prover(address.clone(), vec![leaving]);
        ours.status = ProverStatus::Leaving;
        peers.push(ours);
        reg.set_provers(peers);
        reg.set_summaries(vec![shard_summary(held.clone(), 20)]);
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
        lc.configure_leave_decision_store(db.clone()).unwrap();
        lc.set_prover_root_verified_frame(800);
        let first = lc.evaluate(800, 1, reg.as_ref(), wm.as_ref()).unwrap();
        assert!(first.iter().any(|a| matches!(a, LifecycleAction::RejectLeaves { filters, .. } if filters.contains(&held))));
        reg.set_summaries(vec![
            shard_summary(held.clone(), 20),
            shard_summary(waiting.clone(), 0),
        ]);
        let restarted = make_lifecycle(address.clone(), wm.clone(), reg.clone());
        restarted.configure_leave_decision_store(db).unwrap();
        restarted.set_remote_shard_metrics(HashMap::from([
            (held.clone(), (100, 1)),
            (waiting, (100, 1)),
        ]));
        restarted.set_prover_root_verified_frame(900);
        let after = restarted
            .evaluate(900, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert!(after.iter().any(|a| matches!(a, LifecycleAction::RejectLeaves { filters, .. } if filters.contains(&held))));
        assert!(!after.iter().any(|a| matches!(a, LifecycleAction::ConfirmLeaves { filters, .. } if filters.contains(&held))));
        // Same API with no saved decision must exercise the changed policy.
        let control = make_lifecycle(address, wm.clone(), reg.clone());
        control.set_remote_shard_metrics(restarted.merged_shard_metrics());
        control.set_prover_root_verified_frame(900);
        let unsaved = control.evaluate(900, 1, reg.as_ref(), wm.as_ref()).unwrap();
        assert!(unsaved.iter().any(|a| matches!(a, LifecycleAction::ConfirmLeaves { filters, .. } if filters.contains(&held))), "control must confirm: {unsaved:?}");
    }

    #[test]
    fn confirmed_departure_covers_swap_demand_and_worst_holding_goes_first() {
        let address = vec![0xCD; 32];
        let valuable = filter_bytes(0xA1);
        let weak = filter_bytes(0xA2);
        let waiting = filter_bytes(0xB0);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, valuable.clone()));
        wm.add(allocated_worker(2, weak.clone()));
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut high = alloc(valuable.clone(), ProverStatus::Leaving, 10);
        high.leave_frame_number = 90;
        let mut low = alloc(weak.clone(), ProverStatus::Leaving, 10);
        low.leave_frame_number = 90;
        let mut peers: Vec<_> = (1u8..=5)
            .map(|id| {
                prover(
                    vec![id; 32],
                    vec![
                        alloc(valuable.clone(), ProverStatus::Active, 10),
                        alloc(weak.clone(), ProverStatus::Active, 10),
                    ],
                )
            })
            .collect();
        let mut ours = prover(address.clone(), vec![high.clone(), low.clone()]);
        ours.status = ProverStatus::Leaving;
        peers.push(ours);
        reg.set_provers(peers);
        reg.set_summaries(vec![
            shard_summary(valuable.clone(), 20),
            shard_summary(weak.clone(), 20),
            shard_summary(waiting.clone(), 0),
        ]);
        let decide = |confirmed: bool| {
            let mut low = low.clone();
            if confirmed {
                low.leave_confirm_frame_number = 750;
            }
            let mut ours = prover(address.clone(), vec![high.clone(), low]);
            ours.status = ProverStatus::Leaving;
            reg.set_prover(ours);
            let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
            lc.set_remote_shard_metrics(HashMap::from([
                (valuable.clone(), (100_000, 100)),
                (weak.clone(), (100, 1)),
                (waiting.clone(), (10, 1)),
            ]));
            lc.set_prover_root_verified_frame(800);
            lc.evaluate(800, 1, reg.as_ref(), wm.as_ref()).unwrap()
        };
        let initial = decide(false);
        assert!(initial.iter().any(|a| matches!(a, LifecycleAction::ConfirmLeaves { filters, .. } if filters == &vec![weak.clone()])), "{initial:?}");
        assert!(initial.iter().any(|a| matches!(a, LifecycleAction::RejectLeaves { filters, .. } if filters.contains(&valuable))));
        let later = decide(true);
        assert!(
            !later
                .iter()
                .any(|a| matches!(a, LifecycleAction::ConfirmLeaves { .. })),
            "notice worker already funds the target: {later:?}"
        );
    }

    // Every regular node sheds the same healthy shards to cover four
    // unstaffed children, then rejects its own leave on score, epoch after
    // epoch. With a halt-risk shard waiting, the leavers the
    // shard can spare confirm and the rest stay.
    #[test]
    fn a_halt_risk_swap_leave_confirms_for_the_leavers_a_shard_can_spare() {
        use quil_types::consensus::ProverAllocationInfo;
        let healthy = filter_bytes(0xA2);
        let waiting = filter_bytes(0xB0);
        let leavers: Vec<Vec<u8>> = (0x10u8..0x16).map(|b| vec![b; 32]).collect();
        let leaving = |address: &Vec<u8>| {
            let mut info = prover(
                address.clone(),
                vec![ProverAllocationInfo {
                    status: ProverStatus::Leaving,
                    confirmation_filter: healthy.clone(),
                    rejection_filter: vec![],
                    join_frame_number: 10,
                    leave_frame_number: 90,
                    pause_frame_number: 0,
                    resume_frame_number: 0,
                    kick_frame_number: 0,
                    join_confirm_frame_number: 11,
                    join_reject_frame_number: 0,
                    leave_confirm_frame_number: 0,
                    leave_reject_frame_number: 0,
                    last_active_frame_number: 0,
                    last_signed_frame_number: 0,
                    epoch: 0,
                    ring: 0,
                    vertex_address: vec![],
                }],
            );
            info.status = ProverStatus::Leaving;
            info
        };
        let decide = |me: &Vec<u8>, with_waiting_shard: bool, idle_slot_owed: Option<bool>| {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            let reg = Arc::new(ConfigurableRegistry::new());
            wm.add(allocated_worker(1, healthy.clone()));
            reg.set_provers(leavers.iter().map(leaving).collect());
            let mut summaries = vec![shard_summary(healthy.clone(), 0)];
            if let Some(owed) = idle_slot_owed {
                wm.add(idle_worker(2));
                if owed {
                    let held = filter_bytes(0xA3);
                    let mut ours = leaving(me);
                    ours.allocations
                        .push(alloc(held.clone(), ProverStatus::Active, 10));
                    reg.set_prover(ours);
                    summaries.push(shard_summary(held, 10));
                }
            }
            if with_waiting_shard {
                summaries.push(shard_summary(waiting.clone(), 0));
            }
            reg.set_summaries(summaries);
            let lifecycle = make_lifecycle(
                me.clone(),
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            lifecycle.set_prover_root_verified_frame(800);
            let actions = lifecycle
                .evaluate(800, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            let named = |confirm: bool| {
                actions.iter().any(|a| match a {
                    LifecycleAction::ConfirmLeaves { filters, .. } if confirm => {
                        filters.contains(&healthy)
                    }
                    LifecycleAction::RejectLeaves { filters, .. } if !confirm => {
                        filters.contains(&healthy)
                    }
                    _ => false,
                })
            };
            (named(true), named(false))
        };
        let chosen = leavers
            .iter()
            .find(|a| proposer::chosen_to_depart(a, &healthy, 0, &leavers))
            .unwrap();
        let spared = leavers
            .iter()
            .find(|a| !proposer::chosen_to_depart(a, &healthy, 0, &leavers))
            .unwrap();
        assert_eq!(
            decide(chosen, true, None),
            (true, false),
            "a leaver the shard can spare departs"
        );
        assert_eq!(decide(spared, true, None), (false, true), "the others stay");
        assert_eq!(
            decide(chosen, false, None),
            (false, true),
            "no waiting shard, no swap"
        );
        assert_eq!(
            decide(chosen, true, Some(false)),
            (false, true),
            "a free slot covers the waiting shard without a swap"
        );
        assert_eq!(
            decide(chosen, true, Some(true)),
            (true, false),
            "an idle worker owed to a held allocation cannot cover swap demand"
        );
    }

    /// The propose side of the same swap: of six members of a healthy shard,
    /// only the three it can spare propose to leave it for a waiting
    /// halt-risk shard; the others' leaves would be rejected at the window.
    #[test]
    fn only_the_members_a_shard_can_spare_propose_a_swap_leave() {
        let healthy = filter_bytes(0xA2);
        let waiting = filter_bytes(0xB0);
        let members: Vec<Vec<u8>> = (0x20u8..0x26).map(|b| vec![b; 32]).collect();
        let active = |address: &Vec<u8>| {
            prover(
                address.clone(),
                vec![alloc(healthy.clone(), ProverStatus::Active, 10)],
            )
        };
        let proposes_leave = |me: &Vec<u8>| {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            let reg = Arc::new(ConfigurableRegistry::new());
            wm.add(allocated_worker(1, healthy.clone()));
            reg.set_provers(members.iter().map(active).collect());
            reg.set_prover(active(me));
            reg.set_summaries(vec![
                shard_summary(healthy.clone(), members.len() as u32),
                shard_summary(waiting.clone(), 0),
            ]);
            let lifecycle = make_lifecycle(
                me.clone(),
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            lifecycle.set_prover_root_verified_frame(800);
            let mut sizes = std::collections::HashMap::new();
            sizes.insert(healthy.clone(), 100_000_000u64);
            sizes.insert(waiting.clone(), 1_000_000u64);
            lifecycle.set_remote_shard_sizes(sizes);
            let actions = lifecycle
                .evaluate(800, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            actions.iter().any(|a| matches!(a, LifecycleAction::ProposeLeave { filters, .. } if filters.contains(&healthy)))
        };
        let (spared, kept): (Vec<&Vec<u8>>, Vec<&Vec<u8>>) = members
            .iter()
            .partition(|m| proposer::releasable_member(m, &healthy, &members));
        assert_eq!(
            spared.len(),
            members.len() - (proposer::HALT_RISK_PROVER_COUNT as usize + 1)
        );
        for member in spared {
            assert!(
                proposes_leave(member),
                "a member the shard can spare swaps out"
            );
        }
        for member in kept {
            assert!(!proposes_leave(member), "the others stay without proposing");
        }
    }

    /// What the nodes of [`leaver_view`] see of the waiting shard, and what
    /// this node holds.
    #[derive(Clone, Copy, Default)]
    struct LeaverView {
        /// The waiting shard's Active members.
        active: u32,
        /// Its members whose leave, filed in [`LEAVES_FILED`], is undecided.
        undecided: u8,
        /// As `undecided`, but they missed a renewal before they filed.
        lapsed: u8,
        /// Its members whose leave is confirmed.
        confirmed: u8,
        /// No registry entry names the shard; only the archives' sizes do.
        unlisted: bool,
        /// This node also has an idle worker, and a better-paying shard of
        /// eight members is open beside the waiting one.
        free_worker: bool,
        /// This node's leave of its healthy seat, filed in [`LEAVES_FILED`],
        /// is up for decision.
        pending_swap: bool,
        /// Epochs since [`LEAVES_FILED`].
        epoch: u64,
    }

    /// The epoch the leaves of [`leaver_view`] are filed in.
    const LEAVES_FILED: u64 = 4;

    const LEAVER_HEALTHY: u8 = 0xA2;
    const LEAVER_WAITING: u8 = 0xB0;
    const LEAVER_BETTER: u8 = 0xB1;

    /// A node serving one seat of a healthy shard of eight members its shard
    /// can spare, beside a small waiting shard, planned `passes` times.
    /// Returns the last pass's actions.
    fn leaver_view(view: LeaverView, passes: u64) -> Vec<LifecycleAction> {
        let healthy = filter_bytes(LEAVER_HEALTHY);
        let waiting = filter_bytes(LEAVER_WAITING);
        let better = filter_bytes(LEAVER_BETTER);
        let length = quil_types::consensus::epoch_length_frames();
        let epoch = LEAVES_FILED + view.epoch;
        let now = epoch * length + 80;
        // Every seat's recorded epoch is real: a member serving now has
        // renewed for the next epoch, and a leaver stopped renewing when it
        // filed, or an epoch before.
        let serving = |filter: &Vec<u8>| {
            let mut seat = alloc(filter.clone(), ProverStatus::Active, 10);
            seat.epoch = epoch + 1;
            seat
        };
        let members: Vec<Vec<u8>> = (0x20u8..0x28).map(|b| vec![b; 32]).collect();
        let me = members
            .iter()
            .find(|m| proposer::releasable_member(m, &healthy, &members))
            .unwrap()
            .clone();
        let leaving = |filter: &Vec<u8>, confirm_frame| {
            let mut seat = alloc(filter.clone(), ProverStatus::Leaving, 10);
            seat.leave_frame_number = LEAVES_FILED * length + 90;
            seat.leave_confirm_frame_number = confirm_frame;
            seat.epoch = LEAVES_FILED;
            seat
        };
        let lapsed = || {
            let mut seat = leaving(&waiting, 0);
            seat.epoch -= 1;
            seat
        };
        let mut provers: Vec<ProverInfo> = members
            .iter()
            .map(|m| {
                let seat = if view.pending_swap && *m == me {
                    leaving(&healthy, 0)
                } else {
                    serving(&healthy)
                };
                prover(m.clone(), vec![seat])
            })
            .collect();
        let peers = (0..view.active as u8)
            .map(|_| serving(&waiting))
            .chain((0..view.undecided).map(|_| leaving(&waiting, 0)))
            .chain((0..view.lapsed).map(|_| lapsed()))
            .chain((0..view.confirmed).map(|_| leaving(&waiting, now - 10)));
        provers.extend((0x40u8..).zip(peers).map(|(b, seat)| {
            let mut peer = prover(vec![b; 32], vec![seat]);
            peer.status = peer.allocations[0].status;
            peer
        }));
        let mut summaries = vec![shard_summary(
            healthy.clone(),
            8 - u32::from(view.pending_swap),
        )];
        let mut sizes = HashMap::from([
            (healthy.clone(), 100_000_000u64),
            (waiting.clone(), 1_000_000),
        ]);
        if !view.unlisted {
            summaries.push(shard_summary(waiting, view.active));
        }
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, healthy));
        if view.free_worker {
            wm.add(idle_worker(2));
            provers.extend((0x60u8..0x68).map(|b| prover(vec![b; 32], vec![serving(&better)])));
            summaries.push(shard_summary(better.clone(), 8));
            sizes.insert(better, 50_000_000);
        }
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_provers(provers);
        reg.set_summaries(summaries);
        let lifecycle = make_lifecycle(
            me,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_remote_shard_sizes(sizes);
        let mut actions = Vec::new();
        for frame in now..now + passes {
            lifecycle.set_prover_root_verified_frame(frame);
            actions = lifecycle
                .evaluate(frame, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
        }
        actions
    }

    fn files_a_leave(actions: &[LifecycleAction]) -> bool {
        actions
            .iter()
            .any(|a| matches!(a, LifecycleAction::ProposeLeave { .. }))
    }

    /// A whole committee that asked to leave still holds its seats until the
    /// leaves are decided: no node gives up a healthy seat for the shard.
    #[test]
    fn undecided_leavers_draw_no_swap_leave() {
        let view = LeaverView {
            undecided: 7,
            epoch: 1,
            ..Default::default()
        };
        let actions = leaver_view(view, 1);
        assert!(
            !files_a_leave(&actions),
            "LEAVERS-READ-AS-GONE: {actions:?}"
        );
    }

    /// The decision reads the same count as the filing: a swap leave filed
    /// before the committee asked to leave is rejected, not confirmed.
    #[test]
    fn a_pending_swap_leave_is_rejected_while_the_leavers_are_undecided() {
        let view = LeaverView {
            undecided: 7,
            pending_swap: true,
            epoch: 1,
            ..Default::default()
        };
        let actions = leaver_view(view, 1);
        let healthy = filter_bytes(LEAVER_HEALTHY);
        assert!(
            actions.iter().any(|a| matches!(a, LifecycleAction::RejectLeaves { filters, .. } if filters.contains(&healthy))),
            "SWAP-CONFIRMED-FOR-LEAVERS: {actions:?}"
        );
    }

    /// Leavers that had lapsed before they asked hold no seat: a shard with
    /// three serving members is at halt risk, whatever they filed.
    #[test]
    fn lapsed_leavers_beside_three_members_still_draw_a_swap_leave() {
        let view = LeaverView {
            active: 3,
            lapsed: 4,
            epoch: 1,
            ..Default::default()
        };
        let actions = leaver_view(view, 1);
        assert!(
            files_a_leave(&actions),
            "LAPSED-READ-AS-HELD-AT-FILING: {actions:?}"
        );
    }

    /// The swap filed for those three members is confirmed when the lapsed
    /// seats' leaves landed after it.
    #[test]
    fn a_pending_swap_leave_is_confirmed_beside_lapsed_leavers() {
        let view = LeaverView {
            active: 3,
            lapsed: 4,
            pending_swap: true,
            epoch: 1,
            ..Default::default()
        };
        let actions = leaver_view(view, 1);
        let healthy = filter_bytes(LEAVER_HEALTHY);
        assert!(
            actions.iter().any(|a| matches!(a, LifecycleAction::ConfirmLeaves { filters, .. } if filters.contains(&healthy))),
            "LAPSED-READ-AS-HELD-AT-DECISION: {actions:?}"
        );
    }

    /// A shard whose every member lapsed and then asked to leave is dead.
    #[test]
    fn a_shard_of_lapsed_leavers_reads_as_unstaffed() {
        let view = LeaverView {
            lapsed: 7,
            epoch: 1,
            ..Default::default()
        };
        let actions = leaver_view(view, 1);
        assert!(
            files_a_leave(&actions),
            "DEAD-SHARD-READ-AS-STAFFED: {actions:?}"
        );
    }

    /// A confirmed leaver departs whatever happens: with three members left,
    /// the shard is at halt risk and draws the swap.
    #[test]
    fn confirmed_leavers_still_draw_a_swap_leave() {
        let view = LeaverView {
            active: 3,
            confirmed: 4,
            epoch: 1,
            ..Default::default()
        };
        let actions = leaver_view(view, 1);
        assert!(
            files_a_leave(&actions),
            "CONFIRMED-READ-AS-HELD: {actions:?}"
        );
    }

    /// A free worker costs no other shard a member, so its join goes to the
    /// shard whose members asked to leave first, before a better-paying one.
    #[test]
    fn a_free_worker_still_joins_the_shard_of_undecided_leavers_first() {
        let view = LeaverView {
            undecided: 7,
            free_worker: true,
            epoch: 1,
            ..Default::default()
        };
        let actions = leaver_view(view, 1);
        let waiting = filter_bytes(LEAVER_WAITING);
        assert!(
            actions.iter().any(|a| matches!(a, LifecycleAction::ProposeJoin { filters, .. } if filters == &vec![waiting.clone()])),
            "JOIN-DELAYED: {actions:?}"
        );
    }

    /// A leave nobody decided in its epoch has departed all the same.
    #[test]
    fn leavers_expired_undecided_draw_a_swap_leave() {
        let view = LeaverView {
            undecided: 7,
            epoch: 2,
            ..Default::default()
        };
        let actions = leaver_view(view, 1);
        assert!(files_a_leave(&actions), "EXPIRED-READ-AS-HELD: {actions:?}");
    }

    /// A shard the registry view has no membership for keeps its plain count.
    #[test]
    fn a_shard_without_membership_still_draws_a_swap_leave() {
        let view = LeaverView {
            unlisted: true,
            epoch: 1,
            ..Default::default()
        };
        let actions = leaver_view(view, 1);
        assert!(files_a_leave(&actions), "MISSING-READ-AS-HELD: {actions:?}");
    }

    /// The operator reads why no swap leave is filed, with the counts, once
    /// and not every frame.
    #[test]
    fn swaps_withheld_for_undecided_leavers_are_logged_once() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let guard = logs.install();
        let view = LeaverView {
            undecided: 7,
            epoch: 1,
            ..Default::default()
        };
        leaver_view(view, 5);
        drop(guard);
        let lines = logs.lines_with("halt-risk swap leaves withheld");
        assert_eq!(lines.len(), 1, "WITHHELD-LINE-COUNT: {lines:?}");
        assert!(
            lines[0].contains("swap_demand_withheld=1 leaver_held_shards=1 undecided_leavers=7"),
            "{}",
            lines[0]
        );
    }

    /// The ring follows the corrected total only where no reward-ring estimate
    /// set it: the estimate counts the leavers already.
    #[test]
    fn undecided_leavers_move_only_a_ring_no_estimate_set() {
        let candidate = ShardDescriptor {
            filter: filter_bytes(LEAVER_WAITING),
            size: 1,
            ring: 0,
            shards: 1,
            active_on_ring: 2,
            total_active_joining: 1,
            active_count: 0,
            activating_count: 0,
        };
        let counted = |ring_estimated| {
            let d = super::counting_undecided_leavers(candidate.clone(), 7, ring_estimated);
            (
                d.active_count,
                d.total_active_joining,
                d.ring,
                d.active_on_ring,
            )
        };
        assert_eq!(counted(false), (7, 8, 1, 1), "no estimate: the new total's");
        assert_eq!(counted(true), (7, 8, 0, 2), "ESTIMATE-OVERWRITTEN");
    }

    /// The line names a few shards however many are held; their number is its
    /// own field.
    #[test]
    fn the_withheld_line_lists_a_bounded_number_of_shards() {
        let filters: Vec<Vec<u8>> = (0u8..30).map(filter_bytes).collect();
        let held: Vec<(&Vec<u8>, u64)> = filters.iter().map(|f| (f, 7)).collect();
        let listed = super::listed_leaver_held(&held);
        assert_eq!(listed.len(), 8, "SHARD-LIST-UNCAPPED");
        assert_eq!(listed[1], "0101010101010101:undecided=7");
        assert_eq!(super::listed_leaver_held(&held[..2]).len(), 2);
    }

    /// The eighth worker of [`rejected_join_swap_fixture`].
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Eighth {
        /// It serves a healthy seat too.
        Serving,
        /// It is bound to this node's own join, in its confirm epoch, to a
        /// shard no archive reports: no candidate, so the join is rejected
        /// for its own reason.
        RejectedJoin,
        /// As `RejectedJoin`, the worker held back for silence: it takes no
        /// new seat.
        HeldBack,
        /// As `RejectedJoin`, the worker above the configured count, as core
        /// 9 of 8: it drains and takes no new seat.
        Draining,
    }

    /// Seven serving seats on healthy shards of 64 members and an unstaffed
    /// halt-risk shard, with the `eighth` worker. With `leaving`, the first
    /// seat's leave, proposed the epoch before, is up for decision. Returns
    /// the pass's actions.
    fn rejected_join_swap_fixture(eighth: Eighth, leaving: bool) -> Vec<LifecycleAction> {
        let epoch = quil_types::consensus::epoch_length_frames();
        let now = 2 * epoch;
        let address = vec![0xCD; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut serving = Vec::new();
        let mut summaries = Vec::new();
        let seats = if eighth == Eighth::Serving { 8 } else { 7 };
        for core in 1..=seats {
            let filter = filter_bytes(0xA0 + core as u8);
            wm.add(allocated_worker(core, filter.clone()));
            serving.push(alloc(filter.clone(), ProverStatus::Active, 10));
            summaries.push(shard_summary(filter, 64));
        }
        let mut ours = serving.clone();
        if leaving {
            ours[0].status = ProverStatus::Leaving;
            ours[0].leave_frame_number = epoch + 1;
        }
        let bound_core = if eighth == Eighth::Draining { 9 } else { 8 };
        if eighth != Eighth::Serving {
            let filter = filter_bytes(REJECTED_JOIN);
            let mut bound = idle_worker(bound_core);
            bound.filter = filter.clone();
            bound.pending_filter_frame = epoch;
            wm.add(bound);
            ours.push(alloc(filter, ProverStatus::Joining, epoch));
        }
        if eighth == Eighth::Draining {
            wm.set_configured_count(8);
        }
        let mut unstaffed = shard_summary(filter_bytes(0xC0), 1);
        unstaffed.total_size = 1;
        summaries.push(unstaffed);
        let mut members = vec![prover(address.clone(), ours)];
        for byte in 0..63 {
            members.push(prover(vec![byte; 32], serving.clone()));
        }
        reg.set_provers(members);
        reg.set_summaries(summaries);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        if eighth == Eighth::HeldBack {
            lc.session_hosting
                .lock()
                .unwrap()
                .hold_back(bound_core, &filter_bytes(0xA8), now);
        }
        lc.set_prover_root_verified_frame(now);
        lc.current_frame.observe(now);
        lc.evaluate(now, 1, reg.as_ref(), wm.as_ref()).unwrap()
    }

    const REJECTED_JOIN: u8 = 0xE0;

    fn rejects_the_join(actions: &[LifecycleAction]) -> bool {
        actions.iter().any(|a| {
            matches!(a, LifecycleAction::RejectJoins { filters, .. }
                if filters.contains(&filter_bytes(REJECTED_JOIN)))
        })
    }

    // A join rejected for its own reason frees its bound worker at the
    // boundary, and that worker covers the halt-risk shard: the swap sheds
    // no serving seat for it.
    #[test]
    fn a_join_rejected_for_its_own_reason_spares_a_serving_seat_for_halt_risk() {
        assert_eq!(
            proposed_leave_filters(&rejected_join_swap_fixture(Eighth::Serving, false)).len(),
            1,
            "premise: with no spare worker, a serving seat is shed for the halt-risk shard"
        );
        let actions = rejected_join_swap_fixture(Eighth::RejectedJoin, false);
        assert!(
            rejects_the_join(&actions),
            "premise: the join to a shard no archive reports is rejected: {actions:?}"
        );
        assert_eq!(
            proposed_leave_filters(&actions),
            Vec::<Vec<u8>>::new(),
            "the rejected join frees a worker for the halt-risk shard, so no serving seat \
             is shed: {actions:?}"
        );
    }

    // The decision side of the same swap: on a shard of 63 Active members
    // and this node's leave, proposed for the halt-risk shard, that leave
    // is chosen to depart and confirmed only while no freed worker covers
    // the shard.
    #[test]
    fn a_join_rejected_for_its_own_reason_covers_the_swap_a_leave_was_for() {
        let decided = |actions: &[LifecycleAction], confirm: bool| {
            actions.iter().any(|a| match a {
                LifecycleAction::ConfirmLeaves { filters, .. } if confirm => {
                    filters.contains(&filter_bytes(0xA1))
                }
                LifecycleAction::RejectLeaves { filters, .. } if !confirm => {
                    filters.contains(&filter_bytes(0xA1))
                }
                _ => false,
            })
        };
        let all_serving = rejected_join_swap_fixture(Eighth::Serving, true);
        assert!(
            decided(&all_serving, true),
            "premise: with no spare worker, the swap leave is confirmed: {all_serving:?}"
        );
        let actions = rejected_join_swap_fixture(Eighth::RejectedJoin, true);
        assert!(
            rejects_the_join(&actions),
            "premise: the join to a shard no archive reports is rejected: {actions:?}"
        );
        assert!(
            decided(&actions, false) && !decided(&actions, true),
            "the rejected join frees a worker for the halt-risk shard, so the swap leave \
             is rejected: {actions:?}"
        );
    }

    /// The propose side with the rejected join's worker unable to take a
    /// new seat (`eighth`): it covers no halt-risk shard, so the swap still
    /// sheds a serving seat. Returns the proposed leaves' count.
    fn swap_sheds_with_a_worker_taking_no_seat(eighth: Eighth) -> usize {
        let actions = rejected_join_swap_fixture(eighth, false);
        assert!(
            rejects_the_join(&actions),
            "premise: the join to a shard no archive reports is rejected: {actions:?}"
        );
        proposed_leave_filters(&actions).len()
    }

    #[test]
    fn a_held_back_worker_a_rejected_join_frees_covers_no_halt_risk_shard() {
        assert_eq!(
            swap_sheds_with_a_worker_taking_no_seat(Eighth::HeldBack),
            1,
            "a worker held back for silence takes no new seat, so a serving seat is shed"
        );
    }

    #[test]
    fn a_draining_worker_a_rejected_join_frees_covers_no_halt_risk_shard() {
        assert_eq!(
            swap_sheds_with_a_worker_taking_no_seat(Eighth::Draining),
            1,
            "a worker above the configured count takes no new seat, so a serving seat is shed"
        );
    }

    /// A worker bound to `filter`'s join, auto or `manual`.
    fn bound_to_join(core_id: u32, filter: Vec<u8>, manual: bool) -> WorkerInfo {
        WorkerInfo {
            filter,
            manually_managed: manual,
            pending_filter_frame: 10,
            ..idle_worker(core_id)
        }
    }

    // A join rejected for capacity frees no worker for another shard: a
    // worker owed elsewhere takes it. Not counted, though rejected.
    #[test]
    fn a_join_rejected_for_capacity_frees_no_worker_for_the_swap() {
        let own = filter_bytes(0xE1);
        let capacity = filter_bytes(0xE2);
        let workers = [
            bound_to_join(1, own.clone(), false),
            bound_to_join(2, capacity.clone(), false),
        ];
        let rejected = [own.clone(), capacity];
        let own_reason = std::collections::HashSet::from([own]);
        assert_eq!(
            super::freed_by_rejected_joins(&workers, &rejected, &own_reason, &|_| true),
            1,
            "only the join rejected for its own reason frees a worker for the swap"
        );
    }

    // A manual worker is never assigned by the allocator, so its rejected
    // join frees no worker for a halt-risk shard, whatever the reason.
    #[test]
    fn a_manual_worker_a_rejected_join_frees_is_not_counted_for_the_swap() {
        let auto = filter_bytes(0xE1);
        let manual = filter_bytes(0xE3);
        let workers = [
            bound_to_join(1, auto.clone(), false),
            bound_to_join(2, manual.clone(), true),
        ];
        let rejected = [auto, manual];
        let own_reason: std::collections::HashSet<Vec<u8>> = rejected.iter().cloned().collect();
        assert_eq!(
            super::freed_by_rejected_joins(&workers, &rejected, &own_reason, &|_| true),
            1,
            "only the auto worker's rejected join frees a worker for the swap"
        );
    }

    // The same run: the workers the swaps freed all joined one of the four
    // empty shards. Each node's lifecycle now spreads its halt-risk picks.
    #[test]
    fn regular_nodes_spread_their_joins_over_the_empty_shards() {
        let pick = |address: Vec<u8>| {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            let reg = Arc::new(ConfigurableRegistry::new());
            wm.add(idle_worker(1));
            // Distinct sizes, so score order alone would send every node to
            // the largest.
            reg.set_summaries(
                (0u8..4)
                    .map(|b| ProverShardSummary {
                        total_size: 100_000 * (b as u64 + 1),
                        ..shard_summary(filter_bytes(0x40 + b), 0)
                    })
                    .collect(),
            );
            reg.set_prover(prover(address.clone(), vec![]));
            let lifecycle = make_lifecycle(
                address,
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            lifecycle.set_prover_root_verified_frame(100);
            proposed_join_filters(
                &lifecycle
                    .evaluate(100, 1, reg.as_ref(), wm.as_ref())
                    .unwrap(),
            )
        };
        let picked: std::collections::HashSet<Vec<Vec<u8>>> =
            (0u8..12).map(|b| pick(vec![b; 32])).collect();
        assert!(
            picked.len() > 1,
            "twelve nodes do not all join the same empty shard: {picked:?}"
        );
    }

    #[test]
    fn joins_never_exceed_free_worker_count() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // 1 free worker, 1 already allocated, 10 candidate shards.
        wm.add(idle_worker(1));
        wm.add(allocated_worker(2, filter_bytes(0xA1)));

        let allocs = vec![alloc(filter_bytes(0xA1), ProverStatus::Active, 10)];
        reg.set_prover(prover(address.clone(), allocs));

        let mut summaries = Vec::new();
        summaries.push(shard_summary(filter_bytes(0xA1), 1));
        for i in 0..10u8 {
            summaries.push(shard_summary(filter_bytes(0x10 + i), 1));
        }
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let proposed = count_proposed_joins(&actions);
        assert_eq!(
            proposed, 1,
            "expected at most 1 join (only 1 free worker); got {} in {:?}",
            proposed, actions
        );
    }

    /// A worker with an empty filter is not necessarily a free slot.
    ///
    /// After a restart every worker starts unbound while the registry
    /// still holds every allocation from before; the allocator installs
    /// the filters on its next reconcile. A join cycle that clears its
    /// readiness gates first used to see a fully idle fleet and propose
    /// a second full set of joins on top of the set already held.
    ///
    /// Mainnet 2026-09-09: `free_workers=15 total_workers=15` while
    /// holding 13 Active allocations → a 14-filter join → 35 orphans 14
    /// seconds later, 12 of which were shed at the next epoch boundary.
    #[test]
    fn join_budget_excludes_slots_owed_to_unbound_allocations() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // Post-restart shape: every worker idle, every allocation still
        // held. Three slots, three allocations already owed them.
        wm.add(idle_worker(1));
        wm.add(idle_worker(2));
        wm.add(idle_worker(3));

        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA2), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA3), ProverStatus::Active, 10),
        ];
        reg.set_prover(prover(address.clone(), allocs));

        let mut summaries = vec![
            shard_summary(filter_bytes(0xA1), 1),
            shard_summary(filter_bytes(0xA2), 1),
            shard_summary(filter_bytes(0xA3), 1),
        ];
        for i in 0..10u8 {
            summaries.push(shard_summary(filter_bytes(0x10 + i), 1));
        }
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let proposed = count_proposed_joins(&actions);
        assert_eq!(
            proposed, 0,
            "every idle worker is already owed to a held allocation, so the \
             join budget is zero; got {} in {:?}",
            proposed, actions
        );
    }

    /// The control for the test above: the budget is a subtraction, not
    /// a blanket "never join while an allocation is unbound." With two
    /// slots more than allocations owed, exactly two joins go out.
    #[test]
    fn join_budget_is_free_workers_minus_unbound_allocations() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        for core in 1..=5u32 {
            wm.add(idle_worker(core));
        }

        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA2), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA3), ProverStatus::Active, 10),
        ];
        reg.set_prover(prover(address.clone(), allocs));

        let mut summaries = vec![
            shard_summary(filter_bytes(0xA1), 1),
            shard_summary(filter_bytes(0xA2), 1),
            shard_summary(filter_bytes(0xA3), 1),
        ];
        for i in 0..10u8 {
            summaries.push(shard_summary(filter_bytes(0x10 + i), 1));
        }
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let proposed = count_proposed_joins(&actions);
        assert_eq!(
            proposed, 2,
            "5 idle workers less 3 allocations already owed a slot = 2; got \
             {} in {:?}",
            proposed, actions
        );
    }

    /// A seat inside its rejoin window blocks a join of its own shard and
    /// nothing else. With short epochs it reads expired while the chain still
    /// refuses a re-join; no worker serves it, so a node at its worker count
    /// with only that seat still has a free worker and must spend it on
    /// another shard. Counting the seat against capacity left the worker idle
    /// until the window passed. The blocked shard is at halt risk, so it would
    /// be picked first were it a candidate.
    #[test]
    fn a_rejoin_window_seat_blocks_only_its_own_shard() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        struct RestoreEpoch(u64);
        impl Drop for RestoreEpoch {
            fn drop(&mut self) {
                quil_types::consensus::set_epoch_length_frames(self.0);
            }
        }
        let _restore = RestoreEpoch(quil_types::consensus::epoch_length_frames());
        quil_types::consensus::set_epoch_length_frames(60);
        let window = quil_execution::global_intrinsic::verify::REJOIN_WINDOW_FRAMES;

        let address = vec![0xCDu8; 32];
        let blocked = filter_bytes(0xB1);
        let open = filter_bytes(0xB2);
        let joined = 100u64;
        // Two epochs on: expired by this node's reckoning, still inside the
        // chain's window.
        let at = 60 * (quil_types::consensus::epoch_for_frame(joined) + 2);
        assert!(at < joined + window, "fixture must sit inside the window");
        let seat = alloc(blocked.clone(), ProverStatus::Joining, joined);
        assert_eq!(
            seat.effective_status(at),
            quil_types::consensus::EffectiveStatus::ExpiredJoining
        );

        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(idle_worker(1));
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(address.clone(), vec![seat]));
        reg.set_summaries(vec![
            shard_summary(blocked.clone(), 1),
            shard_summary(open.clone(), 10),
        ]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        assert_eq!(wm.allocation_capacity().unwrap(), 1, "at its worker count");
        lifecycle.set_prover_root_verified_frame(at);
        let actions = lifecycle
            .evaluate(at, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(
            proposed_join_filters(&actions),
            vec![open],
            "the free worker joins the other shard, never the blocked one: {actions:?}"
        );
    }

    /// Sets the calling thread's leaver currency frame, cleared on drop.
    struct LeaverCurrency;
    impl LeaverCurrency {
        fn at(frame: Option<u64>) -> Self {
            quil_execution::prover_registry::set_leaver_currency_frame_for_thread(frame);
            Self
        }
    }
    impl Drop for LeaverCurrency {
        fn drop(&mut self) {
            quil_execution::prover_registry::set_leaver_currency_frame_for_thread(None);
        }
    }

    /// A seat registered for epoch 2 on `filter`, left at `leave`; its leave
    /// confirmed at `confirm` (0: not yet).
    fn left_lapsed(filter: &[u8], leave: u64, confirm: u64) -> ProverAllocationInfo {
        ProverAllocationInfo {
            epoch: 2,
            leave_frame_number: leave,
            leave_confirm_frame_number: confirm,
            ..alloc(filter.to_vec(), ProverStatus::Leaving, 10)
        }
    }

    /// Seats lapsed over a node's downtime and left after it are given up:
    /// the allocator binds no worker to them and their committees do not
    /// seat them. They take no free worker from joins, neither while the
    /// leave awaits its confirm nor while a confirmed one serves out its
    /// epoch. Counted as owed a worker, they kept 5 of an operator's 6
    /// workers idle for two epochs after a restart (2026-11-10).
    #[test]
    fn seats_given_up_take_no_free_worker_from_joins() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let _currency = LeaverCurrency::at(Some(0));
        let e = quil_types::consensus::epoch_length_frames();
        let frame = 20 * e + 5;
        let address = vec![0xCDu8; 32];
        let left = filter_bytes(0xA1);
        let departing = filter_bytes(0xA2);
        let seats = vec![
            left_lapsed(&left, 20 * e + 1, 0),
            left_lapsed(&departing, 19 * e + 1, 20 * e + 1),
        ];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(idle_worker(1));
        wm.add(idle_worker(2));
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(address.clone(), seats.clone()));
        reg.set_summaries(vec![
            shard_summary(left.clone(), 50),
            shard_summary(departing.clone(), 50),
            shard_summary(filter_bytes(0xB1), 1),
            shard_summary(filter_bytes(0xB2), 1),
        ]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        for seat in &seats {
            assert_eq!(
                lifecycle.allocator.gives_up(seat, frame),
                Some(crate::worker_allocator::GivenUp::LeftLapsed),
                "fixture: {}",
                hex::encode(&seat.confirmation_filter)
            );
        }
        lifecycle.set_prover_root_verified_frame(frame);
        let actions = lifecycle
            .evaluate(frame, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let mut joined = proposed_join_filters(&actions);
        joined.sort();
        assert_eq!(
            joined,
            vec![filter_bytes(0xB1), filter_bytes(0xB2)],
            "both free workers join other shards, none waits on a seat given up: {actions:?}"
        );
    }

    #[test]
    fn moving_to_fewer_cores_proposes_leaves_for_surplus() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        for i in 1..=4u32 {
            let f = filter_bytes(0xA0 + i as u8);
            wm.add(allocated_worker(i, f));
        }

        let mut allocs = Vec::new();
        let mut summaries = Vec::new();
        for i in 1..=10u8 {
            let f = filter_bytes(0xA0 + i);
            allocs.push(alloc(f.clone(), ProverStatus::Active, 10));
            // Higher index → more crowded → lower score → picked first.
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, i as u32 * 2);
            summaries.push(ProverShardSummary {
                filter: f,
                status_counts: counts,
                total_size: 1_000_000,
            });
        }
        reg.set_prover(prover(address.clone(), allocs));
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let proposed = count_proposed_leaves(&actions);
        assert_eq!(
            proposed, 6,
            "expected 6 leaves for 10 actives on 4 workers; got {} in {:?}",
            proposed, actions
        );
    }

    /// Counterpart: when the active count exactly matches the worker
    /// count, no surplus, no leaves.
    #[test]
    fn at_capacity_no_excess_active_leaves() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        for i in 1..=4u32 {
            let f = filter_bytes(0xA0 + i as u8);
            wm.add(allocated_worker(i, f));
        }

        let mut allocs = Vec::new();
        let mut summaries = Vec::new();
        for i in 1..=4u8 {
            let f = filter_bytes(0xA0 + i);
            allocs.push(alloc(f.clone(), ProverStatus::Active, 10));
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, 4);
            summaries.push(ProverShardSummary {
                filter: f,
                status_counts: counts,
                total_size: 1_000_000,
            });
        }
        reg.set_prover(prover(address.clone(), allocs));
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let proposed = count_proposed_leaves(&actions);
        assert_eq!(
            proposed, 0,
            "no surplus expected when active count == worker count; got {} in {:?}",
            proposed, actions
        );
    }

    /// The lifecycle logs the seats it holds against its worker capacity,
    /// whether or not a leave follows, so a node that fits can be told from
    /// one that should shed; an unchanged view is not logged again.
    #[test]
    fn the_capacity_view_is_logged_on_change() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        for i in 1..=4u32 {
            wm.add(allocated_worker(i, filter_bytes(0xA0 + i as u8)));
        }
        let held = |n: u8| {
            let allocs: Vec<_> = (1..=n)
                .map(|i| alloc(filter_bytes(0xA0 + i), ProverStatus::Active, 10))
                .collect();
            let summaries: Vec<_> = (1..=n)
                .map(|i| ProverShardSummary {
                    filter: filter_bytes(0xA0 + i),
                    status_counts: HashMap::from([(ProverStatus::Active, 4 + u32::from(i))]),
                    total_size: 1_000_000,
                })
                .collect();
            (allocs, summaries)
        };
        let (allocs, summaries) = held(4);
        reg.set_prover(prover(address.clone(), allocs));
        reg.set_summaries(summaries);
        let lifecycle = make_lifecycle(
            address.clone(),
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        let capacity_lines = |logged: &str| -> Vec<String> {
            logged
                .lines()
                .filter(|line| line.contains("lifecycle capacity:"))
                .map(str::to_owned)
                .collect()
        };

        lifecycle.set_prover_root_verified_frame(100);
        let (actions, logged) = evaluate_logged(&lifecycle, 100, reg.as_ref(), wm.as_ref());
        assert_eq!(count_proposed_leaves(&actions), 0, "{actions:?}");
        let lines = capacity_lines(&logged);
        assert_eq!(lines.len(), 1, "one capacity line at capacity: {logged}");
        for field in ["auto_held=4", "auto_worker_capacity=4", "overcapacity=0"] {
            assert!(lines[0].contains(field), "{field} missing: {}", lines[0]);
        }

        lifecycle.set_prover_root_verified_frame(101);
        let (_, logged) = evaluate_logged(&lifecycle, 101, reg.as_ref(), wm.as_ref());
        assert!(
            capacity_lines(&logged).is_empty(),
            "an unchanged view is not logged again: {logged}"
        );

        let (allocs, summaries) = held(6);
        reg.set_prover(prover(address, allocs));
        reg.set_summaries(summaries);
        seed_sizes_from_registry(&lifecycle, reg.as_ref());
        lifecycle.set_prover_root_verified_frame(102);
        let (actions, logged) = evaluate_logged(&lifecycle, 102, reg.as_ref(), wm.as_ref());
        let lines = capacity_lines(&logged);
        assert_eq!(lines.len(), 1, "one capacity line over capacity: {logged}");
        for field in [
            "auto_held=6",
            "auto_worker_capacity=4",
            "overcapacity=2",
            "surplus=2",
        ] {
            assert!(lines[0].contains(field), "{field} missing: {}", lines[0]);
        }
        assert_eq!(count_proposed_leaves(&actions), 2, "{actions:?}");
    }

    #[test]
    fn manually_managed_filters_never_surplus_leaved() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        let pinned_filter = filter_bytes(0xA1);
        let mut mm_worker = allocated_worker(1, pinned_filter.clone());
        mm_worker.manually_managed = true;
        wm.add(mm_worker);
        wm.add(allocated_worker(2, filter_bytes(0xA2)));

        let mut allocs = Vec::new();
        let mut summaries = Vec::new();
        for i in 1..=5u8 {
            let f = filter_bytes(0xA0 + i);
            allocs.push(alloc(f.clone(), ProverStatus::Active, 10));
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, 4);
            summaries.push(ProverShardSummary {
                filter: f,
                status_counts: counts,
                total_size: 1_000_000,
            });
        }
        reg.set_prover(prover(address.clone(), allocs));
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let leaves: Vec<&Vec<Vec<u8>>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeLeave { filters, .. } => Some(filters),
                _ => None,
            })
            .collect();
        assert!(!leaves.is_empty(), "expected ProposeLeave for surplus");
        for filter_set in &leaves {
            for f in *filter_set {
                assert_ne!(
                    f, &pinned_filter,
                    "manually-managed filter must not be in leave set"
                );
            }
        }
    }

    #[test]
    fn excess_active_leave_respects_cooldown() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        for i in 1..=2u32 {
            let f = filter_bytes(0xA0 + i as u8);
            wm.add(allocated_worker(i, f));
        }

        let mut allocs = Vec::new();
        let mut summaries = Vec::new();
        for i in 1..=8u8 {
            let f = filter_bytes(0xA0 + i);
            allocs.push(alloc(f.clone(), ProverStatus::Active, 10));
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, 4);
            summaries.push(ProverShardSummary {
                filter: f,
                status_counts: counts,
                total_size: 1_000_000,
            });
        }
        reg.set_prover(prover(address.clone(), allocs));
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(200);

        let actions = lifecycle
            .evaluate(200, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert!(
            count_proposed_leaves(&actions) > 0,
            "expected leaves on first cycle"
        );

        for offset in 1..JOIN_COOLDOWN_FRAMES {
            let f = 200 + offset;
            lifecycle.set_prover_root_verified_frame(f);
            let actions = lifecycle.evaluate(f, 1, reg.as_ref(), wm.as_ref()).unwrap();
            assert_eq!(
                count_proposed_leaves(&actions),
                0,
                "surplus-active leave fired during cooldown at frame {}",
                f
            );
        }

        let after_cd = 200 + JOIN_COOLDOWN_FRAMES;
        lifecycle.set_prover_root_verified_frame(after_cd);
        let actions = lifecycle
            .evaluate(after_cd, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert!(
            count_proposed_leaves(&actions) > 0,
            "expected surplus-active leaves to resume past cooldown"
        );
    }

    /// Regression: TUI's manual-join window flips workers to
    /// `manually_managed=true` *before* the matching alloc lands.
    /// Those workers are idle (filter empty) so absent from
    /// `mm_filters`. Old code subtracted them from `auto_capacity`
    /// while still counting all actives, falsely concluding "more
    /// allocs than auto workers can host" and proposing leaves on
    /// allocations whose intended worker was the just-flagged
    /// manual one.
    #[test]
    fn manual_idle_workers_do_not_trigger_phantom_surplus_leaves() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // 8 workers, 2 of which the operator just marked manual
        // (still idle — no filter assigned yet because the join
        // hasn't materialized).
        for i in 1..=6u32 {
            let f = filter_bytes(0xA0 + i as u8);
            wm.add(allocated_worker(i, f));
        }
        for i in 7..=8u32 {
            let mut w = idle_worker(i);
            w.manually_managed = true;
            wm.add(w);
        }

        // 6 existing Active allocations matching the auto workers.
        let mut allocs = Vec::new();
        let mut summaries = Vec::new();
        for i in 1..=6u8 {
            let f = filter_bytes(0xA0 + i);
            allocs.push(alloc(f.clone(), ProverStatus::Active, 10));
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, 4);
            summaries.push(ProverShardSummary {
                filter: f,
                status_counts: counts,
                total_size: 1_000_000,
            });
        }
        reg.set_prover(prover(address.clone(), allocs));
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(
            count_proposed_leaves(&actions),
            0,
            "marking idle workers manual must not trigger phantom-surplus leaves"
        );
    }

    /// The leave sweep's over-capacity rule had the same phantom surplus:
    /// it subtracted every manual worker from the capacity for auto
    /// holdings, though an idle one holds no pin and the allocator binds an
    /// unbound allocation to it first. With six auto workers serving six
    /// holdings, an idle manual worker and a seventh holding not yet bound
    /// (the operator's join just landed), it proposed leaving one.
    #[test]
    fn an_idle_manual_worker_counts_as_capacity_in_the_leave_sweep() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        for i in 1..=6u32 {
            wm.add(allocated_worker(i, filter_bytes(0xA0 + i as u8)));
        }
        let mut manual = idle_worker(7);
        manual.manually_managed = true;
        wm.add(manual);

        let mut allocs = Vec::new();
        let mut summaries = Vec::new();
        for i in 1..=7u8 {
            let f = filter_bytes(0xA0 + i);
            allocs.push(alloc(f.clone(), ProverStatus::Active, 10));
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, 4);
            summaries.push(ProverShardSummary {
                filter: f,
                status_counts: counts,
                total_size: 1_000_000,
            });
        }
        reg.set_prover(prover(address.clone(), allocs));
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(
            count_proposed_leaves(&actions),
            0,
            "seven workers can serve seven holdings; got {:?}",
            actions
        );
    }

    #[test]
    fn unsynced_tree_emits_nothing() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(idle_worker(1));
        wm.add(allocated_worker(2, filter_bytes(0xA1)));
        wm.add(allocated_worker(3, filter_bytes(0xA2)));

        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA2), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA3), ProverStatus::Joining, 10),
            alloc(filter_bytes(0xA4), ProverStatus::Joining, 10),
            alloc(filter_bytes(0xA5), ProverStatus::Joining, 10),
        ];
        reg.set_prover(prover(address.clone(), allocs));
        let mut summaries = Vec::new();
        for i in 1..=5u8 {
            summaries.push(shard_summary(filter_bytes(0xA0 + i), 1));
        }
        for i in 0..5u8 {
            summaries.push(shard_summary(filter_bytes(0xC0 + i), 1));
        }
        reg.set_summaries(summaries);

        // Construct without the usual sync setup so the gate is honest.
        let allocator = Arc::new(WorkerAllocator::new(
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
            address.clone(),
        ));
        let halt = Arc::new(HaltState::new());
        let current_frame = crate::current_frame::CurrentFrame::new();
        current_frame.observe(1); // test-harness seed; see make_lifecycle
        let lifecycle = Arc::new(ProverLifecycle::new(
            address,
            allocator,
            halt,
            current_frame,
            Strategy::RewardGreedy,
        ));
        lifecycle.set_confirm_window_frames(2);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert!(
            actions.is_empty(),
            "unsynced tree must emit no actions; got {:?}",
            actions
        );

        lifecycle.set_sync_complete();
        lifecycle.set_prover_root_verified_frame(50);
        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert!(
            actions.is_empty(),
            "stale verified frame must emit no actions; got {:?}",
            actions
        );

        // Synced in the joins' confirm epoch, where the chain admits their
        // confirms and rejects.
        let confirm_epoch = quil_types::consensus::epoch_length_frames();
        lifecycle.current_frame.observe(confirm_epoch);
        lifecycle.set_prover_root_verified_frame(confirm_epoch);
        let actions = lifecycle
            .evaluate(confirm_epoch, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert!(
            !actions.is_empty(),
            "actions should emit once tree is synced; got empty"
        );
    }

    /// Workers with a non-zero `pending_filter_frame` (an in-flight
    /// join proposal that hasn't been confirmed in the registry yet)
    /// must NOT be counted as free. Without this gate, the lifecycle
    /// proposes another join for the same worker on the next cycle,
    /// piling up pending allocations.
    #[test]
    fn workers_with_pending_filter_frame_are_not_free() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // Worker has empty filter (registry hasn't confirmed yet) but
        // a pending proposal recorded by submit_join.
        let mut pending_worker = idle_worker(1);
        pending_worker.pending_filter_frame = 95;
        wm.add(pending_worker);

        reg.set_prover(prover(address.clone(), vec![]));
        reg.set_summaries(vec![
            shard_summary(filter_bytes(0xC0), 1),
            shard_summary(filter_bytes(0xC1), 1),
        ]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(
            count_proposed_joins(&actions),
            0,
            "must not propose joins for workers with in-flight proposals; got {:?}",
            actions
        );
    }

    /// Joining allocations past the 720-frame grace window are
    /// implicitly rejected on-chain; they must not block fresh joins
    /// for the same filter, count toward excess-pending, or appear in
    /// `decide_joins`.
    #[test]
    fn expired_joins_are_skipped() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(idle_worker(1));

        // Joined in epoch 0 (frame 10), never confirmed in epoch 1 → by epoch 2
        // (eval frame 1440) the join is implicitly expired/rejected.
        let allocs = vec![alloc(filter_bytes(0xA1), ProverStatus::Joining, 10)];
        reg.set_prover(prover(address.clone(), allocs));
        // Only the expired-shard summary; no alternatives. Without the
        // skip, `proposal_descriptors` would be empty → no
        // `ProposeJoin` could fire.
        reg.set_summaries(vec![shard_summary(filter_bytes(0xA1), 1)]);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(1440);

        let actions = lifecycle
            .evaluate(1440, 1, reg.as_ref(), wm.as_ref())
            .unwrap();

        // Expired joins must not be force-rejected.
        assert_eq!(
            count_rejects(&actions),
            0,
            "expired joins must not be force-rejected; got {:?}",
            actions
        );

        let proposed_filters: Vec<Vec<u8>> = actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeJoin { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(
            proposed_filters,
            vec![filter_bytes(0xA1)],
            "expected fresh ProposeJoin for shard whose prior join expired; got {:?}",
            actions
        );
    }

    #[test]
    fn no_free_workers_means_no_joins() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        wm.add(allocated_worker(2, filter_bytes(0xA2)));
        wm.add(allocated_worker(3, filter_bytes(0xA3)));

        let allocs = vec![
            alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA2), ProverStatus::Active, 10),
            alloc(filter_bytes(0xA3), ProverStatus::Active, 10),
        ];
        reg.set_prover(prover(address.clone(), allocs));

        let mut summaries = Vec::new();
        for i in 0..20u8 {
            summaries.push(shard_summary(filter_bytes(0xA1 + i), 1));
        }
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let proposed = count_proposed_joins(&actions);
        assert_eq!(
            proposed, 0,
            "fully-allocated node must not propose joins; got {} in {:?}",
            proposed, actions
        );
    }

    fn count_confirms(actions: &[LifecycleAction]) -> Vec<Vec<u8>> {
        actions
            .iter()
            .flat_map(|a| match a {
                LifecycleAction::ConfirmJoins { filters, .. } => filters.clone(),
                _ => Vec::new(),
            })
            .collect()
    }

    fn count_reject_filters(actions: &[LifecycleAction]) -> Vec<Vec<u8>> {
        actions
            .iter()
            .flat_map(|a| match a {
                LifecycleAction::RejectJoins { filters, .. } => filters.clone(),
                _ => Vec::new(),
            })
            .collect()
    }

    /// After a store reset and a lowered count, the allocator may bind leaving
    /// seats while Active ones wait for a worker. Every held seat counts
    /// towards the configured count, bound or not, so the bound leaves of the
    /// surplus confirm for capacity instead of being rejected for their
    /// score, and the unbound one as an orphan.
    #[test]
    fn surplus_leaves_confirm_though_active_seats_are_unbound_after_a_restart() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let active: Vec<Vec<u8>> = (1..=6u8).map(|i| filter_bytes(0xA0 + i)).collect();
        let leaving: Vec<Vec<u8>> = (1..=3u8).map(|i| filter_bytes(0xB0 + i)).collect();
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, leaving[0].clone()));
        wm.add(allocated_worker(2, leaving[1].clone()));
        for (core, filter) in (3..=6u32).zip(&active) {
            wm.add(allocated_worker(core, filter.clone()));
        }
        wm.set_configured_count(6);
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut allocations: Vec<_> = active
            .iter()
            .map(|f| alloc(f.clone(), ProverStatus::Active, 5))
            .collect();
        allocations.extend(leaving.iter().map(|f| ProverAllocationInfo {
            leave_frame_number: 10,
            ..alloc(f.clone(), ProverStatus::Leaving, 5)
        }));
        reg.set_prover(prover(address.clone(), allocations));
        reg.set_summaries(
            active
                .iter()
                .chain(&leaving)
                .map(|f| shard_summary(f.clone(), 10))
                .collect(),
        );
        let lc = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lc.set_prover_root_verified_frame(720);
        let actions = lc.evaluate(720, 50_000, reg.as_ref(), wm.as_ref()).unwrap();
        let decided = |reject: bool| -> Vec<Vec<u8>> {
            let mut filters: Vec<Vec<u8>> = actions
                .iter()
                .flat_map(|a| match a {
                    LifecycleAction::ConfirmLeaves { filters, .. } if !reject => filters.clone(),
                    LifecycleAction::RejectLeaves { filters, .. } if reject => filters.clone(),
                    _ => Vec::new(),
                })
                .collect();
            filters.sort();
            filters
        };
        assert_eq!(decided(false), leaving, "{actions:?}");
        assert!(decided(true).is_empty(), "{actions:?}");
    }

    /// One evaluation and what it logged.
    fn evaluate_logged(
        lc: &ProverLifecycle,
        frame: u64,
        reg: &dyn ProverRegistry,
        wm: &dyn WorkerManager,
    ) -> (Vec<LifecycleAction>, String) {
        #[derive(Clone, Default)]
        struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let actions = tracing::subscriber::with_default(subscriber, || {
            lc.evaluate(frame, 1, reg, wm).unwrap()
        });
        let bytes = lines.0.lock().unwrap().clone();
        (actions, String::from_utf8(bytes).unwrap())
    }

    /// The operator lines one evaluation logged for rejected leaves.
    fn leave_rejection_lines(logged: &str) -> Vec<&str> {
        logged
            .lines()
            .filter(|line| line.contains("lifecycle: rejecting a leave"))
            .collect()
    }

    /// A seat Leaving since `leave_frame` on a worker, in a shard of `active`
    /// provers, with no free shard to go to, decided at frame 720.
    fn pending_leave(
        worker: WorkerInfo,
        active: u32,
        leave_frame: u64,
        known_rank: bool,
    ) -> (
        Arc<ConfigurableWorkerManager>,
        Arc<ConfigurableRegistry>,
        Arc<ProverLifecycle>,
    ) {
        let address = vec![0xCD; 32];
        let held = filter_bytes(0xA1);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(worker);
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut leaving = alloc(held.clone(), ProverStatus::Leaving, 10);
        leaving.leave_frame_number = leave_frame;
        reg.set_prover(prover(address.clone(), vec![leaving]));
        reg.set_summaries(vec![shard_summary(held.clone(), active)]);
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        // `make_lifecycle` seeds every summary's size with one shard, a known
        // rank; an archive row with none reads as the reward inputs not
        // having arrived. A local row without data shards would not do: the
        // archive row outranks it (`merged_shard_metrics`).
        if !known_rank {
            lc.set_remote_shard_metrics(HashMap::from([(held, (1_000_000, 0))]));
        }
        lc.set_prover_root_verified_frame(720);
        (wm, reg, lc)
    }

    /// A leave the score rule rejects says so once, at info, with its filter,
    /// its frame, the reason and the way out; a repeat of the same rejection
    /// says nothing and a later leave speaks again.
    #[test]
    fn a_rejected_leave_logs_one_line_per_leave() {
        let held = filter_bytes(0xA1);
        let (wm, reg, lc) = pending_leave(allocated_worker(1, held.clone()), 53, 10, true);

        let (actions, logged) = evaluate_logged(&lc, 720, reg.as_ref(), wm.as_ref());
        assert!(
            actions.iter().any(|a| matches!(a, LifecycleAction::RejectLeaves { filters, .. } if filters.contains(&held))),
            "{actions:?}"
        );
        let lines = leave_rejection_lines(&logged);
        assert_eq!(lines.len(), 1, "{logged}");
        for text in [
            " INFO ",
            &format!("filter={}", hex::encode(&held)),
            "leave_frame=10",
            "no_better_shard",
            "switch the worker to manual",
        ] {
            assert!(lines[0].contains(text), "{text} in {}", lines[0]);
        }

        for frame in [721, 722] {
            lc.set_prover_root_verified_frame(frame);
            let (actions, logged) = evaluate_logged(&lc, frame, reg.as_ref(), wm.as_ref());
            assert!(
                actions.iter().any(|a| matches!(a, LifecycleAction::RejectLeaves { filters, .. } if filters.contains(&held))),
                "the rejection repeats until it lands: {actions:?}"
            );
            assert!(leave_rejection_lines(&logged).is_empty(), "{logged}");
        }

        let mut again = alloc(held.clone(), ProverStatus::Leaving, 10);
        again.leave_frame_number = 11;
        reg.set_prover(prover(vec![0xCD; 32], vec![again]));
        lc.set_prover_root_verified_frame(723);
        let (_, logged) = evaluate_logged(&lc, 723, reg.as_ref(), wm.as_ref());
        let lines = leave_rejection_lines(&logged);
        assert_eq!(lines.len(), 1, "{logged}");
        assert!(lines[0].contains("leave_frame=11"), "{}", lines[0]);
    }

    /// The other rejections name their own reason: an unknown rank, a shard
    /// the departure would leave at halt risk, and an orphan's leave that would
    /// cost the seniority penalty.
    #[test]
    fn a_rejected_leave_names_its_reason() {
        let held = filter_bytes(0xA1);
        quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(2));
        let (wm, reg, lc) = pending_leave(idle_worker(1), 1, 100, true);
        let (_, logged) = evaluate_logged(&lc, 720, reg.as_ref(), wm.as_ref());
        quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
        let lines = leave_rejection_lines(&logged);
        assert_eq!(lines.len(), 1, "{logged}");
        assert!(lines[0].contains("seniority_penalty"), "{}", lines[0]);
        assert!(!lines[0].contains("switch the worker"), "{}", lines[0]);
        for (active, known_rank, reason) in [(53, false, "unknown_rank"), (2, true, "halt_risk")] {
            let (wm, reg, lc) =
                pending_leave(allocated_worker(1, held.clone()), active, 10, known_rank);
            let (_, logged) = evaluate_logged(&lc, 720, reg.as_ref(), wm.as_ref());
            let lines = leave_rejection_lines(&logged);
            assert_eq!(lines.len(), 1, "{reason}: {logged}");
            assert!(lines[0].contains(reason), "{reason}: {}", lines[0]);
        }
    }

    /// Each reason as the decision reaches it, the penalty first: it is what
    /// rejected the leave whatever else holds.
    #[test]
    fn leave_rejection_reason_follows_the_decision() {
        let descriptor = |size, shards, active_count| ShardDescriptor {
            filter: filter_bytes(0xA1),
            size,
            ring: 0,
            shards,
            active_on_ring: 0,
            total_active_joining: active_count,
            active_count,
            activating_count: 0,
        };
        let reason = leave_rejection_reason;
        let healthy = descriptor(100, 1, 53);
        let small = descriptor(100, 1, proposer::HALT_RISK_PROVER_COUNT);
        let unpriced = descriptor(100, 0, 53);
        let g = Strategy::RewardGreedy;
        assert_eq!(reason(Some(&healthy), g, false), "no_better_shard");
        assert_eq!(reason(None, g, false), "unknown_rank");
        assert_eq!(reason(Some(&unpriced), g, false), "unknown_rank");
        assert_eq!(reason(Some(&small), g, false), "halt_risk");
        assert_eq!(reason(Some(&healthy), g, true), "seniority_penalty");
        assert_eq!(
            reason(Some(&unpriced), Strategy::DataGreedy, false),
            "no_better_shard",
            "only the reward strategy needs reward inputs"
        );
    }

    /// A manual worker's leave is confirmed: no rejection, no line.
    #[test]
    fn a_manual_workers_leave_logs_no_rejection() {
        let held = filter_bytes(0xA1);
        let (wm, reg, lc) = pending_leave(manual_worker(1, held.clone()), 53, 10, true);
        let (actions, logged) = evaluate_logged(&lc, 720, reg.as_ref(), wm.as_ref());
        assert!(
            actions.iter().any(|a| matches!(a, LifecycleAction::ConfirmLeaves { filters, .. } if filters.contains(&held))),
            "{actions:?}"
        );
        assert!(leave_rejection_lines(&logged).is_empty(), "{logged}");
    }

    /// One seated core, an idle manual core and an idle auto core, with one
    /// allocation slot free and joinable shards; `configured` sets the count.
    fn one_free_slot(
        configured: u32,
    ) -> (
        Arc<ConfigurableWorkerManager>,
        Arc<ConfigurableRegistry>,
        Arc<ProverLifecycle>,
    ) {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        wm.add(manual_worker(2, Vec::new()));
        wm.add(idle_worker(3));
        wm.set_configured_count(configured);
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(filter_bytes(0xA1), ProverStatus::Active, 10)],
        ));
        let mut summaries = vec![shard_summary(filter_bytes(0xA1), 1)];
        summaries.extend((0..4u8).map(|i| shard_summary(filter_bytes(0x10 + i), 1)));
        reg.set_summaries(summaries);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        (wm, reg, lifecycle)
    }

    /// A worker above the configured count takes no new seat: with the only
    /// idle auto worker draining (and, here, not retired: its retirement
    /// fails), no join is proposed although a slot is free.
    #[test]
    fn a_draining_worker_takes_no_new_seat() {
        let (wm, reg, lifecycle) = one_free_slot(2);
        wm.refuse_retirement();
        assert_eq!(wm.draining_workers(), std::collections::HashSet::from([3]));
        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(count_proposed_joins(&actions), 0, "{actions:?}");
    }

    /// After the count is raised, the same core is within it: it is offered
    /// and joins.
    #[test]
    fn an_upscaled_core_is_offered_and_joins() {
        let (wm, reg, lifecycle) = one_free_slot(3);
        assert!(wm.draining_workers().is_empty());
        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(count_proposed_joins(&actions), 1, "{actions:?}");
    }

    /// A draining worker with no seat and no join is retired at the next
    /// tick, its record gone; one still serving or joining is kept.
    #[test]
    fn a_drained_worker_is_retired_and_one_with_a_seat_or_join_is_kept() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(allocated_worker(1, filter_bytes(0xA1)));
        wm.add(idle_worker(2));
        wm.add(idle_worker(3));
        wm.add(allocated_worker(4, filter_bytes(0xA4)));
        wm.add(WorkerInfo {
            pending_filter_frame: 95,
            ..idle_worker(5)
        });
        wm.set_configured_count(2);
        reg.set_prover(prover(
            address.clone(),
            vec![
                alloc(filter_bytes(0xA1), ProverStatus::Active, 10),
                alloc(filter_bytes(0xA4), ProverStatus::Active, 10),
            ],
        ));
        reg.set_summaries(vec![
            shard_summary(filter_bytes(0xA1), 3),
            shard_summary(filter_bytes(0xA4), 3),
        ]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(wm.retired(), vec![3]);
        let cores: Vec<u32> = wm
            .range_workers()
            .unwrap()
            .iter()
            .map(|w| w.core_id)
            .collect();
        assert_eq!(cores, vec![1, 2, 4, 5]);
        // Once its seat goes, the draining worker stops too.
        wm.deallocate_worker(4).unwrap();
        lifecycle
            .evaluate(101, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(wm.retired(), vec![3, 4]);
    }

    /// The surplus leave takes eligible seats first, then the lowest reward:
    /// with 3 surplus seats and the lowest scorer held by the halt-risk
    /// shield, the next three eligible seats go, and the per-epoch draining
    /// summary says so.
    #[test]
    fn surplus_leaves_skip_a_shielded_low_scorer_and_the_summary_reports_it() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        // A1 (core 4, draining) scores lowest but its shard has 3 active
        // provers; A2..A6 score from A2 (most crowded) up.
        let cores = [
            (4u32, 0xA1u8),
            (5, 0xA2),
            (6, 0xA3),
            (1, 0xA4),
            (2, 0xA5),
            (3, 0xA6),
        ];
        for (core, byte) in cores {
            wm.add(allocated_worker(core, filter_bytes(byte)));
        }
        wm.set_configured_count(3);
        reg.set_prover(prover(
            address.clone(),
            cores
                .iter()
                .map(|(_, byte)| alloc(filter_bytes(*byte), ProverStatus::Active, 10))
                .collect(),
        ));
        let sized = |filter: Vec<u8>, active: u32, size: u64| {
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, active);
            ProverShardSummary {
                filter,
                status_counts: counts,
                total_size: size,
            }
        };
        reg.set_summaries(vec![
            sized(filter_bytes(0xA1), 3, 1_000),
            sized(filter_bytes(0xA2), 20, 1_000_000),
            sized(filter_bytes(0xA3), 18, 1_000_000),
            sized(filter_bytes(0xA4), 16, 1_000_000),
            sized(filter_bytes(0xA5), 14, 1_000_000),
            sized(filter_bytes(0xA6), 12, 1_000_000),
        ]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        let (actions, logged) = evaluate_logged(&lifecycle, 100, reg.as_ref(), wm.as_ref());
        let mut left = proposed_leave_filters(&actions);
        left.sort();
        assert_eq!(
            left,
            vec![filter_bytes(0xA2), filter_bytes(0xA3), filter_bytes(0xA4)],
            "{actions:?}"
        );
        assert!(
            logged.contains("surplus_leave=eligible 3 of 3 surplus; 1 held by the shield"),
            "{logged}"
        );
        assert!(
            logged.contains(&format!(
                "core 4 {}: shielded (3 active provers)",
                hex::encode(filter_bytes(0xA1))
            )),
            "{logged}"
        );
        assert!(
            logged
                .contains("a shielded seat is held until its shard has more than 4 active provers"),
            "{logged}"
        );
        assert!(
            logged.contains(&format!(
                "core 5 {}: leave proposed at frame 100",
                hex::encode(filter_bytes(0xA2))
            )),
            "{logged}"
        );
        // Once per epoch: the next frame of the same epoch logs no summary.
        let (_, again) = evaluate_logged(&lifecycle, 101, reg.as_ref(), wm.as_ref());
        assert!(
            !again.contains("workers above the configured count are draining"),
            "{again}"
        );
    }

    /// Among seats of equal reward, a draining worker's seat goes first, so
    /// that worker can stop; the score still decides first.
    #[test]
    fn equal_reward_surplus_seats_of_draining_workers_go_first() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        for core in 1..=4u32 {
            wm.add(allocated_worker(core, filter_bytes(0xB0 + core as u8)));
        }
        wm.set_configured_count(2);
        reg.set_prover(prover(
            address.clone(),
            (1..=4u8)
                .map(|core| alloc(filter_bytes(0xB0 + core), ProverStatus::Active, 10))
                .collect(),
        ));
        reg.set_summaries(
            (1..=4u8)
                .map(|core| shard_summary(filter_bytes(0xB0 + core), 10))
                .collect(),
        );
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let mut left = proposed_leave_filters(&actions);
        left.sort();
        assert_eq!(
            left,
            vec![filter_bytes(0xB3), filter_bytes(0xB4)],
            "{actions:?}"
        );
    }

    /// After the count is lowered, the surplus leave sheds the draining
    /// workers' seats before a seat of a worker within the count, even one
    /// of lower reward. A kept worker's seat shed instead idles that worker
    /// while the draining one keeps its seat; the node is then at its count,
    /// so nothing joins or leaves again and the draining worker never stops.
    /// Here, once the proposed leaves depart, every draining worker retires.
    #[test]
    fn a_lowered_count_drains_extra_workers_before_kept_seats_of_lower_reward() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        // The registry holds only this prover, so every seat is on the same
        // ring and its reward follows its shard's size; each shard has 10
        // active provers, above the shield. Cores 1..=6, within the count,
        // sit on small shards, and cores 7..=9, draining, on ten times
        // larger ones, so their seats pay more.
        let size = |core: u32| {
            let base = if core <= 6 { 100_000 } else { 1_000_000 };
            base + u64::from(core)
        };
        let seat = |core: u32| filter_bytes(0xC0 + core as u8);
        let mut allocs: Vec<ProverAllocationInfo> = Vec::new();
        for core in 1..=9u32 {
            wm.add(allocated_worker(core, seat(core)));
            allocs.push(alloc(seat(core), ProverStatus::Active, 10));
        }
        wm.set_configured_count(6);
        reg.set_prover(prover(address.clone(), allocs.clone()));
        reg.set_summaries(
            (1..=9u32)
                .map(|core| ProverShardSummary {
                    total_size: size(core),
                    ..shard_summary(seat(core), 10)
                })
                .collect(),
        );
        let lifecycle = make_lifecycle(
            address.clone(),
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let left = proposed_leave_filters(&actions);
        assert_eq!(left.len(), 3, "{actions:?}");
        let left_cores: Vec<u32> = (1..=9u32).filter(|c| left.contains(&seat(*c))).collect();

        // The proposed leaves depart and their workers go idle.
        allocs.retain(|a| !left.contains(&a.confirmation_filter));
        reg.set_prover(prover(address, allocs));
        for core in &left_cores {
            wm.deallocate_worker(*core).unwrap();
        }
        let after = lifecycle
            .evaluate(101, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let mut retired = wm.retired();
        retired.sort_unstable();
        assert_eq!(
            retired,
            vec![7, 8, 9],
            "drain_stalled: the surplus leave took the seats of cores {left_cores:?}; after they \
             departed: {after:?}"
        );
    }

    /// A node holding 9 seats restarts on a host whose memory holds 6
    /// (`crate::worker_count`): it joins nothing, the surplus leave proposes
    /// the 3 surplus seats once and none again through its cooldown, and the
    /// draining seat whose shard sits at halt risk stays (the halt-risk
    /// shield), so a kept seat leaves in its place. Once the leaves depart
    /// the node holds its count with that kept worker idle: the shield still
    /// holds the draining seat, so nothing joins or leaves. Once one more
    /// prover lifts the shard past the shield, the draining seat yields to
    /// the idle kept worker: it leaves, its worker retires, and the kept
    /// worker joins.
    #[test]
    fn a_memory_bound_restart_drains_a_shielded_seat_into_an_idle_kept_worker() {
        use crate::worker_count as wc;
        const GIB: u64 = 1 << 30;
        let mac = wc::Memory {
            total: 16 * GIB,
            wired: Some(2 * GIB),
        };
        let derived = wc::derive(
            0,
            &wc::Inputs {
                cpus: 10,
                memory: Some(mac),
                disk: None,
            },
        );
        assert_eq!(
            (derived.count, derived.binding),
            (6, wc::Binding::Ram),
            "the host's memory holds 6 seats"
        );
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let seat = |core: u32| filter_bytes(0xC0 + core as u8);
        let mut allocs: Vec<ProverAllocationInfo> = Vec::new();
        for core in 1..=9u32 {
            wm.add(allocated_worker(core, seat(core)));
            allocs.push(alloc(seat(core), ProverStatus::Active, 10));
        }
        wm.set_configured_count(derived.count);
        reg.set_prover(prover(address.clone(), allocs.clone()));
        // Core 9 drains, and its shard has HALT_RISK_PROVER_COUNT + 1
        // active provers: leaving would put it at halt risk. Every other
        // shard has 10. Shard 10, held by no one here, is open to a join.
        let actives = |core: u32| if core == 9 { 4 } else { 10 };
        reg.set_summaries(
            (1..=10u32)
                .map(|core| shard_summary(seat(core), actives(core)))
                .collect(),
        );
        let lifecycle = make_lifecycle(
            address.clone(),
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        let start = 100;
        lifecycle.set_prover_root_verified_frame(start);
        let actions = lifecycle
            .evaluate(start, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(count_proposed_joins(&actions), 0, "no join: {actions:?}");
        let left = proposed_leave_filters(&actions);
        assert!(
            !left.contains(&seat(9)),
            "the halt-risk shield keeps the draining seat of shard 9: {actions:?}"
        );
        assert_eq!(left.len(), 3, "the 3 surplus seats leave: {actions:?}");
        assert!(
            left.contains(&seat(7)) && left.contains(&seat(8)),
            "the unshielded draining seats leave first: {actions:?}"
        );
        for frame in start + 1..start + JOIN_COOLDOWN_FRAMES {
            lifecycle.set_prover_root_verified_frame(frame);
            let again = lifecycle
                .evaluate(frame, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            assert_eq!(
                (count_proposed_joins(&again), count_proposed_leaves(&again)),
                (0, 0),
                "nothing more through the cooldown, frame {frame}: {again:?}"
            );
        }
        // The proposed leaves depart and their workers go idle.
        let left_cores: Vec<u32> = (1..=9u32).filter(|c| left.contains(&seat(*c))).collect();
        let kept: Vec<u32> = left_cores.iter().copied().filter(|c| *c <= 6).collect();
        assert_eq!(
            kept.len(),
            1,
            "one kept seat left in the shielded one's place"
        );
        let kept = kept[0];
        allocs.retain(|a| !left.contains(&a.confirmation_filter));
        reg.set_prover(prover(address.clone(), allocs.clone()));
        for core in &left_cores {
            wm.deallocate_worker(*core).unwrap();
        }
        let after = start + JOIN_COOLDOWN_FRAMES;
        lifecycle.set_prover_root_verified_frame(after);
        let actions = lifecycle
            .evaluate(after, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(
            (
                count_proposed_joins(&actions),
                count_proposed_leaves(&actions)
            ),
            (0, 0),
            "SHIELD-KEPT: at its count with core {kept} idle, the shield keeps the draining seat \
             and no kept seat leaves for it: {actions:?}"
        );
        let mut retired = wm.retired();
        retired.sort_unstable();
        assert_eq!(
            retired,
            vec![7, 8],
            "the drained workers retire; core 9 keeps its shielded seat: {actions:?}"
        );

        // Shard 9 gains one active prover, to the shield's edge: the shield
        // no longer holds the draining seat, which holds no storage slot, so
        // the idle kept worker joins in its place before it leaves.
        reg.set_summaries(
            (1..=10u32)
                .map(|core| shard_summary(seat(core), actives(core) + u32::from(core == 9)))
                .collect(),
        );
        let evaluate = |frame: u64| {
            lifecycle.set_prover_root_verified_frame(frame);
            lifecycle
                .evaluate(frame, 1, reg.as_ref(), wm.as_ref())
                .unwrap()
        };
        let grown = after + 1;
        let actions = evaluate(grown);
        println!("REACH drain-yield");
        let joined: Vec<(Vec<u8>, u32)> = proposed_join_pairs(&actions);
        assert_eq!(
            (
                joined.iter().map(|(_, core)| *core).collect::<Vec<u32>>(),
                count_proposed_leaves(&actions)
            ),
            (vec![kept], 0),
            "DRAIN-LEND: idle core {kept} joins in the draining seat's place and nothing \
             leaves yet: {actions:?}"
        );
        let joined = joined[0].0.clone();
        // Its join is confirmed in the next epoch; nothing leaves meanwhile.
        allocs.push(alloc(joined.clone(), ProverStatus::Joining, grown));
        reg.set_prover(prover(address.clone(), allocs.clone()));
        wm.add(pending_worker(kept, joined.clone()));
        let confirm = quil_types::consensus::epoch_length_frames() + 80;
        let actions = evaluate(confirm);
        assert_eq!(
            (count_confirms(&actions), count_proposed_leaves(&actions)),
            (vec![joined.clone()], 0),
            "DRAIN-LEND: the kept worker's join is confirmed: {actions:?}"
        );
        // Confirmed, the join takes a slot at the next boundary: the
        // draining seat leaves.
        let last = allocs.len() - 1;
        allocs[last].status = ProverStatus::Active;
        allocs[last].join_confirm_frame_number = confirm;
        reg.set_prover(prover(address.clone(), allocs.clone()));
        wm.add(allocated_worker(kept, joined.clone()));
        let proposed = confirm + 10;
        let actions = evaluate(proposed);
        assert_eq!(
            (
                count_proposed_joins(&actions),
                proposed_leave_filters(&actions)
            ),
            (0, vec![seat(9)]),
            "DRAIN-YIELD: once the join is confirmed the draining seat leaves: {actions:?}"
        );
        // The leave is confirmed while the kept worker's seat serves.
        let nine = allocs
            .iter()
            .position(|a| a.confirmation_filter == seat(9))
            .unwrap();
        allocs[nine].status = ProverStatus::Leaving;
        allocs[nine].leave_frame_number = proposed;
        reg.set_prover(prover(address.clone(), allocs.clone()));
        let boundary = 2 * quil_types::consensus::epoch_length_frames() + 10;
        let actions = evaluate(boundary);
        assert!(
            confirmed_leaves(&actions).contains(&seat(9)),
            "DRAIN-YIELD: the draining seat's leave is confirmed: {actions:?}"
        );
        // The leave departs: the draining worker retires.
        allocs.retain(|a| a.confirmation_filter != seat(9));
        reg.set_prover(prover(address, allocs));
        wm.deallocate_worker(9).unwrap();
        let departed = 3 * quil_types::consensus::epoch_length_frames() + 10;
        let actions = evaluate(departed);
        let mut retired = wm.retired();
        retired.sort_unstable();
        assert_eq!(
            (retired, count_proposed_leaves(&actions)),
            (vec![7, 8, 9], 0),
            "DRAIN-YIELD: core 9 retires: {actions:?}"
        );
    }

    /// The (filter, worker) pairs of every proposed join.
    fn proposed_join_pairs(actions: &[LifecycleAction]) -> Vec<(Vec<u8>, u32)> {
        actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ProposeJoin {
                    filters,
                    worker_ids,
                    ..
                } => Some(filters.iter().cloned().zip(worker_ids.iter().copied())),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// The filters of every confirmed leave.
    fn confirmed_leaves(actions: &[LifecycleAction]) -> Vec<Vec<u8>> {
        actions
            .iter()
            .filter_map(|a| match a {
                LifecycleAction::ConfirmLeaves { filters, .. } => Some(filters.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// A free worker a pending join of ours is bound to.
    fn pending_worker(core_id: u32, filter: Vec<u8>) -> WorkerInfo {
        WorkerInfo {
            filter,
            ..idle_worker(core_id)
        }
    }

    /// A storage seat slot for `epoch`, its epoch proof sealed or not.
    fn seat_slot(epoch: u64, sealed: bool) -> quil_types::consensus::StorageSeatSlot {
        quil_types::consensus::StorageSeatSlot {
            epoch,
            leaves: Vec::new(),
            registered_at: 1,
            sealed_at: sealed.then_some(2),
            frames: 0,
            accumulator: [0; 32],
            chained: Vec::new(),
            open: true,
        }
    }

    /// A node holding 9 seats under a count of 6 sheds 3. The seats of
    /// draining workers 7 and 8 hold credited storage slots and kept seat 1
    /// a sealing one; no other seat holds a slot. The shed leaves three
    /// seats with no slot, draining seat 9 first, and keeps every seat
    /// that earns: shedding the credited seats while keeping those with no
    /// slot cut an operator's credit to a quarter (2026-11-29).
    #[test]
    fn the_capacity_shed_keeps_the_seats_whose_storage_slot_earns() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let seat = |core: u32| filter_bytes(0xC0 + core as u8);
        let mut allocs: Vec<ProverAllocationInfo> = Vec::new();
        for core in 1..=9u32 {
            wm.add(allocated_worker(core, seat(core)));
            allocs.push(alloc(seat(core), ProverStatus::Active, 10));
        }
        wm.set_configured_count(6);
        reg.set_prover(prover(address.clone(), allocs));
        reg.set_summaries(
            (1..=9u32)
                .map(|core| shard_summary(seat(core), 10))
                .collect(),
        );
        let frame = 100;
        let epoch = quil_types::consensus::epoch_for_frame(frame);
        reg.set_storage_seat_slot(&address, &seat(7), seat_slot(epoch, true));
        reg.set_storage_seat_slot(&address, &seat(8), seat_slot(epoch, true));
        reg.set_storage_seat_slot(&address, &seat(1), seat_slot(epoch + 1, false));
        let earning = [seat(1), seat(7), seat(8)];
        for core in 1..=9u32 {
            let slots = [epoch, epoch + 1]
                .iter()
                .filter(|e| {
                    reg.get_storage_seat_slot(&address, &seat(core), **e)
                        .unwrap()
                        .is_some()
                })
                .count();
            assert_eq!(
                slots > 0,
                earning.contains(&seat(core)),
                "the input: seats 1, 7 and 8 hold slots, core {core}"
            );
        }
        assert_eq!(
            wm.draining_workers(),
            [7, 8, 9].into_iter().collect(),
            "the input: cores 7 to 9 drain"
        );
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(frame);
        let actions = lifecycle
            .evaluate(frame, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        println!("REACH shed-tier");
        let left = proposed_leave_filters(&actions);
        assert_eq!(
            left.len(),
            3,
            "SHED-COUNT: the 3 surplus seats leave: {actions:?}"
        );
        assert!(
            left.iter().all(|f| !earning.contains(f)),
            "SHED-EARNING: no seat holding a storage slot leaves: {actions:?}"
        );
        assert!(
            left.contains(&seat(9)),
            "SHED-DRAINING: the draining seat with no slot leaves first: {actions:?}"
        );
    }

    /// `SlotTier::of` reads a seat's storage slots for this epoch and the
    /// next: none is `None`, as is only an older epoch's; one registered for
    /// either and unsealed is `Sealing`, as is the next epoch's sealed one;
    /// this epoch's sealed one is `Credited`.
    #[test]
    fn a_seats_slot_tier_follows_its_registry_slots() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let member = vec![0xCDu8; 32];
        let frame = 3 * quil_types::consensus::epoch_length_frames() + 10;
        let epoch = quil_types::consensus::epoch_for_frame(frame);
        let reg = ConfigurableRegistry::new();
        let seats = [
            (filter_bytes(0x71), None),
            (filter_bytes(0x72), Some((epoch - 1, true))),
            (filter_bytes(0x73), Some((epoch, false))),
            (filter_bytes(0x74), Some((epoch + 1, false))),
            (filter_bytes(0x75), Some((epoch + 1, true))),
            (filter_bytes(0x76), Some((epoch, true))),
        ];
        for (filter, slot) in &seats {
            if let Some((epoch, sealed)) = slot {
                reg.set_storage_seat_slot(&member, filter, seat_slot(*epoch, *sealed));
            }
        }
        let tiers: Vec<SlotTier> = seats
            .iter()
            .map(|(filter, _)| SlotTier::of(&reg, &member, filter, frame))
            .collect();
        assert_eq!(
            tiers,
            vec![
                SlotTier::None,
                SlotTier::None,
                SlotTier::Sealing,
                SlotTier::Sealing,
                SlotTier::Sealing,
                SlotTier::Credited,
            ],
            "SLOT-TIER: none, an older epoch's, this epoch's unsealed, the next's unsealed, \
             the next's sealed, this epoch's sealed"
        );
    }

    /// A node at its count of 2: kept worker 1 serves seat 0xF1, kept worker
    /// 2 is free, and worker 3 drains on seat 0xF2, its storage slot sealed
    /// every epoch or none; shard 0xF9 is open to a join. No seat holds a
    /// slot otherwise. `allocs` is what the registry shows at each
    /// evaluation.
    struct LendRig {
        address: Vec<u8>,
        wm: Arc<ConfigurableWorkerManager>,
        reg: Arc<ConfigurableRegistry>,
        lc: Arc<ProverLifecycle>,
        allocs: Vec<ProverAllocationInfo>,
    }

    impl LendRig {
        const KEPT: u8 = 0xF1;
        const DRAINING: u8 = 0xF2;
        const OPEN: u8 = 0xF9;

        fn new(credited: bool) -> Self {
            let address = vec![0xCDu8; 32];
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(allocated_worker(1, filter_bytes(Self::KEPT)));
            wm.add(idle_worker(2));
            wm.add(allocated_worker(3, filter_bytes(Self::DRAINING)));
            wm.set_configured_count(2);
            let reg = Arc::new(ConfigurableRegistry::new());
            reg.set_summaries(
                [Self::KEPT, Self::DRAINING, Self::OPEN]
                    .into_iter()
                    .map(|byte| shard_summary(filter_bytes(byte), 10))
                    .collect(),
            );
            if credited {
                for epoch in 0..8 {
                    reg.set_storage_seat_slot(
                        &address,
                        &filter_bytes(Self::DRAINING),
                        seat_slot(epoch, true),
                    );
                }
            }
            let lc = make_lifecycle(
                address.clone(),
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            assert_eq!(
                wm.draining_workers(),
                [3].into_iter().collect(),
                "the input: core 3 drains"
            );
            LendRig {
                address,
                wm,
                reg,
                lc,
                allocs: vec![
                    alloc(filter_bytes(Self::KEPT), ProverStatus::Active, 10),
                    alloc(filter_bytes(Self::DRAINING), ProverStatus::Active, 10),
                ],
            }
        }

        fn evaluate(&self, frame: u64) -> Vec<LifecycleAction> {
            self.reg
                .set_prover(prover(self.address.clone(), self.allocs.clone()));
            self.lc.set_prover_root_verified_frame(frame);
            self.lc
                .evaluate(frame, 1, self.reg.as_ref(), self.wm.as_ref())
                .unwrap()
        }

        /// Registers `byte`'s seat slot for the epoch of `frame`.
        fn register(&self, byte: u8, frame: u64, sealed: bool) {
            let epoch = quil_types::consensus::epoch_for_frame(frame);
            self.reg.set_storage_seat_slot(
                &self.address,
                &filter_bytes(byte),
                seat_slot(epoch, sealed),
            );
        }

        /// From frame 100, where the kept worker joins in the draining
        /// seat's place, to its join confirmed and taking its slot at the
        /// next boundary, with no seat leaving on the way. Returns the frame
        /// after the confirm.
        fn lend(&mut self) -> u64 {
            let open = filter_bytes(Self::OPEN);
            let actions = self.evaluate(100);
            assert_eq!(
                (proposed_leaves(&actions), proposed_join_pairs(&actions)),
                (Vec::<Vec<u8>>::new(), vec![(open.clone(), 2)]),
                "LEND-OFFER: the free kept worker joins in the draining seat's place, \
                 whatever its slot, and nothing leaves: {actions:?}"
            );
            self.allocs
                .push(alloc(open.clone(), ProverStatus::Joining, 100));
            self.wm.add(pending_worker(2, open.clone()));
            let confirm = quil_types::consensus::epoch_length_frames() + 80;
            let actions = self.evaluate(confirm);
            assert_eq!(
                (count_confirms(&actions), proposed_leaves(&actions)),
                (vec![open.clone()], Vec::<Vec<u8>>::new()),
                "LEND-CONFIRM: the kept worker's join is confirmed and nothing leaves: {actions:?}"
            );
            let joined = self.allocs.len() - 1;
            self.allocs[joined].status = ProverStatus::Active;
            self.allocs[joined].join_confirm_frame_number = confirm;
            self.wm.add(allocated_worker(2, open));
            confirm + 10
        }

        /// The draining seat's leave, proposed at `proposed`, confirms at
        /// the next boundary while the kept seats serve, departs, and its
        /// worker retires; no other seat leaves.
        fn retire(&mut self, proposed: u64) {
            let draining = filter_bytes(Self::DRAINING);
            let length = quil_types::consensus::epoch_length_frames();
            let seat = self
                .allocs
                .iter()
                .position(|a| a.confirmation_filter == draining)
                .unwrap();
            self.allocs[seat].status = ProverStatus::Leaving;
            self.allocs[seat].leave_frame_number = proposed;
            let boundary = (quil_types::consensus::epoch_for_frame(proposed) + 1) * length + 10;
            let actions = self.evaluate(boundary);
            assert_eq!(
                confirmed_leaves(&actions),
                vec![draining.clone()],
                "LEND-RETIRE: the lent seat's leave is confirmed: {actions:?}"
            );
            self.allocs.retain(|a| a.confirmation_filter != draining);
            self.wm.deallocate_worker(3).unwrap();
            let actions = self.evaluate(boundary + length);
            assert_eq!(
                (self.wm.retired(), proposed_leaves(&actions)),
                (vec![3], Vec::<Vec<u8>>::new()),
                "LEND-RETIRE: the draining worker retires and no seat leaves: {actions:?}"
            );
        }
    }

    /// The halt (2026-11-29): a draining worker whose seat holds a credited
    /// storage slot kept serving for good while a kept worker idled, as only
    /// a seat with no slot lent its place. Now it lends too: the kept worker
    /// joins in its place, and the credited seat waits, past the confirm,
    /// for its replacement's slot to register, then leaves, and its worker
    /// retires. The node keeps its count throughout, and its credit.
    #[test]
    fn a_credited_draining_seat_lends_and_leaves_once_its_replacement_registers() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let mut rig = LendRig::new(true);
        let served = rig.lend();
        println!("REACH lend-credited");
        let actions = rig.evaluate(served);
        assert_eq!(
            proposed_leaves(&actions),
            Vec::<Vec<u8>>::new(),
            "LEND-WAIT: the credited seat waits for its replacement's storage slot: {actions:?}"
        );
        // The replacement's slot registers for this epoch only: the lent
        // seat is due, and stays due into the next epoch.
        rig.register(LendRig::OPEN, served, false);
        let registered = served + 10;
        let actions = rig.evaluate(registered);
        assert_eq!(
            proposed_leaves(&actions),
            vec![filter_bytes(LendRig::DRAINING)],
            "LEND-DUE: once its replacement's slot registers the lent seat leaves: {actions:?}"
        );
        rig.retire(registered);
    }

    /// As above, the replacement's slot never registering: the credited seat
    /// waits an epoch from the confirm, no longer, then leaves, and its
    /// worker retires.
    #[test]
    fn a_credited_draining_seat_leaves_an_epoch_after_its_replacement_confirms() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let length = quil_types::consensus::epoch_length_frames();
        let mut rig = LendRig::new(true);
        let served = rig.lend();
        println!("REACH lend-bound");
        for frame in [served, served + length - 1] {
            let actions = rig.evaluate(frame);
            assert_eq!(
                proposed_leaves(&actions),
                Vec::<Vec<u8>>::new(),
                "LEND-WAIT: within the epoch the credited seat waits for its replacement's \
                 slot (frame {frame}): {actions:?}"
            );
        }
        let bound = served + length;
        let actions = rig.evaluate(bound);
        assert_eq!(
            proposed_leaves(&actions),
            vec![filter_bytes(LendRig::DRAINING)],
            "LEND-BOUND: an epoch after the confirm the lent seat leaves, though its \
             replacement holds no slot: {actions:?}"
        );
        rig.retire(bound);
    }

    /// A lend pairs the draining seat with its replacement: a seat lent with
    /// no slot that gains a credited one before the shed still leaves once
    /// its replacement is due, not the kept seat with no slot nor the
    /// replacement, so the draining worker can retire.
    #[test]
    fn a_lent_seat_leaves_for_its_replacement_though_it_gains_a_slot() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let mut rig = LendRig::new(false);
        let served = rig.lend();
        println!("REACH lend-pair");
        rig.register(LendRig::DRAINING, served, true);
        rig.register(LendRig::OPEN, served, false);
        let actions = rig.evaluate(served);
        assert_eq!(
            proposed_leaves(&actions),
            vec![filter_bytes(LendRig::DRAINING)],
            "LEND-PAIR: the lent seat leaves, not the kept seat with no slot nor its \
             replacement: {actions:?}"
        );
        rig.retire(served);
    }

    /// A seat with no slot whose storage renewal is under way is spared,
    /// and no credited seat leaves in its place: the shed waits
    /// (`ShedOrder::pick`). Once the renewal's grace frame passes, the
    /// spared seat is picked, and leaves once it renews.
    #[test]
    fn a_spared_seat_with_no_slot_is_not_replaced_by_a_credited_one() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        let grace_frame = quil_types::consensus::storage_snapshot_frame(2)
            + crate::app_shard_metadata::storage_snapshot_grace();
        let address = vec![0xCDu8; 32];
        let (spared, c1, c2) = (filter_bytes(0xB1), filter_bytes(0xB2), filter_bytes(0xB3));
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, c1.clone()));
        wm.add(allocated_worker(2, c2.clone()));
        wm.add(allocated_worker(3, spared.clone()));
        wm.set_configured_count(2);
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(
            address.clone(),
            vec![
                alloc(c1.clone(), ProverStatus::Active, 10),
                alloc(c2.clone(), ProverStatus::Active, 10),
                renewing(spared.clone()),
            ],
        ));
        // The spared seat scores worst; the credited ones come next.
        reg.set_summaries(sized_summaries(&[spared.clone(), c1.clone(), c2.clone()]));
        for frame in [800, grace_frame] {
            let epoch = quil_types::consensus::epoch_for_frame(frame);
            for credited in [&c1, &c2] {
                reg.set_storage_seat_slot(&address, credited, seat_slot(epoch, true));
            }
        }
        let lc = make_lifecycle(address, wm.clone(), reg.clone());
        note_storage(&lc, 790, &spared, RenewalStorage::Encoding);
        let evaluate = |frame: u64| {
            lc.set_prover_root_verified_frame(frame);
            evaluate_logged(&lc, frame, reg.as_ref(), wm.as_ref())
        };
        let (actions, _) = evaluate(800);
        println!("REACH spare-wait");
        assert_eq!(
            proposed_leaves(&actions),
            Vec::<Vec<u8>>::new(),
            "SPARE-WAIT: no credited seat leaves in place of the spared seat with no slot: \
             {actions:?}"
        );
        let (actions, logged) = evaluate(grace_frame);
        assert_eq!(
            (proposed_leaves(&actions), waiting_leaves(&logged)),
            (Vec::new(), vec![spared]),
            "SPARE-END: past the grace frame the seat with no slot is picked: {actions:?}"
        );
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// An operator's node at a lowered count (2026-11-29): 8 workers, a
    /// count of 6, 6 seats held, two of them on draining workers 7 and 8
    /// with no storage slot, and kept workers 1 and 3 idle. No seat leaves
    /// first: the kept workers join, and only once their joins are
    /// confirmed do the draining seats leave, so the node serves its 6
    /// seats throughout and 8 for an epoch. Leaving first ran the node on
    /// 4 seats until the replacements joined, hours later.
    #[test]
    fn a_draining_seat_leaves_only_once_a_kept_workers_join_in_its_place_is_confirmed() {
        use quil_types::consensus::EffectiveStatus;
        let _epoch = super::buckets_tests::epoch_length_guard();
        let length = quil_types::consensus::epoch_length_frames();
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let seat = |core: u32| filter_bytes(0xD0 + core as u8);
        let held = [2u32, 4, 5, 6, 7, 8];
        let mut allocs: Vec<ProverAllocationInfo> = Vec::new();
        for core in 1..=8u32 {
            if held.contains(&core) {
                wm.add(allocated_worker(core, seat(core)));
                allocs.push(alloc(seat(core), ProverStatus::Active, 10));
            } else {
                wm.add(idle_worker(core));
            }
        }
        wm.set_configured_count(6);
        reg.set_prover(prover(address.clone(), allocs.clone()));
        // Shards 9 to 12 are open to a join.
        reg.set_summaries(
            held.iter()
                .copied()
                .chain(9..=12)
                .map(|core| shard_summary(seat(core), 10))
                .collect(),
        );
        assert_eq!(
            wm.draining_workers(),
            [7, 8].into_iter().collect(),
            "the input: cores 7 and 8 drain"
        );
        let lifecycle = make_lifecycle(
            address.clone(),
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        let evaluate = |frame: u64| {
            lifecycle.set_prover_root_verified_frame(frame);
            lifecycle
                .evaluate(frame, 1, reg.as_ref(), wm.as_ref())
                .unwrap()
        };
        // Seats in or leaving the committee at `frame`.
        let serving = |allocs: &[ProverAllocationInfo], frame: u64| {
            allocs
                .iter()
                .filter(|a| {
                    matches!(
                        a.effective_status(frame),
                        EffectiveStatus::Active | EffectiveStatus::Leaving
                    )
                })
                .count()
        };
        let start = 100;
        assert_eq!(serving(&allocs, start), 6, "the input: 6 seats serve");
        let actions = evaluate(start);
        println!("REACH lend");
        assert_eq!(
            proposed_leave_filters(&actions),
            Vec::<Vec<u8>>::new(),
            "LEND-NO-LEAVE: no seat leaves while the node serves only its count: {actions:?}"
        );
        let joined = proposed_join_pairs(&actions);
        let mut cores: Vec<u32> = joined.iter().map(|(_, core)| *core).collect();
        cores.sort_unstable();
        assert_eq!(
            cores,
            vec![1, 3],
            "LEND-JOIN: both idle kept workers join in the draining seats' place: {actions:?}"
        );

        // The joins are confirmed in the next epoch; nothing leaves yet.
        for (filter, core) in &joined {
            allocs.push(alloc(filter.clone(), ProverStatus::Joining, start));
            wm.add(pending_worker(*core, filter.clone()));
        }
        reg.set_prover(prover(address.clone(), allocs.clone()));
        let confirm = length + 80;
        let actions = evaluate(confirm);
        let mut confirmed = count_confirms(&actions);
        confirmed.sort();
        let mut want: Vec<Vec<u8>> = joined.iter().map(|(f, _)| f.clone()).collect();
        want.sort();
        assert_eq!(
            confirmed, want,
            "LEND-CONFIRM: both joins are confirmed past the count: {actions:?}"
        );
        assert_eq!(
            proposed_leave_filters(&actions),
            Vec::<Vec<u8>>::new(),
            "LEND-NO-LEAVE: no seat leaves before the joins are confirmed: {actions:?}"
        );
        assert_eq!(serving(&allocs, confirm), 6, "6 seats serve");

        // Confirmed, the joins take their slots at the next boundary: the
        // draining seats leave.
        for a in allocs
            .iter_mut()
            .filter(|a| a.status == ProverStatus::Joining)
        {
            a.status = ProverStatus::Active;
            a.join_confirm_frame_number = confirm;
        }
        for (filter, core) in &joined {
            wm.add(allocated_worker(*core, filter.clone()));
        }
        reg.set_prover(prover(address.clone(), allocs.clone()));
        let proposed = confirm + 10;
        let actions = evaluate(proposed);
        let mut left = proposed_leave_filters(&actions);
        left.sort();
        assert_eq!(
            left,
            vec![seat(7), seat(8)],
            "LEND-YIELD: once the joins are confirmed the draining seats leave: {actions:?}"
        );
        assert_eq!(serving(&allocs, proposed), 6, "6 seats serve");

        // In the next epoch the joined seats serve, and the leaves confirm.
        for a in allocs
            .iter_mut()
            .filter(|a| [seat(7), seat(8)].contains(&a.confirmation_filter))
        {
            a.status = ProverStatus::Leaving;
            a.leave_frame_number = proposed;
        }
        reg.set_prover(prover(address.clone(), allocs.clone()));
        let boundary = 2 * length + 10;
        assert_eq!(serving(&allocs, boundary), 8, "8 seats serve for the epoch");
        let actions = evaluate(boundary);
        let mut departing = confirmed_leaves(&actions);
        departing.sort();
        assert_eq!(
            departing,
            vec![seat(7), seat(8)],
            "LEND-DEPART: the draining seats' leaves are confirmed: {actions:?}"
        );
        allocs.retain(|a| a.status != ProverStatus::Leaving);
        assert_eq!(
            serving(&allocs, 3 * length),
            6,
            "6 seats serve once they depart"
        );
    }

    /// At the confirm boundary, the capacity rule confirms a draining
    /// worker's pending leave before a kept worker's of lower reward; the
    /// kept one goes through the score rule, which rejects it with no better
    /// shard open. The extra worker drains and the kept one keeps serving.
    #[test]
    fn the_capacity_rule_confirms_a_draining_seats_leave_before_a_kept_ones() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let (decided, actions) = capacity_rule_decisions(false);
        assert_eq!(
            decided,
            (vec![filter_bytes(0xD3)], vec![filter_bytes(0xD1)]),
            "capacity_order: {actions:?}"
        );
    }

    /// As above with the draining seat's storage slot sealed: the capacity
    /// rule ranks by slot first, as the surplus leave does (`ShedOrder`), so
    /// it confirms the kept seat's leave, with no slot, and the credited
    /// draining seat's goes through the score rule, which rejects it.
    #[test]
    fn the_capacity_rule_confirms_a_seat_with_no_slot_before_a_credited_one() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let (decided, actions) = capacity_rule_decisions(true);
        println!("REACH boundary-tier");
        assert_eq!(
            decided,
            (vec![filter_bytes(0xD1)], vec![filter_bytes(0xD3)]),
            "BOUNDARY-TIER: the seat with no slot leaves, not the credited one: {actions:?}"
        );
    }

    /// The leaves a confirm boundary confirms, and those it rejects.
    type LeaveDecisions = (Vec<Vec<u8>>, Vec<Vec<u8>>);

    /// A node at its count of 2 with workers 1 and 2 kept on seats 0xD1 (the
    /// lowest reward) and 0xD2, and worker 3 draining on seat 0xD3, its
    /// storage slot sealed or none. The leaves of seats 0xD1 and 0xD3 are
    /// pending at the confirm boundary: the leaves confirmed and rejected
    /// there, and the actions.
    fn capacity_rule_decisions(credited: bool) -> (LeaveDecisions, Vec<LifecycleAction>) {
        let address = vec![0xCDu8; 32];
        let (kept_low, kept, draining) =
            (filter_bytes(0xD1), filter_bytes(0xD2), filter_bytes(0xD3));
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, kept_low.clone()));
        wm.add(allocated_worker(2, kept.clone()));
        wm.add(allocated_worker(3, draining.clone()));
        wm.set_configured_count(2);
        let reg = Arc::new(ConfigurableRegistry::new());
        // One ring for every seat (the registry holds only this prover), so
        // the reward follows the size: the kept seat on the small shard pays
        // least.
        reg.set_summaries(vec![
            ProverShardSummary {
                total_size: 100_000,
                ..shard_summary(kept_low.clone(), 10)
            },
            shard_summary(kept.clone(), 10),
            shard_summary(draining.clone(), 10),
        ]);
        if credited {
            for frame in [100, 800] {
                let epoch = quil_types::consensus::epoch_for_frame(frame);
                reg.set_storage_seat_slot(&address, &draining, seat_slot(epoch, true));
            }
        }
        let mut allocs = vec![
            alloc(kept_low, ProverStatus::Active, 10),
            alloc(kept, ProverStatus::Active, 10),
            alloc(draining, ProverStatus::Active, 10),
        ];
        reg.set_prover(prover(address.clone(), allocs.clone()));
        let lifecycle = make_lifecycle(
            address.clone(),
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        // Whatever was proposed, decide pending leaves of the kept seat of
        // lowest reward and of the draining seat in their confirm epoch.
        for i in [0, 2] {
            allocs[i].status = ProverStatus::Leaving;
            allocs[i].leave_frame_number = 100;
        }
        reg.set_prover(prover(address, allocs));
        lifecycle.set_prover_root_verified_frame(800);
        let actions = lifecycle
            .evaluate(800, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        let decided = |confirm: bool| -> Vec<Vec<u8>> {
            actions
                .iter()
                .filter_map(|a| match a {
                    LifecycleAction::ConfirmLeaves { filters, .. } if confirm => Some(filters),
                    LifecycleAction::RejectLeaves { filters, .. } if !confirm => Some(filters),
                    _ => None,
                })
                .flatten()
                .cloned()
                .collect()
        };
        ((decided(true), decided(false)), actions)
    }

    /// At the confirm boundary, a draining worker's pending leave is
    /// rejected while a kept worker idles at the count and no better shard
    /// is open: confirming it would leave the node below its count until
    /// the kept worker joined. Once a kept worker's seat serves in its
    /// place, the node serves more seats than its count and the leave
    /// confirms.
    #[test]
    fn a_draining_seats_leave_confirms_once_a_kept_workers_seat_serves_in_its_place() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let (idle, replaced) = (
            decide_a_draining_seats_leave(false),
            decide_a_draining_seats_leave(true),
        );
        assert_eq!(
            idle,
            (Vec::<Vec<u8>>::new(), vec![filter_bytes(0xD5)]),
            "YIELD-IDLE: below the count the leave is rejected"
        );
        assert_eq!(
            replaced,
            (vec![filter_bytes(0xD5)], Vec::<Vec<u8>>::new()),
            "YIELD-CONFIRM: with the replacement serving the leave confirms"
        );
    }

    /// The leaves a node with kept worker 1 on a seat, kept worker 2 idle
    /// (or, `replaced`, serving a seat of its own) and draining worker 3
    /// confirms and rejects in the confirm epoch of the draining seat's
    /// pending leave.
    fn decide_a_draining_seats_leave(replaced: bool) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let address = vec![0xCDu8; 32];
        let (kept, draining, joined) = (filter_bytes(0xD4), filter_bytes(0xD5), filter_bytes(0xD6));
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, kept.clone()));
        wm.add(if replaced {
            allocated_worker(2, joined.clone())
        } else {
            idle_worker(2)
        });
        wm.add(allocated_worker(3, draining.clone()));
        wm.set_configured_count(2);
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut summaries = vec![
            shard_summary(kept.clone(), 10),
            shard_summary(draining.clone(), 10),
        ];
        let mut allocs = vec![
            alloc(kept.clone(), ProverStatus::Active, 10),
            alloc(draining.clone(), ProverStatus::Active, 10),
        ];
        if replaced {
            summaries.push(shard_summary(joined.clone(), 10));
            allocs.push(alloc(joined, ProverStatus::Active, 10));
        }
        reg.set_summaries(summaries);
        reg.set_prover(prover(address.clone(), allocs.clone()));
        let lifecycle = make_lifecycle(
            address.clone(),
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        // Whatever was proposed, decide the draining seat's pending leave in
        // its confirm epoch.
        allocs[1].status = ProverStatus::Leaving;
        allocs[1].leave_frame_number = 100;
        reg.set_prover(prover(address, allocs));
        lifecycle.set_prover_root_verified_frame(800);
        let actions = lifecycle
            .evaluate(800, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        println!("REACH drain-yield");
        let decided = |confirm: bool| -> Vec<Vec<u8>> {
            actions
                .iter()
                .filter_map(|a| match a {
                    LifecycleAction::ConfirmLeaves { filters, .. } if confirm => Some(filters),
                    LifecycleAction::RejectLeaves { filters, .. } if !confirm => Some(filters),
                    _ => None,
                })
                .flatten()
                .cloned()
                .collect()
        };
        (decided(true), decided(false))
    }

    /// One evaluation of a node at its count of `count`: kept worker 1
    /// serves a seat, kept worker 2 is free, and worker `count + 1` drains
    /// on a seat past the halt-risk shield; `alter` adds seats first, and a
    /// shard no one holds is open to a join. At count 2 worker 2 joins in
    /// the draining seat's place (`lendable_seats`). Returns the actions
    /// and the draining seat.
    fn evaluate_beside_a_free_kept_worker(
        count: u32,
        alter: impl FnOnce(&mut Vec<ProverAllocationInfo>),
    ) -> (Vec<LifecycleAction>, Vec<u8>) {
        let address = vec![0xCDu8; 32];
        let (kept, draining) = (filter_bytes(0xE1), filter_bytes(0xE2));
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, kept.clone()));
        wm.add(idle_worker(2));
        wm.add(allocated_worker(count + 1, draining.clone()));
        wm.set_configured_count(count);
        let mut allocs = vec![
            alloc(kept, ProverStatus::Active, 10),
            alloc(draining.clone(), ProverStatus::Active, 10),
        ];
        alter(&mut allocs);
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_summaries(
            allocs
                .iter()
                .map(|a| a.confirmation_filter.clone())
                .chain([filter_bytes(0xE9)])
                .map(|filter| shard_summary(filter, 10))
                .collect(),
        );
        reg.set_prover(prover(address.clone(), allocs));
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        (actions, draining)
    }

    /// The setup the idle-kept tests below vary: at count 2 the free kept
    /// worker joins in the draining seat's place, and nothing leaves before
    /// that join is confirmed.
    fn assert_the_kept_worker_joins_in_the_draining_seats_place_at_the_count() {
        let (actions, _) = evaluate_beside_a_free_kept_worker(2, |_| {});
        assert_eq!(
            (proposed_leaves(&actions), proposed_join_pairs(&actions)),
            (Vec::<Vec<u8>>::new(), vec![(filter_bytes(0xE9), 2)]),
            "IDLE-BASE: at its count the free kept worker joins in the draining seat's \
             place: {actions:?}"
        );
    }

    /// Below its count, a free kept worker has an open slot: it joins once,
    /// and nothing leaves a healthy shard.
    #[test]
    fn a_draining_seat_does_not_yield_to_a_kept_worker_with_an_open_slot() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        assert_the_kept_worker_joins_in_the_draining_seats_place_at_the_count();
        let (actions, _) = evaluate_beside_a_free_kept_worker(3, |_| {});
        assert_eq!(
            (proposed_leaves(&actions), count_proposed_joins(&actions)),
            (Vec::<Vec<u8>>::new(), 1),
            "IDLE-OPEN: below its count no seat leaves: {actions:?}"
        );
    }

    /// A free kept worker owed a seat the node holds with no worker bound
    /// to it is not idle: the reconcile binds it there, so it joins nothing
    /// in a draining seat's place and no seat leaves.
    #[test]
    fn a_draining_seat_does_not_yield_to_a_kept_worker_owed_an_unbound_seat() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        assert_the_kept_worker_joins_in_the_draining_seats_place_at_the_count();
        let (actions, _) = evaluate_beside_a_free_kept_worker(3, |allocs| {
            allocs.push(alloc(filter_bytes(0xE3), ProverStatus::Active, 10));
        });
        assert_eq!(
            (proposed_leaves(&actions), count_proposed_joins(&actions)),
            (Vec::<Vec<u8>>::new(), 0),
            "IDLE-OWED: with the free worker owed a held seat, nothing joins or leaves: \
             {actions:?}"
        );
    }

    /// A free kept worker whose store stopped writing takes no new seat, so
    /// it joins nothing in a draining seat's place and no seat leaves.
    #[test]
    fn a_draining_seat_does_not_yield_to_a_kept_worker_whose_store_stopped() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        assert_the_kept_worker_joins_in_the_draining_seats_place_at_the_count();
        let role = quil_forest::StoreRole::Worker(2);
        quil_forest::storage_health::hold_store(role);
        let (actions, _) = evaluate_beside_a_free_kept_worker(2, |_| {});
        quil_forest::storage_health::release_store(role);
        assert_eq!(
            (proposed_leaves(&actions), count_proposed_joins(&actions)),
            (Vec::<Vec<u8>>::new(), 0),
            "IDLE-UNFIT: with the free worker's store stopped, nothing joins or leaves: \
             {actions:?}"
        );
    }
    /// The overcapacity leave also sheds a draining worker's seat before a
    /// kept worker's of lower reward. It proposes when the surplus leave
    /// does not: here a manual worker's join is pending, so its seat is not
    /// Active and the surplus leave counts no surplus, while the
    /// overcapacity leave counts that worker against the auto-managed
    /// capacity and sheds one seat.
    #[test]
    fn the_overcapacity_leave_sheds_a_draining_seat_before_a_kept_one() {
        let (left, actions) = overcapacity_leaves(false);
        assert_eq!(
            left,
            vec![filter_bytes(0xE7)],
            "overcapacity_order: {actions:?}"
        );
    }

    /// As above with the draining seat's storage slot sealed: the
    /// overcapacity leave ranks by slot first, as the surplus leave does
    /// (`ShedOrder`), so the kept seat of lowest reward, with no slot, leaves
    /// instead of the credited one.
    #[test]
    fn the_overcapacity_leave_keeps_a_credited_draining_seat() {
        let (left, actions) = overcapacity_leaves(true);
        println!("REACH overcap-tier");
        assert_eq!(
            left,
            vec![filter_bytes(0xE2)],
            "OVERCAP-TIER: the kept seat with no slot leaves, not the credited one: {actions:?}"
        );
    }

    /// The overcapacity leave of the node above at frame 100, its draining
    /// seat's storage slot sealed or none: the seats proposed to leave, and
    /// the actions.
    fn overcapacity_leaves(credited: bool) -> (Vec<Vec<u8>>, Vec<LifecycleAction>) {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        // One ring for every seat (the registry holds only this prover), so
        // the reward follows the size. Core 1 is manual with its join
        // pending; cores 2..=6, within the count, sit on small shards, and
        // core 7, draining, on a ten times larger one, so its seat pays
        // more.
        let size = |core: u32| {
            let base = if core <= 6 { 100_000 } else { 1_000_000 };
            base + u64::from(core)
        };
        let seat = |core: u32| filter_bytes(0xE0 + core as u8);
        let mut allocs: Vec<ProverAllocationInfo> = Vec::new();
        for core in 1..=7u32 {
            let mut worker = allocated_worker(core, seat(core));
            worker.manually_managed = core == 1;
            wm.add(worker);
            let status = if core == 1 {
                ProverStatus::Joining
            } else {
                ProverStatus::Active
            };
            allocs.push(alloc(seat(core), status, 99));
        }
        wm.set_configured_count(6);
        reg.set_prover(prover(address.clone(), allocs));
        reg.set_summaries(
            (1..=7u32)
                .map(|core| ProverShardSummary {
                    total_size: size(core),
                    ..shard_summary(seat(core), 10)
                })
                .collect(),
        );
        if credited {
            let epoch = quil_types::consensus::epoch_for_frame(100);
            reg.set_storage_seat_slot(&address, &seat(7), seat_slot(epoch, true));
        }
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        (proposed_leave_filters(&actions), actions)
    }

    /// The halt-risk swap sheds a seat in the capacity sheds' order
    /// (`ShedOrder`): by storage slot first, so a node short of a worker
    /// for a waiting halt-risk shard gives up its seat with no slot, not
    /// the credited one that scores lower.
    #[test]
    fn the_halt_risk_swap_keeps_a_credited_seat() {
        let (weak, strong) = (filter_bytes(0xE1), filter_bytes(0xE2));
        let (left, actions) = plan_leaves_beside(false, false);
        assert_eq!(left, vec![weak], "control: worst first: {actions:?}");
        let (left, actions) = plan_leaves_beside(false, true);
        println!("REACH swap-tier");
        assert_eq!(
            left,
            vec![strong],
            "SWAP-TIER: the seat with no slot leaves, not the credited one: {actions:?}"
        );
    }

    /// As above for a score replacement: its one candidate is paired with
    /// the seat with no slot, not the credited one that scores lower.
    #[test]
    fn a_score_replacement_keeps_a_credited_seat() {
        let (weak, strong) = (filter_bytes(0xE1), filter_bytes(0xE2));
        let (left, actions) = plan_leaves_beside(true, false);
        assert_eq!(left, vec![weak], "control: worst first: {actions:?}");
        let (left, actions) = plan_leaves_beside(true, true);
        println!("REACH replace-tier");
        assert_eq!(
            left,
            vec![strong],
            "REPLACE-TIER: the seat with no slot leaves, not the credited one: {actions:?}"
        );
    }

    /// A node with two bound workers on healthy shards of ten provers, the
    /// one on 0xE1 earning half the other's reward, and no free worker,
    /// beside one shard it does not hold: a halt-risk one with no prover,
    /// or (`replacement`) a healthy one a hundred times larger. Seat 0xE1's
    /// storage slot is sealed, or there is none. The seats proposed to
    /// leave at frame 800, and the actions.
    fn plan_leaves_beside(
        replacement: bool,
        credited: bool,
    ) -> (Vec<Vec<u8>>, Vec<LifecycleAction>) {
        let actions = evaluate_beside(replacement, credited, false);
        (proposed_leave_filters(&actions), actions)
    }

    /// The confirm boundary keeps the plan's order: with one better shard
    /// to fund, it confirms the leave of the seat with no slot and rejects
    /// the credited one's, though that one scores lower.
    #[test]
    fn a_score_confirm_keeps_a_credited_seat() {
        let (weak, strong) = (filter_bytes(0xE1), filter_bytes(0xE2));
        let (confirmed, rejected, actions) = decide_leaves_beside(true, false);
        assert_eq!(
            (confirmed, rejected),
            (vec![weak.clone()], vec![strong.clone()]),
            "control: worst first: {actions:?}"
        );
        let (confirmed, rejected, actions) = decide_leaves_beside(true, true);
        println!("REACH confirm-tier");
        assert_eq!(
            (confirmed, rejected),
            (vec![strong], vec![weak]),
            "CONFIRM-TIER: the seat with no slot leaves, not the credited one: {actions:?}"
        );
    }

    /// As above for the halt-risk swap's confirm: a node short of a worker
    /// for a waiting halt-risk shard confirms its seat with no slot leaving.
    #[test]
    fn a_swap_confirm_keeps_a_credited_seat() {
        let (weak, strong) = (filter_bytes(0xE1), filter_bytes(0xE2));
        let (confirmed, rejected, actions) = decide_leaves_beside(false, false);
        assert_eq!(
            (confirmed, rejected),
            (vec![weak.clone()], vec![strong.clone()]),
            "control: worst first: {actions:?}"
        );
        let (confirmed, rejected, actions) = decide_leaves_beside(false, true);
        println!("REACH swap-confirm-tier");
        assert_eq!(
            (confirmed, rejected),
            (vec![strong], vec![weak]),
            "SWAP-CONFIRM-TIER: the seat with no slot leaves, not the credited one: {actions:?}"
        );
    }

    /// As [`plan_leaves_beside`], both seats' leaves proposed and not yet
    /// decided: the seats confirmed to leave at frame 800, those rejected,
    /// and the actions.
    fn decide_leaves_beside(
        replacement: bool,
        credited: bool,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<LifecycleAction>) {
        let actions = evaluate_beside(replacement, credited, true);
        let decided = |confirm: bool| -> Vec<Vec<u8>> {
            actions
                .iter()
                .filter_map(|a| match a {
                    LifecycleAction::ConfirmLeaves { filters, .. } if confirm => Some(filters),
                    LifecycleAction::RejectLeaves { filters, .. } if !confirm => Some(filters),
                    _ => None,
                })
                .flatten()
                .cloned()
                .collect()
        };
        (decided(true), decided(false), actions)
    }

    /// A seat with no slot whose storage renewal is under way is no source
    /// for a score replacement, nor is a credited seat in its place: the
    /// plan waits, as the capacity shed does (`ShedOrder::pick`). Once the
    /// renewal's grace frame passes, the seat with no slot is picked, and
    /// leaves once it renews.
    #[test]
    fn a_score_replacement_waits_for_a_seat_with_no_slot_to_renew() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        let grace_frame = quil_types::consensus::storage_snapshot_frame(2)
            + crate::app_shard_metadata::storage_snapshot_grace();
        let strong = filter_bytes(0xE2);
        let (lc, reg, wm) = beside_rig(true, true, false, true);
        note_storage(&lc, 790, &strong, RenewalStorage::Encoding);
        let evaluate = |frame: u64| {
            lc.set_prover_root_verified_frame(frame);
            evaluate_logged(&lc, frame, reg.as_ref(), wm.as_ref())
        };
        for frame in [800, grace_frame - 1] {
            let (actions, logged) = evaluate(frame);
            println!("REACH replace-wait");
            assert_eq!(
                proposed_leave_filters(&actions),
                Vec::<Vec<u8>>::new(),
                "REPLACE-WAIT: no credited seat leaves at {frame} in place of the seat with no \
                 slot: {actions:?}"
            );
            assert_eq!(
                logged.contains("path=\"replacement\""),
                frame == 800,
                "the wait is reported once: {logged}"
            );
        }
        let (actions, logged) = evaluate(grace_frame);
        assert_eq!(
            (proposed_leave_filters(&actions), waiting_leaves(&logged)),
            (Vec::new(), vec![strong]),
            "REPLACE-WAIT-END: past the grace frame the seat with no slot is picked: {actions:?}"
        );
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// The halt-risk swap does not wait for that renewal: coverage comes
    /// before this node's credit, so the next seat leaves, though credited.
    #[test]
    fn a_halt_risk_swap_does_not_wait_for_a_storage_renewal() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        let (weak, strong) = (filter_bytes(0xE1), filter_bytes(0xE2));
        let (lc, reg, wm) = beside_rig(false, true, false, true);
        note_storage(&lc, 790, &strong, RenewalStorage::Encoding);
        lc.set_prover_root_verified_frame(800);
        let actions = lc.evaluate(800, 1, reg.as_ref(), wm.as_ref()).unwrap();
        println!("REACH swap-no-wait");
        assert_eq!(
            proposed_leave_filters(&actions),
            vec![weak],
            "SWAP-NO-WAIT: the halt-risk shard gets its worker now: {actions:?}"
        );
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// The actions at frame 800 of the node of [`beside_rig`].
    fn evaluate_beside(replacement: bool, credited: bool, leaving: bool) -> Vec<LifecycleAction> {
        let (lifecycle, reg, wm) = beside_rig(replacement, credited, leaving, false);
        lifecycle.set_prover_root_verified_frame(800);
        lifecycle
            .evaluate(800, 1, reg.as_ref(), wm.as_ref())
            .unwrap()
    }

    /// The node of [`plan_leaves_beside`], its seats Active or, when
    /// `leaving`, Leaving since frame 90. When `renews`, its seat on 0xE2 is
    /// yet to renew for epoch 2.
    fn beside_rig(
        replacement: bool,
        credited: bool,
        leaving: bool,
        renews: bool,
    ) -> (
        Arc<ProverLifecycle>,
        Arc<ConfigurableRegistry>,
        Arc<ConfigurableWorkerManager>,
    ) {
        let (weak, strong, beside) = (filter_bytes(0xE1), filter_bytes(0xE2), filter_bytes(0xB0));
        let peers: Vec<Vec<u8>> = (0x20u8..0x29).map(|b| vec![b; 32]).collect();
        // A swap leave is proposed only by a member its shard would release
        // (`proposer::releasable_member`): take one both shards release.
        let address = (0x40u8..=0xFF)
            .map(|b| vec![b; 32])
            .find(|me| {
                [&weak, &strong].iter().all(|filter| {
                    let mut members = peers.clone();
                    members.push(me.clone());
                    proposer::releasable_member(me, filter, &members)
                })
            })
            .unwrap();
        let seats = |leaving: bool| {
            [&weak, &strong]
                .into_iter()
                .map(|filter| {
                    let mut seat = alloc(filter.clone(), ProverStatus::Active, 10);
                    if leaving {
                        seat.status = ProverStatus::Leaving;
                        seat.leave_frame_number = 90;
                    }
                    seat
                })
                .collect::<Vec<_>>()
        };
        let ours = || {
            let mut ours = prover(address.clone(), seats(leaving));
            if renews {
                ours.allocations[1].epoch = 1;
            }
            if leaving {
                ours.status = ProverStatus::Leaving;
            }
            ours
        };
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(allocated_worker(1, weak.clone()));
        wm.add(allocated_worker(2, strong.clone()));
        let mut members: Vec<ProverInfo> = peers
            .iter()
            .map(|p| prover(p.clone(), seats(false)))
            .collect();
        members.push(ours());
        reg.set_provers(members);
        reg.set_prover(ours());
        reg.set_summaries(vec![
            ProverShardSummary {
                total_size: 1_000_000,
                ..shard_summary(weak.clone(), 10)
            },
            ProverShardSummary {
                total_size: 2_000_000,
                ..shard_summary(strong.clone(), 10)
            },
            if replacement {
                ProverShardSummary {
                    total_size: 100_000_000,
                    ..shard_summary(beside, 10)
                }
            } else {
                shard_summary(beside, 0)
            },
        ]);
        if credited {
            let epoch = quil_types::consensus::epoch_for_frame(800);
            reg.set_storage_seat_slot(&address, &weak, seat_slot(epoch, true));
        }
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        (lifecycle, reg, wm)
    }

    /// An operator's case at scale: 48 configured, 103 seated workers, the
    /// seats of 30 draining workers on shards the shield holds. 55 seats are
    /// surplus and 73 eligible: the 25 draining seats the shield does not
    /// hold go first, then 30 of the workers within the count; every
    /// shielded seat stays, and the summary counts them.
    #[test]
    fn a_103_worker_node_configured_for_48_sheds_55_eligible_seats() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let shielded = |core: u32| (49..=78).contains(&core);
        for core in 1..=103u32 {
            wm.add(allocated_worker(core, filter_bytes(core as u8)));
        }
        wm.set_configured_count(48);
        reg.set_prover(prover(
            address.clone(),
            (1..=103u32)
                .map(|core| alloc(filter_bytes(core as u8), ProverStatus::Active, 10))
                .collect(),
        ));
        reg.set_summaries(
            (1..=103u32)
                .map(|core| {
                    shard_summary(
                        filter_bytes(core as u8),
                        if shielded(core) { 4 } else { 10 },
                    )
                })
                .collect(),
        );
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(100);
        let (actions, logged) = evaluate_logged(&lifecycle, 100, reg.as_ref(), wm.as_ref());
        let left: std::collections::HashSet<Vec<u8>> =
            proposed_leave_filters(&actions).into_iter().collect();
        assert_eq!(left.len(), 55, "{actions:?}");
        assert!(
            (79..=103u32).all(|core| left.contains(&filter_bytes(core as u8))),
            "unshielded draining seats first"
        );
        assert!(
            !(49..=78u32).any(|core| left.contains(&filter_bytes(core as u8))),
            "no shielded seat"
        );
        assert!(
            logged.contains("surplus_leave=eligible 55 of 55 surplus; 30 held by the shield"),
            "{logged}"
        );
        assert!(
            logged.contains("draining=55")
                && logged.contains("draining_shielded=30")
                && logged.contains("draining_proposed=25"),
            "{logged}"
        );
    }

    fn manual_worker(core_id: u32, filter: Vec<u8>) -> WorkerInfo {
        WorkerInfo {
            core_id,
            filter,
            available_storage: 0,
            total_storage: 0,
            manually_managed: true,
            pending_filter_frame: 0,
            allocated: false,
        }
    }

    /// Gate: with `shard_info_loaded == false`, the lifecycle must
    /// emit zero ProposeJoin / ProposeLeave actions regardless of how
    /// good the candidates look. Confirms still run when their window
    /// matures.
    #[test]
    fn no_propose_paths_fire_without_shard_info_refresh() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        wm.add(idle_worker(1));
        wm.add(idle_worker(2));

        let mut summaries = Vec::new();
        for i in 1..=3u8 {
            summaries.push(shard_summary(filter_bytes(0xA0 + i), 1));
        }
        reg.set_prover(prover(address.clone(), Vec::new()));
        reg.set_summaries(summaries);

        // NOTE: deliberately NOT using `make_lifecycle` because that
        // helper flips `shard_info_loaded`. Build the lifecycle bare
        // so the gate is still false.
        let allocator = Arc::new(WorkerAllocator::new(
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
            address.clone(),
        ));
        let halt = Arc::new(HaltState::new());
        let current_frame = crate::current_frame::CurrentFrame::new();
        current_frame.observe(1); // test-harness seed; see make_lifecycle
        let lifecycle = ProverLifecycle::new(
            address,
            allocator,
            halt,
            current_frame,
            Strategy::RewardGreedy,
        );
        lifecycle.set_confirm_window_frames(2);
        lifecycle.set_sync_complete();
        lifecycle.set_prover_root_verified_frame(100);
        // Even with local shard sizes, the GetAppShards gate is closed.
        lifecycle.set_local_shard_sizes({
            let mut m = HashMap::new();
            m.insert(filter_bytes(0xA1), 1_000_000);
            m
        });

        assert!(
            !lifecycle.shard_info_loaded(),
            "gate must default to closed"
        );

        let actions = lifecycle
            .evaluate(100, 1, reg.as_ref(), wm.as_ref())
            .unwrap();

        assert_eq!(
            count_proposed_joins(&actions),
            0,
            "ProposeJoin must not fire while GetAppShards gate is closed; got {:?}",
            actions
        );
        assert_eq!(
            count_proposed_leaves(&actions),
            0,
            "ProposeLeave must not fire while GetAppShards gate is closed; got {:?}",
            actions
        );

        // After set_remote_shard_sizes, the gate opens. (We re-supply the
        // same map to keep the test minimal.)
        let mut sizes = HashMap::new();
        for i in 1..=3u8 {
            sizes.insert(filter_bytes(0xA0 + i), 1_000_000);
        }
        lifecycle.set_remote_shard_sizes(sizes);
        assert!(
            lifecycle.shard_info_loaded(),
            "gate opens after set_remote_shard_sizes"
        );

        // Bump verified frame so `tree_synced` passes at frame 101.
        lifecycle.set_prover_root_verified_frame(101);
        let actions2 = lifecycle
            .evaluate(101, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert!(
            count_proposed_joins(&actions2) > 0,
            "ProposeJoin should fire once gate is open and free workers exist; got {:?}",
            actions2
        );
    }

    /// A pending join on a shard the grid has since split is rejected, not
    /// confirmed: the chain no longer confirms it, and it holds the worker.
    #[test]
    fn a_pending_join_on_a_split_away_shard_is_rejected() {
        use quil_types::store::{KvDb as _, ShardInfo, ShardsStore};
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let app = [0x13u8; 32];
        let root = app.to_vec();
        wm.add(WorkerInfo {
            core_id: 1,
            filter: root.clone(),
            available_storage: 0,
            total_storage: 0,
            manually_managed: false,
            pending_filter_frame: 0,
            allocated: false,
        });
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(root.clone(), ProverStatus::Joining, 50)],
        ));
        let mut status_counts = HashMap::new();
        status_counts.insert(ProverStatus::Joining, 1);
        reg.set_summaries(vec![ProverShardSummary {
            filter: root.clone(),
            status_counts,
            total_size: 5,
        }]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(800);

        let evaluate = || {
            lifecycle
                .evaluate(800, 1, reg.as_ref(), wm.as_ref())
                .unwrap()
        };
        assert!(
            count_confirms(&evaluate()).contains(&root),
            "a live root's join is confirmed"
        );

        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let shards: Arc<dyn ShardsStore> = Arc::new(quil_store::RocksShardsStore::new(db.inner()));
        let mut grid = quil_hypergraph::addressing::get_bloom_filter_indices(&app, 256, 3).to_vec();
        grid.extend_from_slice(&app);
        for bit in [false, true] {
            let txn = db.new_batch(false).unwrap();
            shards
                .put_app_shard(
                    txn.as_ref(),
                    &ShardInfo {
                        shard_key: grid.clone(),
                        prefix: quil_forest::bit_path_to_prefix(&[bit]),
                        size: vec![],
                        data_shards: 0,
                        commitment: vec![],
                    },
                )
                .unwrap();
            txn.commit().unwrap();
        }
        lifecycle.set_shards_store(shards);
        // The archives report the children too, once their sizes refresh.
        lifecycle.set_remote_shard_sizes(
            [false, true]
                .into_iter()
                .map(|bit| {
                    (
                        quil_forest::shard_prefix_to_filter(
                            &app,
                            &quil_forest::bit_path_to_prefix(&[bit]),
                        ),
                        64u64,
                    )
                })
                .collect(),
        );
        let actions = evaluate();
        assert!(
            count_reject_filters(&actions).contains(&root),
            "{actions:?}"
        );
        assert!(!count_confirms(&actions).contains(&root), "{actions:?}");
    }

    /// The local grid alone does not split a shard the archives report: a
    /// regular node keeps its genesis grid after the network merges it back,
    /// and the planner proposes joins for the reported parent.
    #[test]
    fn a_pending_join_on_a_reported_parent_of_stale_grid_rows_is_confirmed() {
        use quil_types::store::{KvDb as _, ShardInfo, ShardsStore};
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let app = [0x13u8; 32];
        let root = app.to_vec();
        wm.add(WorkerInfo {
            core_id: 1,
            filter: root.clone(),
            available_storage: 0,
            total_storage: 0,
            manually_managed: false,
            pending_filter_frame: 0,
            allocated: false,
        });
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(root.clone(), ProverStatus::Joining, 50)],
        ));
        let mut status_counts = HashMap::new();
        status_counts.insert(ProverStatus::Joining, 1);
        reg.set_summaries(vec![ProverShardSummary {
            filter: root.clone(),
            status_counts,
            total_size: 5,
        }]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(800);

        let evaluate = || {
            lifecycle
                .evaluate(800, 1, reg.as_ref(), wm.as_ref())
                .unwrap()
        };
        assert!(
            count_confirms(&evaluate()).contains(&root),
            "a live root's join is confirmed"
        );

        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let shards: Arc<dyn ShardsStore> = Arc::new(quil_store::RocksShardsStore::new(db.inner()));
        let mut grid = quil_hypergraph::addressing::get_bloom_filter_indices(&app, 256, 3).to_vec();
        grid.extend_from_slice(&app);
        for bit in [false, true] {
            let txn = db.new_batch(false).unwrap();
            shards
                .put_app_shard(
                    txn.as_ref(),
                    &ShardInfo {
                        shard_key: grid.clone(),
                        prefix: quil_forest::bit_path_to_prefix(&[bit]),
                        size: vec![],
                        data_shards: 0,
                        commitment: vec![],
                    },
                )
                .unwrap();
            txn.commit().unwrap();
        }
        lifecycle.set_shards_store(shards);
        lifecycle.set_remote_shard_sizes(HashMap::from([(root.clone(), 64u64)]));
        let actions = evaluate();
        assert!(count_confirms(&actions).contains(&root), "{actions:?}");
        assert!(
            !count_reject_filters(&actions).contains(&root),
            "{actions:?}"
        );
    }

    /// A worker owed to an allocation this prover already holds is no
    /// capacity for a pending join: a confirmed join no worker serves (its
    /// worker lost) is a committee member from the boundary whatever happens,
    /// so the pending join holding the only free worker is rejected, even on
    /// a halt-risk shard, instead of confirmed into a seat nothing serves.
    #[test]
    fn a_pending_join_does_not_take_the_worker_a_held_seat_is_owed() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCDu8; 32];
        let waiting = filter_bytes(0xB0);
        let held = filter_bytes(0xB1);
        let large = filter_bytes(0xA2);
        let decide = |held_bound: bool| {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            let reg = Arc::new(ConfigurableRegistry::new());
            wm.add(WorkerInfo {
                core_id: 1,
                filter: waiting.clone(),
                available_storage: 0,
                total_storage: 0,
                manually_managed: false,
                pending_filter_frame: 0,
                allocated: false,
            });
            if held_bound {
                wm.add(allocated_worker(2, held.clone()));
            }
            // Confirmed in epoch 1: a member from the epoch-2 boundary.
            let mut activating = alloc(held.clone(), ProverStatus::Active, 10);
            activating.join_confirm_frame_number = 760;
            assert_eq!(
                activating.phase(800),
                Some(quil_types::consensus::AllocationPhase::Activating)
            );
            reg.set_prover(prover(
                address.clone(),
                vec![
                    alloc(waiting.clone(), ProverStatus::Joining, 50),
                    activating,
                ],
            ));
            let mut counts = HashMap::new();
            counts.insert(ProverStatus::Active, 2);
            reg.set_summaries(vec![
                ProverShardSummary {
                    filter: waiting.clone(),
                    status_counts: counts,
                    total_size: 1_000,
                },
                shard_summary(held.clone(), 5),
                ProverShardSummary {
                    filter: large.clone(),
                    status_counts: HashMap::new(),
                    total_size: 100_000_000,
                },
            ]);
            let lifecycle = make_lifecycle(
                address.clone(),
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            lifecycle.set_prover_root_verified_frame(800);
            let actions = lifecycle
                .evaluate(800, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            (
                count_confirms(&actions).contains(&waiting),
                count_reject_filters(&actions).contains(&waiting),
            )
        };
        assert_eq!(
            decide(true),
            (true, false),
            "the held seat has its worker: the halt-risk join confirms"
        );
        assert_eq!(
            decide(false),
            (false, true),
            "the free worker is owed to the confirmed join"
        );
    }

    /// A seat this node gives up is owed no worker at the confirm cap
    /// either: the allocator binds none to it. A join proposed beside seats
    /// lapsed over a downtime confirms in the epoch their leaves serve out
    /// instead of being rejected for the worker they never get.
    #[test]
    fn a_pending_join_confirms_beside_a_seat_given_up() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let _currency = LeaverCurrency::at(Some(0));
        let e = quil_types::consensus::epoch_length_frames();
        let frame = 21 * e + 5;
        let address = vec![0xCDu8; 32];
        let waiting = filter_bytes(0xB0);
        let given_up = left_lapsed(&filter_bytes(0xB1), 20 * e + 1, 21 * e + 1);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(WorkerInfo {
            core_id: 1,
            filter: waiting.clone(),
            available_storage: 0,
            total_storage: 0,
            manually_managed: false,
            pending_filter_frame: 0,
            allocated: false,
        });
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(
            address.clone(),
            vec![
                alloc(waiting.clone(), ProverStatus::Joining, 20 * e + 10),
                given_up.clone(),
            ],
        ));
        let mut counts = HashMap::new();
        counts.insert(ProverStatus::Active, 2);
        reg.set_summaries(vec![
            ProverShardSummary {
                filter: waiting.clone(),
                status_counts: counts,
                total_size: 1_000,
            },
            shard_summary(given_up.confirmation_filter.clone(), 5),
        ]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        assert_eq!(
            lifecycle.allocator.gives_up(&given_up, frame),
            Some(crate::worker_allocator::GivenUp::LeftLapsed),
            "fixture"
        );
        lifecycle.set_prover_root_verified_frame(frame);
        let actions = lifecycle
            .evaluate(frame, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert!(
            count_confirms(&actions).contains(&waiting)
                && !count_reject_filters(&actions).contains(&waiting),
            "the join's worker is owed to no seat it could serve: {actions:?}"
        );
    }

    // Every joiner of a halt-risk shard confirms regardless of score, though
    // the shard lacks only two provers and a larger shard here would fail
    // them on score. Capping the bypass at the shortfall needs an agreed
    // order of joiners, which a malicious joiner can grind its address into
    // and then never confirm.
    #[test]
    fn every_joiner_of_a_halt_risk_shard_confirms_regardless_of_score() {
        let waiting = filter_bytes(0xB0);
        let large = filter_bytes(0xA2);
        let joiners: Vec<Vec<u8>> = (0x10u8..0x16).map(|b| vec![b; 32]).collect();
        let joiner = |address: &Vec<u8>| {
            let mut info = prover(
                address.clone(),
                vec![alloc(waiting.clone(), ProverStatus::Joining, 50)],
            );
            info.status = ProverStatus::Joining;
            info
        };
        let decide = |me: &Vec<u8>| {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            let reg = Arc::new(ConfigurableRegistry::new());
            wm.add(WorkerInfo {
                core_id: 1,
                filter: waiting.clone(),
                available_storage: 0,
                total_storage: 0,
                manually_managed: false,
                pending_filter_frame: 0,
                allocated: false,
            });
            reg.set_provers(joiners.iter().map(joiner).collect());
            let mut counts = HashMap::new();
            counts.insert(ProverStatus::Active, 2);
            counts.insert(ProverStatus::Joining, joiners.len() as u32);
            reg.set_summaries(vec![
                ProverShardSummary {
                    filter: waiting.clone(),
                    status_counts: counts,
                    total_size: 1_000,
                },
                ProverShardSummary {
                    filter: large.clone(),
                    status_counts: HashMap::new(),
                    total_size: 100_000_000,
                },
            ]);
            let lifecycle = make_lifecycle(
                me.clone(),
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            lifecycle.set_prover_root_verified_frame(800);
            let actions = lifecycle
                .evaluate(800, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            (
                count_confirms(&actions).contains(&waiting),
                count_reject_filters(&actions).contains(&waiting),
            )
        };
        for me in &joiners {
            assert_eq!(decide(me), (true, false), "joiner {:02x}", me[0]);
        }
    }

    /// Past the committee handoff, this node's pending join of a 30-member
    /// shard decides on the ring its committee will rank it at, among three
    /// pending joiners (the other two of seniority 500 and 400), against a
    /// 10-member shard of 1 GB. With seniority `own`: (confirmed, rejected,
    /// the planner's reject line). A registry without committed ring rows,
    /// as an own pending join has none.
    fn decide_own_pending_join(own: u64) -> (bool, bool, String) {
        use quil_types::consensus::{
            committee_handoff_policy, set_committee_handoff_policy, CommitteeHandoffPolicy,
            LegacyHistory,
        };
        struct RestorePolicy(Option<CommitteeHandoffPolicy>);
        impl Drop for RestorePolicy {
            fn drop(&mut self) {
                set_committee_handoff_policy(self.0);
            }
        }
        let _restore = RestorePolicy(committee_handoff_policy());
        set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
            activation_frame: 0,
            chain_id: [7; 32],
            legacy_history: LegacyHistory::Discard,
            membership_boundary_frame: u64::MAX,
            first_session_boundary_frame: u64::MAX,
        }));
        let me = vec![0xCDu8; 32];
        let (shard, other) = (filter_bytes(0xB4), filter_bytes(0xB5));
        let member = |address: u8, filter: &Vec<u8>, status, seniority| {
            let mut info = prover(vec![address; 32], vec![alloc(filter.clone(), status, 50)]);
            info.status = status;
            info.seniority = seniority;
            info
        };
        let mut provers: Vec<ProverInfo> = (0x40u8..0x5E)
            .map(|a| member(a, &shard, ProverStatus::Active, 10_000))
            .chain((0x70u8..0x7A).map(|a| member(a, &other, ProverStatus::Active, 10_000)))
            .chain(
                [(0x31, 500), (0x32, 400)]
                    .map(|(a, s)| member(a, &shard, ProverStatus::Joining, s)),
            )
            .collect();
        let mut mine = member(0xCD, &shard, ProverStatus::Joining, own);
        mine.address = me.clone();
        provers.push(mine);
        let reg = Arc::new(quil_execution::SharedProverRegistry::new());
        // An empty store's refresh completes the first load.
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        reg.refresh_from_store(&quil_store::RocksHypergraphStore::new(db.inner()))
            .unwrap();
        reg.write_for_tests(|r| {
            for info in provers {
                r.insert_prover_for_tests(info);
            }
        });
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(WorkerInfo {
            core_id: 1,
            filter: shard.clone(),
            available_storage: 0,
            total_storage: 0,
            manually_managed: false,
            pending_filter_frame: 0,
            allocated: false,
        });
        let lifecycle = make_lifecycle(
            me,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        // Ring 3 of the 2.4 GB shard scores 60% of ring 1 of the 1 GB one,
        // ring 4 30%: the 40% threshold splits them.
        lifecycle.set_remote_shard_sizes(HashMap::from([
            (shard.clone(), 2_400_000_000u64),
            (other, 1_000_000_000u64),
        ]));
        lifecycle
            .allocation_reasons
            .record(std::slice::from_ref(&shard), true, 50, "$")
            .unwrap();
        lifecycle.set_prover_root_verified_frame(800);
        let (actions, logged) = evaluate_logged(&lifecycle, 800, reg.as_ref(), wm.as_ref());
        let line = logged
            .lines()
            .find(|l| l.contains("lifecycle: rejecting a join this node's planner proposed"))
            .unwrap_or_default()
            .to_string();
        (
            count_confirms(&actions).contains(&shard),
            count_reject_filters(&actions).contains(&shard),
            line,
        )
    }

    /// The most senior of three pending joiners ranks 30th (ring 3) and its
    /// committee seats it there: it confirms. Before, every joiner scored
    /// the shard-wide count's ring 4, and all three rejected.
    #[test]
    fn the_most_senior_pending_joiner_confirms_on_its_committee_ring() {
        let (confirmed, rejected, line) = decide_own_pending_join(900);
        assert!(
            confirmed && !rejected,
            "pending_join_misranked: senior joiner not confirmed {line}"
        );
    }

    /// Mutation control: the least senior ranks 32nd (ring 4) and rejects,
    /// its line naming the ring and where it came from.
    #[test]
    fn the_least_senior_pending_joiner_rejects_on_its_committee_ring() {
        let (confirmed, rejected, line) = decide_own_pending_join(100);
        assert!(
            !confirmed && rejected,
            "pending_join_misranked: junior joiner not rejected {line}"
        );
        for text in ["ring=4", "ring_source=\"join_rank\"", "pending_joins=1"] {
            assert!(
                line.contains(text),
                "reject_line_lacks_ring: {text} in {line}"
            );
        }
    }

    fn put_grid(
        app: &[u8; 32],
        paths: &[&[bool]],
        change: Option<(quil_types::store::ShardChangeKind, Vec<u8>, Vec<Vec<u8>>)>,
    ) -> Arc<dyn quil_types::store::ShardsStore> {
        use quil_types::store::{KvDb as _, PendingShardChange, ShardInfo, ShardsStore};
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let shards: Arc<dyn ShardsStore> = Arc::new(quil_store::RocksShardsStore::new(db.inner()));
        let mut shard_key =
            quil_hypergraph::addressing::get_bloom_filter_indices(app, 256, 3).to_vec();
        shard_key.extend_from_slice(app);
        let txn = db.new_batch(false).unwrap();
        for path in paths {
            shards
                .put_app_shard(
                    txn.as_ref(),
                    &ShardInfo {
                        shard_key: shard_key.clone(),
                        prefix: quil_forest::bit_path_to_prefix(path),
                        size: vec![],
                        data_shards: 0,
                        commitment: vec![],
                    },
                )
                .unwrap();
        }
        if let Some((kind, parent, children)) = change {
            shards
                .put_pending_shard_change(
                    txn.as_ref(),
                    &PendingShardChange {
                        kind,
                        parent,
                        children,
                        effective_epoch: 8,
                        proposed_frame: 185,
                    },
                )
                .unwrap();
        }
        txn.commit().unwrap();
        shards
    }

    /// After a legacy merge, the registry synced the merged parent's moved
    /// allocations at frame 241, the local grid flipped at 243, and the
    /// archive sizes still named the children. Every member proposed a
    /// leave off the merged parent at 242 as a split-away parent, and it
    /// never formed a committee.
    #[test]
    fn a_merged_parent_is_not_left_before_every_view_catches_up() {
        let address = vec![0xCDu8; 32];
        let app = [0x19u8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[false]);
        let children = [false, true]
            .map(|bit| quil_forest::encode_shard_bit_path(&app, &[false, bit]))
            .to_vec();
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(allocated_worker(1, parent.clone()));
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(parent.clone(), ProverStatus::Active, 4)],
        ));
        let mut historic = HashMap::new();
        historic.insert(ProverStatus::Historic, 4u32);
        reg.set_summaries(vec![
            shard_summary(parent.clone(), 8),
            ProverShardSummary {
                filter: children[0].clone(),
                status_counts: historic.clone(),
                total_size: 0,
            },
            ProverShardSummary {
                filter: children[1].clone(),
                status_counts: historic,
                total_size: 0,
            },
        ]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(242);
        let stale_sizes: HashMap<Vec<u8>, u64> =
            children.iter().map(|c| (c.clone(), 734u64)).collect();
        let leaves = |shards: Arc<dyn quil_types::store::ShardsStore>,
                      sizes: &HashMap<Vec<u8>, u64>| {
            lifecycle.set_shards_store(shards);
            lifecycle.set_remote_shard_sizes(sizes.clone());
            let actions = lifecycle
                .evaluate(242, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            actions
                .iter()
                .filter_map(|a| match a {
                    LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                    _ => None,
                })
                .flatten()
                .collect::<Vec<_>>()
        };

        let merge = (
            quil_types::store::ShardChangeKind::Merge,
            parent.clone(),
            children.clone(),
        );
        let recorded = put_grid(&app, &[&[false, false], &[false, true]], Some(merge));
        assert!(
            !leaves(recorded.clone(), &stale_sizes).contains(&parent),
            "the refresh it asked for is pending"
        );
        assert!(
            !leaves(recorded, &stale_sizes).contains(&parent),
            "a lagging archive's refresh omits it; the recorded merge names it"
        );
        let flipped = put_grid(&app, &[&[false]], None);
        assert!(
            !leaves(flipped, &stale_sizes).contains(&parent),
            "the local grid holds it"
        );
        let refreshed: HashMap<Vec<u8>, u64> = [(parent.clone(), 1468u64)].into_iter().collect();
        let stale_grid = put_grid(&app, &[&[false, false], &[false, true]], None);
        assert!(
            !leaves(stale_grid.clone(), &refreshed).contains(&parent),
            "the archive sizes hold it"
        );
        assert!(
            !leaves(stale_grid.clone(), &stale_sizes).contains(&parent),
            "the sizes lack a live shard: wait for the refresh"
        );
        assert!(
            leaves(stale_grid, &stale_sizes).contains(&parent),
            "a parent every view shows split, after a refresh, is left"
        );
    }

    /// A regular node's registry shows a split's reassignment only after a
    /// prover-tree sync, so a split-away parent it still holds Active may be
    /// one the split already moved it off, and the chain refuses that leave.
    /// The leave waits for a sync begun after the parent was seen gone. Once
    /// the archive sizes omit it, the parent is also retired here (this
    /// node's grid never listed it); that leave waits too.
    #[test]
    fn a_split_away_parent_is_left_only_after_a_sync_begun_since() {
        let address = vec![0xCDu8; 32];
        let app = [0x1Cu8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[false]);
        let children = [false, true]
            .map(|bit| quil_forest::encode_shard_bit_path(&app, &[false, bit]))
            .to_vec();
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(allocated_worker(1, parent.clone()));
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(parent.clone(), ProverStatus::Active, 4)],
        ));
        reg.set_summaries(vec![shard_summary(parent.clone(), 8)]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.hold_gone_shard_leaves_for_sync();
        lifecycle.set_prover_root_verified_frame(242);
        lifecycle.set_shards_store(put_grid(&app, &[&[false, false], &[false, true]], None));
        let sizes: HashMap<Vec<u8>, u64> = children.iter().map(|c| (c.clone(), 734u64)).collect();
        let leaves = || {
            lifecycle.set_remote_shard_sizes(sizes.clone());
            let actions = lifecycle
                .evaluate(242, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            actions
                .iter()
                .filter_map(|a| match a {
                    LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                    _ => None,
                })
                .flatten()
                .collect::<Vec<_>>()
        };

        let running = lifecycle.begin_registry_sync();
        assert!(
            !leaves().contains(&parent),
            "the refresh it asked for is pending"
        );
        assert!(
            !leaves().contains(&parent),
            "split away, but the registry may predate the reassignment"
        );
        lifecycle.note_registry_synced(running);
        assert!(
            !leaves().contains(&parent),
            "a sync begun before the parent was seen split away does not count"
        );
        let later = lifecycle.begin_registry_sync();
        assert!(!leaves().contains(&parent), "nor one still running");
        lifecycle.note_registry_synced(later);
        assert!(
            leaves().contains(&parent),
            "a registry synced since still holds it there: the split did not move it"
        );
    }

    /// A regular node's registry shows a landed join only with the next
    /// prover-tree sync, five minutes apart. The join's worker stays reserved
    /// until a sync begun after the last frame that can include the join has
    /// refreshed the registry; freed after `PROPOSAL_TIMEOUT_FRAMES` alone, it
    /// was proposed for a second shard 11 frames after the first in every
    /// epoch.
    #[test]
    fn a_proposed_join_holds_its_worker_until_a_registry_sync_begun_since() {
        use crate::worker_allocator::PROPOSAL_TIMEOUT_FRAMES;
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(idle_worker(1));
        reg.set_prover(prover(address.clone(), vec![]));
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.hold_gone_shard_leaves_for_sync();
        let proposed = 100u64;
        wm.set_pending_filter_frame(1, proposed).unwrap();
        let pending = |frame: u64| {
            lifecycle.allocator.on_new_frame(frame).unwrap();
            wm.range_workers().unwrap()[0].pending_filter_frame
        };
        let timed_out = proposed + PROPOSAL_TIMEOUT_FRAMES + 1;

        let last_inclusion =
            proposed + quil_execution::global_intrinsic::verify::JOIN_FRESHNESS_WINDOW;
        lifecycle.current_frame.observe(last_inclusion);
        let before = lifecycle.begin_registry_sync();
        lifecycle.note_registry_synced(before);
        assert_eq!(
            pending(timed_out),
            proposed,
            "a sync anchored before the last frame that can include the join cannot show it"
        );
        lifecycle.current_frame.observe(last_inclusion + 1);
        let since = lifecycle.begin_registry_sync();
        assert_eq!(pending(timed_out + 1), proposed, "nor one still running");
        lifecycle.note_registry_synced(since);
        assert_eq!(
            pending(timed_out + 2),
            0,
            "a registry synced since without the join frees the worker"
        );
    }

    /// Worker records left from a larger configuration add no capacity:
    /// with two workers configured and one shard held, a node with seven
    /// records proposes one join, not six.
    #[test]
    fn joins_stay_within_the_configured_worker_count() {
        let address = vec![0xCDu8; 32];
        let held = filter_bytes(0xB0);
        let crowded = |filter: Vec<u8>| {
            let mut counts: HashMap<ProverStatus, u32> = HashMap::new();
            counts.insert(ProverStatus::Active, 1);
            ProverShardSummary {
                filter,
                status_counts: counts,
                total_size: 10_000_000,
            }
        };
        let proposed = |capacity: Option<usize>| {
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(allocated_worker(1, held.clone()));
            (2..=7).for_each(|core| wm.add(idle_worker(core)));
            if let Some(capacity) = capacity {
                wm.set_allocation_capacity(capacity);
            }
            let reg = Arc::new(ConfigurableRegistry::new());
            reg.set_prover(prover(
                address.clone(),
                vec![alloc(held.clone(), ProverStatus::Active, 10)],
            ));
            reg.set_summaries((0xC0..0xC6).map(|b| crowded(filter_bytes(b))).collect());
            let lifecycle = make_lifecycle(
                address.clone(),
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            lifecycle.set_prover_root_verified_frame(100);
            count_proposed_joins(
                &lifecycle
                    .evaluate(100, 1, reg.as_ref(), wm.as_ref())
                    .unwrap(),
            )
        };
        assert!(
            proposed(None) > 1,
            "the records alone would fund several joins"
        );
        assert_eq!(proposed(Some(2)), 1);
    }

    /// Confirmations count held allocations against the configured count,
    /// not against however many idle worker records exist.
    #[test]
    fn confirms_stay_within_the_configured_worker_count() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let held = filter_bytes(0xB0);
        wm.add(allocated_worker(1, held.clone()));
        (2..=7).for_each(|core| wm.add(idle_worker(core)));
        wm.set_allocation_capacity(2);
        let joining: Vec<Vec<u8>> = (0xA1..=0xA3).map(filter_bytes).collect();
        let mut allocs = vec![alloc(held.clone(), ProverStatus::Active, 10)];
        allocs.extend(
            joining
                .iter()
                .map(|f| alloc(f.clone(), ProverStatus::Joining, 50)),
        );
        reg.set_prover(prover(address.clone(), allocs));
        let mut summaries = vec![shard_summary(held, 1)];
        summaries.extend(joining.iter().map(|f| shard_summary(f.clone(), 1)));
        reg.set_summaries(summaries);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(800);

        // Epoch 1: the epoch-0 joins are in their confirm slot.
        let actions = lifecycle
            .evaluate(800, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert_eq!(count_confirms(&actions).len(), 1, "{actions:?}");
    }

    /// A pending join is confirmed or rejected in the epoch after it was
    /// proposed, and confirmations are capped at the workers not allocated.
    /// While an archive state sync of GLOBAL withheld the committed view, the
    /// allocator marked the worker bound to a pending join allocated, so the
    /// cap left no worker for the join and the node rejected its own join.
    #[test]
    fn reproduces_own_join_rejected_during_global_sync() {
        use quil_execution::global_intrinsic::handoff::{global_sync_in_progress, CommittedView};
        use quil_execution::hypergraph_state::HypergraphState;

        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let global = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        global.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        let state = HypergraphState::new(global.clone());
        state.commit().unwrap();
        state.abort();
        let cursor = quil_store::encoding::global_materialized_cursor_key();
        global.commit_with_global_cursor(1, &cursor).unwrap();

        let address = vec![0xCDu8; 32];
        let joining = filter_bytes(0xA1);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(WorkerInfo {
            filter: joining.clone(),
            ..idle_worker(1)
        });
        let reg = Arc::new(ConfigurableRegistry::new());
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(joining.clone(), ProverStatus::Joining, 50)],
        ));
        reg.set_summaries(vec![shard_summary(joining.clone(), 1)]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.allocator.set_session_authority(global.clone());
        lifecycle.set_prover_root_verified_frame(800);

        // An archive state sync of GLOBAL has installed its first chunk only.
        let archive_address = [0xff; 32];
        let archive = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        for byte in 1..=3u8 {
            let location = quil_hypergraph::Location {
                app_address: archive_address,
                data_address: [byte; 32],
            };
            archive.add_vertex(&location, &[byte; 48]).unwrap();
        }
        archive.commit(1).unwrap();
        let (version, root) = archive.serve_forest_head(&archive_address, 0).unwrap();
        let reader = quil_hypergraph::testing::CrdtTreeReader {
            source: archive,
            shard_id: archive_address.to_vec(),
            phase: 0,
        };
        let mut plan = global
            .prepare_phase_sync(
                &reader,
                version,
                &archive_address,
                0,
                &[],
                Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
                None,
            )
            .unwrap();
        let (key, leaf) = plan.remaining()[0].clone();
        global
            .apply_sync_chunk(
                &mut plan,
                &[if leaf.is_some() {
                    vec![key[0]; 48]
                } else {
                    Vec::new()
                }],
            )
            .unwrap();
        assert!(!plan.remaining().is_empty());
        let error = CommittedView::capture(&global)
            .err()
            .expect("the view is withheld");
        assert!(global_sync_in_progress(&error), "{error}");

        // Epoch 1: the epoch-0 join is in its confirm slot.
        lifecycle.allocator.on_new_frame(800).unwrap();
        let actions = lifecycle
            .evaluate(800, 1, reg.as_ref(), wm.as_ref())
            .unwrap();
        assert!(
            !count_reject_filters(&actions).contains(&joining),
            "the node must not reject its own join for want of the worker bound to it: {actions:?}"
        );
        assert!(count_confirms(&actions).contains(&joining), "{actions:?}");
        assert!(!wm.range_workers().unwrap()[0].allocated);
    }

    /// After the worker count is lowered, the surplus leave the node proposes
    /// is confirmed even with no better shard to go to. Without a reduction
    /// the same leave still goes through the score rule and is rejected.
    #[test]
    fn a_surplus_leave_after_lowering_the_count_is_confirmed() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let decided = |capacity: usize| {
            let address = vec![0xCDu8; 32];
            let (a, b) = (filter_bytes(0xA1), filter_bytes(0xA2));
            let wm = Arc::new(ConfigurableWorkerManager::new());
            wm.add(allocated_worker(1, a.clone()));
            wm.add(allocated_worker(2, b.clone()));
            wm.set_allocation_capacity(capacity);
            let reg = Arc::new(ConfigurableRegistry::new());
            reg.set_summaries(vec![
                shard_summary(a.clone(), 8),
                shard_summary(b.clone(), 8),
            ]);
            let mut allocs = vec![
                alloc(a, ProverStatus::Active, 10),
                alloc(b, ProverStatus::Active, 10),
            ];
            reg.set_prover(prover(address.clone(), allocs.clone()));
            let lifecycle = make_lifecycle(
                address.clone(),
                wm.clone() as Arc<dyn WorkerManager>,
                reg.clone() as Arc<dyn ProverRegistry>,
            );
            lifecycle.set_prover_root_verified_frame(100);
            let proposed = count_proposed_leaves(
                &lifecycle
                    .evaluate(100, 1, reg.as_ref(), wm.as_ref())
                    .unwrap(),
            );
            // Whatever was proposed, decide a pending leave of `b` in its confirm epoch.
            allocs[1].status = ProverStatus::Leaving;
            allocs[1].leave_frame_number = 100;
            reg.set_prover(prover(address, allocs));
            lifecycle.set_prover_root_verified_frame(800);
            let actions = lifecycle
                .evaluate(800, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            let rejected: usize = actions
                .iter()
                .map(|a| match a {
                    LifecycleAction::RejectLeaves { filters, .. } => filters.len(),
                    _ => 0,
                })
                .sum();
            (
                proposed,
                actions
                    .iter()
                    .any(|a| matches!(a, LifecycleAction::ConfirmLeaves { .. })),
                rejected,
            )
        };
        assert_eq!(
            decided(1),
            (1, true, 0),
            "reduced count: proposed and confirmed"
        );
        assert_eq!(
            decided(2),
            (0, false, 1),
            "no reduction: the score rule still decides"
        );
    }

    #[test]
    fn merged_parent_is_joinable_despite_historic_children_in_local_grid() {
        let address = vec![0xCD; 32];
        let app = [0x2A; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[false]);
        let child = quil_forest::encode_shard_bit_path(&app, &[false, false]);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(idle_worker(1));
        reg.set_prover(prover(address.clone(), vec![]));
        let mut historic = HashMap::new();
        historic.insert(ProverStatus::Historic, 20);
        reg.set_summaries(vec![
            shard_summary(parent.clone(), 20),
            ProverShardSummary {
                filter: child.clone(),
                status_counts: historic,
                total_size: 0,
            },
        ]);
        let lifecycle = make_lifecycle(address, wm.clone(), reg.clone());
        lifecycle.set_shards_store(put_grid(&app, &[&[false, false], &[false, true]], None));
        lifecycle.set_prover_root_verified_frame(900);
        lifecycle.set_remote_shard_sizes([(parent.clone(), 655_152_864)].into_iter().collect());
        let joins = || {
            lifecycle
                .evaluate(900, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap()
                .into_iter()
                .filter_map(|action| match action {
                    LifecycleAction::ProposeJoin { filters, .. } => Some(filters),
                    _ => None,
                })
                .flatten()
                .collect::<Vec<_>>()
        };
        assert!(
            joins().contains(&parent),
            "empty stale children cannot hide an archive-reported merged parent"
        );

        reg.set_summaries(vec![
            shard_summary(parent.clone(), 20),
            shard_summary(child.clone(), 4),
        ]);
        assert!(
            !joins().contains(&parent),
            "live children still establish a split-away parent"
        );
    }

    /// Archives can disagree about the grid: one group listed a split's
    /// parent instead of its children. Two refreshes from it retired the
    /// live children, so this node proposed leaving its seat on one and saw
    /// the parent, which the chain no longer admits, as an empty shard to
    /// join. A child another archive reported within the hour stays current.
    #[test]
    fn an_archive_still_listing_a_split_parent_does_not_retire_its_children() {
        let address = vec![0xCDu8; 32];
        let app = [0x3Cu8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[true]);
        let children = [false, true]
            .map(|bit| quil_forest::encode_shard_bit_path(&app, &[true, bit]))
            .to_vec();
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(allocated_worker(1, children[0].clone()));
        wm.add(idle_worker(2));
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(children[0].clone(), ProverStatus::Active, 4)],
        ));
        reg.set_summaries(
            children
                .iter()
                .map(|c| shard_summary(c.clone(), 20))
                .collect(),
        );
        let lifecycle = make_lifecycle(address, wm.clone(), reg.clone());
        lifecycle.set_shards_store(put_grid(&app, &[&[false]], None));
        lifecycle.set_prover_root_verified_frame(900);
        let current: HashMap<Vec<u8>, u64> =
            children.iter().map(|c| (c.clone(), 1_000_000u64)).collect();
        let stale: HashMap<Vec<u8>, u64> = [(parent.clone(), 2_000_000u64)].into_iter().collect();
        let evaluate = |sizes: &HashMap<Vec<u8>, u64>| {
            lifecycle.set_remote_shard_sizes(sizes.clone());
            lifecycle
                .evaluate(900, 50_000, reg.as_ref(), wm.as_ref())
                .unwrap()
        };
        let named = |actions: &[LifecycleAction], filter: &Vec<u8>| {
            actions.iter().any(|action| match action {
                LifecycleAction::ProposeLeave { filters, .. }
                | LifecycleAction::ProposeJoin { filters, .. } => filters.contains(filter),
                _ => false,
            })
        };

        evaluate(&current);
        for refresh in 1..=3 {
            let actions = evaluate(&stale);
            assert!(
                !named(&actions, &children[0]),
                "refresh {refresh}: no leave off a live child: {actions:?}"
            );
            assert!(
                !named(&actions, &parent),
                "refresh {refresh}: no join to the split parent: {actions:?}"
            );
        }
    }

    /// A shard stays reported for an hour after the last refresh that listed it.
    #[test]
    fn a_shard_report_lasts_an_hour() {
        let start = std::time::Instant::now();
        let at = |secs| start + std::time::Duration::from_secs(secs);
        let (shard, other) = (b"shard".to_vec(), b"other".to_vec());
        let mut reported = HashMap::new();
        super::note_reported(&mut reported, [&shard], at(0));
        assert!(super::reported_recently(&reported, &shard, at(3599)));
        assert!(!super::reported_recently(&reported, &shard, at(3600)));
        assert!(!super::reported_recently(&reported, &other, at(0)));
        super::note_reported(&mut reported, [&other], at(3600));
        assert!(
            !reported.contains_key(&shard),
            "expired reports are forgotten"
        );
    }

    #[test]
    fn proposal_grid_keeps_unreported_branches_and_archive_reported_children() {
        let app = [0x2B; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[false]);
        let child = quil_forest::encode_shard_bit_path(&app, &[false, false]);
        let other = quil_forest::encode_shard_bit_path(&app, &[true]);
        let grid = vec![child.clone(), other.clone()];
        let remote = [parent.clone()].into_iter().collect();
        assert_eq!(
            super::proposal_grid_filters(&grid, &[], &remote),
            vec![other.clone()]
        );
        let remote = [parent, child].into_iter().collect();
        assert_eq!(super::proposal_grid_filters(&grid, &[], &remote), grid);
        assert_eq!(
            super::proposal_grid_filters(&grid, &[], &std::collections::HashSet::new()),
            grid
        );
    }

    /// A split-away parent this prover still holds is no shard at halt risk:
    /// the worker ranking and the count over our shards leave it out, though
    /// this node still has a size for it. Our current shard with as few
    /// provers is in both.
    #[test]
    fn a_held_split_parent_ranks_and_counts_as_no_halt_risk() {
        let address = vec![0xCDu8; 32];
        let (app, other) = ([0x2Au8; 32], [0x2Bu8; 32]);
        let parent = quil_forest::encode_shard_bit_path(&app, &[true]);
        let child = quil_forest::encode_shard_bit_path(&app, &[true, false]);
        let current = quil_forest::encode_shard_bit_path(&other, &[true]);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(allocated_worker(1, parent.clone()));
        wm.add(allocated_worker(2, current.clone()));
        wm.add(idle_worker(3));
        reg.set_prover(prover(
            address.clone(),
            vec![
                alloc(parent.clone(), ProverStatus::Active, 4),
                alloc(current.clone(), ProverStatus::Active, 4),
            ],
        ));
        reg.set_summaries(vec![
            shard_summary(parent.clone(), 1),
            shard_summary(child.clone(), 8),
            shard_summary(current.clone(), 1),
        ]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.hold_gone_shard_leaves_for_sync();
        lifecycle.set_prover_root_verified_frame(900);
        lifecycle.set_shards_store(put_grid(&app, &[&[true]], None));
        lifecycle.set_local_shard_sizes(HashMap::from([(parent.clone(), 1_000_000u64)]));
        let refreshed = HashMap::from([(child, 1_000_000u64), (current.clone(), 1_000_000u64)]);
        lifecycle.set_remote_shard_sizes(refreshed.clone());
        let evaluate = || {
            let logs = crate::outage::test_logs::CapturedLogs::default();
            let guard = logs.install();
            lifecycle
                .evaluate(900, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            drop(guard);
            let counts = logs.lines_with("auto-allocation candidate snapshot");
            assert_eq!(counts.len(), 1, "one candidate snapshot an evaluation");
            (
                lifecycle.allocator.published_halt_risk(&parent),
                lifecycle.allocator.published_halt_risk(&current),
                counts[0].clone(),
            )
        };

        let (parent_risk, _, counts) = evaluate();
        assert_eq!(
            parent_risk,
            Some(true),
            "UNSETTLED-PARENT-NOT-JUDGED: the refresh it asked for is pending"
        );
        assert!(
            counts.contains("halt_risk_among_our_shards=2 "),
            "UNSETTLED-PARENT-NOT-COUNTED: {counts}"
        );
        lifecycle.set_remote_shard_sizes(refreshed);
        let (parent_risk, current_risk, counts) = evaluate();
        assert_eq!(parent_risk, Some(false), "SPLIT-PARENT-RANKED-HALT-RISK");
        assert_eq!(current_risk, Some(true), "a current shard keeps its tier");
        assert!(
            counts.contains("halt_risk_among_our_shards=1 "),
            "SPLIT-PARENT-COUNTED-HALT-RISK: {counts}"
        );
    }

    /// Only a parent every view shows split away reads as one; each view
    /// that is unsettled or still names it keeps it a shard to judge.
    #[test]
    fn a_doubted_split_parent_stays_a_shard_to_judge() {
        let app = [0x2Cu8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[true]);
        let child = quil_forest::encode_shard_bit_path(&app, &[true, false]);
        let split = CurrentShards {
            live: vec![child.clone()],
            remote: [child.clone()].into(),
            grid: vec![parent.clone()],
            ..Default::default()
        };
        assert!(
            split.is_split_away(&parent),
            "a regular node's grid keeps naming a split parent"
        );
        assert!(!split.is_split_away(&child));
        let doubts = [
            (
                "no refresh yet",
                CurrentShards {
                    remote: Default::default(),
                    ..split.clone()
                },
            ),
            (
                "the archives name it",
                CurrentShards {
                    remote: [child.clone(), parent.clone()].into(),
                    ..split.clone()
                },
            ),
            (
                "a recorded merge makes it",
                CurrentShards {
                    arriving: [parent.clone()].into(),
                    ..split.clone()
                },
            ),
            (
                "a refresh is pending",
                CurrentShards {
                    awaiting_refresh: [parent.clone()].into(),
                    ..split.clone()
                },
            ),
            (
                "a grid that follows the chain names it",
                CurrentShards {
                    grid_follows_chain: true,
                    ..split.clone()
                },
            ),
            (
                "its child is retired",
                CurrentShards {
                    live: Vec::new(),
                    retired: [child.clone()].into(),
                    ..split.clone()
                },
            ),
        ];
        for (doubt, shards) in doubts {
            assert!(
                !shards.is_split_away(&parent),
                "DOUBTED-PARENT-NOT-JUDGED: {doubt}"
            );
        }
    }

    /// Mainnet's merged parents: a legacy merge moves only committee
    /// members, so the retired children keep live Joining and expired
    /// allocations in the registry. Counted as shards, they made each merged
    /// parent a split-away parent that no regular would join.
    #[test]
    fn allocations_left_on_a_retired_child_do_not_hide_its_merged_parent() {
        let address = vec![0xCDu8; 32];
        let app = [0x1Au8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[true]);
        let retired = quil_forest::encode_shard_bit_path(&app, &[true, false]);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(idle_worker(1));
        reg.set_prover(prover(address.clone(), vec![]));
        let mut leftover = HashMap::new();
        leftover.insert(ProverStatus::Joining, 2u32);
        reg.set_summaries(vec![
            shard_summary(parent.clone(), 3),
            ProverShardSummary {
                filter: retired.clone(),
                status_counts: leftover,
                total_size: 0,
            },
        ]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(900);
        let sizes: HashMap<Vec<u8>, u64> = [(parent.clone(), 1_000_000u64)].into_iter().collect();
        lifecycle.set_remote_shard_sizes(sizes.clone());
        let joins = || {
            let actions = lifecycle
                .evaluate(900, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            actions
                .iter()
                .filter_map(|a| match a {
                    LifecycleAction::ProposeJoin { filters, .. } => Some(filters.clone()),
                    _ => None,
                })
                .flatten()
                .collect::<Vec<_>>()
        };

        assert!(
            !joins().contains(&parent),
            "until a refresh, the leftover allocations look like a live child"
        );
        let below = || {
            lifecycle
                .current_shards(reg.as_ref(), 900)
                .has_live_descendant(&parent)
        };
        assert!(below());
        assert!(
            lifecycle.wants_shard_info_refresh(),
            "the unsized child asks for a refresh"
        );
        lifecycle.set_remote_shard_sizes(sizes);
        assert!(
            joins().contains(&parent),
            "a refresh without the child retires it"
        );
        assert!(
            !below(),
            "RETIRED-CHILD-HIDES-ROW: its shard info row is dropped"
        );
    }

    /// The provers holding those leftover allocations run a shard the chain
    /// no longer credits; each leaves it once every view agrees it retired
    /// and no archive has listed it for an hour.
    #[test]
    fn an_allocation_on_a_retired_child_is_left() {
        use quil_types::store::ShardChangeKind::Split;
        let address = vec![0xCDu8; 32];
        let app = [0x1Bu8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[true]);
        let retired = quil_forest::encode_shard_bit_path(&app, &[true, false]);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        wm.add(allocated_worker(1, retired.clone()));
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(retired.clone(), ProverStatus::Active, 4)],
        ));
        reg.set_summaries(vec![
            shard_summary(parent.clone(), 3),
            shard_summary(retired.clone(), 2),
        ]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(900);
        let sizes: HashMap<Vec<u8>, u64> = [(parent.clone(), 1_000_000u64)].into_iter().collect();
        let leaves = |shards: Arc<dyn quil_types::store::ShardsStore>| {
            lifecycle.set_shards_store(shards);
            lifecycle.set_remote_shard_sizes(sizes.clone());
            let actions = lifecycle
                .evaluate(900, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            actions
                .iter()
                .filter_map(|a| match a {
                    LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                    _ => None,
                })
                .flatten()
                .collect::<Vec<_>>()
        };

        let merged = put_grid(&app, &[&[true]], None);
        assert!(
            !leaves(merged.clone()).contains(&retired),
            "the refresh it asked for is pending"
        );
        let splitting = put_grid(
            &app,
            &[&[true]],
            Some((Split, parent.clone(), vec![retired.clone()])),
        );
        assert!(
            !leaves(splitting).contains(&retired),
            "a recorded split creates it"
        );
        assert!(
            !leaves(put_grid(&app, &[&[true, false]], None)).contains(&retired),
            "the local grid lists it"
        );
        lifecycle.set_frozen_shards([parent.clone()].into_iter().collect());
        assert!(
            !leaves(merged.clone()).contains(&retired),
            "the archives have not executed the frozen parent's split"
        );
        lifecycle.set_frozen_shards(std::collections::HashSet::new());
        assert!(
            !leaves(merged.clone()).contains(&retired),
            "an archive listed it within the hour (the seeded sizes)"
        );
        lifecycle.remote_reported_at.lock().unwrap().clear();
        assert!(leaves(merged).contains(&retired), "no view lists it");
    }

    /// An operator pin on a gone shard was never shed: the manual worker
    /// stayed on a shard no worker can serve until the operator noticed.
    /// The leave is proposed as for an auto holding, retired or split away.
    #[test]
    fn a_manual_pin_on_a_gone_shard_is_left() {
        let address = vec![0xCDu8; 32];
        let app = [0x1Du8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[true]);
        let retired = quil_forest::encode_shard_bit_path(&app, &[true, false]);
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut pinned = allocated_worker(1, retired.clone());
        pinned.manually_managed = true;
        wm.add(pinned);
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(retired.clone(), ProverStatus::Active, 4)],
        ));
        reg.set_summaries(vec![
            shard_summary(parent.clone(), 3),
            shard_summary(retired.clone(), 2),
        ]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(900);
        lifecycle.set_shards_store(put_grid(&app, &[&[true]], None));
        let sizes: HashMap<Vec<u8>, u64> = [(parent.clone(), 1_000_000u64)].into_iter().collect();
        let leaves = || {
            lifecycle.set_remote_shard_sizes(sizes.clone());
            let actions = lifecycle
                .evaluate(900, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            actions
                .iter()
                .filter_map(|a| match a {
                    LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                    _ => None,
                })
                .flatten()
                .collect::<Vec<_>>()
        };
        assert!(
            !leaves().contains(&retired),
            "the refresh it asked for is pending"
        );
        lifecycle.remote_reported_at.lock().unwrap().clear();
        assert!(
            leaves().contains(&retired),
            "a manual pin on a retired shard is left"
        );

        let app = [0x1Eu8; 32];
        let parent = quil_forest::encode_shard_bit_path(&app, &[false]);
        let children = [false, true]
            .map(|bit| quil_forest::encode_shard_bit_path(&app, &[false, bit]))
            .to_vec();
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut pinned = allocated_worker(1, parent.clone());
        pinned.manually_managed = true;
        wm.add(pinned);
        let address = vec![0xCDu8; 32];
        reg.set_prover(prover(
            address.clone(),
            vec![alloc(parent.clone(), ProverStatus::Active, 4)],
        ));
        reg.set_summaries(vec![shard_summary(parent.clone(), 8)]);
        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(242);
        lifecycle.set_shards_store(put_grid(&app, &[&[false, false], &[false, true]], None));
        let sizes: HashMap<Vec<u8>, u64> = children.iter().map(|c| (c.clone(), 734u64)).collect();
        let leaves = || {
            lifecycle.set_remote_shard_sizes(sizes.clone());
            let actions = lifecycle
                .evaluate(242, 1, reg.as_ref(), wm.as_ref())
                .unwrap();
            actions
                .iter()
                .filter_map(|a| match a {
                    LifecycleAction::ProposeLeave { filters, .. } => Some(filters.clone()),
                    _ => None,
                })
                .flatten()
                .collect::<Vec<_>>()
        };
        assert!(
            !leaves().contains(&parent),
            "the refresh it asked for is pending"
        );
        assert!(
            leaves().contains(&parent),
            "a manual pin on a split-away parent is left"
        );
    }

    /// Manual-bucket confirm: when a Joining alloc reaches confirm
    /// window AND its filter is bound to a manually_managed worker,
    /// the lifecycle confirms it unconditionally — no score-based
    /// reject even if a higher-scoring alternative exists.
    #[test]
    fn manual_bound_join_confirms_at_window_without_score_reject() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        let manual_filter = filter_bytes(0xA1);
        // Worker 1 is manually pinned to the alloc confirmed below.
        wm.add(manual_worker(1, manual_filter.clone()));

        // Alloc is Joining (proposed epoch 0, join_frame 50); confirms in epoch 1.
        let allocs = vec![alloc(manual_filter.clone(), ProverStatus::Joining, 50)];
        reg.set_prover(prover(address.clone(), allocs));

        // Add a competing summary with higher size — would normally
        // beat the manual filter on score-greedy reward ranking and
        // cause a reject in auto mode.
        let mut summaries = vec![ProverShardSummary {
            filter: manual_filter.clone(),
            status_counts: {
                let mut m = HashMap::new();
                m.insert(ProverStatus::Joining, 1);
                m
            },
            total_size: 1, // tiny — would lose score-greedy
        }];
        summaries.push(shard_summary(filter_bytes(0xB1), 5));
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(800);

        // Epoch 1 → the epoch-0 join is in its confirm slot.
        let actions = lifecycle
            .evaluate(800, 1, reg.as_ref(), wm.as_ref())
            .unwrap();

        let confirms = count_confirms(&actions);
        let rejects = count_reject_filters(&actions);

        assert!(
            confirms.contains(&manual_filter),
            "manual-bound alloc must be in confirm set regardless of score; got confirms={:?}, rejects={:?}",
            confirms, rejects
        );
        assert!(
            !rejects.contains(&manual_filter),
            "manual-bound alloc must NEVER be score-rejected; got rejects={:?}",
            rejects
        );
    }

    /// Per-message 100-filter cap is enforced even when the manual
    /// bucket alone exceeds it. The combined Confirm/Reject lists
    /// must not exceed `MAX_PROPOSALS_PER_CYCLE`. Truncated filters
    /// stay Joining and are re-evaluated next frame.
    #[test]
    fn bucketed_confirms_respect_100_filter_cap() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        // 150 manual workers, each pinned to a unique filter. All
        // are unallocated, so available_workers = 150.
        let mut filters = Vec::with_capacity(150);
        for i in 0..150u32 {
            // Filter bytes: i serialized into a 4-byte head + zeros.
            let mut f = i.to_be_bytes().to_vec();
            f.resize(8, 0);
            filters.push(f.clone());
            wm.add(manual_worker(i + 1, f));
        }

        // 150 ready Joining allocs.
        let mut allocs = Vec::with_capacity(150);
        let mut summaries = Vec::with_capacity(150);
        for f in &filters {
            allocs.push(alloc(f.clone(), ProverStatus::Joining, 50));
            summaries.push(ProverShardSummary {
                filter: f.clone(),
                status_counts: {
                    let mut m = HashMap::new();
                    m.insert(ProverStatus::Joining, 1);
                    m
                },
                total_size: 1_000_000,
            });
        }
        reg.set_prover(prover(address.clone(), allocs));
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(800);

        // Epoch 1 → all 150 epoch-0 joins are in their confirm slot.
        let actions = lifecycle
            .evaluate(800, 1, reg.as_ref(), wm.as_ref())
            .unwrap();

        let confirms = count_confirms(&actions);
        assert!(
            confirms.len() <= MAX_PROPOSALS_PER_CYCLE,
            "ConfirmJoins must respect 100-filter cap, got {}",
            confirms.len()
        );
        let rejects = count_reject_filters(&actions);
        assert!(
            rejects.len() <= MAX_PROPOSALS_PER_CYCLE,
            "RejectJoins must respect 100-filter cap, got {}",
            rejects.len()
        );
    }

    /// Manual-bucket capacity overflow: more manual-bound Joining
    /// allocs than `available_workers` triggers a capacity-only
    /// reject of the lexicographically-latest excess (deterministic
    /// ordering for cross-node consistency).
    #[test]
    fn manual_bound_join_capacity_overflow_rejects_excess() {
        let address = vec![0xCDu8; 32];
        let wm = Arc::new(ConfigurableWorkerManager::new());
        let reg = Arc::new(ConfigurableRegistry::new());

        let f1 = filter_bytes(0xA1);
        let f2 = filter_bytes(0xA2);
        let f3 = filter_bytes(0xA3);

        // Three manually-pinned workers but only 2 are not yet
        // allocated. available_workers = count(workers where
        // !allocated) so we deliberately mark one as allocated.
        let mut w1 = manual_worker(1, f1.clone());
        w1.allocated = true; // already serving — consumes capacity
        wm.add(w1);
        wm.add(manual_worker(2, f2.clone()));
        wm.add(manual_worker(3, f3.clone()));

        // Three Joining allocs, all manual-bound, all ready.
        let allocs = vec![
            alloc(f1.clone(), ProverStatus::Joining, 50),
            alloc(f2.clone(), ProverStatus::Joining, 50),
            alloc(f3.clone(), ProverStatus::Joining, 50),
        ];
        reg.set_prover(prover(address.clone(), allocs));

        let mut summaries = Vec::new();
        for f in [&f1, &f2, &f3] {
            summaries.push(ProverShardSummary {
                filter: f.clone(),
                status_counts: {
                    let mut m = HashMap::new();
                    m.insert(ProverStatus::Joining, 1);
                    m
                },
                total_size: 1_000_000,
            });
        }
        reg.set_summaries(summaries);

        let lifecycle = make_lifecycle(
            address,
            wm.clone() as Arc<dyn WorkerManager>,
            reg.clone() as Arc<dyn ProverRegistry>,
        );
        lifecycle.set_prover_root_verified_frame(800);

        // Epoch 1 → the three epoch-0 joins are in their confirm slot.
        let actions = lifecycle
            .evaluate(800, 1, reg.as_ref(), wm.as_ref())
            .unwrap();

        let confirms = count_confirms(&actions);
        let rejects = count_reject_filters(&actions);

        // 2 available workers → confirm 2 (lexicographically first),
        // reject 1.
        assert_eq!(confirms.len(), 2, "expected 2 confirms, got {:?}", confirms);
        assert_eq!(rejects.len(), 1, "expected 1 reject, got {:?}", rejects);
        // Lexicographic order: f1, f2, f3 — so the LAST one (f3) is rejected.
        assert_eq!(
            rejects[0], f3,
            "expected lexicographically-last filter rejected"
        );
    }

    /// The line for a rejected leave says whether the seat it returns has
    /// lapsed: one sent before the seat renewed gets back a seat registered
    /// only through the epoch before.
    #[test]
    fn a_rejected_leave_says_whether_its_seat_lapsed() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let held = filter_bytes(0xA1);
        for (registered, lapsed) in [(0u64, true), (1, false)] {
            let (wm, reg, lc) = pending_leave(allocated_worker(1, held.clone()), 53, 10, true);
            let mut leaving = alloc(held.clone(), ProverStatus::Leaving, 10);
            leaving.leave_frame_number = 10;
            leaving.epoch = registered;
            reg.set_prover(prover(vec![0xCD; 32], vec![leaving]));
            let (_, logged) = evaluate_logged(&lc, 720, reg.as_ref(), wm.as_ref());
            let lines = leave_rejection_lines(&logged);
            assert!(
                lines.len() == 1
                    && lines[0].contains(&format!("registered_epoch={registered} "))
                    && lines[0].contains(&format!("lapsed_until_renewal={lapsed} ")),
                "REJECT-FIELDS: registered through epoch {registered}: {lines:?}"
            );
        }
    }

    /// While a draining seat's leave waits, the operator's view gives its
    /// reason as `R` and the draining summary names the wait; the kept seat
    /// has neither.
    #[test]
    fn a_waiting_leave_shows_in_the_seat_and_the_draining_summary() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCDu8; 32];
        let (kept, held) = (filter_bytes(0xA1), filter_bytes(0xA2));
        let wm = Arc::new(ConfigurableWorkerManager::new());
        wm.add(allocated_worker(1, kept.clone()));
        wm.add(allocated_worker(2, held.clone()));
        wm.set_configured_count(1);
        let reg = Arc::new(ConfigurableRegistry::new());
        let mut seats = vec![renewing(kept.clone()), renewing(held.clone())];
        reg.set_prover(prover(address.clone(), seats.clone()));
        reg.set_summaries(sized_summaries(&[kept, held]));
        let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
        lc.set_prover_root_verified_frame(800);
        let (actions, logged) = evaluate_logged(&lc, 800, reg.as_ref(), wm.as_ref());
        let reason = |seat: &ProverAllocationInfo, seats: &[ProverAllocationInfo], frame| {
            lc.allocation_reason(seat, seats, frame, 1)
        };
        assert_eq!(
            (
                proposed_leaves(&actions),
                reason(&seats[0], &seats, 800),
                reason(&seats[1], &seats, 800),
                logged.contains("leave waits for the seat's renewal since frame 800"),
            ),
            (Vec::new(), None, Some("R".to_string()), true),
            "WAIT-SHOWN: (leaves sent, kept seat's reason, waiting seat's reason, in the \
             draining summary): {logged}"
        );
        seats[1].epoch = 2;
        reg.set_prover(prover(address, seats.clone()));
        lc.set_prover_root_verified_frame(804);
        let actions = lc.evaluate(804, 1, reg.as_ref(), wm.as_ref()).unwrap();
        assert_eq!(
            (
                proposed_leaves(&actions).len(),
                reason(&seats[1], &seats, 804)
            ),
            (1, None),
            "WAIT-SHOWN: the seat reads plain active once its leave is sent"
        );
    }

    /// A seat a split moved off the shard its worker still serves renews
    /// with no worker bound to it, so its leave waits for that renewal too.
    #[test]
    fn a_held_over_seats_leave_waits_for_its_renewal() {
        let _epoch = super::buckets_tests::epoch_length_guard();
        let address = vec![0xCD; 32];
        let (child, wm, reg) = held_over_split(&address);
        let kept = filter_bytes(0xA9);
        wm.add(allocated_worker(2, kept.clone()));
        wm.set_allocation_capacity(1);
        let mut seats = reg.get_prover_info(&address).unwrap().unwrap().allocations;
        seats.push(alloc(kept.clone(), ProverStatus::Active, 10));
        reg.set_summaries(sized_summaries(&[child.clone(), kept]));
        let lc = make_lifecycle(address.clone(), wm.clone(), reg.clone());
        let mut left = Vec::new();
        for (frame, registered) in [(725, 1), (729, 2)] {
            seats[1].epoch = registered;
            reg.set_prover(prover(address.clone(), seats.clone()));
            lc.set_prover_root_verified_frame(frame);
            let actions = lc.evaluate(frame, 1, reg.as_ref(), wm.as_ref()).unwrap();
            left.push(proposed_leaves(&actions));
        }
        assert_eq!(
            left,
            vec![Vec::new(), vec![child]],
            "HELD-OVER-WAITS: leaves sent before and after the seat renewed"
        );
    }

    mod scenarios {
        use super::*;
        include!("lifecycle_scenarios.rs");
    }
    mod leave_waits {
        use super::*;
        include!("lifecycle_leave_waits.rs");
    }
}

/// End-to-end halt-risk descriptor build path: synthesize
/// `ProverShardSummary` inputs that model the registry's live view
/// after live-status filtering, then run them through
/// `build_proposal_descriptors` and the proposer's halt-risk bucket.
///
/// Pins the upstream link in the user-reported bug: a shard with N
/// real provers but stale/expired allocations must NOT have those
/// dead allocations inflate `total_active_joining` past the halt-risk
/// threshold — that was the failure mode causing the proposer to
/// skip real halt-risk shards and pile onto healthy ones. With
/// `get_prover_shard_summaries` now applying the live-status filter,
/// the summaries reaching `build_proposal_descriptors` carry only
/// live counts, and the halt-risk bucket sees the right set.
#[cfg(test)]
mod halt_risk_descriptor_tests {
    use crate::provers::proposer::{plan_and_allocate, Strategy, HALT_RISK_PROVER_COUNT};
    use num_bigint::BigInt;
    use quil_types::consensus::{ProverShardSummary, ProverStatus};
    use std::collections::HashMap;

    fn summary(filter: &[u8], counts: &[(ProverStatus, u32)]) -> ProverShardSummary {
        let mut status_counts = HashMap::new();
        for (status, n) in counts {
            status_counts.insert(*status, *n);
        }
        let total_size: u64 = status_counts.values().map(|&c| c as u64).sum();
        ProverShardSummary {
            filter: filter.to_vec(),
            status_counts,
            total_size,
        }
    }

    fn sizes(entries: &[(&[u8], u64)]) -> HashMap<Vec<u8>, u64> {
        entries.iter().map(|(f, s)| (f.to_vec(), *s)).collect()
    }

    /// A shard whose registry view shows 3 Active provers should
    /// arrive at `plan_and_allocate` with `total_active_joining = 3`
    /// — at-or-below the halt-risk threshold — and get picked ahead
    /// of a healthy 8-Active shard that has higher reward score.
    #[test]
    fn build_descriptors_surfaces_halt_risk_at_three_active() {
        let halt_filter: &[u8] = b"halt-shard\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let healthy_filter: &[u8] = b"healthy-shard\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let summaries = vec![
            summary(halt_filter, &[(ProverStatus::Active, 3)]),
            summary(healthy_filter, &[(ProverStatus::Active, 8)]),
        ];
        let shard_sizes = sizes(&[(halt_filter, 500_000), (healthy_filter, 10_000_000)]);
        let our_filters: Vec<Vec<u8>> = Vec::new();
        let shards_store_filters: Vec<Vec<u8>> = Vec::new();

        let descriptors = super::build_proposal_descriptors(
            &summaries,
            &our_filters,
            &shard_sizes,
            &shards_store_filters,
        );
        assert_eq!(descriptors.len(), 2);

        let halt = descriptors
            .iter()
            .find(|d| d.filter == halt_filter)
            .unwrap();
        let healthy = descriptors
            .iter()
            .find(|d| d.filter == healthy_filter)
            .unwrap();
        assert_eq!(halt.total_active_joining, 3, "halt-risk shard prover count");
        assert_eq!(
            healthy.total_active_joining, 8,
            "healthy shard prover count"
        );
        assert!(halt.total_active_joining <= HALT_RISK_PROVER_COUNT);
        assert!(healthy.total_active_joining > HALT_RISK_PROVER_COUNT);

        let proposals = plan_and_allocate(
            &descriptors,
            50_000,
            &BigInt::from(20_000_000u64),
            1_000_000,
            &[0],
            1,
            Strategy::RewardGreedy,
            None,
        );
        assert_eq!(proposals.len(), 1);
        assert_eq!(
            proposals[0].filter, halt_filter,
            "halt-risk shard must be picked before the healthier reward shard"
        );
    }

    /// `total_active_joining` is the sum of Active + Joining only —
    /// Leaving and Paused do not delay halt-risk classification.
    /// Verifies the descriptor build path applies that arithmetic
    /// (since Leaving/Paused provers aren't producing or imminently
    /// going to produce, counting them would mask a real halt-risk).
    #[test]
    fn build_descriptors_excludes_leaving_and_paused_from_halt_count() {
        let filter: &[u8] = b"mixed-shard\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        // 3 Active + 5 Leaving + 5 Paused. Total live = 13, but
        // Active+Joining = 3 → still halt-risk.
        let summaries = vec![summary(
            filter,
            &[
                (ProverStatus::Active, 3),
                (ProverStatus::Leaving, 5),
                (ProverStatus::Paused, 5),
            ],
        )];
        let shard_sizes = sizes(&[(filter, 500_000)]);
        let our_filters: Vec<Vec<u8>> = Vec::new();
        let shards_store_filters: Vec<Vec<u8>> = Vec::new();

        let descriptors = super::build_proposal_descriptors(
            &summaries,
            &our_filters,
            &shard_sizes,
            &shards_store_filters,
        );
        assert_eq!(descriptors.len(), 1);
        assert_eq!(
            descriptors[0].total_active_joining, 3,
            "Leaving and Paused must not inflate the halt-risk count"
        );
        assert!(descriptors[0].total_active_joining <= HALT_RISK_PROVER_COUNT);
    }

    /// Joining counts toward the halt-risk denominator — pending
    /// joiners are imminent producers. 1 Active + 3 Joining = 4 is
    /// just past the threshold; the shard should NOT be classified
    /// as halt-risk.
    #[test]
    fn build_descriptors_joining_counts_toward_threshold() {
        let filter: &[u8] = b"joining-shard\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let summaries = vec![summary(
            filter,
            &[(ProverStatus::Active, 1), (ProverStatus::Joining, 3)],
        )];
        let shard_sizes = sizes(&[(filter, 500_000)]);
        let our_filters: Vec<Vec<u8>> = Vec::new();
        let shards_store_filters: Vec<Vec<u8>> = Vec::new();

        let descriptors = super::build_proposal_descriptors(
            &summaries,
            &our_filters,
            &shard_sizes,
            &shards_store_filters,
        );
        assert_eq!(descriptors[0].total_active_joining, 4);
        assert!(
            descriptors[0].total_active_joining > HALT_RISK_PROVER_COUNT,
            "1 Active + 3 Joining = 4 is past the halt-risk threshold of {}",
            HALT_RISK_PROVER_COUNT
        );
    }

    /// Shards with no real byte-size data are dropped at descriptor
    /// build time even when the summary shows live provers. Without
    /// this, the proposer would chase shards whose archive doesn't
    /// yet have size info reported — wasted joins.
    #[test]
    fn build_descriptors_drops_zero_size_halt_risk_shards() {
        let filter_no_size: &[u8] = b"no-size-shard\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let filter_real: &[u8] = b"real-shard\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let summaries = vec![
            summary(filter_no_size, &[(ProverStatus::Active, 2)]),
            summary(filter_real, &[(ProverStatus::Active, 2)]),
        ];
        let shard_sizes = sizes(&[(filter_real, 500_000)]); // no entry for filter_no_size
        let our_filters: Vec<Vec<u8>> = Vec::new();
        let shards_store_filters: Vec<Vec<u8>> = Vec::new();

        let descriptors = super::build_proposal_descriptors(
            &summaries,
            &our_filters,
            &shard_sizes,
            &shards_store_filters,
        );
        assert_eq!(descriptors.len(), 1);
        assert_eq!(descriptors[0].filter, filter_real);
    }
}

#[cfg(test)]
mod orphan_leave_tests {
    use super::*;
    use quil_types::consensus::{EffectiveStatus, ProverAllocationInfo, ProverStatus};

    fn set(filters: &[&[u8]]) -> std::collections::HashSet<Vec<u8>> {
        filters.iter().map(|f| f.to_vec()).collect()
    }

    fn none() -> std::collections::HashSet<Vec<u8>> {
        std::collections::HashSet::new()
    }

    /// An Active allocation held for `epoch`, i.e. one that reads ExpiredEpoch
    /// once the chain passes that epoch.
    fn active_alloc(filter: u8, epoch: u64) -> ProverAllocationInfo {
        ProverAllocationInfo {
            status: ProverStatus::Active,
            confirmation_filter: vec![filter],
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

    /// THE BUG THIS GUARDS. An orphan's own orphanhood is what expires it: no
    /// worker means no proofs, so it misses the per-epoch re-confirm and leaves
    /// the `active` bucket. Sweeping `active` alone gave the orphan sweep a
    /// single epoch of reach, after which the allocation was stuck forever —
    /// the state behind "35 allocations, 15 workers, 20 reading `re-confirm!`,
    /// no Leave ever proposed".
    #[test]
    fn an_orphan_that_outlived_its_epoch_is_still_proposed_for_leave() {
        let bound = vec![0x01u8];
        let orphan = vec![0x02u8];

        // Both allocations registered for epoch 5; the chain is now in epoch 6.
        let allocs = vec![active_alloc(0x01, 5), active_alloc(0x02, 5)];
        let frame = 6 * quil_types::consensus::EPOCH_LENGTH_FRAMES;
        let buckets = AllocationBuckets::from_allocations(&allocs, frame);

        // Precondition: expiry has emptied `active`, which is exactly why the
        // old `active`-only sweep saw nothing to shed.
        assert!(
            buckets.active.is_empty(),
            "an allocation past its registered epoch must not count for coverage",
        );
        assert_eq!(buckets.expired_epoch.len(), 2);

        let orphans = orphaned_allocation_filters(
            &buckets.active,
            &buckets.expired_epoch,
            &set(&[&bound]),
            &none(),
            &none(),
        );
        assert_eq!(orphans, vec![orphan], "only the unbound one is shed");
    }

    /// The sweep must not shed what is being worked. An ExpiredEpoch allocation
    /// WITH a worker is recoverable by re-confirming, so it is not an orphan.
    #[test]
    fn an_expired_allocation_with_a_worker_is_not_an_orphan() {
        let filter = vec![0x07u8];
        let orphans =
            orphaned_allocation_filters(&[], &[filter.clone()], &set(&[&filter]), &none(), &none());
        assert!(orphans.is_empty());
    }

    /// Operator pins and in-flight Leaves still win, on the expired path as
    /// much as the active one — otherwise widening the sweep would start
    /// re-publishing Leaves for allocations already on their way out.
    #[test]
    fn pinned_and_already_leaving_expired_allocations_are_left_alone() {
        let pinned = vec![0x03u8];
        let leaving = vec![0x04u8];
        let shed = vec![0x05u8];
        let expired = vec![pinned.clone(), leaving.clone(), shed.clone()];

        let orphans = orphaned_allocation_filters(
            &[],
            &expired,
            &none(),
            &set(&[&pinned]),
            &set(&[&leaving]),
        );
        assert_eq!(orphans, vec![shed]);
    }

    /// An allocation can be in both buckets across a boundary; it must be
    /// proposed once, not twice — a duplicated filter would inflate the
    /// per-cycle proposal budget and the orphan count in the log line.
    #[test]
    fn a_filter_in_both_buckets_is_proposed_once() {
        let f = vec![0x09u8];
        let orphans =
            orphaned_allocation_filters(&[f.clone()], &[f.clone()], &none(), &none(), &none());
        assert_eq!(orphans, vec![f]);
    }

    /// Sanity on the status mapping the sweep depends on: an unbound
    /// allocation stays on-chain Active, so a Leave is a valid thing to
    /// propose for it. It is only the DERIVED status that reads expired.
    #[test]
    fn an_expired_allocation_is_still_on_chain_active() {
        let a = active_alloc(0x01, 5);
        let frame = 6 * quil_types::consensus::EPOCH_LENGTH_FRAMES;
        assert_eq!(a.effective_status(frame), EffectiveStatus::ExpiredEpoch);
        assert_eq!(a.status, ProverStatus::Active);
    }
}
