//! The held storage epoch proofs a GLOBAL proposal of this node found, the
//! ones it carried and why it left each other one, on one line per
//! proposal ([`HeldCarry::log`]). An archive peer's share of them stayed
//! full for hours while the same proofs sat held (2026-11-28), and no line
//! said whether its proposals saw them, carried them, or left them and why.

use super::{CollectedMessage, Skip, SEAL_PASSES_TO_YIELD};
use std::collections::HashSet;

/// Why a GLOBAL proposal did not carry a held storage epoch proof: the
/// first that applies, in the order the proposal judges them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Left {
    /// Its frame finalized, and it is not yet dropped.
    Finalized,
    /// An executed ancestor of the proposal carried it.
    Ancestor,
    /// It carries a seat part an executed ancestor applied.
    Applied,
    /// Held at a rank above the proposal's, which it does not read.
    AboveRank,
    /// Its window ended by the proposed frame.
    Closed,
    /// A budget had no room ([`Skip`]).
    Room(Skip),
}

/// The tally of one GLOBAL proposal: every distinct held storage epoch
/// proof counts once in `held`, and once in `carried` or one reason, so
/// `held` is `carried` plus every reason.
#[derive(Debug, Default)]
pub(super) struct HeldCarry {
    seen: HashSet<[u8; 32]>,
    held: usize,
    held_bytes: usize,
    carried: usize,
    carried_bytes: usize,
    finalized: usize,
    ancestor: usize,
    applied: usize,
    above_rank: usize,
    closed: usize,
    seal_budget: usize,
    proposal_full: usize,
    yield_ready: usize,
    passed_max: u32,
    /// The earliest frame a proposal of this node passed over one of them.
    first_passed: Option<u64>,
}

impl HeldCarry {
    /// Count `m` if it is a held storage epoch proof not counted yet;
    /// whether it was.
    pub(super) fn hold(&mut self, m: &CollectedMessage) -> bool {
        if !m.held_seal() || !self.seen.insert(m.hash) {
            return false;
        }
        self.held += 1;
        self.held_bytes += m.data.len();
        if let Some(passed) = m.passed {
            self.passed_max = self.passed_max.max(passed.proposals);
            let first = self.first_passed.get_or_insert(passed.first);
            *first = (*first).min(passed.first);
            if passed.proposals >= SEAL_PASSES_TO_YIELD {
                self.yield_ready += 1;
            }
        }
        true
    }

    /// A counted proof the proposal left, for `why`.
    pub(super) fn left(&mut self, why: Left) {
        let count = match why {
            Left::Finalized => &mut self.finalized,
            Left::Ancestor => &mut self.ancestor,
            Left::Applied => &mut self.applied,
            Left::AboveRank => &mut self.above_rank,
            Left::Closed => &mut self.closed,
            Left::Room(Skip::SealBudget) => &mut self.seal_budget,
            Left::Room(Skip::ProposalFull) => &mut self.proposal_full,
        };
        *count += 1;
    }

    /// A counted proof the proposal carries.
    pub(super) fn carry(&mut self, m: &CollectedMessage) {
        self.carried += 1;
        self.carried_bytes += m.data.len();
    }

    /// One line for this node's GLOBAL proposal of `frame` at `rank`, if
    /// it found any held proof, beside the proposal line. Its fields:
    ///
    /// - `held` and `held_bytes`: each distinct held proof once, counted as
    ///   `carried` (`carried_bytes`) or by the first reason it was left:
    ///   `left_seal_budget` past the proofs' share with no room left,
    ///   `left_proposal_full` no room in the proposal, `left_above_rank`
    ///   held at a rank above the proposal's, `left_closed` its window
    ///   ended by `frame`, `left_ancestor` carried by an executed ancestor
    ///   not yet finalized, `left_finalized` its frame finalized and the
    ///   proof not yet dropped, `left_applied` carrying a seat part an
    ///   executed ancestor applied. `held` is `carried` plus every `left_*`.
    /// - `yield_ready`: held proofs passed over by `yield_passes` or more
    ///   proposals of this node, which yield their room to a proof due with
    ///   them; `passed_max`: the most passes of one; `passed_frames`: the
    ///   frames since a proposal of this node first passed over one.
    ///
    /// The same proofs held across lines with `carried` 0: this node's
    /// proposals leave them, and the largest `left_*` says why. With
    /// `carried` above 0: the frames carrying them did not finalize. Info,
    /// not a warning: a proof left for room is the budget at work, and a
    /// held proof dropped without riding a frame has its own line.
    pub(super) fn log(&self, frame: u64, rank: u64) {
        if self.held == 0 {
            return;
        }
        tracing::info!(
            scope = "network",
            frame,
            rank,
            held = self.held,
            held_bytes = self.held_bytes,
            carried = self.carried,
            carried_bytes = self.carried_bytes,
            left_seal_budget = self.seal_budget,
            left_proposal_full = self.proposal_full,
            left_above_rank = self.above_rank,
            left_closed = self.closed,
            left_ancestor = self.ancestor,
            left_finalized = self.finalized,
            left_applied = self.applied,
            yield_ready = self.yield_ready,
            passed_max = self.passed_max,
            passed_frames = self.first_passed.map_or(0, |first| frame.saturating_sub(first)),
            yield_passes = SEAL_PASSES_TO_YIELD,
            check = "held is carried plus every left_*; the same held across lines with carried 0: the largest left_* says why; with carried above 0: those frames did not finalize",
            "GLOBAL proposal: held storage epoch proofs carried and left",
        );
    }
}
