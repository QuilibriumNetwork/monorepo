//! The prover states refused GLOBAL proposals declared, and when one of them
//! may become the target of a prover-tree pull. One leader's word is no
//! authority: while frames finalize, the latest finalized header is the
//! target, and a declared state becomes one only once GLOBAL has finalized
//! nothing at its proposal's frame for [`FORK_TARGET_AGE`].

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::ForkTarget;

/// How long after the first refusal at a frame number its proposal's prover
/// state is held back. On this node's monotonic clock: later views and
/// refusals at that number do not restart it, and no leader's timestamp is
/// read.
pub const FORK_TARGET_AGE: Duration = Duration::from_secs(60);

/// The frame numbers kept at once: a proposal's parent is at most 32 frames
/// above the executed one. Past it the least recently refused goes.
const MAX_HEIGHTS: usize = 33;

/// The refusals at one proposed frame number.
struct Refusal {
    first: Instant,
    last: Instant,
    /// The prover root the latest of them declared.
    root: Vec<u8>,
    /// No pull has converged since the latest of them.
    pending: bool,
    /// The pull loop was woken for it.
    woken: bool,
}

/// A declared state that may be pulled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DueForkTarget {
    pub target: ForkTarget,
    /// Since the first refusal at the proposal's frame number.
    pub age: Duration,
    /// The highest finalized GLOBAL frame this node knows.
    pub finalized: u64,
}

#[derive(Default)]
pub(super) struct ForkRefusals {
    heights: BTreeMap<u64, Refusal>,
}

impl ForkRefusals {
    pub(super) fn is_empty(&self) -> bool {
        self.heights.is_empty()
    }

    /// Record a proposal refused at `now` for the state it declares; whether
    /// it is held back as the first at its frame number. `finalized` is the
    /// highest finalized frame, `executed` the last one executed here: what
    /// was refused up to it is dropped.
    pub(super) fn record(
        &mut self,
        declared: ForkTarget,
        finalized: u64,
        executed: u64,
        now: Instant,
    ) -> bool {
        self.heights.retain(|height, _| *height > executed);
        let height = declared.frame.saturating_add(1);
        if declared.root.is_empty() || height <= finalized {
            return false;
        }
        if let Some(refusal) = self.heights.get_mut(&height) {
            refusal.last = refusal.last.max(now);
            refusal.root = declared.root;
            refusal.pending = true;
            return false;
        }
        if self.heights.len() >= MAX_HEIGHTS {
            let oldest = self.heights.iter().min_by_key(|(_, r)| r.last);
            if let Some(oldest) = oldest.map(|(height, _)| *height) {
                self.heights.remove(&oldest);
            }
        }
        self.heights.insert(
            height,
            Refusal {
                first: now,
                last: now,
                root: declared.root,
                pending: true,
                woken: false,
            },
        );
        true
    }

    /// The refusals whose state may be pulled at `now`.
    fn due_heights(
        &mut self,
        finalized: u64,
        now: Instant,
    ) -> impl Iterator<Item = (u64, &mut Refusal)> {
        self.heights
            .iter_mut()
            .map(|(height, refusal)| (*height, refusal))
            .filter(move |(height, refusal)| {
                refusal.pending
                    && *height > finalized
                    && now.saturating_duration_since(refusal.first) >= FORK_TARGET_AGE
            })
    }

    /// The state to pull at `now`: of those due, the one the proposers
    /// declared last.
    pub(super) fn due(&mut self, finalized: u64, now: Instant) -> Option<DueForkTarget> {
        self.due_heights(finalized, now)
            .max_by_key(|(height, refusal)| (refusal.last, *height))
            .map(|(height, refusal)| DueForkTarget {
                target: ForkTarget {
                    root: refusal.root.clone(),
                    frame: height - 1,
                },
                age: now.saturating_duration_since(refusal.first),
                finalized,
            })
    }

    /// Whether a state became due that the pull loop was not woken for yet.
    pub(super) fn take_wake(&mut self, finalized: u64, now: Instant) -> bool {
        let mut wake = false;
        for (_, refusal) in self.due_heights(finalized, now) {
            wake |= !std::mem::replace(&mut refusal.woken, true);
        }
        wake
    }

    /// A pull converged: only a later refusal makes a state due again.
    pub(super) fn settle(&mut self) {
        for refusal in self.heights.values_mut() {
            refusal.pending = false;
        }
    }

    /// Whether the proposal last refused at `height` declared `root`.
    pub(super) fn refused(&self, height: u64, root: &[u8]) -> bool {
        self.heights
            .get(&height)
            .is_some_and(|refusal| refusal.root == root)
    }
}

#[cfg(test)]
#[path = "frame_materializer_fork_refusals_tests.rs"]
mod tests;
