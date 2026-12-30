//! The prover states GLOBAL proposals declared where this node refused one,
//! and when one of them may become the target of a prover-tree pull. One
//! leader's word is no authority: while frames finalize, the latest finalized
//! header is the target, and a declared state becomes one only once GLOBAL has
//! finalized nothing at its proposal's frame for a time. That is
//! [`FORK_TARGET_AGE`] for a state two leaders declared. A state one leader
//! alone declared, which in a halt may be an older frame's that peers still
//! serve, waits longer: [`LONE_FORK_TARGET_AGE`], or
//! [`CONTESTED_FORK_TARGET_AGE`] once another leader's proposal declared the
//! state here. No wait is without an end: a halt may leave one leader up.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use super::ForkTarget;

/// How long after the first refusal at a frame number a prover state two
/// leaders declared there is held back. On this node's monotonic clock: later
/// views and refusals at that number do not restart it, and no leader's
/// timestamp is read.
pub const FORK_TARGET_AGE: Duration = Duration::from_secs(60);

/// How long a state one leader alone declares is held back, from its first
/// proposal with it: time for every other leader that is up to have its turn.
pub const LONE_FORK_TARGET_AGE: Duration = Duration::from_secs(600);

/// The same where another leader's proposal at that number declared the state
/// here: one word against another's.
pub const CONTESTED_FORK_TARGET_AGE: Duration = Duration::from_secs(3600);

/// The frame numbers kept at once: a proposal's parent is at most 32 frames
/// above the executed one. Past it the least recently refused goes.
const MAX_HEIGHTS: usize = 33;

/// The prover address of a proposal's leader, as consensus authenticated it;
/// `None` where the vote seam has no context. All such count as one leader.
type Leader = Option<[u8; 32]>;

/// What a GLOBAL proposal says of the prover state it builds on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredState {
    pub state: ForkTarget,
    pub leader: Leader,
    /// Whether it is the state here; the proposal was refused for it if not.
    pub agrees: bool,
}

impl DeclaredState {
    /// The `state` of a proposal by `leader` refused for it.
    pub fn refused(state: ForkTarget, leader: Leader) -> Self {
        Self {
            state,
            leader,
            agrees: false,
        }
    }

    /// The `state` of a proposal by `leader`, which is the one here.
    pub fn agreed(state: ForkTarget, leader: Leader) -> Self {
        Self {
            state,
            leader,
            agrees: true,
        }
    }
}

/// The state one leader's latest refused proposal at a frame number declared.
struct Declaration {
    root: Vec<u8>,
    /// Since when it declares this root, without another in between.
    since: Instant,
    last: Instant,
    /// No pull has converged since the latest of them.
    pending: bool,
}

/// The refusals at one proposed frame number.
struct Refusal {
    first: Instant,
    last: Instant,
    declared: BTreeMap<Leader, Declaration>,
    /// The leaders whose latest proposal declared the state here.
    agreed: BTreeSet<Leader>,
    /// The pull loop was woken for it.
    woken: bool,
}

/// A state that may be pulled now. Ordered by preference: one two leaders
/// declared, then the one declared last.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Candidate<'a> {
    vouched: bool,
    last: Instant,
    root: &'a [u8],
    declarers: usize,
}

impl Refusal {
    /// The state that may be pulled at `now`, if any.
    fn due(&self, now: Instant) -> Option<Candidate<'_>> {
        let pending = || self.declared.values().filter(|declared| declared.pending);
        pending()
            .filter_map(|declared| {
                let declarers = pending()
                    .filter(|other| other.root == declared.root)
                    .count();
                let vouched = declarers >= 2;
                let (since, age) = if vouched {
                    (self.first, FORK_TARGET_AGE)
                } else if self.agreed.is_empty() {
                    (declared.since, LONE_FORK_TARGET_AGE)
                } else {
                    (declared.since, CONTESTED_FORK_TARGET_AGE)
                };
                (now.saturating_duration_since(since) >= age).then_some(Candidate {
                    vouched,
                    last: declared.last,
                    root: &declared.root,
                    declarers,
                })
            })
            .max()
    }
}

/// A declared state that may be pulled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DueForkTarget {
    pub target: ForkTarget,
    /// Since the first refusal at the proposal's frame number.
    pub age: Duration,
    /// The highest finalized GLOBAL frame this node knows.
    pub finalized: u64,
    /// The leaders that declared it.
    pub declarers: usize,
}

#[derive(Default)]
pub(super) struct ForkRefusals {
    heights: BTreeMap<u64, Refusal>,
}

impl ForkRefusals {
    pub(super) fn is_empty(&self) -> bool {
        self.heights.is_empty()
    }

    /// Record what a proposal at `now` declares; whether it is held back as
    /// the first refused at its frame number. `finalized` is the highest
    /// finalized frame, `executed` the last one executed here: what was
    /// refused up to it is dropped. A leader's latest word replaces its
    /// earlier one. One that agrees counts only where another was refused.
    pub(super) fn record(
        &mut self,
        declared: DeclaredState,
        finalized: u64,
        executed: u64,
        now: Instant,
    ) -> bool {
        self.heights.retain(|height, _| *height > executed);
        let DeclaredState {
            state,
            leader,
            agrees,
        } = declared;
        let height = state.frame.saturating_add(1);
        if state.root.is_empty() || height <= finalized {
            return false;
        }
        if agrees {
            if let Some(refusal) = self.heights.get_mut(&height) {
                refusal.agreed.insert(leader);
                if let Some(earlier) = refusal.declared.get_mut(&leader) {
                    earlier.pending = false;
                }
            }
            return false;
        }
        let first = !self.heights.contains_key(&height);
        if first && self.heights.len() >= MAX_HEIGHTS {
            let oldest = self.heights.iter().min_by_key(|(_, r)| r.last);
            if let Some(oldest) = oldest.map(|(height, _)| *height) {
                self.heights.remove(&oldest);
            }
        }
        let refusal = self.heights.entry(height).or_insert_with(|| Refusal {
            first: now,
            last: now,
            declared: BTreeMap::new(),
            agreed: BTreeSet::new(),
            woken: false,
        });
        refusal.last = refusal.last.max(now);
        refusal.agreed.remove(&leader);
        let since = refusal
            .declared
            .get(&leader)
            .filter(|earlier| earlier.pending && earlier.root == state.root)
            .map_or(now, |earlier| earlier.since);
        refusal.declared.insert(
            leader,
            Declaration {
                root: state.root,
                since,
                last: now,
                pending: true,
            },
        );
        first
    }

    /// The state to pull at `now`: of those due, one two leaders declared
    /// before one that a single leader did, then the one declared last.
    pub(super) fn due(&self, finalized: u64, now: Instant) -> Option<DueForkTarget> {
        self.heights
            .range(finalized.saturating_add(1)..)
            .filter_map(|(height, refusal)| Some((refusal.due(now)?, *height, refusal.first)))
            .max_by(|(a, a_height, _), (b, b_height, _)| {
                (a.vouched, a.last, a_height).cmp(&(b.vouched, b.last, b_height))
            })
            .map(|(due, height, first)| DueForkTarget {
                target: ForkTarget {
                    root: due.root.to_vec(),
                    frame: height - 1,
                },
                age: now.saturating_duration_since(first),
                finalized,
                declarers: due.declarers,
            })
    }

    /// Whether a state became due that the pull loop was not woken for yet.
    pub(super) fn take_wake(&mut self, finalized: u64, now: Instant) -> bool {
        let mut wake = false;
        for (_, refusal) in self.heights.range_mut(finalized.saturating_add(1)..) {
            if refusal.due(now).is_some() {
                wake |= !std::mem::replace(&mut refusal.woken, true);
            }
        }
        wake
    }

    /// A pull converged: only a later refusal makes a state due again, and
    /// what agreed did so with the state before it.
    pub(super) fn settle(&mut self) {
        for refusal in self.heights.values_mut() {
            refusal.agreed.clear();
            for declared in refusal.declared.values_mut() {
                declared.pending = false;
            }
        }
    }

    /// Whether a leader's proposal last refused at `height` declared `root`.
    pub(super) fn refused(&self, height: u64, root: &[u8]) -> bool {
        self.heights
            .get(&height)
            .is_some_and(|refusal| refusal.declared.values().any(|d| d.root == root))
    }
}

#[cfg(test)]
#[path = "frame_materializer_fork_refusals_tests.rs"]
mod tests;
