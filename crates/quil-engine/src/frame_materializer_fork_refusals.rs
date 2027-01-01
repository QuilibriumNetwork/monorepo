//! The prover states GLOBAL proposals declared where this node refused one,
//! and when one of them may become the target of a prover-tree pull. One
//! leader's word is no authority: while frames finalize, the latest finalized
//! header is the target, and a declared state becomes one only once GLOBAL has
//! finalized nothing at its proposal's frame for a time. That is
//! [`FORK_TARGET_AGE`] for a state vouched for: enough leaders declared it
//! ([`DeclaredState::enough`]). One fewer declared, which in a halt may be an
//! older frame's that peers still serve, waits longer:
//! [`LONE_FORK_TARGET_AGE`], or [`CONTESTED_FORK_TARGET_AGE`] once another
//! leader's proposal declared the state here. No wait is without an end: a
//! halt may leave one leader up.
//!
//! Nor does another leader's state prolong a wait: a pull that converged
//! restarts the age of the state it adopted alone, and of the states due the
//! one waiting longest is pulled first, after those not pulled yet. Nor does a
//! pull shorten one: the leaders that declared the adopted state agree with
//! this node from then on.
//!
//! On a partly pulled tree too few leaders' word counts for one state alone,
//! however old: the one whose own pull left the tree so ([`Tree`]).

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::ForkTarget;

/// How long after the first refusal at a frame number a prover state enough
/// leaders declared there is held back. On this node's monotonic clock: later
/// views and refusals at that number do not restart it, and no leader's
/// timestamp is read.
pub const FORK_TARGET_AGE: Duration = Duration::from_secs(60);

/// How long a state too few leaders declare is held back, from a leader's
/// first proposal with it: time for every other leader that is up to have its turn.
pub const LONE_FORK_TARGET_AGE: Duration = Duration::from_secs(600);

/// The same where another leader's proposal at that number declared the state
/// here: one word against another's.
pub const CONTESTED_FORK_TARGET_AGE: Duration = Duration::from_secs(3600);

/// How often the wait for a state too few leaders declare is logged, from
/// [`FORK_TARGET_AGE`] on: until then another leader is likely to come.
const LONE_WAIT_LOG_EVERY: Duration = Duration::from_secs(300);

/// How long after a wake of the pull loop for a state the next one for it may
/// come, once a pull adopted that state: the loop's own period, so that states
/// adopted in turn, each replaced by the next, do not keep it pulling.
const WAKE_AGAIN_AFTER: Duration = Duration::from_secs(300);

/// The frame numbers kept at once: a proposal's parent is at most 32 frames
/// above the executed one. Past it the least recently refused goes.
const MAX_HEIGHTS: usize = 33;

/// The prover address of a proposal's leader, as consensus authenticated it;
/// `None` where the vote seam has no context. All such count as one leader.
type Leader = Option<[u8; 32]>;

/// `leader` as the log names it.
pub(super) fn leader_name(leader: Leader) -> String {
    leader.map_or_else(|| "unknown".to_string(), hex::encode)
}

/// What a GLOBAL proposal says of the prover state it builds on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredState {
    pub state: ForkTarget,
    pub leader: Leader,
    /// Whether it is the state here; the proposal was refused for it if not.
    pub agrees: bool,
    /// The leaders that must declare the state for it to be vouched for.
    pub enough: usize,
}

impl DeclaredState {
    /// The `state` of a proposal by `leader` refused for it.
    pub fn refused(state: ForkTarget, leader: Leader) -> Self {
        Self {
            state,
            leader,
            agrees: false,
            enough: 2,
        }
    }

    /// The same, vouched for once `enough` leaders declared it.
    pub fn vouched_by(self, enough: usize) -> Self {
        Self { enough, ..self }
    }

    /// The `state` of a proposal by `leader`, which is the one here.
    pub fn agreed(state: ForkTarget, leader: Leader) -> Self {
        Self {
            state,
            leader,
            agrees: true,
            enough: 2,
        }
    }

    pub(super) fn leader_name(&self) -> String {
        leader_name(self.leader)
    }
}

/// The state one leader's latest refused proposal at a frame number declared.
struct Declaration {
    root: Vec<u8>,
    /// Since when it declares this root, without another in between; `None`
    /// once a pull adopted the root or the leader declared the state here.
    since: Option<Instant>,
    /// No pull has converged since the latest of them.
    pending: bool,
    /// [`DeclaredState::enough`].
    enough: usize,
    /// When this leader's wait was last logged, for whatever root.
    logged: Option<Instant>,
}

/// What the pull loop did for a root declared at a frame number.
#[derive(Default)]
struct Pulls {
    /// When it was last woken for it.
    woken: Option<Instant>,
    /// A pull adopted the root since: it may be woken for it again.
    adopted: bool,
    /// When it last chose the root to pull, whatever came of it.
    tried: Option<Instant>,
}

impl Pulls {
    /// Whether the loop is to be woken for the root at `now`, noted as done.
    fn take_wake(&mut self, now: Instant) -> bool {
        let wake = self
            .woken
            .is_none_or(|at| self.adopted && now.saturating_duration_since(at) >= WAKE_AGAIN_AFTER);
        if wake {
            self.woken = Some(now);
            self.adopted = false;
        }
        wake
    }
}

/// The refusals at one proposed frame number.
struct Refusal {
    first: Instant,
    last: Instant,
    declared: BTreeMap<Leader, Declaration>,
    /// The leaders whose latest proposal declared a state that was then the
    /// one here, or that a pull adopted since, and its root.
    agreed: BTreeMap<Leader, Vec<u8>>,
    /// The root of the state here, as last declared or adopted.
    here: Vec<u8>,
    /// By root, of those still declared or that the pull loop was woken for
    /// in the last [`WAKE_AGAIN_AFTER`].
    pulls: BTreeMap<Vec<u8>, Pulls>,
}

/// By preference: a state vouched for, then one not pulled yet or
/// pulled longest ago, as no peer may serve the oldest, then the oldest.
type Rank = (bool, Reverse<Option<Instant>>, Reverse<Instant>);

/// A state that may be pulled now.
struct Candidate<'a> {
    rank: Rank,
    root: &'a [u8],
    declarers: usize,
}

/// A wait for a state too few leaders declare.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct LoneWait {
    /// The proposal's frame number.
    pub(super) frame: u64,
    pub(super) leader: Leader,
    pub(super) root: Vec<u8>,
    /// Another leader declared the state here.
    pub(super) contested: bool,
    /// The leaders that declare `root`.
    pub(super) declarers: usize,
    pub(super) waited: Duration,
    pub(super) left: Duration,
}

/// The prover tree the declared states are judged against.
#[derive(Default)]
struct Tree {
    /// A pull wrote part of it and none since left it whole.
    partly_pulled: bool,
    /// What the last pull begun while it was whole was pinned to.
    pinned: Option<ForkTarget>,
}

impl Tree {
    /// Whether `root`, a state too few leaders declare at `height`, comes due.
    /// Over a partly pulled tree only if its own pull left the tree so: it was
    /// due over a whole one, and where one other leader is up nothing else
    /// would end the hold.
    fn admits_lone(&self, height: u64, root: &[u8]) -> bool {
        let own =
            |pinned: &ForkTarget| pinned.frame.saturating_add(1) == height && pinned.root == root;
        !self.partly_pulled || self.pinned.as_ref().is_some_and(own)
    }
}

impl Refusal {
    /// The leaders whose pending word is `root`.
    fn declarers(&self, root: &[u8]) -> usize {
        self.declared
            .values()
            .filter(|declared| declared.pending && declared.root == root)
            .count()
    }

    /// Whether enough leaders declare `root`.
    fn vouched(&self, root: &[u8]) -> bool {
        let words = self.declared.values();
        let enough = words
            .filter(|declared| declared.pending && declared.root == root)
            .map(|declared| declared.enough)
            .min();
        enough.is_some_and(|enough| self.declarers(root) >= enough)
    }

    /// Whether a leader's latest word is the state here, against `root`. It
    /// may have been refused: a vote prepared before a pull adopted the state
    /// is recorded after it. That word for `root` itself contests nothing.
    fn contested(&self, root: &[u8]) -> bool {
        let mut words = self.agreed.values();
        words.any(|word| *word == self.here)
            || (root != self.here && self.declarers(&self.here) > 0)
    }

    /// How long `root`, a state too few leaders declare, is held back.
    fn lone_age(&self, root: &[u8]) -> Duration {
        if self.contested(root) {
            CONTESTED_FORK_TARGET_AGE
        } else {
            LONE_FORK_TARGET_AGE
        }
    }

    /// The state that may be pulled at `now`, if any; one too few leaders
    /// declare only where `admits_lone` does.
    fn due(&self, now: Instant, admits_lone: impl Fn(&[u8]) -> bool) -> Option<Candidate<'_>> {
        self.declared
            .values()
            .filter(|declared| declared.pending)
            .filter_map(|declared| {
                let declarers = self.declarers(&declared.root);
                let vouched = self.vouched(&declared.root);
                if !vouched && !admits_lone(&declared.root) {
                    return None;
                }
                let since = declared.since?;
                let (from, age) = if vouched {
                    (self.first, FORK_TARGET_AGE)
                } else {
                    (since, self.lone_age(&declared.root))
                };
                let tried = self.pulls.get(&declared.root).and_then(|p| p.tried);
                (now.saturating_duration_since(from) >= age).then_some(Candidate {
                    rank: (vouched, Reverse(tried), Reverse(since)),
                    root: &declared.root,
                    declarers,
                })
            })
            .max_by_key(|candidate| candidate.rank)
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
    tree: Tree,
}

impl ForkRefusals {
    pub(super) fn is_empty(&self) -> bool {
        self.heights.is_empty()
    }

    /// Whether the prover tree is partly pulled now; told before each question.
    pub(super) fn note_tree(&mut self, partly_pulled: bool) {
        self.tree.partly_pulled = partly_pulled;
    }

    /// A pull pinned to `pinned` is about to begin on a whole tree.
    pub(super) fn note_whole_tree_pull(&mut self, pinned: Option<ForkTarget>) {
        self.tree.pinned = pinned;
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
            enough,
        } = declared;
        let height = state.frame.saturating_add(1);
        if state.root.is_empty() || height <= finalized {
            return false;
        }
        if agrees {
            if let Some(refusal) = self.heights.get_mut(&height) {
                refusal.here.clone_from(&state.root);
                refusal.agreed.insert(leader, state.root);
                if let Some(earlier) = refusal.declared.get_mut(&leader) {
                    earlier.pending = false;
                    earlier.since = None;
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
            agreed: BTreeMap::new(),
            here: Vec::new(),
            pulls: BTreeMap::new(),
        });
        refusal.last = refusal.last.max(now);
        refusal.agreed.remove(&leader);
        // Before this word replaces the leader's last one: a root given up and
        // declared again does not wake the pull loop as a new one would.
        let declared = &refusal.declared;
        refusal.pulls.retain(|root, pulls| {
            declared.values().any(|d| d.root == *root)
                || pulls
                    .woken
                    .is_some_and(|at| now.saturating_duration_since(at) < WAKE_AGAIN_AFTER)
        });
        let earlier = refusal.declared.get(&leader);
        let since = earlier
            .filter(|earlier| earlier.root == state.root)
            .and_then(|earlier| earlier.since)
            .unwrap_or(now);
        let logged = earlier.and_then(|earlier| earlier.logged);
        refusal.declared.insert(
            leader,
            Declaration {
                root: state.root,
                since: Some(since),
                pending: true,
                enough,
                logged,
            },
        );
        first
    }

    /// The state to pull at `now`: of those due, one vouched for before one
    /// that too few leaders declared, then the one whose turn it is
    /// ([`Rank`]), then that of the highest number.
    pub(super) fn due(&self, finalized: u64, now: Instant) -> Option<DueForkTarget> {
        self.heights
            .range(finalized.saturating_add(1)..)
            .filter_map(|(height, refusal)| {
                let due = refusal.due(now, |root| self.tree.admits_lone(*height, root))?;
                Some((due, *height, refusal.first))
            })
            .max_by_key(|(due, height, _)| (due.rank, *height))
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

    /// Whether the state to pull at `now` is one the pull loop was not woken
    /// for yet, or not since a pull adopted it ([`WAKE_AGAIN_AFTER`]). One not
    /// to pull now has its own wake when its turn comes.
    pub(super) fn take_wake(&mut self, finalized: u64, now: Instant) -> bool {
        let Some(due) = self.due(finalized, now) else {
            return false;
        };
        self.pulls_of(due.target)
            .is_some_and(|pulls| pulls.take_wake(now))
    }

    /// `target` is the state chosen to pull at `now`: whether or not it
    /// converges, the others due have their turn before it is chosen again.
    pub(super) fn note_pull(&mut self, target: ForkTarget, now: Instant) {
        if let Some(pulls) = self.pulls_of(target) {
            pulls.tried = Some(now);
        }
    }

    /// What was done for `target`, a state declared here.
    fn pulls_of(&mut self, target: ForkTarget) -> Option<&mut Pulls> {
        let refusal = self.heights.get_mut(&target.frame.saturating_add(1))?;
        Some(refusal.pulls.entry(target.root).or_default())
    }

    /// The waits for a state too few leaders declare that are to be logged
    /// at `now`: one a leader and frame number each [`LONE_WAIT_LOG_EVERY`].
    /// A state that does not come due on a partly pulled tree waits for none.
    pub(super) fn waits_to_log(&mut self, finalized: u64, now: Instant) -> Vec<LoneWait> {
        let mut waits = Vec::new();
        for (height, refusal) in self.heights.range_mut(finalized.saturating_add(1)..) {
            let lone: Vec<(Leader, usize, bool, Duration)> = refusal
                .declared
                .iter()
                .filter(|(_, d)| d.pending && !refusal.vouched(&d.root))
                .filter(|(_, d)| self.tree.admits_lone(*height, &d.root))
                .map(|(leader, d)| {
                    let (contested, age) = (refusal.contested(&d.root), refusal.lone_age(&d.root));
                    (*leader, refusal.declarers(&d.root), contested, age)
                })
                .collect();
            for (leader, declarers, contested, age) in lone {
                let Some(declared) = refusal.declared.get_mut(&leader) else {
                    continue;
                };
                let waited = declared
                    .since
                    .map_or(Duration::ZERO, |since| now.saturating_duration_since(since));
                let logged = declared
                    .logged
                    .is_some_and(|at| now.saturating_duration_since(at) < LONE_WAIT_LOG_EVERY);
                if waited < FORK_TARGET_AGE || waited >= age || logged {
                    continue;
                }
                declared.logged = Some(now);
                waits.push(LoneWait {
                    frame: *height,
                    leader,
                    root: declared.root.clone(),
                    contested,
                    declarers,
                    waited,
                    left: age - waited,
                });
            }
        }
        waits
    }

    /// A pull converged on `adopted`: only a later refusal makes a state due
    /// again. The state here is `adopted` now, so the leaders that agree are
    /// those whose latest word it is, not those of the state before it. The
    /// age of `adopted` starts again, and it may wake the pull loop again; the
    /// leaders of the others waited in vain, and their age goes on.
    pub(super) fn settle(&mut self, adopted: &[u8]) {
        self.tree.pinned = None;
        for refusal in self.heights.values_mut() {
            refusal.here = adopted.to_vec();
            for (leader, declared) in &mut refusal.declared {
                declared.pending = false;
                if declared.root == adopted {
                    declared.since = None;
                    // One that agreed since has a later word than this.
                    let word = refusal.agreed.entry(*leader);
                    word.or_insert_with(|| adopted.to_vec());
                }
            }
            if let Some(pulls) = refusal.pulls.get_mut(adopted) {
                pulls.adopted = true;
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
