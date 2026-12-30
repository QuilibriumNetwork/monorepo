//! The pause of a confidential operation between GLOBAL proposals that carry
//! it.
//!
//! A member without a verdict for an operation declines the frame that
//! carries it. A leader that proposed the operation again at every turn would
//! lose each of them. So an operation this node's pool holds pauses once a
//! proposal carries it, whoever proposed: [`FIRST_PAUSE`]. Only this node's
//! own lost views double the pause, up to [`LAST_PAUSE`]: another leader's
//! proposal must not keep an operation out of this node's.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use quil_cw_consensus::adapters::Digest;

/// The pause a proposal starts.
const FIRST_PAUSE: Duration = Duration::from_secs(60);

/// The pause after two or more lost views of this node's own.
const LAST_PAUSE: Duration = Duration::from_secs(240);

/// Operations remembered; see [`State::make_room`] for which leaves first.
const MAX_PAUSED: usize = 64;

/// Proposals of one operation remembered, to tell whether it finalized.
const MAX_CARRIERS: usize = 4;

/// A confidential operation a proposal carries and this node's pool holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Carried {
    /// The operation's identity, whatever bundle carries it.
    pub(crate) operation: [u8; 32],
    /// The pool's key of the bundle that carries it.
    pub(crate) message: [u8; 32],
}

/// A proposed frame.
type Proposal = (u64, Digest);

struct Paused {
    carried: Carried,
    /// Proposals seen that carried it, this node's own among them.
    tries: u32,
    /// Views this node lost with it.
    lost: u32,
    /// Whether a proposal of this node's carried it.
    own: bool,
    until: Instant,
    /// The latest proposals that carried it.
    carriers: VecDeque<Proposal>,
}

#[derive(Default)]
struct State {
    /// The oldest first.
    paused: VecDeque<Paused>,
    /// This node's last proposal with such operations, until its next turn
    /// tells what became of it.
    own: Option<(Proposal, Vec<[u8; 32]>)>,
    /// The last view whose proposal was noted.
    view: Option<u64>,
}

impl State {
    /// The entries of others that `proposal` was the latest to carry.
    fn share(&self, proposal: &Proposal) -> usize {
        let theirs = self.paused.iter().filter(|paused| !paused.own);
        theirs
            .filter(|paused| paused.carriers.back() == Some(proposal))
            .count()
    }

    /// Room for one more operation of `proposal`, or `false`. An operation
    /// this node proposed never leaves for it: its pause and what doubles it
    /// would start over. Else the oldest entry of the proposal with the most
    /// leaves, unless this one, another leader's, has as many: one frame
    /// cannot fill the table at the others' cost.
    fn make_room(&mut self, proposal: &Proposal, own: bool) -> bool {
        if self.paused.len() < MAX_PAUSED {
            return true;
        }
        let mut most = if own { 0 } else { self.share(proposal) };
        let mut leaves = None;
        for (index, paused) in self.paused.iter().enumerate() {
            let share = match paused.carriers.back() {
                Some(carrier) if !paused.own => self.share(carrier),
                _ => 0,
            };
            if share > most {
                (most, leaves) = (share, Some(index));
            }
        }
        leaves.is_some_and(|index| self.paused.remove(index).is_some())
    }
}

/// An operation that left this node's pool unfinalized after lost views.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Released {
    pub(crate) operation: [u8; 32],
    pub(crate) tries: u32,
    pub(crate) lost: u32,
}

/// The operations paused at this node's leader.
#[derive(Default)]
pub(crate) struct ProposalPauses {
    state: Mutex<State>,
    /// How far a test has moved this clock ahead.
    #[cfg(test)]
    ahead: Mutex<Duration>,
}

impl ProposalPauses {
    fn now(&self) -> Instant {
        #[cfg(test)]
        let ahead = *self.ahead.lock().unwrap();
        #[cfg(not(test))]
        let ahead = Duration::ZERO;
        Instant::now() + ahead
    }

    /// Move this clock `by` ahead.
    #[cfg(test)]
    pub(crate) fn advance(&self, by: Duration) {
        *self.ahead.lock().unwrap() += by;
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether any operation is remembered; without one no message needs to
    /// be read for [`Self::paused`].
    pub(crate) fn is_empty(&self) -> bool {
        self.state().paused.is_empty()
    }

    /// Whether `operation` still waits before this node proposes it again.
    pub(crate) fn paused(&self, operation: &[u8; 32]) -> bool {
        let now = self.now();
        self.state()
            .paused
            .iter()
            .any(|paused| paused.carried.operation == *operation && now < paused.until)
    }

    /// Note `view`'s `proposal`, which carries `carried`: this node's `own`
    /// one or another leader's. Once per view.
    pub(crate) fn note(&self, view: u64, proposal: Proposal, carried: &[Carried], own: bool) {
        let now = self.now();
        let mut state = self.state();
        if state.view == Some(view) {
            return;
        }
        state.view = Some(view);
        for carried in carried.iter().take(MAX_PAUSED) {
            let known = state
                .paused
                .iter()
                .position(|paused| paused.carried.operation == carried.operation);
            let index = match known {
                Some(index) => index,
                None if state.make_room(&proposal, own) => {
                    state.paused.push_back(Paused {
                        carried: *carried,
                        tries: 0,
                        lost: 0,
                        own,
                        until: now,
                        carriers: VecDeque::new(),
                    });
                    state.paused.len() - 1
                }
                None => continue,
            };
            let paused = &mut state.paused[index];
            let pause = if own {
                (FIRST_PAUSE * (1u32 << paused.lost.min(2))).min(LAST_PAUSE)
            } else {
                FIRST_PAUSE
            };
            paused.carried = *carried;
            paused.tries += 1;
            paused.own |= own;
            paused.until = paused.until.max(now + pause);
            if paused.carriers.len() == MAX_CARRIERS {
                paused.carriers.pop_front();
            }
            paused.carriers.push_back(proposal);
        }
        if own {
            state.own = (!carried.is_empty()).then(|| {
                let operations = carried.iter().map(|carried| carried.operation);
                (proposal, operations.collect())
            });
        }
    }

    /// At this node's turn: count its last proposal's view as lost unless
    /// `in_chain`, and forget the operations that finalized or left the pool
    /// (`pooled`). Those that left after a lost view of this node's, without
    /// any proposal of theirs in the chain, are returned.
    pub(crate) fn settle(
        &self,
        in_chain: impl Fn(&Proposal) -> bool,
        pooled: impl Fn(&[u8; 32]) -> bool,
    ) -> Vec<Released> {
        let mut state = self.state();
        if let Some((proposal, operations)) = state.own.take() {
            if !in_chain(&proposal) {
                for paused in &mut state.paused {
                    if operations.contains(&paused.carried.operation) {
                        paused.lost += 1;
                    }
                }
            }
        }
        let mut released = Vec::new();
        state.paused.retain(|paused| {
            if pooled(&paused.carried.message) {
                return true;
            }
            if paused.lost > 0 && !paused.carriers.iter().any(&in_chain) {
                released.push(Released {
                    operation: paused.carried.operation,
                    tries: paused.tries,
                    lost: paused.lost,
                });
            }
            false
        });
        released
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn carried(id: u8) -> Carried {
        Carried {
            operation: [id; 32],
            message: [id ^ 0x80; 32],
        }
    }

    fn proposal(number: u64) -> Proposal {
        let id = [number as u8; 32];
        (
            number,
            quil_cw_consensus::adapters::digest_from_identity(id),
        )
    }

    /// How long `operation` stays paused from now, in whole steps of 1 s.
    fn pause_left(pauses: &ProposalPauses, operation: &[u8; 32]) -> u64 {
        let now = pauses.now();
        let state = pauses.state();
        let paused = state
            .paused
            .iter()
            .find(|paused| paused.carried.operation == *operation)
            .expect("remembered");
        paused
            .until
            .saturating_duration_since(now)
            .as_secs_f64()
            .ceil() as u64
    }

    /// Own lost views pause an operation 60, 120, 240 and again 240 s; other
    /// leaders' proposals between them pause it 60 s and double nothing.
    #[test]
    fn only_own_lost_views_double_an_operations_pause() {
        let pauses = ProposalPauses::default();
        let held = carried(1);
        let mut view = 1;
        for other in 0..3 {
            pauses.note(view, proposal(view), &[held], false);
            view += 1;
            assert_eq!(
                pause_left(&pauses, &held.operation),
                60,
                "another leader's proposal {other} doubled the pause"
            );
            pauses.advance(Duration::from_secs(60));
            assert!(!pauses.paused(&held.operation));
        }
        for pause in [60, 120, 240, 240] {
            assert!(pauses.settle(|_| false, |_| true).is_empty());
            pauses.note(view, proposal(view), &[held], true);
            view += 1;
            assert!(pauses.paused(&held.operation));
            assert_eq!(
                pause_left(&pauses, &held.operation),
                pause,
                "the pause after this node's own lost views"
            );
            pauses.advance(Duration::from_secs(pause));
            assert!(!pauses.paused(&held.operation));
        }
    }

    /// A proposal of this node's in the chain at its next turn lost no view.
    #[test]
    fn an_own_proposal_in_the_chain_doubles_nothing() {
        let pauses = ProposalPauses::default();
        let held = carried(1);
        pauses.note(1, proposal(1), &[held], true);
        assert!(pauses.settle(|_| true, |_| true).is_empty());
        pauses.advance(Duration::from_secs(60));
        pauses.note(2, proposal(2), &[held], true);
        assert_eq!(pause_left(&pauses, &held.operation), 60);
    }

    /// One entry per operation that left the pool after a lost view, none for
    /// one that finalized in another leader's frame.
    #[test]
    fn an_operation_that_left_unfinalized_is_reported_once() {
        let pauses = ProposalPauses::default();
        let (gone, finalized) = (carried(1), carried(2));
        pauses.note(1, proposal(1), &[gone, finalized], true);
        assert!(pauses.settle(|_| false, |_| true).is_empty());
        pauses.note(2, proposal(2), &[finalized], false);
        let released = pauses.settle(|carrier| *carrier == proposal(2), |_| false);
        assert_eq!(
            released,
            [Released {
                operation: gone.operation,
                tries: 1,
                lost: 1,
            }]
        );
        assert!(pauses.is_empty());
        assert!(pauses.settle(|_| false, |_| false).is_empty());
    }

    /// The oldest of more than [`MAX_PAUSED`] operations leaves first.
    #[test]
    fn paused_operations_are_bounded_and_the_oldest_leaves_first() {
        let pauses = ProposalPauses::default();
        for id in 0..=MAX_PAUSED as u8 {
            pauses.note(id.into(), proposal(id.into()), &[carried(id)], false);
        }
        assert_eq!(pauses.state().paused.len(), MAX_PAUSED);
        assert!(!pauses.paused(&carried(0).operation));
        assert!(pauses.paused(&carried(1).operation));
    }

    /// One frame of [`MAX_PAUSED`] operations evicts at most one other
    /// leader's pause and none of this node's: its lost view still counts,
    /// whether the flood comes before or after the turn that tells.
    #[test]
    fn a_flood_from_one_frame_keeps_older_pauses() {
        let flood = |from: u8| -> Vec<_> { (from..).take(MAX_PAUSED).map(carried).collect() };
        let pauses = ProposalPauses::default();
        let held = carried(1);
        pauses.note(1, proposal(1), &[held], true);
        pauses.note(2, proposal(2), &flood(100), false);
        pauses.settle(|_| false, |_| true);
        pauses.note(3, proposal(3), &flood(180), false);
        pauses.advance(Duration::from_secs(60));
        pauses.note(4, proposal(4), &[held], true);
        assert_eq!(
            pause_left(&pauses, &held.operation),
            120,
            "FLOOD RESET A PAUSE: this node lost a view with it"
        );
        assert_eq!(pauses.state().paused.len(), MAX_PAUSED);

        let pauses = ProposalPauses::default();
        let singles = MAX_PAUSED as u8;
        for id in 0..singles {
            pauses.note(id.into(), proposal(id.into()), &[carried(id)], false);
        }
        pauses.note(100, proposal(100), &flood(100), false);
        let kept = (0..singles).filter(|id| pauses.paused(&carried(*id).operation));
        assert_eq!(
            kept.count(),
            MAX_PAUSED - 1,
            "FLOOD EVICTED PAUSES of other proposals"
        );
    }
}
