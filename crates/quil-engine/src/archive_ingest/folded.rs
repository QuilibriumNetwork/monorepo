//! Held copies past the ones remembered one by one, folded into runs whose
//! frames link to each other ([`super::HeldBodies`]).
//!
//! A GLOBAL voter follows a header's chain down the copies this archive
//! holds, to the frame at the cursor. It forgot the lowest copies of a shard
//! far above its cursor and ended the check there, so a header over another
//! chain than the archive's was voted for, and every archive then waited for
//! frames it could not link. Within a run each frame names the one below as
//! its parent, and an identity binds the parent it names, so a chain that
//! enters a run at its last frame leaves it at the parent its first frame
//! names: that pair stands for every frame between.

use std::collections::{BTreeMap, VecDeque};

use super::ChainCopy;

/// Folded runs remembered per shard, the lowest, about 100 bytes each. A run
/// ends only where the copy above it is missing or names another parent, as a
/// session's first frame does, so a shard makes one per committee session and
/// one per frame gossip lost, however far it runs above its cursor. Past this
/// the farthest run is forgotten: a header over it is not counted until it
/// is read back from the store ([`super::HeldBodies::unrecorded`]).
pub(super) const MAX_FOLDED_RUNS_PER_SHARD: usize = 1024;

/// Frames inside a shard's folded runs whose identity is kept because a vote
/// asked for their header or a leader wanted it ([`FoldedRuns::enter_at`]),
/// 40 bytes each: well above the headers of one shard a proposal carries.
/// Past it the one asked for first is forgotten, until it is asked for again.
pub(super) const MAX_ENTERED_FRAMES_PER_SHARD: usize = 64;

/// Frames `first` through the run's last, each the parent the one above
/// names: the last one's identity and the parent the first one names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FoldedRun {
    pub(super) first: u64,
    pub(super) identity: [u8; 32],
    pub(super) parent: Option<[u8; 32]>,
}

/// The copies held right below and right above a frame, read before the
/// run holding it is split there; `None` where the run ends or the copy
/// cannot be read, and that part of the run is then forgotten.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Around {
    pub(super) below: Option<ChainCopy>,
    pub(super) above: Option<ChainCopy>,
}

/// One shard's folded runs, by last frame.
#[derive(Default)]
pub(super) struct FoldedRuns {
    runs: BTreeMap<u64, FoldedRun>,
    /// Frames in the runs with their identities, the last asked for last
    /// ([`Self::enter_at`]).
    entered: VecDeque<(u64, [u8; 32])>,
}

impl FoldedRuns {
    pub(super) fn len(&self) -> usize {
        self.runs.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// The run a chain enters at frame `number`, from there down: one whose
    /// last frame it is, or one asked for there ([`Self::enter_at`]).
    pub(super) fn entered_at(&self, number: u64) -> Option<FoldedRun> {
        if let Some(run) = self.runs.get(&number) {
            return Some(*run);
        }
        let &(_, identity) = self.entered.iter().find(|(at, _)| *at == number)?;
        let (_, run) = self.holding(number)?;
        Some(FoldedRun { identity, ..run })
    }

    /// A chain may enter the run holding frame `number` there, held as the
    /// frame with `identity`. The run itself stays whole: split in two for
    /// each header asked for, a shard near [`MAX_FOLDED_RUNS_PER_SHARD`]
    /// would forget its farthest run, or no longer read copies back.
    pub(super) fn enter_at(&mut self, number: u64, identity: [u8; 32]) {
        self.entered.retain(|(at, _)| *at != number);
        self.entered.push_back((number, identity));
        while self.entered.len() > MAX_ENTERED_FRAMES_PER_SHARD {
            self.entered.pop_front();
        }
    }

    /// The last frame of the run holding `number`, and the run.
    pub(super) fn holding(&self, number: u64) -> Option<(u64, FoldedRun)> {
        self.runs
            .range(number..)
            .next()
            .filter(|(_, run)| run.first <= number)
            .map(|(&last, &run)| (last, run))
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &FoldedRun> {
        self.runs.values()
    }

    /// Fold in frame `number`, in no run yet, joining the runs it links.
    pub(super) fn fold(&mut self, number: u64, identity: [u8; 32], parent: Option<[u8; 32]>) {
        // Known as another frame before, perhaps: a run forgotten or taken
        // apart leaves its entries.
        self.entered.retain(|(at, _)| *at != number);
        let mut last = number;
        let mut run = FoldedRun {
            first: number,
            identity,
            parent,
        };
        let above = self.runs.range(number..).next();
        if let Some((&end, &above)) = above
            .filter(|(_, above)| Some(above.first) == number.checked_add(1))
            .filter(|(_, above)| above.parent == Some(identity))
        {
            last = end;
            run.identity = above.identity;
        }
        if let Some(below) = number.checked_sub(1) {
            if parent.is_some() && self.runs.get(&below).map(|run| run.identity) == parent {
                if let Some(below) = self.runs.remove(&below) {
                    run.first = below.first;
                    run.parent = below.parent;
                }
            }
        }
        self.runs.insert(last, run);
        while self.runs.len() > MAX_FOLDED_RUNS_PER_SHARD {
            self.runs.pop_last();
        }
    }

    /// Take frame `number` out of the run holding it, if any.
    pub(super) fn take_out(&mut self, number: u64, around: Around) {
        let Some((last, run)) = self.holding(number) else {
            return;
        };
        self.runs.remove(&last);
        if let Some(above) = around.above.filter(|_| last > number) {
            self.runs.insert(
                last,
                FoldedRun {
                    first: number + 1,
                    parent: above.parent,
                    ..run
                },
            );
        }
        if let Some(identity) = around
            .below
            .and_then(|below| below.identity)
            .filter(|_| run.first < number)
        {
            self.runs.insert(number - 1, FoldedRun { identity, ..run });
        }
    }

    /// Forget the frames through `cursor`; `above`: the copy right above it,
    /// where a run holds both.
    pub(super) fn cut(&mut self, cursor: u64, above: Option<ChainCopy>) {
        self.runs = self.runs.split_off(&cursor.saturating_add(1));
        self.entered.retain(|(at, _)| *at > cursor);
        self.take_out(cursor, Around { below: None, above });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(number: u64, chain: u8) -> [u8; 32] {
        let mut id = [chain; 32];
        id[..8].copy_from_slice(&number.to_be_bytes());
        id
    }

    /// The frames `runs` holds, linked as `held` (by number: identity and
    /// parent) says, each run as long as its links allow.
    fn check(runs: &FoldedRuns, held: &BTreeMap<u64, ([u8; 32], [u8; 32])>, step: &str) {
        let mut expected = BTreeMap::new();
        let mut open: Option<(u64, FoldedRun)> = None;
        for (&number, &(identity, parent)) in held {
            open = Some(match open {
                Some((last, run)) if last + 1 == number && run.identity == parent => {
                    (number, FoldedRun { identity, ..run })
                }
                done => {
                    expected.extend(done);
                    let parent = Some(parent);
                    let first = number;
                    (
                        number,
                        FoldedRun {
                            first,
                            identity,
                            parent,
                        },
                    )
                }
            });
        }
        expected.extend(open);
        assert_eq!(runs.runs, expected, "{step}");
    }

    /// Folded in any order, taken out, folded in again as another frame and
    /// cut at a moving cursor, the runs stay the ones the frames' own links
    /// make.
    #[test]
    fn folded_runs_are_the_ones_the_frames_link() {
        let mut seed = 0x1883_u64;
        let mut draw = |below: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 33) % below
        };
        let mut runs = FoldedRuns::default();
        let mut held: BTreeMap<u64, ([u8; 32], [u8; 32])> = BTreeMap::new();
        let mut cursor = 0;
        for step in 0..20_000 {
            let copy = |held: &BTreeMap<u64, ([u8; 32], [u8; 32])>, number| {
                held.get(&number).map(|&(identity, parent)| ChainCopy {
                    identity: Some(identity),
                    parent: Some(parent),
                    buffered: false,
                })
            };
            let number = cursor + 1 + draw(40);
            let around = Around {
                below: copy(&held, number - 1),
                above: copy(&held, number + 1),
            };
            runs.take_out(number, around);
            held.remove(&number);
            // Mostly the shard's chain, else another frame or another parent.
            if draw(4) > 0 {
                let identity = id(number, u8::from(draw(8) == 0));
                let parent = id(number - 1, u8::from(draw(8) == 0));
                runs.fold(number, identity, Some(parent));
                held.insert(number, (identity, parent));
            }
            if draw(50) == 0 {
                cursor += draw(4);
                runs.cut(cursor, copy(&held, cursor + 1));
                held = held.split_off(&(cursor + 1));
            }
            check(&runs, &held, &format!("step {step}, frame {number}"));
        }
        assert!(cursor > 100, "premise: the cursor moved");
    }

    /// A neighbour that cannot be read leaves no run that claims a link
    /// nobody checked.
    #[test]
    fn a_part_whose_edge_is_not_read_is_forgotten() {
        let mut runs = FoldedRuns::default();
        for number in 1..=9 {
            runs.fold(number, id(number, 0), Some(id(number - 1, 0)));
        }
        assert_eq!(runs.len(), 1);
        runs.take_out(5, Around::default());
        assert!(runs.is_empty());
    }

    /// A run is entered at a frame asked for as from its last one, stays one
    /// run, and is no longer entered there once another frame is folded in.
    #[test]
    fn a_run_is_entered_where_asked_until_the_frame_there_changes() {
        let mut runs = FoldedRuns::default();
        let fold = |runs: &mut FoldedRuns, numbers: std::ops::RangeInclusive<u64>, chain: u8| {
            for number in numbers {
                runs.fold(number, id(number, chain), Some(id(number - 1, chain)));
            }
        };
        fold(&mut runs, 1..=9, 0);
        assert_eq!(runs.entered_at(5), None);
        runs.enter_at(5, id(5, 0));
        let lower = FoldedRun {
            first: 1,
            identity: id(5, 0),
            parent: Some(id(0, 0)),
        };
        assert_eq!((runs.entered_at(5), runs.len()), (Some(lower), 1));
        // The run is forgotten, and another chain's frames folded there.
        runs.take_out(7, Around::default());
        assert_eq!(runs.entered_at(5), None);
        fold(&mut runs, 1..=9, 1);
        assert_eq!(
            runs.entered_at(5),
            None,
            "stale_entry: frame 5 is another frame than the one asked for"
        );
        for number in 1..=9 {
            runs.enter_at(number, id(number, 1));
        }
        runs.cut(4, None);
        assert!(runs.entered.iter().all(|(at, _)| *at > 4));
        for number in 0..2 * MAX_ENTERED_FRAMES_PER_SHARD as u64 {
            runs.enter_at(number + 5, id(number + 5, 1));
        }
        assert_eq!(runs.entered.len(), MAX_ENTERED_FRAMES_PER_SHARD);
    }

    /// The runs of a shard are bounded: past it the farthest is forgotten.
    #[test]
    fn folded_runs_are_bounded_and_the_lowest_are_kept() {
        let mut runs = FoldedRuns::default();
        let bound = MAX_FOLDED_RUNS_PER_SHARD as u64;
        for number in 1..=bound + 10 {
            // Every frame names a parent nobody holds.
            runs.fold(number, id(number, 0), Some(id(number - 1, 1)));
        }
        assert_eq!(runs.len(), MAX_FOLDED_RUNS_PER_SHARD);
        assert!(runs.holding(bound).is_some());
        assert!(runs.holding(bound + 1).is_none());
    }
}
