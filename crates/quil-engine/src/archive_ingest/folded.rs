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

use std::collections::BTreeMap;

use super::ChainCopy;

/// Folded runs remembered per shard, the lowest, about 100 bytes each. A run
/// ends only where the copy above it is missing or names another parent, as a
/// session's first frame does, so a shard makes one per committee session and
/// one per frame gossip lost, however far it runs above its cursor. Past this
/// the farthest run is forgotten: a header over it is not counted until it
/// is read back from the store ([`super::HeldBodies::unrecorded`]).
pub(super) const MAX_FOLDED_RUNS_PER_SHARD: usize = 1024;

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
}

impl FoldedRuns {
    pub(super) fn len(&self) -> usize {
        self.runs.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// The run whose last frame is `last`.
    pub(super) fn ending_at(&self, last: u64) -> Option<&FoldedRun> {
        self.runs.get(&last)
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
