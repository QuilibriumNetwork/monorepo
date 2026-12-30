//! What the size reads of committed trees found missing: a part the store
//! lost counts as nothing or at an older size, and only this log tells such a
//! size from a whole store's.

use std::collections::HashMap;
use std::sync::Mutex;

use quil_forest::{LostNode, MissingPart, TreeGap, Unproven};

/// Places counted apart; the others share one count, so the log stays small
/// however much of a store is lost.
const MAX_PLACES: usize = 256;

/// Why a size read could not count a part.
pub(super) enum Reason<'a> {
    Absent(&'a TreeGap),
    Unreadable(&'a dyn std::fmt::Display),
}

/// The missing parts met so far, by shard, phase and path, and how often. A
/// state and its execution branches share one.
#[derive(Default)]
pub(super) struct TreeGapLog(Mutex<HashMap<Place, u64>>);

/// Shard, phase and path; the place all others share has no shard.
type Place = (Vec<u8>, usize, String);

impl TreeGapLog {
    /// Count one read of `phase` under `shard` that missed a part, and warn
    /// at its 1st, 2nd, 4th, 8th ... time. `frame` is the last global frame
    /// whose sizes are recorded, unknown while that record is being written.
    pub(super) fn note(&self, frame: Option<u64>, shard: Vec<u8>, phase: usize, reason: Reason) {
        let (path, version, reason) = match reason {
            Reason::Absent(gap) => (
                gap.path.as_str(),
                Some(gap.version),
                match gap.missing {
                    MissingPart::Root => "root absent".to_string(),
                    MissingPart::Node => "node absent".to_string(),
                    MissingPart::Value => "value absent or older".to_string(),
                },
            ),
            Reason::Unreadable(error) => ("", None, format!("unreadable: {error}")),
        };
        let (repeats, shared) = self.count((shard.clone(), phase, path.to_string()));
        if !repeats.is_power_of_two() {
            return;
        }
        tracing::warn!(
            frame,
            shard = %hex::encode(shard),
            phase,
            path,
            version,
            reason,
            repeats,
            shared,
            "a committed size read met a part of the tree this store lost and counted it as \
             nothing or at an older size, so the size may differ from other nodes'; check the disk, then sync the \
             shard again (repeats count this place, or with shared every place past the first \
             ones)"
        );
    }

    /// Count one read of `phase` of `application` that met the lost `node`,
    /// and tell of it at its 1st, 2nd, 4th, 8th ... time.
    pub(super) fn note_lost(
        &self,
        frame: Option<u64>,
        application: &[u8; 32],
        phase: usize,
        node: &LostNode,
    ) {
        let place = (application.to_vec(), phase, node.gap.path.clone());
        let (repeats, shared) = self.count(place);
        if !repeats.is_power_of_two() {
            return;
        }
        let application = hex::encode(application);
        let (version, path) = (node.gap.version, node.gap.path.as_str());
        let depth = path.len();
        let (reason, error, lost) = match &node.unreadable {
            Some(error) => (
                "unreadable",
                Some(error.as_str()),
                "a stored tree node cannot be read",
            ),
            None => ("missing", None, "a stored tree node is missing"),
        };
        match &node.found {
            Ok(proven) => tracing::warn!(
                frame,
                application,
                phase,
                version,
                depth,
                path,
                leaves = proven.leaves,
                rows = proven.rows,
                elapsed_ms = proven.elapsed_ms,
                reason,
                error,
                repeats,
                shared,
                "{lost}; its size was recomputed from this node's own leaves and matches the \
                 committed hash (repeats count this node, or with shared every one past the first \
                 ones)"
            ),
            Err(why) => {
                let unproven = match why {
                    Unproven::Mismatch(_) => "this node's leaves do not match the committed hash",
                    Unproven::Limit(_) => {
                        "this node's leaves are too many to check against the committed hash"
                    }
                    Unproven::LeavesUnread(_) => "this node's leaves cannot be read",
                    Unproven::NoRecord => "this node has no record of the committed hash",
                    Unproven::RecordUnread(_) => {
                        "this node's record of the committed hash cannot be read"
                    }
                };
                let advice = match why {
                    Unproven::LeavesUnread(_) => {
                        concat!(
                            "it reads the leaves again by itself; check the disk first, and \
                             restore its store from a healthy archive only if they still cannot \
                             be read: ",
                            quil_forest::restore_keeps!()
                        )
                    }
                    _ => concat!(
                        "restore its store from a healthy archive: ",
                        quil_forest::restore_keeps!()
                    ),
                };
                tracing::error!(
                    frame,
                    application,
                    phase,
                    version,
                    depth,
                    path,
                    reason,
                    error,
                    %why,
                    repeats,
                    shared,
                    "{lost} and {unproven}; this archive's sizes may differ from the others': \
                     {advice} (repeats count this node, or with shared every one past the first \
                     ones)"
                );
            }
        }
    }

    /// How often `place` was met, this time included, and whether it shares
    /// its count.
    fn count(&self, place: Place) -> (u64, bool) {
        let mut met = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let shared = met.len() >= MAX_PLACES && !met.contains_key(&place);
        let place = if shared { Place::default() } else { place };
        let count = met.entry(place).or_insert(0);
        *count = count.saturating_add(1);
        (*count, shared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_past_the_first_ones_share_one_count() {
        let log = TreeGapLog::default();
        let place = |i: usize| (vec![1; 32], 0, format!("{i:x}"));
        for i in 0..MAX_PLACES {
            assert_eq!(log.count(place(i)), (1, false));
        }
        assert_eq!(
            log.count(place(0)),
            (2, false),
            "a known place keeps its own"
        );
        for i in 0..MAX_PLACES {
            assert_eq!(
                log.count(place(MAX_PLACES + i)),
                (i as u64 + 1, true),
                "GAP-LOG-GROWS: a new place past the limit got a count of its own"
            );
        }
        assert_eq!(log.0.lock().unwrap().len(), MAX_PLACES + 1);
    }
}
