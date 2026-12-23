//! Which beacons the storage roots GLOBAL executes answer for.
//!
//! From the named storage beacon epoch a frame's root is chained only at the
//! beacon its parent fixes (`storage_seat::named_beacon`), and one whose
//! parent has no recorded anchor (`handoff::ParentAnchor::Unrecorded`) only
//! at one a parent it can have fixes (`storage_seat::unrecorded_parent_beacons`).
//! One summary per [`SUMMARY_INTERVAL`] counts the roots not chained by
//! either rule and those chained without a parent record, while they occur.
//! Logging only: no state is written.
//!
//! The same header seen again (executed on a tentative branch and then for
//! real) is counted once.

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// How often the roots of an interval are summarized while they occur.
pub const SUMMARY_INTERVAL: Duration = Duration::from_secs(600);

/// Shards a summary names, those with the most roots not chained first.
const LISTED_SHARDS: usize = 8;

/// Shards an interval counts by name; roots of further ones are counted in
/// the totals only.
const MAX_SHARDS: usize = 4096;

/// What GLOBAL decided of a root the rule reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not chained: it answers for another beacon than the named one.
    /// `past`: the frame's anchor is already past the named beacon, so no
    /// root of the frame could chain.
    OtherBeacon { past: bool },
    /// Not chained: its parent's anchor is not recorded, and no parent the
    /// frame can have fixes its beacon.
    NoParentBeacon,
    /// Chained without a record of its parent's anchor.
    NoParent,
}

#[derive(Debug, Default)]
struct Shard {
    /// Not chained, by either rule.
    refused: u64,
    no_parent: u64,
    last: Option<(u64, Verdict)>,
}

/// One interval's roots.
#[derive(Debug, Default)]
pub struct Tracker {
    since: Option<Instant>,
    shards: BTreeMap<Vec<u8>, Shard>,
    other: u64,
    past: u64,
    no_parent_beacon: u64,
    no_parent: u64,
}

/// One interval's roots, as logged.
#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub interval_secs: u64,
    pub other_beacon: u64,
    pub anchor_past_beacon: u64,
    pub no_parent_other_beacon: u64,
    pub no_parent_record: u64,
    /// `<filter> <refused> not chained, <none> no parent (last frame <n>)`.
    pub by_shard: String,
    pub unlisted_shards: usize,
}

impl Tracker {
    /// Count the root of shard `filter`'s frame `shard_frame`.
    pub fn record(&mut self, now: Instant, filter: &[u8], shard_frame: u64, verdict: Verdict) {
        let seen = Some((shard_frame, verdict));
        if self
            .shards
            .get(filter)
            .is_some_and(|shard| shard.last == seen)
        {
            return;
        }
        self.since.get_or_insert(now);
        let (refused, no_parent) = match verdict {
            Verdict::OtherBeacon { past } => {
                self.other += 1;
                self.past += u64::from(past);
                (1, 0)
            }
            Verdict::NoParentBeacon => {
                self.no_parent_beacon += 1;
                (1, 0)
            }
            Verdict::NoParent => {
                self.no_parent += 1;
                (0, 1)
            }
        };
        if self.shards.len() < MAX_SHARDS || self.shards.contains_key(filter) {
            let shard = self.shards.entry(filter.to_vec()).or_default();
            shard.refused += refused;
            shard.no_parent += no_parent;
            shard.last = seen;
        }
    }

    /// The interval's report once it has lasted [`SUMMARY_INTERVAL`], and a
    /// fresh interval; `None` before, or when it counted nothing.
    pub fn take_due(&mut self, now: Instant) -> Option<Report> {
        let elapsed = now.saturating_duration_since(self.since?);
        if elapsed < SUMMARY_INTERVAL {
            return None;
        }
        let interval = std::mem::take(self);
        let mut ranked: Vec<_> = interval.shards.iter().collect();
        ranked.sort_by(|a, b| {
            (b.1.refused, b.1.no_parent)
                .cmp(&(a.1.refused, a.1.no_parent))
                .then_with(|| a.0.cmp(b.0))
        });
        let by_shard = ranked
            .iter()
            .take(LISTED_SHARDS)
            .map(|(filter, shard)| {
                format!(
                    "{} {} not chained, {} no parent (last frame {})",
                    hex::encode(filter),
                    shard.refused,
                    shard.no_parent,
                    shard.last.map_or(0, |(frame, _)| frame)
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        Some(Report {
            interval_secs: elapsed.as_secs(),
            other_beacon: interval.other,
            anchor_past_beacon: interval.past,
            no_parent_other_beacon: interval.no_parent_beacon,
            no_parent_record: interval.no_parent,
            by_shard,
            unlisted_shards: ranked.len().saturating_sub(LISTED_SHARDS),
        })
    }
}

static TRACKER: LazyLock<Mutex<Tracker>> = LazyLock::new(|| Mutex::new(Tracker::default()));

/// Count the root of shard `filter`'s frame `shard_frame`.
pub fn record(filter: &[u8], shard_frame: u64, verdict: Verdict) {
    if let Ok(mut tracker) = TRACKER.lock() {
        tracker.record(Instant::now(), filter, shard_frame, verdict);
    }
}

/// Write the summary if its interval has passed. Called once per GLOBAL frame.
pub fn flush_due(frame: u64) {
    let report = match TRACKER.lock() {
        Ok(mut tracker) => tracker.take_due(Instant::now()),
        Err(_) => return,
    };
    let Some(report) = report else {
        return;
    };
    macro_rules! summary {
        ($level:ident, $action:literal) => {
            tracing::$level!(
                frame,
                interval_secs = report.interval_secs,
                other_beacon = report.other_beacon,
                anchor_past_beacon = report.anchor_past_beacon,
                no_parent_other_beacon = report.no_parent_other_beacon,
                no_parent_record = report.no_parent_record,
                by_shard = %report.by_shard,
                unlisted_shards = report.unlisted_shards,
                scope = "the shards' committees, not this node",
                action = $action,
                "storage roots by beacon: roots not chained for a beacon other than the one \
                 their parent frame fixes (without a parent record: than any its parent can \
                 fix), and roots chained without a parent record",
            )
        };
    }
    if report.other_beacon + report.no_parent_other_beacon > 0 {
        summary!(
            warn,
            "a root not chained counts as a proposal its member missed: updated voters refuse \
             such a frame, so a shard listed repeatedly has a committee whose quorum runs a \
             build before the named storage beacon epoch"
        );
    } else {
        summary!(
            info,
            "none: a session's first header, or one executed out of order, has no recorded parent"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One summary per interval with every count apart, a header seen again
    /// counted once; nothing before the interval ends or when nothing was
    /// counted.
    #[test]
    fn roots_are_summarized_once_per_interval() {
        let t0 = Instant::now();
        let mut tracker = Tracker::default();
        assert_eq!(tracker.take_due(t0 + SUMMARY_INTERVAL * 2), None);
        let (a, b) = (vec![0xa1; 33], vec![0xb2; 33]);
        tracker.record(t0, &a, 1, Verdict::NoParent);
        for _ in 0..2 {
            tracker.record(t0, &b, 7, Verdict::OtherBeacon { past: false });
        }
        tracker.record(t0, &b, 8, Verdict::OtherBeacon { past: true });
        tracker.record(t0, &b, 10, Verdict::NoParentBeacon);
        assert_eq!(
            tracker.take_due(t0 + SUMMARY_INTERVAL - Duration::from_secs(1)),
            None
        );
        assert_eq!(
            tracker.take_due(t0 + SUMMARY_INTERVAL),
            Some(Report {
                interval_secs: SUMMARY_INTERVAL.as_secs(),
                other_beacon: 2,
                anchor_past_beacon: 1,
                no_parent_other_beacon: 1,
                no_parent_record: 1,
                by_shard: format!(
                    "{} 3 not chained, 0 no parent (last frame 10); \
                     {} 0 not chained, 1 no parent (last frame 1)",
                    hex::encode(&b),
                    hex::encode(&a)
                ),
                unlisted_shards: 0,
            })
        );
        assert_eq!(tracker.take_due(t0 + SUMMARY_INTERVAL * 3), None);
    }

    /// The shards named stay bounded; the totals count every root.
    #[test]
    fn counted_shards_are_bounded() {
        let t0 = Instant::now();
        let mut tracker = Tracker::default();
        let roots = MAX_SHARDS as u32 + 10;
        for shard in 0..roots {
            tracker.record(t0, &shard.to_be_bytes(), 1, Verdict::NoParent);
        }
        assert_eq!(tracker.shards.len(), MAX_SHARDS);
        assert_eq!(tracker.no_parent, u64::from(roots));
    }
}
