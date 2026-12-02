//! Finalized shard frames this worker had not verified, held while the
//! GLOBAL frame each anchors to is missing from this node's clock store.
//!
//! A frame this worker's consensus host finalized without verifying it
//! (the worker refused the proposal, or learned only its certificate) is
//! validated again before it is stored or applied. When that fails only
//! because this node lacks the GLOBAL frame the shard frame anchors to, the
//! frame is not shown wrong: this node's GLOBAL view trails the frames its
//! shard's proposers anchor to, or has a hole there. Dropped, such a frame
//! left the worker behind its shard until a shard sync fetched it again,
//! with one warning per frame, in bursts of 199 an hour (2026-12-01). Held
//! instead, it is validated again once its GLOBAL frame arrives: at most
//! [`MAX_HELD`] frames, each for at most [`MAX_WAIT`]; the shard sync still
//! fills any frame not resumed. A frame that fails for any other reason is
//! still dropped. The wait logs its start, one summary per
//! [`SUMMARY_EVERY`] while frames still wait, and its end; a summary warns
//! only once a frame waited [`WARN_AFTER`] or one was dropped
//! ([`summary_warns`]), a shorter wait being expected.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// The most frames held at once; a frame past it is dropped, for the shard
/// sync to fill.
pub(crate) const MAX_HELD: usize = 16;

/// How long a frame waits for its GLOBAL frame before it is dropped, for
/// the shard sync to fill.
pub(crate) const MAX_WAIT: Duration = Duration::from_secs(300);

/// How often a wait is summarized.
pub(crate) const SUMMARY_EVERY: Duration = Duration::from_secs(60);

/// How long a frame waits before the wait's summary warns.
pub(crate) const WARN_AFTER: Duration = Duration::from_secs(60);

/// Whether a summary warns: a waiting frame waited `longest_secs`, at
/// least [`WARN_AFTER`], or the interval dropped a frame. Otherwise the
/// wait is the expected one for a GLOBAL frame on its way.
pub(crate) fn summary_warns(longest_secs: u64, interval: &Tally) -> bool {
    longest_secs >= WARN_AFTER.as_secs() || interval.dropped() > 0
}

/// A held frame, as this worker's consensus host delivered it.
#[derive(Debug)]
pub(crate) struct HeldFrame {
    pub(crate) data: Vec<u8>,
    pub(crate) cert: Vec<u8>,
    pub(crate) implied: Vec<(Vec<u8>, bool)>,
    /// The GLOBAL frame its validation found missing.
    pub(crate) anchor: u64,
    since: Instant,
}

/// What a wait did over one interval, or over its whole span.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Tally {
    /// Frames held.
    pub(crate) held: u64,
    /// The lowest and highest frame held.
    pub(crate) frames: Option<(u64, u64)>,
    /// The lowest and highest GLOBAL frame they anchor to.
    pub(crate) anchors: Option<(u64, u64)>,
    /// Validated again once their GLOBAL frame arrived.
    pub(crate) resumed: u64,
    /// Applied by the shard sync while held, so not validated again.
    pub(crate) synced: u64,
    /// Dropped after waiting [`MAX_WAIT`].
    pub(crate) expired: u64,
    /// Dropped unheld, [`MAX_HELD`] frames already waiting.
    pub(crate) refused: u64,
    /// Dropped when the worker's chain was rebased or discarded.
    pub(crate) cleared: u64,
}

impl Tally {
    /// Frames the wait dropped: the shard sync fills them.
    pub(crate) fn dropped(&self) -> u64 {
        self.expired + self.refused + self.cleared
    }
}

fn widen(range: Option<(u64, u64)>, value: u64) -> Option<(u64, u64)> {
    Some(match range {
        Some((low, high)) => (low.min(value), high.max(value)),
        None => (value, value),
    })
}

/// What [`AnchorWaits::hold`] did with a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Held {
    /// Held, and it began a wait: its start is logged.
    Began,
    /// Held while others wait, or already held.
    Joined,
    /// Dropped: [`MAX_HELD`] frames already wait.
    Refused,
}

/// A wait's line, after its start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WaitLog {
    /// Frames still wait: what the interval just ended did.
    Summary {
        /// Since the wait began.
        secs: u64,
        /// Frames waiting now.
        waiting: usize,
        /// The longest a waiting frame has waited.
        longest_secs: u64,
        /// The highest GLOBAL frame a waiting frame anchors to.
        waiting_anchor: Option<u64>,
        interval: Tally,
    },
    /// No frame waits any more: what the whole wait did.
    Ended { secs: u64, total: Tally },
}

#[derive(Debug)]
struct Span {
    since: Instant,
    logged: Instant,
    interval: Tally,
    total: Tally,
}

/// The held frames and their wait; see the module docs.
#[derive(Debug, Default)]
pub(crate) struct AnchorWaits {
    held: BTreeMap<u64, HeldFrame>,
    span: Option<Span>,
}

impl AnchorWaits {
    fn count(&mut self, note: impl Fn(&mut Tally)) {
        if let Some(span) = self.span.as_mut() {
            note(&mut span.interval);
            note(&mut span.total);
        }
    }

    /// Whether a held frame waits for GLOBAL frame `anchor`.
    pub(crate) fn waits_for(&self, anchor: u64) -> bool {
        self.held.values().any(|held| held.anchor == anchor)
    }

    /// Frames waiting now.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.held.len()
    }

    /// Hold frame `number` until GLOBAL frame `anchor` arrives.
    pub(crate) fn hold(
        &mut self,
        number: u64,
        anchor: u64,
        data: Vec<u8>,
        cert: Vec<u8>,
        implied: Vec<(Vec<u8>, bool)>,
        now: Instant,
    ) -> Held {
        if self.held.contains_key(&number) {
            return Held::Joined;
        }
        let began = self.span.is_none();
        if began {
            self.span = Some(Span {
                since: now,
                logged: now,
                interval: Tally::default(),
                total: Tally::default(),
            });
        }
        if self.held.len() >= MAX_HELD {
            self.count(|tally| tally.refused += 1);
            return Held::Refused;
        }
        self.held.insert(
            number,
            HeldFrame {
                data,
                cert,
                implied,
                anchor,
                since: now,
            },
        );
        self.count(|tally| {
            tally.held += 1;
            tally.frames = widen(tally.frames, number);
            tally.anchors = widen(tally.anchors, anchor);
        });
        if began {
            Held::Began
        } else {
            Held::Joined
        }
    }

    /// The held frames to validate again at `now`, lowest first: each whose
    /// GLOBAL frame `holds` finds. A frame at or below `cursor`, which the
    /// shard sync applied meanwhile, and one held [`MAX_WAIT`], are dropped.
    pub(crate) fn take_due(
        &mut self,
        cursor: u64,
        now: Instant,
        holds: impl Fn(u64) -> bool,
    ) -> Vec<(u64, HeldFrame)> {
        if self.held.is_empty() {
            return Vec::new();
        }
        let (mut due, mut synced, mut expired) = (Vec::new(), 0, 0);
        for (number, held) in std::mem::take(&mut self.held) {
            if number <= cursor {
                synced += 1;
            } else if holds(held.anchor) {
                due.push((number, held));
            } else if now.duration_since(held.since) >= MAX_WAIT {
                expired += 1;
            } else {
                self.held.insert(number, held);
            }
        }
        let resumed = due.len() as u64;
        self.count(|tally| {
            tally.resumed += resumed;
            tally.synced += synced;
            tally.expired += expired;
        });
        due
    }

    /// Drop every held frame: the worker's chain was rebased or discarded.
    pub(crate) fn clear(&mut self) {
        let cleared = std::mem::take(&mut self.held).len() as u64;
        self.count(|tally| tally.cleared += cleared);
    }

    /// The line due at `now`, once per [`SUMMARY_EVERY`]: a summary while
    /// frames still wait, else the wait's end. A wait so lasts at least one
    /// interval, which bounds its start and end lines too.
    pub(crate) fn tick(&mut self, now: Instant) -> Option<WaitLog> {
        let span = self.span.as_mut()?;
        if now.duration_since(span.logged) < SUMMARY_EVERY {
            return None;
        }
        let secs = now.duration_since(span.since).as_secs();
        if self.held.is_empty() {
            let span = self.span.take()?;
            return Some(WaitLog::Ended {
                secs,
                total: span.total,
            });
        }
        span.logged = now;
        let longest = self.held.values().map(|held| held.since).min();
        Some(WaitLog::Summary {
            secs,
            waiting: self.held.len(),
            longest_secs: longest.map_or(0, |since| now.duration_since(since).as_secs()),
            waiting_anchor: self.held.values().map(|held| held.anchor).max(),
            interval: std::mem::take(&mut span.interval),
        })
    }
}

/// Why this node lacks a GLOBAL frame a shard frame anchors to, from the
/// newest GLOBAL frame it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LagCause {
    /// It holds no GLOBAL frame.
    NoGlobalFrame,
    /// Its GLOBAL view trails the anchor by `frames`, its newest frame
    /// stamped `age_secs` ago (`None`: unstamped or ahead of this clock).
    Behind { frames: u64, age_secs: Option<u64> },
    /// As [`Self::Behind`], its newest frame older than a GLOBAL stall
    /// ([`crate::global_stall::MIN_STALL_AFTER`]): its GLOBAL view stopped.
    Stalled { frames: u64, age_secs: u64 },
    /// Its GLOBAL view passed the anchor but lacks that frame.
    Hole,
}

/// The cause for GLOBAL frame `anchor`, this node's newest GLOBAL frame
/// being `latest` (number, then its timestamp in ms), at `now_ms`.
pub(crate) fn lag_cause(anchor: u64, latest: Option<(u64, i64)>, now_ms: i64) -> LagCause {
    let Some((latest, stamped)) = latest else {
        return LagCause::NoGlobalFrame;
    };
    if latest >= anchor {
        return LagCause::Hole;
    }
    let frames = anchor - latest;
    let age_secs = (stamped > 0 && now_ms >= stamped).then(|| (now_ms - stamped) as u64 / 1000);
    match age_secs {
        Some(age_secs) if age_secs >= crate::global_stall::MIN_STALL_AFTER.as_secs() => {
            LagCause::Stalled { frames, age_secs }
        }
        _ => LagCause::Behind { frames, age_secs },
    }
}

impl LagCause {
    /// Whose problem it is and what to check, or the expected wait.
    pub(crate) fn action(&self) -> &'static str {
        match self {
            LagCause::NoGlobalFrame => {
                "this node's GLOBAL sync has stored no frame yet: wait for it; if this repeats, run \
                 `qclient node diagnostics health --self` and check GLOBAL"
            }
            LagCause::Behind { .. } => {
                "expected wait, no action: the frames resume once this node's GLOBAL view reaches \
                 their anchor; if summaries repeat, run `qclient node diagnostics health --self` \
                 and compare this node's GLOBAL frame with the network's"
            }
            LagCause::Stalled { .. } => {
                "this node's GLOBAL view stopped advancing: run `qclient node diagnostics health \
                 --self` and check GLOBAL peers and sync; the shard sync fills the frames after it \
                 resumes"
            }
            LagCause::Hole => {
                "this worker fetches the missing GLOBAL frame from its master; if this repeats, \
                 check the master's GLOBAL frame backfill"
            }
        }
    }
}

impl std::fmt::Display for LagCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LagCause::NoGlobalFrame => f.write_str("this node holds no GLOBAL frame"),
            LagCause::Behind {
                frames,
                age_secs: Some(age),
            } => write!(
                f,
                "this node's GLOBAL view is {frames} frames behind the anchor, its newest frame {age}s old"
            ),
            LagCause::Behind {
                frames,
                age_secs: None,
            } => write!(f, "this node's GLOBAL view is {frames} frames behind the anchor"),
            LagCause::Stalled { frames, age_secs } => write!(
                f,
                "this node's GLOBAL view stopped {frames} frames behind the anchor, its newest frame {age_secs}s old"
            ),
            LagCause::Hole => {
                f.write_str("this node's GLOBAL view passed the anchor but lacks that frame")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hold(waits: &mut AnchorWaits, number: u64, anchor: u64, now: Instant) -> Held {
        waits.hold(number, anchor, vec![number as u8], vec![], Vec::new(), now)
    }

    fn numbers(due: &[(u64, HeldFrame)]) -> Vec<u64> {
        due.iter().map(|(number, _)| *number).collect()
    }

    /// A held frame waits while its GLOBAL frame is missing and is handed
    /// back, bytes intact, lowest first, once it arrives; frames anchored to
    /// a later GLOBAL frame keep waiting.
    #[test]
    fn a_held_frame_resumes_once_its_global_frame_arrives() {
        println!("REACH anchor_wait");
        let start = Instant::now();
        let mut waits = AnchorWaits::default();
        assert_eq!(hold(&mut waits, 7, 100, start), Held::Began);
        assert_eq!(hold(&mut waits, 6, 100, start), Held::Joined);
        assert_eq!(hold(&mut waits, 8, 101, start), Held::Joined);
        assert_eq!(hold(&mut waits, 8, 101, start), Held::Joined, "held once");
        assert!(waits.waits_for(100) && waits.waits_for(101) && !waits.waits_for(99));
        assert!(
            waits.take_due(0, start, |_| false).is_empty(),
            "anchor_wait_resumed_early"
        );
        let due = waits.take_due(0, start, |anchor| anchor == 100);
        assert_eq!(numbers(&due), vec![6, 7], "anchor_wait_not_resumed");
        assert_eq!(due[1].1.data, vec![7]);
        assert_eq!(waits.waiting(), 1);
        assert!(waits.waits_for(101) && !waits.waits_for(100));
    }

    /// A frame waits at most [`MAX_WAIT`], then is dropped for the shard
    /// sync to fill; a frame the shard sync applied meanwhile is dropped
    /// without being validated again.
    #[test]
    fn a_frame_is_dropped_once_expired_or_applied_by_the_shard_sync() {
        println!("REACH anchor_wait");
        let start = Instant::now();
        let mut waits = AnchorWaits::default();
        hold(&mut waits, 5, 100, start);
        hold(&mut waits, 9, 101, start + MAX_WAIT / 2);
        let synced = waits.take_due(5, start, |anchor| anchor == 100);
        assert!(
            synced.is_empty(),
            "anchor_wait_synced_resumed: {:?}",
            numbers(&synced)
        );
        assert_eq!(waits.waiting(), 1);
        assert!(waits.take_due(5, start + MAX_WAIT, |_| false).is_empty());
        assert_eq!(waits.waiting(), 1, "anchor_wait_expired_early");
        assert!(waits
            .take_due(5, start + MAX_WAIT / 2 + MAX_WAIT, |_| false)
            .is_empty());
        assert_eq!(waits.waiting(), 0, "anchor_wait_never_expires");
        let Some(WaitLog::Ended { total, .. }) = waits.tick(start + MAX_WAIT * 2) else {
            panic!("its end");
        };
        assert_eq!((total.held, total.synced, total.expired), (2, 1, 1));
        assert_eq!(total.dropped(), 1);
    }

    /// At most [`MAX_HELD`] frames wait; a frame past them is dropped and
    /// counted.
    #[test]
    fn at_most_max_held_frames_wait() {
        println!("REACH anchor_wait");
        let start = Instant::now();
        let mut waits = AnchorWaits::default();
        for number in 1..=MAX_HELD as u64 {
            assert_ne!(hold(&mut waits, number, 100, start), Held::Refused);
        }
        assert_eq!(
            hold(&mut waits, MAX_HELD as u64 + 1, 100, start),
            Held::Refused,
            "anchor_wait_unbounded"
        );
        assert_eq!(waits.waiting(), MAX_HELD);
        waits.clear();
        assert_eq!(waits.waiting(), 0);
        let Some(WaitLog::Ended { total, .. }) = waits.tick(start + SUMMARY_EVERY) else {
            panic!("its end");
        };
        assert_eq!((total.refused, total.cleared), (1, MAX_HELD as u64));
    }

    /// The wait is summarized once per interval with what it held, resumed
    /// and dropped, and the frame and anchor ranges, while frames still
    /// wait; then it ends with its totals. A later frame begins a new wait.
    #[test]
    fn the_wait_logs_one_summary_per_interval_then_its_end() {
        println!("REACH anchor_wait");
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut waits = AnchorWaits::default();
        assert_eq!(waits.tick(at(0)), None, "no wait, no line");
        hold(&mut waits, 10, 100, at(0));
        hold(&mut waits, 12, 102, at(5));
        assert_eq!(waits.tick(at(59)), None, "anchor_wait_summary_early");
        waits.take_due(0, at(30), |anchor| anchor == 100);
        assert_eq!(
            waits.tick(at(60)),
            Some(WaitLog::Summary {
                secs: 60,
                waiting: 1,
                longest_secs: 55,
                waiting_anchor: Some(102),
                interval: Tally {
                    held: 2,
                    frames: Some((10, 12)),
                    anchors: Some((100, 102)),
                    resumed: 1,
                    ..Default::default()
                },
            }),
            "anchor_wait_summary_wrong"
        );
        assert_eq!(waits.tick(at(90)), None, "one summary per interval");
        waits.take_due(0, at(100), |_| true);
        assert_eq!(
            waits.tick(at(120)),
            Some(WaitLog::Ended {
                secs: 120,
                total: Tally {
                    held: 2,
                    frames: Some((10, 12)),
                    anchors: Some((100, 102)),
                    resumed: 2,
                    ..Default::default()
                },
            }),
            "anchor_wait_no_end"
        );
        assert_eq!(waits.tick(at(300)), None);
        assert_eq!(hold(&mut waits, 20, 110, at(301)), Held::Began);
    }

    /// The cause tells a GLOBAL view moments behind, one that stopped, a
    /// hole below its newest frame, and no GLOBAL frame at all.
    #[test]
    fn the_cause_tells_a_view_behind_a_stopped_view_and_a_hole() {
        println!("REACH anchor_wait");
        let now_ms = 1_000_000_000;
        let stall = crate::global_stall::MIN_STALL_AFTER.as_secs();
        assert_eq!(lag_cause(100, None, now_ms), LagCause::NoGlobalFrame);
        assert_eq!(
            lag_cause(100, Some((98, now_ms - 12_000)), now_ms),
            LagCause::Behind {
                frames: 2,
                age_secs: Some(12)
            },
            "anchor_wait_cause_wrong"
        );
        assert_eq!(
            lag_cause(100, Some((90, now_ms - stall as i64 * 1000)), now_ms),
            LagCause::Stalled {
                frames: 10,
                age_secs: stall
            },
            "anchor_wait_cause_wrong"
        );
        assert_eq!(
            lag_cause(100, Some((99, 0)), now_ms),
            LagCause::Behind {
                frames: 1,
                age_secs: None
            }
        );
        for latest in [100, 140] {
            assert_eq!(
                lag_cause(100, Some((latest, now_ms)), now_ms),
                LagCause::Hole,
                "anchor_wait_cause_wrong"
            );
        }
        let behind = LagCause::Behind {
            frames: 2,
            age_secs: Some(12),
        };
        assert_eq!(
            behind.to_string(),
            "this node's GLOBAL view is 2 frames behind the anchor, its newest frame 12s old"
        );
        assert!(behind.action().starts_with("expected wait"));
        assert!(LagCause::Hole.action().contains("fetches"));
    }
}
