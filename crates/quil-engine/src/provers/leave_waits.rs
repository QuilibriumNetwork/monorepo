//! A leave the planner may put off waits until its seat's renewal has landed.
//!
//! A leave proposed in one epoch is decided in the next and departs at the
//! end of that one, whenever in its epoch it lands. Sent before the seat's
//! renewal it skips that renewal, so a leave the next epoch rejects hands
//! back a seat that lapsed at the boundary: the rejection meant to keep the
//! member removes it. Sent after the renewal, a rejected leave keeps its seat.
//!
//! Only the score, halt-risk swap, surplus and overcapacity leaves wait. The
//! wait changes no ranking: a held pick keeps its place and no other seat
//! leaves for it. By the end of its epoch a seat renews or lapses, and either
//! ends the wait.

use std::collections::HashMap;
use std::sync::Mutex;

use quil_types::consensus::{epoch_for_frame, epoch_length_frames, RENEWAL_INCLUSION_FRAMES};

/// Frames without a pick after which a wait begins again: the planner did
/// not look at leaves meanwhile (a coverage halt, no shard sizes yet, an
/// evaluation that returned early), and the seat may have renewed since. A
/// join holds leaves off for fewer frames.
const UNSEEN_FRAMES: u64 = RENEWAL_INCLUSION_FRAMES;

/// Where a seat's renewal for the next epoch stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Renewal {
    /// This node renews the seat, which is registered only for the current
    /// epoch.
    Due,
    /// Registered for the next epoch.
    Landed,
    /// This node withholds it (`super::session_hosting::RenewalWithheld`).
    Withheld,
    /// No automatic worker serves the seat, so nothing renews it.
    Unserved,
    /// The seat missed an earlier renewal and is out of its committee.
    Lapsed,
    /// The seat is no longer Active.
    Gone,
}

/// Whether a leave of a seat whose renewal stands at `renewal`, first held at
/// frame `since`, waits at `frame`: for a renewal still due, and in an
/// epoch's last frames, where a leave could be included after the boundary
/// and so precede the next epoch's renewal. The first ends as the renewal
/// lands or the seat lapses; the second holds only a leave first held in the
/// same epoch, as its seat's renewals may always land that late.
fn waits(renewal: Renewal, since: Option<u64>, frame: u64) -> bool {
    let epoch_frames = epoch_length_frames();
    let late = frame % epoch_frames >= epoch_frames.saturating_sub(RENEWAL_INCLUSION_FRAMES);
    match renewal {
        Renewal::Due => true,
        Renewal::Landed => late && epochs_since(since.unwrap_or(frame), frame) == 0,
        Renewal::Withheld | Renewal::Unserved | Renewal::Lapsed | Renewal::Gone => false,
    }
}

fn epochs_since(since: u64, frame: u64) -> u64 {
    epoch_for_frame(frame).saturating_sub(epoch_for_frame(since))
}

/// A leave that waits, or waited earlier in `epoch`.
struct Wait {
    /// The frame that first held it.
    since: u64,
    /// The last frame the planner picked it at.
    seen: u64,
    cause: &'static str,
    /// Whether it still waits.
    open: bool,
    /// The epoch it last began or stopped waiting in.
    epoch: u64,
    /// Whether it waits again in an epoch that already logged its wait.
    again: bool,
}

impl Wait {
    /// Whether it waits and the planner still looks at it ([`UNSEEN_FRAMES`]).
    fn current(&self, frame: u64) -> bool {
        self.open && frame.saturating_sub(self.seen) <= UNSEEN_FRAMES
    }
}

/// A wait that ended.
struct Ended {
    filter: Vec<u8>,
    since: u64,
    cause: &'static str,
    renewal: Renewal,
    /// Whether the leave was sent.
    sent: bool,
}

impl Ended {
    fn reason(&self) -> &'static str {
        match self.renewal {
            Renewal::Lapsed => "the seat lapsed",
            Renewal::Gone => "the seat is no longer active",
            _ if !self.sent => "the planner no longer picks this leave",
            Renewal::Due => "the seat leaves for a cause that does not wait",
            Renewal::Landed => "the renewal landed",
            Renewal::Withheld => "this node withholds the renewal",
            Renewal::Unserved => "no automatic worker serves the seat",
        }
    }

    fn log(&self, frame: u64) {
        let filter = hex::encode(&self.filter);
        let epochs_held = epochs_since(self.since, frame);
        let (cause, first_held_frame, sent) = (self.cause, self.since, self.sent);
        let reason = self.reason();
        tracing::info!(frame, %filter, cause, first_held_frame, epochs_held,
            epoch_frames = epoch_length_frames(), sent, reason, scope = "local",
            "a leave no longer waits for its seat's renewal");
    }
}

/// One evaluation's leaves, for [`LeaveWaits::settle`].
#[derive(Default)]
pub(crate) struct LeaveCycle {
    /// Leaves the planner picked that wait, with their cause.
    pub held: Vec<(Vec<u8>, &'static str)>,
    /// Leaves the planner picked, held or not.
    pub picked: Vec<Vec<u8>>,
    /// Whether the planner looked for every kind of leave, so one it did not
    /// pick is no longer wanted.
    pub complete: bool,
}

/// The leaves that wait, by filter. In memory: a restart starts each count
/// again, which delays a leave and costs no seat.
#[derive(Default)]
pub(crate) struct LeaveWaits(Mutex<HashMap<Vec<u8>, Wait>>);

impl LeaveWaits {
    /// The frame that first held `filter`'s leave, while it waits and the
    /// planner still looks at it at `frame`.
    pub(crate) fn since(&self, filter: &[u8], frame: u64) -> Option<u64> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(filter)
            .filter(|wait| wait.current(frame))
            .map(|wait| wait.since)
    }

    /// Whether `filter`'s leave waits at `frame`.
    pub(crate) fn holds(&self, filter: &[u8], renewal: Renewal, frame: u64) -> bool {
        waits(renewal, self.since(filter, frame), frame)
    }

    /// Record an accepted plan's leaves at `frame`, `sent` among them, and
    /// log each wait as it begins and ends: once each per seat and epoch, and
    /// always when a leave that waited is sent.
    pub(crate) fn settle(
        &self,
        frame: u64,
        cycle: &LeaveCycle,
        sent: &[Vec<u8>],
        renewal: impl Fn(&Vec<u8>) -> Renewal,
    ) {
        let epoch = epoch_for_frame(frame);
        let mut begun = Vec::new();
        let mut ended = Vec::new();
        let mut known = self.0.lock().unwrap_or_else(|e| e.into_inner());
        known.retain(|_, wait| wait.open || wait.epoch == epoch);
        for (filter, wait) in known.iter_mut().filter(|(_, wait)| wait.open) {
            let renewal = renewal(filter);
            let sent = sent.contains(filter);
            let over = sent
                || matches!(renewal, Renewal::Lapsed | Renewal::Gone)
                || (cycle.complete && !cycle.picked.contains(filter));
            if !over {
                if wait.current(frame) && cycle.picked.contains(filter) {
                    wait.seen = frame;
                }
                continue;
            }
            wait.open = false;
            wait.epoch = epoch;
            if sent || !wait.again {
                ended.push(Ended {
                    filter: filter.clone(),
                    since: wait.since,
                    cause: wait.cause,
                    renewal,
                    sent,
                });
            }
        }
        // A held leave sent all the same, for a cause that does not wait, does
        // not wait.
        for (filter, cause) in cycle.held.iter().filter(|(f, _)| !sent.contains(f)) {
            match known.get_mut(filter) {
                Some(wait) if wait.current(frame) => {}
                Some(wait) if wait.epoch == epoch => {
                    wait.again |= !wait.open;
                    (wait.since, wait.seen, wait.open) = (frame, frame, true);
                }
                _ => {
                    let wait = Wait {
                        since: frame,
                        seen: frame,
                        cause,
                        open: true,
                        epoch,
                        again: false,
                    };
                    known.insert(filter.clone(), wait);
                    begun.push((filter, *cause));
                }
            }
        }
        drop(known);
        for (filter, cause) in begun {
            tracing::info!(frame, filter = %hex::encode(filter), cause, first_held_frame = frame,
                epoch_frames = epoch_length_frames(), scope = "local",
                "a leave waits for its seat's renewal: sent before it, the seat would skip the renewal and lapse if \
                 the leave is then rejected. Expected wait: until the renewal lands, or in an epoch's last frames \
                 until the next epoch's does");
        }
        for wait in ended {
            wait.log(frame);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A leave waits while its renewal is due, however long, and in an epoch's
    /// last frames for a seat renewed there, but no later epoch's.
    #[test]
    fn a_wait_ends_at_its_bounds() {
        let first = Some(800);
        for (renewal, since, frame, held) in [
            (Renewal::Due, None, 720, true),
            (Renewal::Due, first, 1440, true),
            (Renewal::Due, first, 2160, true),
            (Renewal::Due, first, 7200, true),
            (Renewal::Landed, None, 720, false),
            (Renewal::Landed, None, 1431, false),
            (Renewal::Landed, None, 1432, true),
            (Renewal::Landed, first, 1439, true),
            (Renewal::Landed, first, 2152, false),
            (Renewal::Withheld, None, 1439, false),
            (Renewal::Unserved, None, 1439, false),
            (Renewal::Lapsed, None, 1439, false),
        ] {
            assert_eq!(
                waits(renewal, since, frame),
                held,
                "a wait ends at its bounds: {renewal:?} since {since:?} at {frame}"
            );
        }
    }

    /// A wait counts from its first frame while the planner picks the leave,
    /// skipping no more than a few frames, and from the pick after a longer
    /// gap.
    #[test]
    fn a_wait_begins_again_after_a_gap_in_its_picks() {
        let seat = vec![0xA1; 8];
        let mut first = Vec::new();
        for gap in [4, UNSEEN_FRAMES, UNSEEN_FRAMES + 1, 1360] {
            let waits = LeaveWaits::default();
            let cycle = LeaveCycle {
                held: vec![(seat.clone(), "score")],
                picked: vec![seat.clone()],
                complete: true,
            };
            for frame in [800, 800 + gap] {
                waits.settle(frame, &cycle, &[], |_| Renewal::Due);
            }
            first.push((gap, waits.since(&seat, 800 + gap)));
        }
        assert_eq!(
            first,
            [
                (4, Some(800)),
                (8, Some(800)),
                (9, Some(809)),
                (1360, Some(2160))
            ],
            "WAIT-GAP: (frames without a pick, the frame the wait then counts from)"
        );
    }
}
