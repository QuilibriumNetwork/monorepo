//! Tells the operator when this node's storage registration lands, and when
//! a renewal it published did not land in its epoch. A `ProverConfirm` that
//! carries a seat's leaf roots registers them for the next epoch; GLOBAL
//! applies the confirm a few frames after it is published and the node
//! learns that from its registry view, where the seat's allocation epoch
//! reaches the registration epoch. A confirm GLOBAL has not applied when the
//! epoch it was signed in ends never applies, and the seat reads expired.
//! Whatever kept a seat's renewal from landing, one never published
//! included, it also tells the operator once an epoch while any seat so
//! lapsed, and when none does any more.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

/// GLOBAL frames into an epoch for this node's registry view to show the
/// renewals applied at the end of the epoch before, which it pulls early
/// once the head passes the boundary (`crate::global_view_refresh`); at most
/// half the epoch.
const VIEW_LAG_FRAMES: u64 = 16;

/// A seat's renewal the node published and has not yet seen applied.
struct Pending {
    leaf_entries: usize,
    submitted_frame: u64,
    submissions: u32,
}

/// A registration observed applied.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Landed {
    pub(crate) filter: Vec<u8>,
    pub(crate) epoch: u64,
    pub(crate) leaf_entries: usize,
    pub(crate) submitted_frame: u64,
}

/// A renewal for `epoch` that the epoch began without: the seat's
/// allocation is still confirmed only for `allocation_epoch`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Missed {
    pub(crate) filter: Vec<u8>,
    pub(crate) epoch: u64,
    pub(crate) allocation_epoch: u64,
    pub(crate) leaf_entries: usize,
    pub(crate) submitted_frame: u64,
    pub(crate) submissions: u32,
}

#[derive(Default)]
pub(crate) struct Tracker {
    /// By seat and registration epoch.
    pending: HashMap<(Vec<u8>, u64), Pending>,
    /// Reported already, so a later confirm of the same seat and epoch
    /// (a retry, a renewal after a pending seat) is not reported again.
    landed: HashSet<(Vec<u8>, u64)>,
    /// Renewals waiting for their storage snapshot, not yet published: the
    /// GLOBAL frame first seen waiting, by seat and registration epoch.
    awaiting: HashMap<(Vec<u8>, u64), u64>,
    /// Renewals still held back when their epoch began, so never published,
    /// by seat and registration epoch; kept through that epoch.
    unsent: HashSet<(Vec<u8>, u64)>,
    /// Published renewals the epoch began without (each reported as
    /// [`Missed`]), by seat and registration epoch; kept through that epoch.
    missed: HashSet<(Vec<u8>, u64)>,
    /// The run of lapsed seats being reported, if one is under way.
    lapse: Option<LapseRun>,
}

/// Epochs in which some seat of this node lapsed, reported once each.
struct LapseRun {
    /// The first epoch reported.
    since_epoch: u64,
    /// The last epoch reported.
    reported_epoch: u64,
}

/// Why a lapsed seat's renewal for the current epoch did not land, as this
/// process saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum LapseCause {
    /// Published, and GLOBAL did not apply it in its epoch ([`Missed`]).
    Published,
    /// This node's renewal decision withheld it
    /// (`crate::provers::session_hosting::renewal_withheld`).
    Withheld,
    /// Held back for its storage snapshot until its epoch began.
    AwaitedSnapshot,
    /// Neither published nor held back since this process started.
    NotPublished,
}

/// This node's seats lapsed in an epoch: Active on chain with a storage
/// registration short of the epoch (`EffectiveStatus::ExpiredEpoch`), so no
/// committee counts them until a renewal lands.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Lapsed {
    /// Each lapsed seat's filter and why its renewal did not land, by filter.
    pub(crate) seats: Vec<(Vec<u8>, LapseCause)>,
    /// The seats that renew each epoch, lapsed or not.
    pub(crate) renewing: usize,
    /// Lapsed seats whose registration ended at this epoch's boundary.
    pub(crate) newly: usize,
    /// The oldest epoch a lapsed seat is registered for.
    pub(crate) oldest_allocation_epoch: u64,
    /// The first epoch of this run of lapses.
    pub(crate) since_epoch: u64,
}

impl Lapsed {
    pub(crate) fn count(&self, cause: LapseCause) -> usize {
        self.seats.iter().filter(|(_, c)| *c == cause).count()
    }
}

/// A lapse check's report.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Lapse {
    Lapsed(Lapsed),
    /// No seat is lapsed any more; the run began at `since_epoch`.
    Ended {
        since_epoch: u64,
    },
}

/// Whether this node's registry view has had [`VIEW_LAG_FRAMES`] (at most
/// half of `epoch_length`) into an epoch to show the renewals applied at the
/// end of the epoch before.
fn view_settled(frames_into_epoch: u64, epoch_length: u64) -> bool {
    frames_into_epoch >= VIEW_LAG_FRAMES.min(epoch_length / 2)
}

/// A renewal withdrawn before it was published: the seat stopped being
/// Active while its snapshot was pending, so no confirm registers it for
/// `epoch`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Withdrawn {
    pub(crate) filter: Vec<u8>,
    pub(crate) epoch: u64,
    pub(crate) status: quil_types::consensus::ProverStatus,
    pub(crate) waiting_since: u64,
}

impl Tracker {
    /// Records a published confirm's renewal of `filter` for `epoch`,
    /// registering `leaf_entries` leaves (none when it renews without a
    /// registration).
    pub(crate) fn submitted(&mut self, filter: &[u8], epoch: u64, leaf_entries: usize, frame: u64) {
        let key = (filter.to_vec(), epoch);
        self.awaiting.remove(&key);
        if self.landed.contains(&key) {
            return;
        }
        let pending = self.pending.entry(key).or_insert(Pending {
            leaf_entries,
            submitted_frame: frame,
            submissions: 0,
        });
        pending.leaf_entries = leaf_entries;
        pending.submitted_frame = frame;
        pending.submissions = pending.submissions.saturating_add(1);
    }

    /// The registrations applied and the renewals missed according to
    /// `seats` (each of this node's seats with the epoch its allocation was
    /// last confirmed for) at `frames_into_epoch` frames of `current_epoch`.
    /// Each seat and epoch is returned once: applied with leaves, or missed
    /// once the view has had [`VIEW_LAG_FRAMES`] (at most half of
    /// `epoch_length`) to show it applied. A renewal of a seat the view no
    /// longer holds is dropped an epoch after its own.
    pub(crate) fn observed(
        &mut self,
        seats: &[(&[u8], u64)],
        current_epoch: u64,
        frames_into_epoch: u64,
        epoch_length: u64,
    ) -> (Vec<Landed>, Vec<Missed>) {
        let mut landed = Vec::new();
        let mut missed = Vec::new();
        let settled = view_settled(frames_into_epoch, epoch_length);
        for (filter, allocation_epoch) in seats {
            let mine: Vec<u64> = self
                .pending
                .keys()
                .filter(|(pending, _)| pending.as_slice() == *filter)
                .map(|(_, epoch)| *epoch)
                .collect();
            for epoch in mine {
                let late = epoch < current_epoch || (epoch == current_epoch && settled);
                if epoch > *allocation_epoch && !late {
                    continue;
                }
                let key = (filter.to_vec(), epoch);
                let Some(pending) = self.pending.remove(&key) else {
                    continue;
                };
                if epoch <= *allocation_epoch {
                    self.landed.insert(key);
                    if pending.leaf_entries > 0 {
                        landed.push(Landed {
                            filter: filter.to_vec(),
                            epoch,
                            leaf_entries: pending.leaf_entries,
                            submitted_frame: pending.submitted_frame,
                        });
                    }
                } else {
                    self.missed.insert(key);
                    missed.push(Missed {
                        filter: filter.to_vec(),
                        epoch,
                        allocation_epoch: *allocation_epoch,
                        leaf_entries: pending.leaf_entries,
                        submitted_frame: pending.submitted_frame,
                        submissions: pending.submissions,
                    });
                }
            }
        }
        self.pending
            .retain(|(_, epoch), _| epoch.saturating_add(1) >= current_epoch);
        self.landed.retain(|(_, epoch)| *epoch >= current_epoch);
        self.missed.retain(|(_, epoch)| *epoch >= current_epoch);
        (landed, missed)
    }

    /// This node's seats lapsed at `frames_into_epoch` frames of
    /// `current_epoch` (`lapsed`: each with the epoch it is registered for)
    /// among the `renewing` seats, with why each renewal did not land
    /// (`withheld`: the seats this node's renewal decision withheld): once
    /// an epoch while any is lapsed, then once when none is, each after the
    /// view had time to show the renewals applied at the boundary. Call after
    /// [`Self::observed`] and [`Self::withdrawn`] at the same frame. An empty
    /// view (no seat renews) reports nothing and ends no run.
    pub(crate) fn lapsed(
        &mut self,
        lapsed: &[(&[u8], u64)],
        renewing: usize,
        withheld: &HashSet<Vec<u8>>,
        current_epoch: u64,
        frames_into_epoch: u64,
        epoch_length: u64,
    ) -> Option<Lapse> {
        self.unsent.retain(|(_, epoch)| *epoch >= current_epoch);
        if !view_settled(frames_into_epoch, epoch_length) || renewing == 0 {
            return None;
        }
        if lapsed.is_empty() {
            return self.lapse.take().map(|run| Lapse::Ended {
                since_epoch: run.since_epoch,
            });
        }
        let begins = self.lapse.is_none();
        let run = self.lapse.get_or_insert(LapseRun {
            since_epoch: current_epoch,
            reported_epoch: current_epoch,
        });
        if !begins && run.reported_epoch >= current_epoch {
            return None;
        }
        run.reported_epoch = current_epoch;
        let since_epoch = run.since_epoch;
        let mut seats: Vec<(Vec<u8>, LapseCause)> = lapsed
            .iter()
            .map(|(filter, _)| {
                let key = (filter.to_vec(), current_epoch);
                let cause = if self.missed.contains(&key) {
                    LapseCause::Published
                } else if withheld.contains(*filter) {
                    LapseCause::Withheld
                } else if self.unsent.contains(&key) {
                    LapseCause::AwaitedSnapshot
                } else {
                    LapseCause::NotPublished
                };
                (key.0, cause)
            })
            .collect();
        seats.sort();
        Some(Lapse::Lapsed(Lapsed {
            seats,
            renewing,
            newly: lapsed
                .iter()
                .filter(|(_, epoch)| epoch.saturating_add(1) == current_epoch)
                .count(),
            oldest_allocation_epoch: lapsed.iter().map(|(_, epoch)| *epoch).min().unwrap_or(0),
            since_epoch,
        }))
    }

    /// Records a renewal of `filter` for `epoch` held back at `frame` while
    /// its storage snapshot encodes.
    pub(crate) fn waiting(&mut self, filter: &[u8], epoch: u64, frame: u64) {
        let key = (filter.to_vec(), epoch);
        if !self.pending.contains_key(&key) && !self.landed.contains(&key) {
            self.awaiting.entry(key).or_insert(frame);
        }
    }

    /// The held-back renewals whose seat `statuses` no longer shows Active
    /// or Joining (absent: no longer held), each returned once; waits for
    /// an epoch that has begun are dropped, one for the current epoch kept
    /// as unsent for [`Self::lapsed`]. An empty view (the node could not read
    /// its allocations) withdraws nothing.
    pub(crate) fn withdrawn(
        &mut self,
        statuses: &[(&[u8], quil_types::consensus::ProverStatus)],
        current_epoch: u64,
    ) -> Vec<Withdrawn> {
        use quil_types::consensus::ProverStatus;
        let unsent = &mut self.unsent;
        self.awaiting.retain(|key, _| {
            if key.1 == current_epoch {
                unsent.insert(key.clone());
            }
            key.1 > current_epoch
        });
        if statuses.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.awaiting.retain(|(filter, epoch), since| {
            let status = statuses
                .iter()
                .find(|(seat, _)| *seat == filter.as_slice())
                .map_or(ProverStatus::Unknown, |(_, status)| *status);
            if matches!(status, ProverStatus::Active | ProverStatus::Joining) {
                return true;
            }
            out.push(Withdrawn {
                filter: filter.clone(),
                epoch: *epoch,
                status,
                waiting_since: *since,
            });
            false
        });
        out.sort_by(|a, b| (&a.filter, a.epoch).cmp(&(&b.filter, b.epoch)));
        out
    }
}

static TRACKER: Mutex<Option<Tracker>> = Mutex::new(None);

fn tracker<T>(f: impl FnOnce(&mut Tracker) -> T) -> T {
    let mut guard = TRACKER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(guard.get_or_insert_with(Tracker::default))
}

/// Notes the renewals of a confirm this node published at `frame`: each seat
/// it confirms with a leaf-root group, with leaves or without.
pub(crate) fn note_submitted(
    groups: &[quil_execution::global_intrinsic::leaf_root_registration::ConfirmLeafRoots],
    seats: &[Vec<u8>],
    frame: u64,
) {
    let epoch = quil_types::consensus::epoch_for_frame(frame) + 1;
    tracker(|tracker| {
        for group in groups.iter().filter(|g| seats.contains(&g.filter)) {
            tracker.submitted(&group.filter, epoch, group.entries.len(), frame);
        }
    });
}

/// Notes the seats a confirm at `frame` held back for their snapshot.
pub(crate) fn note_waiting(filters: &[Vec<u8>], frame: u64) {
    let epoch = quil_types::consensus::epoch_for_frame(frame) + 1;
    tracker(|tracker| {
        for filter in filters {
            tracker.waiting(filter, epoch, frame);
        }
    });
}

/// The seats of `allocations` lapsed at `frame`, each with the epoch it is
/// registered for, and how many seats renew each epoch: data-shard seats
/// that read Active or lapsed (`ExpiredEpoch`).
fn lapsed_seats(
    allocations: &[quil_types::consensus::ProverAllocationInfo],
    frame: u64,
) -> (Vec<(&[u8], u64)>, usize) {
    use quil_types::consensus::EffectiveStatus;
    let mut renewing = 0;
    let mut lapsed = Vec::new();
    for allocation in allocations
        .iter()
        .filter(|a| !a.confirmation_filter.is_empty())
    {
        match allocation.effective_status(frame) {
            EffectiveStatus::Active => renewing += 1,
            EffectiveStatus::ExpiredEpoch => {
                renewing += 1;
                lapsed.push((allocation.confirmation_filter.as_slice(), allocation.epoch));
            }
            _ => {}
        }
    }
    (lapsed, renewing)
}

/// Logs a run of lapsed seats: once an epoch while any is lapsed, and its
/// end.
fn log_lapse(frame: u64, epoch: u64, lapse: Lapse) {
    const LISTED: usize = 8;
    let lapsed = match lapse {
        Lapse::Ended { since_epoch } => {
            tracing::info!(
                frame,
                epoch,
                since_epoch,
                scope = "local",
                "no seat is lapsed any more: every seat's storage registration covers this epoch"
            );
            return;
        }
        Lapse::Lapsed(lapsed) => lapsed,
    };
    let filters = lapsed
        .seats
        .iter()
        .take(LISTED)
        .map(|(filter, _)| hex::encode(filter))
        .collect::<Vec<_>>()
        .join(",");
    tracing::warn!(
        frame,
        epoch,
        lapsed = lapsed.seats.len(),
        renewing = lapsed.renewing,
        newly_lapsed = lapsed.newly,
        oldest_allocation_epoch = lapsed.oldest_allocation_epoch,
        since_epoch = lapsed.since_epoch,
        published_not_applied = lapsed.count(LapseCause::Published),
        withheld = lapsed.count(LapseCause::Withheld),
        awaited_snapshot = lapsed.count(LapseCause::AwaitedSnapshot),
        not_published = lapsed.count(LapseCause::NotPublished),
        filters = %filters,
        more_filters = lapsed.seats.len().saturating_sub(LISTED),
        scope = "local",
        action = "not_published: no renewal of the seat was published since this node started; check \
                  the master log for 'dispatching prover confirmation', 'confirmation preparation \
                  failed', 'confirmation submission failed' and 'shard submission deferred'. \
                  published_not_applied: see 'prover confirm did not land'; withheld: 'seat renewal \
                  withheld'; awaited_snapshot: 'confirmation submits the seats whose storage \
                  snapshot is encoded'",
        "seats lapsed: their storage registration does not cover this epoch, so their committees \
         do not count them and they earn nothing until a renewal lands; each renews again this \
         epoch, and one still lapsed after its recovery epoch is left (reported once per epoch \
         while any seat is lapsed)"
    );
}

/// Logs each registration that landed, each renewal that missed its epoch,
/// each held-back renewal its seat's leave or pause withdrew and a run of
/// lapsed seats, given this node's allocations at `frame`.
pub(crate) fn log_observed(
    allocations: &[quil_types::consensus::ProverAllocationInfo],
    frame: u64,
) {
    let seats: Vec<(&[u8], u64)> = allocations
        .iter()
        .filter(|a| !a.confirmation_filter.is_empty())
        .map(|a| (a.confirmation_filter.as_slice(), a.epoch))
        .collect();
    let current_epoch = quil_types::consensus::epoch_for_frame(frame);
    let frames_into_epoch =
        frame.saturating_sub(quil_types::consensus::epoch_start_frame(current_epoch));
    let statuses: Vec<(&[u8], quil_types::consensus::ProverStatus)> = allocations
        .iter()
        .filter(|a| !a.confirmation_filter.is_empty())
        .map(|a| (a.confirmation_filter.as_slice(), a.status))
        .collect();
    let status_of = |filter: &[u8]| {
        statuses
            .iter()
            .find(|(seat, _)| *seat == filter)
            .map_or(quil_types::consensus::ProverStatus::Unknown, |(_, s)| *s)
    };
    let (lapsed, renewing) = lapsed_seats(allocations, frame);
    let withheld: HashSet<Vec<u8>> = lapsed
        .iter()
        .filter(|(filter, _)| {
            crate::provers::session_hosting::renewal_withheld(filter, frame).is_some()
        })
        .map(|(filter, _)| filter.to_vec())
        .collect();
    let epoch_length = quil_types::consensus::epoch_length_frames();
    let (landed, missed, withdrawn, lapse) = tracker(|tracker| {
        let (landed, missed) =
            tracker.observed(&seats, current_epoch, frames_into_epoch, epoch_length);
        let withdrawn = tracker.withdrawn(&statuses, current_epoch);
        let lapse = tracker.lapsed(
            &lapsed,
            renewing,
            &withheld,
            current_epoch,
            frames_into_epoch,
            epoch_length,
        );
        (landed, missed, withdrawn, lapse)
    });
    for withdrawn in withdrawn {
        tracing::info!(
            frame,
            registration_epoch = withdrawn.epoch,
            filter = %hex::encode(&withdrawn.filter),
            status = ?withdrawn.status,
            waiting_since = withdrawn.waiting_since,
            scope = "local",
            "storage renewal withdrawn before it was sent: the seat stopped being Active while its \
             storage snapshot was pending (status Leaving or Paused: its own leave or pause landed; \
             otherwise GLOBAL moved or removed the seat), so no confirm renews it for the epoch; \
             expected after a leave or pause (reported once a seat per epoch)"
        );
    }
    for landed in landed {
        tracing::info!(
            frame,
            registration_epoch = landed.epoch,
            filter = %hex::encode(&landed.filter),
            leaf_entries = landed.leaf_entries,
            submitted_frame = landed.submitted_frame,
            scope = "local",
            "storage registration landed: GLOBAL applied this seat's confirm and its leaf roots are \
             registered for the epoch (reported once a seat per epoch)"
        );
    }
    for missed in missed {
        let boundary = quil_types::consensus::epoch_start_frame(missed.epoch);
        let status = status_of(&missed.filter);
        let action = match status {
            quil_types::consensus::ProverStatus::Leaving
            | quil_types::consensus::ProverStatus::Paused
            | quil_types::consensus::ProverStatus::Kicked => {
                "this seat stopped being Active before GLOBAL applied the confirm (see status): a \
                 Leaving seat's confirm confirms its leave or is refused ('confirm: leave must be \
                 confirmed in epoch'), a Paused seat's is refused ('invalid allocation status') and \
                 a Kicked seat is gone, so none renews; expected after a leave or pause, no action"
            }
            _ => {
                "check that GLOBAL produced frames after submitted_frame, and archive logs \
                 for 'signed frame must be in the inclusion epoch' (a confirm signed too \
                 close to the boundary); a renewed seat renews again in this epoch"
            }
        };
        tracing::warn!(
            frame,
            status = ?status,
            registration_epoch = missed.epoch,
            allocation_epoch = missed.allocation_epoch,
            filter = %hex::encode(&missed.filter),
            leaf_entries = missed.leaf_entries,
            submitted_frame = missed.submitted_frame,
            frames_before_boundary = boundary.saturating_sub(missed.submitted_frame),
            submissions = missed.submissions,
            scope = "local",
            action,
            "prover confirm did not land: GLOBAL did not apply this seat's published confirm \
             before the epoch it was signed in ended, so a renewed seat reads expired this epoch \
             (reported once a seat per epoch)"
        );
    }
    if let Some(lapse) = lapse {
        log_lapse(frame, current_epoch, lapse);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEAT: &[u8] = &[7u8; 3];
    const LENGTH: u64 = 720;

    #[test]
    fn a_registration_is_reported_once_when_the_allocation_reaches_its_epoch() {
        let mut tracker = Tracker::default();
        tracker.submitted(SEAT, 5, 12, 400);
        let (landed, missed) = tracker.observed(&[(SEAT, 4)], 4, 400, LENGTH);
        assert!(
            landed.is_empty() && missed.is_empty(),
            "not applied while the allocation is an epoch behind"
        );
        let (landed, missed) = tracker.observed(&[(SEAT, 5)], 4, 410, LENGTH);
        assert_eq!(
            landed,
            vec![Landed {
                filter: SEAT.to_vec(),
                epoch: 5,
                leaf_entries: 12,
                submitted_frame: 400,
            }]
        );
        assert!(missed.is_empty());
        let (landed, _) = tracker.observed(&[(SEAT, 5)], 4, 411, LENGTH);
        assert!(landed.is_empty(), "once");
        tracker.submitted(SEAT, 5, 12, 410);
        let (landed, missed) = tracker.observed(&[(SEAT, 5)], 4, 412, LENGTH);
        assert!(
            landed.is_empty() && missed.is_empty(),
            "a retry of an applied registration is not reported again"
        );
        let (_, missed) = tracker.observed(&[(SEAT, 5)], 5, 100, LENGTH);
        assert!(missed.is_empty(), "an applied renewal never misses");
    }

    #[test]
    fn a_renewal_without_leaves_lands_silently() {
        let mut tracker = Tracker::default();
        tracker.submitted(SEAT, 5, 0, 400);
        let (landed, missed) = tracker.observed(&[(SEAT, 5)], 4, 401, LENGTH);
        assert!(landed.is_empty() && missed.is_empty());
        let (landed, missed) = tracker.observed(&[(SEAT, 5)], 5, 100, LENGTH);
        assert!(landed.is_empty() && missed.is_empty());
    }

    /// A renewal the epoch began without is reported once the view had time
    /// to show it, with its last submission; one the view showed applied
    /// within that time is not.
    #[test]
    fn a_renewal_the_epoch_began_without_is_reported_once_as_missed() {
        let mut tracker = Tracker::default();
        tracker.submitted(SEAT, 5, 0, 3_598);
        tracker.submitted(SEAT, 5, 0, 3_599);
        let (_, missed) = tracker.observed(&[(SEAT, 4)], 5, VIEW_LAG_FRAMES - 1, LENGTH);
        assert!(missed.is_empty(), "the view may still trail the boundary");
        let (landed, missed) = tracker.observed(&[(SEAT, 4)], 5, VIEW_LAG_FRAMES, LENGTH);
        assert!(landed.is_empty());
        assert_eq!(
            missed,
            vec![Missed {
                filter: SEAT.to_vec(),
                epoch: 5,
                allocation_epoch: 4,
                leaf_entries: 0,
                submitted_frame: 3_599,
                submissions: 2,
            }]
        );
        let (_, missed) = tracker.observed(&[(SEAT, 4)], 5, VIEW_LAG_FRAMES + 1, LENGTH);
        assert!(missed.is_empty(), "once");

        // Short epochs wait half of one.
        let mut tracker = Tracker::default();
        tracker.submitted(SEAT, 5, 3, 149);
        let (_, missed) = tracker.observed(&[(SEAT, 4)], 5, 14, 30);
        assert!(missed.is_empty());
        let (_, missed) = tracker.observed(&[(SEAT, 4)], 5, 15, 30);
        assert_eq!(missed.len(), 1);

        // Applied while the view caught up: landed, never missed.
        let mut tracker = Tracker::default();
        tracker.submitted(SEAT, 5, 3, 3_599);
        let (_, missed) = tracker.observed(&[(SEAT, 4)], 5, 2, LENGTH);
        assert!(missed.is_empty());
        let (landed, missed) = tracker.observed(&[(SEAT, 5)], 5, 3, LENGTH);
        assert_eq!(landed.len(), 1);
        assert!(missed.is_empty());
    }

    #[test]
    fn a_held_back_renewal_is_reported_withdrawn_once_when_its_seat_leaves() {
        use quil_types::consensus::ProverStatus;
        let mut tracker = Tracker::default();
        tracker.waiting(SEAT, 18, 510);
        tracker.waiting(SEAT, 18, 511);
        assert!(
            tracker
                .withdrawn(&[(SEAT, ProverStatus::Active)], 17)
                .is_empty(),
            "still Active: still waiting"
        );
        assert_eq!(
            tracker.withdrawn(&[(SEAT, ProverStatus::Leaving)], 17),
            vec![Withdrawn {
                filter: SEAT.to_vec(),
                epoch: 18,
                status: ProverStatus::Leaving,
                waiting_since: 510,
            }]
        );
        assert!(
            tracker
                .withdrawn(&[(SEAT, ProverStatus::Leaving)], 17)
                .is_empty(),
            "once"
        );
        tracker.waiting(SEAT, 18, 512);
        assert!(
            tracker.withdrawn(&[], 17).is_empty(),
            "an unread view withdraws nothing"
        );
        assert_eq!(
            tracker
                .withdrawn(&[(&[8u8; 3][..], ProverStatus::Active)], 17)
                .len(),
            1,
            "a seat the view no longer holds is withdrawn"
        );
        tracker.waiting(SEAT, 19, 540);
        tracker.submitted(SEAT, 19, 1, 556);
        assert!(
            tracker
                .withdrawn(&[(SEAT, ProverStatus::Paused)], 18)
                .is_empty(),
            "a renewal sent is the missed report's, not a withdrawal"
        );
        tracker.waiting(SEAT, 20, 570);
        assert!(
            tracker
                .withdrawn(&[(SEAT, ProverStatus::Leaving)], 20)
                .is_empty(),
            "a wait for an epoch that has begun is dropped unreported"
        );
    }

    #[test]
    fn a_renewal_of_a_seat_the_view_no_longer_holds_is_dropped_unreported() {
        let mut tracker = Tracker::default();
        tracker.submitted(SEAT, 5, 3, 3_599);
        let (_, missed) = tracker.observed(&[], 5, 100, LENGTH);
        assert!(missed.is_empty());
        let (_, missed) = tracker.observed(&[], 6, 100, LENGTH);
        assert!(missed.is_empty());
        let (_, missed) = tracker.observed(&[], 7, 0, LENGTH);
        assert!(missed.is_empty());
        assert!(tracker.pending.is_empty(), "dropped an epoch after its own");
        let (_, missed) = tracker.observed(&[(SEAT, 4)], 7, 100, LENGTH);
        assert!(missed.is_empty());
    }

    const PUBLISHED: &[u8] = &[1u8; 3];
    const WITHHELD: &[u8] = &[2u8; 3];
    const AWAITED: &[u8] = &[3u8; 3];
    const UNSENT: &[u8] = &[4u8; 3];
    const RENEWED: &[u8] = &[5u8; 3];

    /// One evaluation at `frames_into_epoch` frames of `epoch`, as
    /// `log_observed` runs the tracker.
    fn evaluate(
        tracker: &mut Tracker,
        seats: &[(&[u8], u64)],
        withheld: &HashSet<Vec<u8>>,
        epoch: u64,
        frames_into_epoch: u64,
    ) -> Option<Lapse> {
        use quil_types::consensus::ProverStatus;
        tracker.observed(seats, epoch, frames_into_epoch, LENGTH);
        let statuses: Vec<(&[u8], ProverStatus)> = seats
            .iter()
            .map(|(filter, _)| (*filter, ProverStatus::Active))
            .collect();
        tracker.withdrawn(&statuses, epoch);
        let lapsed: Vec<(&[u8], u64)> = seats
            .iter()
            .copied()
            .filter(|(_, registered)| *registered < epoch)
            .collect();
        tracker.lapsed(
            &lapsed,
            seats.len(),
            withheld,
            epoch,
            frames_into_epoch,
            LENGTH,
        )
    }

    /// Every seat whose renewal did not land is reported lapsed, published
    /// or not, with why, once the view had time to show the boundary's
    /// renewals; once an epoch while it stays lapsed.
    #[test]
    fn a_lapsed_seat_is_reported_once_an_epoch_with_why_its_renewal_did_not_land() {
        let mut tracker = Tracker::default();
        tracker.submitted(PUBLISHED, 5, 3, 3_590);
        tracker.waiting(AWAITED, 5, 3_500);
        tracker.submitted(RENEWED, 5, 3, 3_580);
        let withheld: HashSet<Vec<u8>> = [WITHHELD.to_vec()].into();
        let seats: Vec<(&[u8], u64)> = vec![
            (PUBLISHED, 4),
            (WITHHELD, 4),
            (AWAITED, 4),
            (UNSENT, 4),
            (RENEWED, 5),
        ];
        assert_eq!(
            evaluate(&mut tracker, &seats, &withheld, 5, VIEW_LAG_FRAMES - 1),
            None,
            "lapse_before_view: the view may still trail the boundary"
        );
        let Some(Lapse::Lapsed(lapsed)) =
            evaluate(&mut tracker, &seats, &withheld, 5, VIEW_LAG_FRAMES)
        else {
            panic!("lapse_unreported: four of five seats lapsed at epoch 5 unreported");
        };
        assert_eq!(
            lapsed,
            Lapsed {
                seats: vec![
                    (PUBLISHED.to_vec(), LapseCause::Published),
                    (WITHHELD.to_vec(), LapseCause::Withheld),
                    (AWAITED.to_vec(), LapseCause::AwaitedSnapshot),
                    (UNSENT.to_vec(), LapseCause::NotPublished),
                ],
                renewing: 5,
                newly: 4,
                oldest_allocation_epoch: 4,
                since_epoch: 5,
            },
            "lapse_cause: each lapsed seat, with why its renewal did not land"
        );
        assert_eq!(
            evaluate(&mut tracker, &seats, &withheld, 5, VIEW_LAG_FRAMES + 1),
            None,
            "lapse_repeated: once an epoch"
        );

        // Still lapsed next epoch, its renewal not published again.
        let seats: Vec<(&[u8], u64)> = vec![(UNSENT, 4), (RENEWED, 6)];
        assert_eq!(
            evaluate(&mut tracker, &seats, &HashSet::new(), 6, VIEW_LAG_FRAMES),
            Some(Lapse::Lapsed(Lapsed {
                seats: vec![(UNSENT.to_vec(), LapseCause::NotPublished)],
                renewing: 2,
                newly: 0,
                oldest_allocation_epoch: 4,
                since_epoch: 5,
            })),
            "lapse_unreported: a seat still lapsed is reported again the next epoch"
        );
    }

    /// The run's end is reported once, when no renewing seat is lapsed; an
    /// unread view neither reports nor ends it.
    #[test]
    fn a_lapse_run_ends_once_no_seat_is_lapsed() {
        let mut tracker = Tracker::default();
        let none = HashSet::new();
        assert!(
            matches!(
                evaluate(&mut tracker, &[(UNSENT, 4)], &none, 5, VIEW_LAG_FRAMES),
                Some(Lapse::Lapsed(_))
            ),
            "lapse_unreported: the seat lapsed at epoch 5"
        );
        assert_eq!(
            evaluate(&mut tracker, &[], &none, 6, VIEW_LAG_FRAMES),
            None,
            "lapse_end_on_unread_view: an empty view does not end the run"
        );
        assert_eq!(
            evaluate(&mut tracker, &[(UNSENT, 6)], &none, 6, VIEW_LAG_FRAMES - 1),
            None,
            "lapse_end_before_view: the view may still trail the boundary"
        );
        assert_eq!(
            evaluate(&mut tracker, &[(UNSENT, 6)], &none, 6, VIEW_LAG_FRAMES),
            Some(Lapse::Ended { since_epoch: 5 }),
            "lapse_end_unreported: the seat renewed, so the run ends"
        );
        assert_eq!(
            evaluate(&mut tracker, &[(UNSENT, 6)], &none, 6, VIEW_LAG_FRAMES + 1),
            None,
            "lapse_reported_when_renewed: once, at the end"
        );
        assert!(
            matches!(
                evaluate(&mut tracker, &[(UNSENT, 6)], &none, 7, VIEW_LAG_FRAMES),
                Some(Lapse::Lapsed(Lapsed { since_epoch: 7, .. }))
            ),
            "lapse_unreported: a new run starts at its own epoch"
        );
    }

    /// Seats renewed in time are never reported, and the missed-renewal
    /// report is unchanged beside the lapse check.
    #[test]
    fn a_seat_renewed_in_time_is_never_reported_lapsed() {
        let mut tracker = Tracker::default();
        tracker.submitted(RENEWED, 5, 3, 3_580);
        let seats: Vec<(&[u8], u64)> = vec![(RENEWED, 5), (UNSENT, 5)];
        for frames_into_epoch in [0, VIEW_LAG_FRAMES, LENGTH - 1] {
            assert_eq!(
                evaluate(&mut tracker, &seats, &HashSet::new(), 5, frames_into_epoch),
                None,
                "lapse_reported_when_renewed: no seat lapsed"
            );
        }
        tracker.submitted(PUBLISHED, 6, 3, 4_300);
        let (_, missed) = tracker.observed(&[(PUBLISHED, 5)], 6, VIEW_LAG_FRAMES, LENGTH);
        assert_eq!(missed.len(), 1, "a missed renewal is still reported");
    }

    fn allocation(
        filter: &[u8],
        status: quil_types::consensus::ProverStatus,
        epoch: u64,
    ) -> quil_types::consensus::ProverAllocationInfo {
        quil_types::consensus::ProverAllocationInfo {
            status,
            confirmation_filter: filter.to_vec(),
            rejection_filter: Vec::new(),
            join_frame_number: 0,
            leave_frame_number: 0,
            pause_frame_number: 0,
            resume_frame_number: 0,
            kick_frame_number: 0,
            join_confirm_frame_number: 0,
            join_reject_frame_number: 0,
            leave_confirm_frame_number: 0,
            leave_reject_frame_number: 0,
            last_active_frame_number: 0,
            last_signed_frame_number: 0,
            epoch,
            ring: 0,
            vertex_address: Vec::new(),
        }
    }

    /// Only an Active data-shard seat whose registration ends before the
    /// frame's epoch is lapsed; the seats that renew are those read Active or
    /// lapsed.
    #[test]
    fn the_lapsed_seats_are_the_active_seats_registered_short_of_the_epoch() {
        use quil_types::consensus::ProverStatus;
        let frame = quil_types::consensus::epoch_start_frame(5) + 20;
        let mut deferred = allocation(&[6u8; 3], ProverStatus::Active, 0);
        deferred.join_confirm_frame_number = frame - 10;
        let allocations = vec![
            allocation(UNSENT, ProverStatus::Active, 4),
            allocation(RENEWED, ProverStatus::Active, 5),
            allocation(AWAITED, ProverStatus::Leaving, 3),
            allocation(WITHHELD, ProverStatus::Paused, 3),
            allocation(&[], ProverStatus::Active, 0),
            deferred,
        ];
        assert_eq!(
            lapsed_seats(&allocations, frame),
            (vec![(UNSENT, 4)], 2),
            "lapsed_seats_misread: only the stale Active seat lapsed, of two renewing"
        );
    }
}
