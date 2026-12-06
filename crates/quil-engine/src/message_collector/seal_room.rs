//! When the active provers' share of held storage epoch proofs next frees
//! room, for the senders it refuses ([`SealDrains`]).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Drains remembered: the gaps between them give the share's pace.
const SEAL_DRAINS_KEPT: usize = 8;

/// The longest a refused sender is told to wait for room
/// ([`SealDrains::room_in`]). A gap between drains longer than this is a
/// lull between epoch waves, not the share's pace: an archive leading one
/// GLOBAL frame in four at mainnet's pace (18.5-23 s each, 2026-11-23)
/// frees its share every 74-92 s while a wave fills it. A sender resting
/// this long sends again before room kept for its proof frees
/// ([`super::SEAL_WAIT_STALE`]).
pub const SEAL_ROOM_HINT_MOST: Duration = Duration::from_secs(120);

/// When finalized frames freed room in the active provers' share: a frame
/// carrying the proofs it held frees their room, where evictions free room
/// only for a proof due sooner ([`super::evict_later_seals`]). A held
/// proof rides only this node's proposals, and other archives' frames carry
/// few of its copies, so the share drains about once per frame this node
/// leads.
/// Until 2026-12-05 refused senders were told nothing of it and sent again
/// every 12-15 s: about 88,000 refused sends to four archives in one
/// epoch's proof wave (2026-12-05).
#[derive(Default)]
pub(super) struct SealDrains {
    at: VecDeque<Instant>,
}

impl SealDrains {
    /// A finalized frame freed `freed` bytes of the share at `now`. A frame
    /// freeing less than [`super::SEAT_DENSITY_MIN_BYTES`] (half the
    /// lightest member's proof) carried only copies other archives took and
    /// does not count.
    pub(super) fn note(&mut self, now: Instant, freed: usize) {
        if freed < super::SEAT_DENSITY_MIN_BYTES {
            return;
        }
        if self.at.len() == SEAL_DRAINS_KEPT {
            self.at.pop_front();
        }
        self.at.push_back(now);
    }

    /// How long from `now` until the share's next drain is due: the last
    /// drain plus the shorter middle gap between the drains remembered
    /// (gaps over [`SEAL_ROOM_HINT_MOST`] left out), zero once it is due,
    /// at most [`SEAL_ROOM_HINT_MOST`]. `None` without a gap to go by.
    pub(super) fn room_in(&self, now: Instant) -> Option<Duration> {
        let mut gaps: Vec<Duration> = self
            .at
            .iter()
            .zip(self.at.iter().skip(1))
            .map(|(earlier, later)| later.saturating_duration_since(*earlier))
            .filter(|gap| *gap <= SEAL_ROOM_HINT_MOST)
            .collect();
        gaps.sort_unstable();
        let gap = *gaps.get(gaps.len().checked_sub(1)? / 2)?;
        let last = *self.at.back()?;
        Some(
            (last + gap)
                .saturating_duration_since(now)
                .min(SEAL_ROOM_HINT_MOST),
        )
    }
}
