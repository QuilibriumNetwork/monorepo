//! The wait of a repeated split or merge seal for its shard's last frames.
//!
//! Archives move a shard only through the ordinary headers GLOBAL executes.
//! A first seal names its data frame's own view, and that frame's header still
//! counts after it. A repeated seal names a later view: once GLOBAL executes
//! it, no header of the closed session does, and requests in frames GLOBAL had
//! not executed by then reach no archive. So a member neither proposes nor
//! votes for a repeated seal while such a frame is above GLOBAL's executed
//! tip. The wait is this member's own: it changes no message, stored format
//! or validity rule.
//!
//! Its longest, [`RESEAL_WAIT_CAP`], counts from the notarization of the seal
//! to repeat, which every member learns within a message's delay. The members
//! that voted for that seal hold its body, so a quorum's caps end together
//! and the next live leader's seal passes: a committee of any size whose
//! GLOBAL view stands still closes within the cap and two leader turns. A
//! member without the body counts from its own first turn or vote.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{Checkpoint, Seal};
use crate::adapters::{Digest, ProposalContext};

/// How long after a seal's notarization one member keeps back a repeated seal
/// of its checkpoint, whatever its GLOBAL view shows: the end for a member
/// whose view does not move.
pub const RESEAL_WAIT_CAP: Duration = Duration::from_secs(10 * 60);

/// How often a waiting turn or vote asks again.
pub const RESEAL_WAIT_POLL: Duration = Duration::from_secs(1);

/// Checkpoints whose waits are remembered at once.
const WAITS: usize = 256;

/// What a repeated seal of a checkpoint would leave behind, as this member
/// sees GLOBAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uncarried {
    /// The highest frame with requests, up to the checkpoint's, that is above
    /// GLOBAL's executed tip.
    pub requested: u64,
    /// GLOBAL's executed tip of the session.
    pub executed: u64,
    /// The newest GLOBAL frame this member knows of.
    pub global: u64,
    /// The first GLOBAL frame the checkpoint frame's own header can no longer
    /// ride, by that header's anchor.
    pub expires: u64,
}

/// What a repeated seal of the checkpoint would leave behind; `None` when it
/// need not wait: nothing is left, the session closes for a membership change,
/// or the checkpoint's anchor is missing or cannot be read.
pub type UncarriedProbe =
    Arc<dyn Fn(ProposalContext, &Checkpoint) -> Option<Uncarried> + Send + Sync>;

/// Why a wait ended with frames still above the executed tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitEnd {
    /// GLOBAL reached [`Uncarried::expires`].
    Expired,
    /// [`RESEAL_WAIT_CAP`] passed since the wait's start ([`ResealWaits`]).
    Capped,
}

/// A wait that ended with frames still above the executed tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndedWait {
    pub checkpoint: u64,
    pub uncarried: Uncarried,
    pub waited: Duration,
    pub end: WaitEnd,
}

/// Told once per checkpoint of a wait that ended with frames left behind.
pub type EndedWaitReport = Arc<dyn Fn(&EndedWait) + Send + Sync>;

struct Wait {
    session: [u8; 32],
    frame: u64,
    digest: [u8; 32],
    since: Duration,
    asked: Duration,
    reported: bool,
}

/// When the wait for each checkpoint started: at the notarization of a seal
/// that names it ([`Self::seal_notarized`]), else when this member was first
/// asked to repeat one. Kept outside the proposer, which every start of a
/// session's host builds anew, so a host started again resumes its wait.
pub struct ResealWaits {
    now: Box<dyn Fn() -> Duration + Send + Sync>,
    waits: Mutex<Vec<Wait>>,
}

impl Default for ResealWaits {
    fn default() -> Self {
        let start = Instant::now();
        Self::with_clock(move || start.elapsed())
    }
}

impl ResealWaits {
    /// Timed by `now`, a clock that never goes back.
    pub fn with_clock(now: impl Fn() -> Duration + Send + Sync + 'static) -> Self {
        Self {
            now: Box::new(now),
            waits: Mutex::default(),
        }
    }

    /// A block with the body `bytes` was notarized under `digest` in
    /// `session`. If it is a seal of that session, the next leader must repeat
    /// it unless it finalizes: its wait starts now, unless it already runs.
    pub fn seal_notarized(&self, session: [u8; 32], digest: &Digest, bytes: &[u8]) {
        if !Seal::is_encoding(bytes) {
            return;
        }
        let Ok(seal) = Seal::decode(bytes) else {
            return;
        };
        if seal.session != session || seal.digest() != digest.0 {
            return;
        }
        let now = (self.now)();
        let mut waits = self.waits.lock().unwrap_or_else(|e| e.into_inner());
        Self::started(&mut waits, session, &seal.checkpoint, now);
    }

    /// The wait for `checkpoint`, started `now` unless it is known.
    fn started<'a>(
        waits: &'a mut Vec<Wait>,
        session: [u8; 32],
        checkpoint: &Checkpoint,
        now: Duration,
    ) -> &'a mut Wait {
        let known = waits.iter().position(|wait| {
            wait.session == session
                && wait.frame == checkpoint.frame
                && wait.digest == checkpoint.digest
        });
        let index = known.unwrap_or_else(|| {
            if waits.len() >= WAITS {
                let idle = (0..waits.len()).min_by_key(|index| waits[*index].asked);
                waits.swap_remove(idle.expect("not empty"));
            }
            waits.push(Wait {
                session,
                frame: checkpoint.frame,
                digest: checkpoint.digest,
                since: now,
                asked: now,
                reported: false,
            });
            waits.len() - 1
        });
        let wait = &mut waits[index];
        wait.asked = now;
        wait
    }

    /// Whether a repeated seal of `checkpoint` waits: `Ok` while it does, and
    /// `Err` once it no longer does, with what to report the first time.
    fn judge(
        &self,
        session: [u8; 32],
        checkpoint: &Checkpoint,
        uncarried: Uncarried,
    ) -> Result<(), Option<EndedWait>> {
        let now = (self.now)();
        let mut waits = self.waits.lock().unwrap_or_else(|e| e.into_inner());
        let wait = Self::started(&mut waits, session, checkpoint, now);
        let waited = now.saturating_sub(wait.since);
        let end = if uncarried.global >= uncarried.expires {
            WaitEnd::Expired
        } else if waited >= RESEAL_WAIT_CAP {
            WaitEnd::Capped
        } else {
            return Ok(());
        };
        let first = !std::mem::replace(&mut wait.reported, true);
        Err(first.then_some(EndedWait {
            checkpoint: checkpoint.frame,
            uncarried,
            waited,
            end,
        }))
    }
}

/// How a member waits before it repeats a seal
/// ([`super::automaton::HandoffProposer::with_reseal_wait`]).
#[derive(Clone)]
pub struct ResealWait {
    pub uncarried: UncarriedProbe,
    pub waits: Arc<ResealWaits>,
    pub report: EndedWaitReport,
}

impl ResealWait {
    /// What a repeated seal of `checkpoint` waits for now, if it does.
    pub(super) fn pending(
        &self,
        session: [u8; 32],
        context: ProposalContext,
        checkpoint: &Checkpoint,
    ) -> Option<Uncarried> {
        let uncarried = (self.uncarried)(context, checkpoint)?;
        match self.waits.judge(session, checkpoint, uncarried) {
            Ok(()) => Some(uncarried),
            Err(ended) => {
                if let Some(ended) = ended {
                    (self.report)(&ended);
                }
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::digest_from_identity;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn checkpoint(frame: u64) -> Checkpoint {
        Checkpoint {
            frame,
            view: 1,
            digest: [frame as u8; 32],
            state_roots: [[0; 32]; 4],
            history_root: [0; 32],
        }
    }

    const LEFT: Uncarried = Uncarried {
        requested: 3,
        executed: 0,
        global: 5,
        expires: 16,
    };

    /// More checkpoints than are remembered: the one still asked about keeps
    /// its start, and the memory stays bounded.
    #[test]
    fn a_wait_in_use_outlives_the_others() {
        let clock = Arc::new(AtomicU64::new(0));
        let read = clock.clone();
        let waits =
            ResealWaits::with_clock(move || Duration::from_secs(read.load(Ordering::Relaxed)));
        assert_eq!(waits.judge([9; 32], &checkpoint(0), LEFT), Ok(()));
        for frame in 1..=2 * WAITS as u64 {
            clock.fetch_add(1, Ordering::Relaxed);
            assert_eq!(waits.judge([8; 32], &checkpoint(frame), LEFT), Ok(()));
            assert_eq!(waits.judge([9; 32], &checkpoint(0), LEFT), Ok(()));
            assert!(waits.waits.lock().unwrap().len() <= WAITS);
        }
        clock.store(RESEAL_WAIT_CAP.as_secs(), Ordering::Relaxed);
        let ended = waits.judge([9; 32], &checkpoint(0), LEFT);
        assert_eq!(
            ended.unwrap_err().map(|ended| (ended.end, ended.waited)),
            Some((WaitEnd::Capped, RESEAL_WAIT_CAP))
        );
    }

    /// The cap counts from the notarization of the session's own seal, once: a
    /// repeated seal of the checkpoint does not start it anew, and neither
    /// another session's seal nor bytes the digest does not name start it.
    #[test]
    fn the_cap_counts_from_the_notarized_seal() {
        let seal = |session: [u8; 32], view: u64| Seal {
            request: [4; 32],
            session,
            view,
            checkpoint: Checkpoint {
                view: view - 1,
                ..checkpoint(3)
            },
        };
        let named = |seal: &Seal| (digest_from_identity(seal.digest()), seal.encode());
        let (first, again, other) = (
            named(&seal([9; 32], 2)),
            named(&seal([9; 32], 3)),
            named(&seal([8; 32], 2)),
        );
        let cap = RESEAL_WAIT_CAP.as_secs();
        for (name, reports, capped) in [
            ("a seal", vec![(0, &first.0, &first.1)], true),
            (
                "and its repetition",
                vec![(0, &first.0, &first.1), (cap / 2, &again.0, &again.1)],
                true,
            ),
            ("another session's", vec![(0, &other.0, &other.1)], false),
            ("another digest", vec![(0, &again.0, &first.1)], false),
        ] {
            let clock = Arc::new(AtomicU64::new(0));
            let read = clock.clone();
            let waits =
                ResealWaits::with_clock(move || Duration::from_secs(read.load(Ordering::Relaxed)));
            for (second, digest, bytes) in reports {
                clock.store(second, Ordering::Relaxed);
                waits.seal_notarized([9; 32], digest, bytes);
            }
            clock.store(cap - 1, Ordering::Relaxed);
            assert_eq!(waits.judge([9; 32], &checkpoint(3), LEFT), Ok(()), "{name}");
            clock.store(cap, Ordering::Relaxed);
            let ended = waits.judge([9; 32], &checkpoint(3), LEFT).is_err();
            assert_eq!(ended, capped, "{name}");
        }
    }

    /// The first of three ends lets the seal be repeated: nothing left above
    /// the tip, which reports nothing; the header's window; the cap. The last
    /// two are reported once, however often the member asks again.
    #[test]
    fn each_end_releases_the_wait_and_only_two_are_reported() {
        let context = ProposalContext {
            epoch: 1,
            view: 9,
            parent_view: 8,
            parent: crate::adapters::digest_from_identity([1; 32]),
            leader: None,
        };
        let passed = Uncarried {
            global: LEFT.expires,
            ..LEFT
        };
        let before = Uncarried {
            global: LEFT.expires - 1,
            ..LEFT
        };
        let cap = RESEAL_WAIT_CAP.as_secs();
        for (name, asked, second, end) in [
            ("carried", None, cap - 1, None),
            ("window", Some(passed), cap - 1, Some(WaitEnd::Expired)),
            ("cap", Some(before), cap, Some(WaitEnd::Capped)),
        ] {
            let seconds = Arc::new(AtomicU64::new(0));
            let shown = Arc::new(Mutex::new(Some(before)));
            let reports = Arc::new(Mutex::new(Vec::new()));
            let (read, view, told) = (seconds.clone(), shown.clone(), reports.clone());
            let wait = ResealWait {
                uncarried: Arc::new(move |_, _| *view.lock().unwrap()),
                waits: Arc::new(ResealWaits::with_clock(move || {
                    Duration::from_secs(read.load(Ordering::Relaxed))
                })),
                report: Arc::new(move |ended: &EndedWait| told.lock().unwrap().push(*ended)),
            };
            let pending = || wait.pending([9; 32], context, &checkpoint(3));
            for second in [0, cap - 1] {
                seconds.store(second, Ordering::Relaxed);
                assert_eq!(pending(), Some(before), "{name}: at {second} s");
            }
            assert!(reports.lock().unwrap().is_empty());
            *shown.lock().unwrap() = asked;
            seconds.store(second, Ordering::Relaxed);
            for _ in 0..3 {
                assert_eq!(pending(), None, "{name}: the wait is over");
            }
            let told: Vec<_> = reports.lock().unwrap().iter().map(|e| e.end).collect();
            assert_eq!(told, end.into_iter().collect::<Vec<_>>(), "{name}");
        }
    }
}
