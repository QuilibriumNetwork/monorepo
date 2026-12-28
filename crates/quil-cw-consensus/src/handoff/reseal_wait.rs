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
//! to repeat, of which an online member learns within a message's delay,
//! whether or not it holds the seal's body. So the caps of a quorum online at
//! that notarization end together, and the next live leader's seal passes: such
//! a committee of any size, its GLOBAL view standing still, closes within the
//! cap and two leader turns, and one leader timeout more for each offline
//! leader in a row. A member that was offline then, or whose process has
//! started again since, counts from when it learns of the notarization, else
//! from its own first turn or vote; a committee that needs it may wait that
//! much longer. So may one that needs a member that held no body of the two or
//! more seals in a row before the one it is first asked to repeat: a seal names
//! only the one it repeats, so that member counts from the second-last, up to
//! about one cap late.

use std::collections::VecDeque;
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

/// Notarizations without a body remembered at once, in one session and in
/// all. A session's seals are its last blocks, so its newest ones suffice.
const BODILESS_OF_SESSION: usize = 4;
const BODILESS: usize = BODILESS_OF_SESSION * WAITS;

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

impl Uncarried {
    /// A split's or merge's checkpoint at `frame` whose frames cannot be read
    /// for now: they are taken to hold requests, for the wait's cap at most.
    pub const fn unread(frame: u64) -> Self {
        Self {
            requested: frame,
            executed: 0,
            global: 0,
            expires: u64::MAX,
        }
    }

    /// Whether this is [`Self::unread`], whose numbers were not read.
    pub const fn is_unread(&self) -> bool {
        self.expires == u64::MAX
    }
}

/// What a repeated seal of the checkpoint would leave behind, or
/// [`Uncarried::unread`] while an error that passes hides it; `None` when it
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

impl Wait {
    /// Count from `noted`, if it is earlier.
    fn count_from(&mut self, noted: Option<Duration>) {
        self.since = noted.map_or(self.since, |noted| self.since.min(noted));
    }
}

/// A block that was notarized while this member held no body of it.
struct Bodiless {
    session: [u8; 32],
    view: u64,
    digest: Digest,
    at: Duration,
}

impl Bodiless {
    /// Whether a seal of `checkpoint` that names the view `named` repeats this
    /// block. A first seal names the view of the checkpoint's own frame, which
    /// is no seal.
    fn repeated_by(&self, named: u64, checkpoint: &Checkpoint) -> bool {
        self.view == named && self.digest.0 != checkpoint.digest
    }
}

/// When the wait for each checkpoint started: at the notarization of a seal
/// that names it ([`Self::seal_notarized`]), else when this member was first
/// asked to repeat one. Kept outside the proposer, which every start of a
/// session's host builds anew, so a host started again resumes its wait.
pub struct ResealWaits {
    now: Box<dyn Fn() -> Duration + Send + Sync>,
    waits: Mutex<Vec<Wait>>,
    /// Oldest first.
    bodiless: Mutex<VecDeque<Bodiless>>,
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
            bodiless: Mutex::default(),
        }
    }

    /// A block with the body `bytes`, if this member holds it, was notarized
    /// at `view` under `digest` in `session`. If it is a seal of that session,
    /// the next leader must repeat it unless it finalizes: its wait starts
    /// now, unless it already runs or the seal repeats one noted earlier
    /// without its body. Without the body the time is kept by the view and
    /// the digest, until a seal that repeats this one is notarized, or this
    /// member is asked to repeat this one or that one ([`Self::judge`]).
    pub fn seal_notarized(
        &self,
        session: [u8; 32],
        view: u64,
        digest: &Digest,
        bytes: Option<&[u8]>,
    ) {
        let Some(bytes) = bytes else {
            self.note_bodiless(session, view, *digest);
            return;
        };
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
        let checkpoint = &seal.checkpoint;
        let noted = self.noted_at(session, |block| {
            block.repeated_by(checkpoint.view, checkpoint)
        });
        let mut waits = self.waits.lock().unwrap_or_else(|e| e.into_inner());
        Self::started(&mut waits, session, checkpoint, now).count_from(noted);
    }

    fn note_bodiless(&self, session: [u8; 32], view: u64, digest: Digest) {
        let at = (self.now)();
        let mut noted = self.bodiless.lock().unwrap_or_else(|e| e.into_inner());
        let own = || noted.iter().filter(|block| block.session == session);
        if own().any(|block| block.digest == digest) {
            return;
        }
        if own().count() >= BODILESS_OF_SESSION {
            let oldest = noted.iter().position(|block| block.session == session);
            noted.remove(oldest.expect("counted"));
        } else if noted.len() >= BODILESS {
            noted.pop_front();
        }
        noted.push_back(Bodiless {
            session,
            view,
            digest,
            at,
        });
    }

    /// When the first block of `session` that `which` names was notarized, if
    /// without its body here.
    fn noted_at(&self, session: [u8; 32], which: impl Fn(&Bodiless) -> bool) -> Option<Duration> {
        let noted = self.bodiless.lock().unwrap_or_else(|e| e.into_inner());
        noted
            .iter()
            .filter(|block| block.session == session && which(block))
            .map(|block| block.at)
            .min()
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

    /// Whether a repetition of `seal`, a notarized seal of `checkpoint` that
    /// names the view `named`, waits: `Ok` while it does, and `Err` once it no
    /// longer does, with what to report the first time.
    fn judge(
        &self,
        session: [u8; 32],
        seal: &Digest,
        named: u64,
        checkpoint: &Checkpoint,
        uncarried: Uncarried,
    ) -> Result<(), Option<EndedWait>> {
        let now = (self.now)();
        let noted = self.noted_at(session, |block| {
            block.digest == *seal || block.repeated_by(named, checkpoint)
        });
        let mut waits = self.waits.lock().unwrap_or_else(|e| e.into_inner());
        let wait = Self::started(&mut waits, session, checkpoint, now);
        wait.count_from(noted);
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
    /// What a repeated seal of `checkpoint` waits for now, if it does. The
    /// seal it repeats, `context`'s parent, names the view `named`.
    pub(super) fn pending(
        &self,
        session: [u8; 32],
        context: ProposalContext,
        named: u64,
        checkpoint: &Checkpoint,
    ) -> Option<Uncarried> {
        let uncarried = (self.uncarried)(context, checkpoint)?;
        let judged = self
            .waits
            .judge(session, &context.parent, named, checkpoint, uncarried);
        match judged {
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

    /// The seal to repeat, where no notarization of it was noted.
    fn unnoted() -> Digest {
        digest_from_identity([0xee; 32])
    }

    /// More checkpoints than are remembered: the one still asked about keeps
    /// its start, and the memory stays bounded.
    #[test]
    fn a_wait_in_use_outlives_the_others() {
        let clock = Arc::new(AtomicU64::new(0));
        let read = clock.clone();
        let waits =
            ResealWaits::with_clock(move || Duration::from_secs(read.load(Ordering::Relaxed)));
        assert_eq!(
            waits.judge([9; 32], &unnoted(), 1, &checkpoint(0), LEFT),
            Ok(())
        );
        for frame in 1..=2 * WAITS as u64 {
            clock.fetch_add(1, Ordering::Relaxed);
            assert_eq!(
                waits.judge([8; 32], &unnoted(), 1, &checkpoint(frame), LEFT),
                Ok(())
            );
            assert_eq!(
                waits.judge([9; 32], &unnoted(), 1, &checkpoint(0), LEFT),
                Ok(())
            );
            assert!(waits.waits.lock().unwrap().len() <= WAITS);
        }
        clock.store(RESEAL_WAIT_CAP.as_secs(), Ordering::Relaxed);
        let ended = waits.judge([9; 32], &unnoted(), 1, &checkpoint(0), LEFT);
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
                waits.seal_notarized([9; 32], 2, digest, Some(bytes));
            }
            clock.store(cap - 1, Ordering::Relaxed);
            assert_eq!(
                waits.judge([9; 32], &unnoted(), 1, &checkpoint(3), LEFT),
                Ok(()),
                "{name}"
            );
            clock.store(cap, Ordering::Relaxed);
            let ended = waits
                .judge([9; 32], &unnoted(), 1, &checkpoint(3), LEFT)
                .is_err();
            assert_eq!(ended, capped, "{name}");
        }
    }

    /// A seal notarized without its body here counts from the first report of
    /// it, once this member is asked to repeat it: by its digest and session.
    #[test]
    fn the_cap_counts_from_a_notarization_without_the_body() {
        let cap = RESEAL_WAIT_CAP.as_secs();
        let (seal, other) = ([1; 32], [2; 32]);
        for (name, session, digest, capped) in [
            ("the seal", [9; 32], seal, true),
            ("another block", [9; 32], other, false),
            ("another session's", [8; 32], seal, false),
        ] {
            let clock = Arc::new(AtomicU64::new(0));
            let read = clock.clone();
            let waits =
                ResealWaits::with_clock(move || Duration::from_secs(read.load(Ordering::Relaxed)));
            for second in [0, cap / 2] {
                clock.store(second, Ordering::Relaxed);
                waits.seal_notarized(session, 2, &digest_from_identity(digest), None);
            }
            let judge = |second: u64| {
                clock.store(second, Ordering::Relaxed);
                let seal = digest_from_identity(seal);
                waits.judge([9; 32], &seal, 1, &checkpoint(3), LEFT)
            };
            assert_eq!(judge(cap - 1), Ok(()), "{name}");
            assert_eq!(judge(cap).is_err(), capped, "{name}");
        }
    }

    /// A seal notarized without its body here also starts the wait of a seal
    /// that repeats it, which names its view: once that seal is notarized with
    /// its body, or once this member is asked to repeat it. The checkpoint's
    /// own frame, whose view a first seal names, starts none.
    #[test]
    fn the_cap_counts_from_the_noted_seal_that_a_later_one_repeats() {
        let cap = RESEAL_WAIT_CAP.as_secs();
        let repeating = Seal {
            request: [4; 32],
            session: [9; 32],
            view: 3,
            checkpoint: Checkpoint {
                view: 2,
                ..checkpoint(3)
            },
        };
        let (digest, bytes) = (digest_from_identity(repeating.digest()), repeating.encode());
        let (seal, frame) = ([1; 32], checkpoint(3).digest);
        for (name, session, view, noted, capped) in [
            ("the repeated seal", [9; 32], 2, seal, true),
            ("a block at another view", [9; 32], 1, seal, false),
            ("another session's block", [8; 32], 2, seal, false),
            ("the checkpoint's own frame", [9; 32], 2, frame, false),
        ] {
            for told in [true, false] {
                let clock = Arc::new(AtomicU64::new(0));
                let read = clock.clone();
                let waits = ResealWaits::with_clock(move || {
                    Duration::from_secs(read.load(Ordering::Relaxed))
                });
                waits.seal_notarized(session, view, &digest_from_identity(noted), None);
                clock.store(cap / 2, Ordering::Relaxed);
                // Told of it, the wait needs no name when it is judged.
                let named = if told {
                    waits.seal_notarized([9; 32], 3, &digest, Some(&bytes));
                    3
                } else {
                    2
                };
                let judge = |second: u64| {
                    clock.store(second, Ordering::Relaxed);
                    waits.judge([9; 32], &digest, named, &checkpoint(3), LEFT)
                };
                assert_eq!(judge(cap - 1), Ok(()), "{name}, told {told}");
                assert_eq!(judge(cap).is_err(), capped, "{name}, told {told}");
            }
        }
    }

    /// The notarizations noted without a body stay bounded: a session's oldest
    /// makes room for its own, and no other session's.
    #[test]
    fn noted_notarizations_stay_bounded() {
        let waits = ResealWaits::with_clock(|| Duration::ZERO);
        let digest = |n: u64| {
            let mut digest = [0; 32];
            digest[..8].copy_from_slice(&n.to_be_bytes());
            digest_from_identity(digest)
        };
        let noted = |session: [u8; 32]| {
            let first = waits.noted_at(session, |block| block.digest == digest(0));
            first.is_some()
        };
        let count = || waits.bodiless.lock().unwrap().len();
        waits.seal_notarized([9; 32], 2, &digest(0), None);
        for block in 0..2 * BODILESS as u64 {
            waits.seal_notarized([8; 32], 2, &digest(block), None);
        }
        assert_eq!(count(), 1 + BODILESS_OF_SESSION, "one session's");
        assert!(noted([9; 32]) && !noted([8; 32]), "its own made room");
        for session in 0..2 * BODILESS as u64 {
            waits.seal_notarized(digest(session).0, 2, &digest(0), None);
        }
        assert_eq!(count(), BODILESS, "all sessions'");
        assert!(!noted([9; 32]) && noted(digest(2 * BODILESS as u64 - 1).0));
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
            let pending = || wait.pending([9; 32], context, 1, &checkpoint(3));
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
