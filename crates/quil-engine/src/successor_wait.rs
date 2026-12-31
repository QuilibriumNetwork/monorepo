//! A worker's way into its shard's next committee session: the view of
//! GLOBAL it asks for while its sealed session awaits a successor
//! ([`SuccessorAsk`]), and how long each step took ([`SessionStart`]).

use std::sync::Arc;
use std::time::{Duration, Instant};

use quil_cw_consensus::handoff::Session;
use quil_execution::global_intrinsic::handoff::{self, schedule};
use quil_types::error::Result;

use crate::global_view_refresh::{next_pass, Reached, Reason, ViewRefresh};
use crate::seal_follow::{successor_pull_through, SEAL_LANDS_WITHIN};

/// The committed view that can show a closing session's successor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SuccessorAsk {
    /// GLOBAL activates it in the frame that records the seal, as for a split
    /// or a merge: a view through this frame, asked for again each
    /// [`crate::global_view_refresh::SUCCESSOR_INTERVAL`].
    SealFrame { through: u64 },
    /// GLOBAL activates it at a session pass, as for a membership change: the
    /// first pass from `landing`, the frame the seal lands by, that the
    /// committed view at `view` does not hold, then each pass after it.
    Pass { view: u64, landing: u64 },
}

impl SuccessorAsk {
    /// What `session`'s successor on `shard` waits for, by this node's
    /// committed view in `global`, with GLOBAL's header at `head` and this
    /// member's last seal copy sent at `published`. An unreadable view, or
    /// one that names no closing request, says nothing of a pass.
    pub(crate) fn of(
        global: Option<&Arc<quil_hypergraph::HypergraphCrdt>>,
        session: &Session,
        shard: &[u8],
        head: u64,
        published: Option<u64>,
    ) -> Self {
        let closing =
            global.and_then(|global| MembershipClosing::read(global, session, shard, head).ok()?);
        Self::after(closing, head, published)
    }

    /// [`Self::of`], from what the committed view shows of a membership change.
    fn after(closing: Option<MembershipClosing>, head: u64, published: Option<u64>) -> Self {
        match closing {
            None => Self::SealFrame {
                through: successor_pull_through(head, published),
            },
            // Once the view shows the seal, the next pass it lacks decides.
            Some(MembershipClosing { view, sealed: true }) => Self::Pass { view, landing: 0 },
            Some(MembershipClosing { view, .. }) => Self::Pass {
                view,
                landing: published.map_or(0, |frame| frame.saturating_add(SEAL_LANDS_WITHIN)),
            },
        }
    }

    /// Ask `refresh` for it, for the worker of `shard`.
    pub(crate) fn send(self, refresh: &ViewRefresh, shard: &[u8], now: Instant) -> bool {
        match self {
            Self::SealFrame { through } => {
                refresh.request(Reason::SealedSessionAwaitsSuccessor, through, now)
            }
            Self::Pass { view, landing } => refresh.request_pass(shard, view, landing),
        }
    }
}

/// A session closing for a membership change, whose successor GLOBAL seats
/// only at a session pass, in the committed view at `view`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MembershipClosing {
    view: u64,
    /// Whether that view shows its seal.
    sealed: bool,
}

impl MembershipClosing {
    fn read(
        global: &Arc<quil_hypergraph::HypergraphCrdt>,
        session: &Session,
        shard: &[u8],
        head: u64,
    ) -> Result<Option<Self>> {
        if head < handoff::seal_successor_eligibility_frame() {
            return Ok(None);
        }
        let view = handoff::CommittedView::capture(global)?;
        let handoff::Status::Sealing(id) = handoff::status(&view, &session.id()?)? else {
            return Ok(None);
        };
        if !handoff::request(&view, &id)?
            .is_some_and(|request| schedule::membership_request(&request, shard))
        {
            return Ok(None);
        }
        Ok(Some(Self {
            view: view.frame(),
            sealed: schedule::seal_submitted(&view, session)?,
        }))
    }
}

/// How often a member that has not voted in its session says where its start
/// stands.
const REPORT_EVERY: Duration = Duration::from_secs(60);

/// What a member's start in a session waits on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    /// The committed view of GLOBAL that shows the session.
    View,
    /// The state the session starts from.
    State,
    /// The outgoing history of that state.
    History,
    /// The shard's consensus topics.
    Connections,
    /// Its consensus host runs, and it has not voted yet.
    StartWait,
}

const PHASES: usize = 5;

/// A member's start in one session.
#[derive(Debug)]
struct Starting {
    generation: u64,
    /// Whether the member sat in the session before; `None` when unknown.
    retained: Option<bool>,
    phase: Phase,
    since: Instant,
    spent: [Duration; PHASES],
    reported: Instant,
}

/// A closing session's successor this worker waited for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Awaited {
    generation: u64,
    ask: SuccessorAsk,
}

/// Where a member's start stands ([`SessionStart::report`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StartReport {
    pub generation: u64,
    pub retained: Option<bool>,
    spent: [Duration; PHASES],
}

impl StartReport {
    pub(crate) fn secs(&self, phase: Phase) -> u64 {
        self.spent[phase as usize].as_secs()
    }
}

/// How the awaited successor's view came ([`SessionStart::hosted`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ViewArrival {
    /// The session pass that seated the successor: the first from the seal's
    /// landing past the last view without it. `None` where it activated with the seal.
    pub pass: Option<u64>,
    /// From the header after that pass to the pull's start.
    pub header_to_pull: Option<Duration>,
    /// From that header to the start of the session.
    pub header_to_start: Option<Duration>,
    pub pull_reason: &'static str,
    pub pull: Option<Duration>,
}

/// This worker's way into its shard's sessions.
#[derive(Debug, Default)]
pub(crate) struct SessionStart {
    awaited: Option<Awaited>,
    starting: Option<Starting>,
    /// The latest generation this member voted in.
    voted: Option<u64>,
    /// When it began to wait for its consensus topics, and how long the wait
    /// took; counted to the first session that starts.
    connecting: Option<Instant>,
    connected_after: Duration,
}

impl SessionStart {
    pub(crate) fn connecting(&mut self, now: Instant) {
        self.connecting = Some(now);
    }

    pub(crate) fn connected(&mut self, now: Instant) {
        if let Some(since) = self.connecting.take() {
            self.connected_after = now.saturating_duration_since(since);
        }
    }

    /// The worker, a member of the closing session of `generation` or not
    /// (`retained`), asks for the view that shows its successor.
    pub(crate) fn awaits(
        &mut self,
        generation: u64,
        retained: bool,
        ask: SuccessorAsk,
        now: Instant,
    ) {
        self.awaited = Some(Awaited { generation, ask });
        self.enter(generation.saturating_add(1), Phase::View, now);
        if let Some(starting) = &mut self.starting {
            starting.retained = Some(retained);
        }
    }

    /// Whether the start of `generation` still lacks whether this member sat
    /// in the session before.
    pub(crate) fn unknown_seat(&self, generation: u64) -> bool {
        self.voted != Some(generation)
            && !self.starting.as_ref().is_some_and(|starting| {
                starting.generation == generation && starting.retained.is_some()
            })
    }

    pub(crate) fn seat(&mut self, retained: Option<bool>) {
        if let Some(starting) = &mut self.starting {
            starting.retained = starting.retained.or(retained);
        }
    }

    /// The start of the session of `generation` is in `phase` from `now` on.
    pub(crate) fn enter(&mut self, generation: u64, phase: Phase, now: Instant) {
        if self.voted == Some(generation) {
            self.starting = None;
            return;
        }
        if self
            .starting
            .as_ref()
            .is_none_or(|starting| starting.generation != generation)
        {
            let mut spent = [Duration::ZERO; PHASES];
            spent[Phase::Connections as usize] = std::mem::take(&mut self.connected_after);
            self.starting = Some(Starting {
                generation,
                retained: None,
                phase,
                since: now,
                spent,
                reported: now,
            });
        }
        if let Some(starting) = &mut self.starting {
            starting.count(now);
            starting.phase = phase;
        }
    }

    /// A start was refused at `now` in `phase`, for the session of
    /// `generation` or, before one is read, the one it waits for.
    pub(crate) fn refused(&mut self, generation: Option<u64>, phase: Phase, now: Instant) {
        let waited = self.starting.as_ref().map(|starting| starting.generation);
        if let Some(generation) = generation.or(waited) {
            self.enter(generation, phase, now);
        }
    }

    /// The worker is a member of no session it could start.
    pub(crate) fn unseated(&mut self) {
        self.starting = None;
        self.awaited = None;
    }

    /// The consensus host of the session of `generation` started at `now`.
    /// Returns how its view came, once, when this worker had waited for it.
    pub(crate) fn hosted(
        &mut self,
        generation: u64,
        now: Instant,
        reached: impl Fn(u64) -> Reached,
    ) -> Option<ViewArrival> {
        self.enter(generation, Phase::StartWait, now);
        let awaited = self.awaited.take()?;
        if generation <= awaited.generation {
            return None;
        }
        let (pass, shown) = match awaited.ask {
            SuccessorAsk::Pass { view, landing } => {
                let pass = next_pass(view, landing);
                (Some(pass), pass)
            }
            SuccessorAsk::SealFrame { through } => (None, through),
        };
        let Reached { header, pull } = reached(shown);
        let after_header =
            |at: Instant| Some(at.saturating_duration_since(header.filter(|_| pass.is_some())?));
        Some(ViewArrival {
            pass,
            header_to_pull: pull.and_then(|pull| after_header(pull.started)),
            header_to_start: after_header(now),
            pull_reason: pull.map_or("not seen", |pull| {
                pull.reason.map_or("periodic", Reason::as_str)
            }),
            pull: pull.map(|pull| {
                pull.ended
                    .unwrap_or(now)
                    .saturating_duration_since(pull.started)
            }),
        })
    }

    /// Where the start stands at `now`, once a minute.
    pub(crate) fn report(&mut self, now: Instant) -> Option<StartReport> {
        let starting = self.starting.as_mut()?;
        starting.count(now);
        if now.saturating_duration_since(starting.reported) < REPORT_EVERY {
            return None;
        }
        starting.reported = now;
        Some(starting.report())
    }

    /// The running host of `generation` sent its first vote `at`: how the
    /// start went, once a session.
    pub(crate) fn voted(&mut self, generation: u64, at: Instant) -> Option<StartReport> {
        let mut starting = self
            .starting
            .take_if(|starting| starting.generation == generation)?;
        starting.count(at);
        self.voted = Some(generation);
        Some(starting.report())
    }
}

impl Starting {
    /// Count the time up to `now` to the current phase.
    fn count(&mut self, now: Instant) {
        self.spent[self.phase as usize] += now.saturating_duration_since(self.since);
        self.since = self.since.max(now);
    }

    fn report(&self) -> StartReport {
        StartReport {
            generation: self.generation,
            retained: self.retained,
            spent: self.spent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::global_view_refresh::{Decision, PullRecord, CHECK_INTERVAL};

    const SHARD: &[u8] = b"shard";

    fn secs(count: u64) -> Duration {
        Duration::from_secs(count)
    }

    /// A membership change sealed at 1313286 and seated at the pass of
    /// 1313296, with the header times, start retries and pull lengths a member
    /// saw: its view holds the pass at the first pull that can reach it, not a
    /// frame short of it and then a minute later.
    #[test]
    fn a_member_pulls_the_pass_that_seats_its_successor_as_soon_as_a_header_binds_it() {
        const PASS: u64 = 1_313_296;
        // Seconds from the first pull's start to each header from 1313287 on.
        let headers = [
            10, 21, 32, 43, 54, 65, 76, 87, 98, 109, 131, 142, 153, 164, 175,
        ];
        let mut lengths = [36, 50, 22, 22].into_iter();
        let head_at = |t: u64| 1_313_286 + headers.iter().filter(|at| **at <= t).count() as u64;
        let refresh = ViewRefresh::default();
        refresh.enable(720);
        let start = Instant::now();
        let (mut view, mut running) = (1_313_280, Some((1_313_285, lengths.next().unwrap())));
        refresh.begin(1_313_285);
        let (mut pulls, mut seated) = (Vec::new(), None);
        for t in 1..=240 {
            let now = start + secs(t);
            let mut wake = false;
            if let Some((reach, end)) = running.filter(|(_, end)| *end == t) {
                view = reach;
                refresh.settle(view);
                refresh.end(start + secs(end));
                (running, wake) = (None, true);
            }
            if view >= PASS {
                seated = Some(t);
                break;
            }
            // The member retries its start every 10 s and after each pull.
            if t % 10 == 1 && t > 10 || wake {
                let closing = MembershipClosing {
                    view,
                    sealed: view >= 1_313_288,
                };
                SuccessorAsk::after(Some(closing), head_at(t), Some(1_313_286))
                    .send(&refresh, SHARD, now);
            }
            if t % CHECK_INTERVAL.as_secs() == 1 {
                let head = head_at(t);
                if let Decision::Pull(_) = refresh.decide(Some(view), Some(head), now) {
                    refresh.begin(head - 1);
                    running = Some((head - 1, t + lengths.next().unwrap()));
                    pulls.push((t, head - 1));
                }
            }
        }
        assert_eq!(
            pulls,
            [(56, 1_313_290), (131, PASS)],
            "each pull's start and the frame it reaches"
        );
        assert_eq!(seated, Some(153));
    }

    /// A split's or merge's successor activates in the seal's own frame: its
    /// ask names the frame the seal lands by, not the pass after it, and
    /// repeats after a minute.
    #[test]
    fn a_successor_that_activates_with_the_seal_is_asked_for_at_the_seals_frame() {
        use crate::global_view_refresh::SUCCESSOR_INTERVAL;
        let refresh = ViewRefresh::default();
        refresh.enable(720);
        let now = Instant::now();
        let requested = || refresh.requested(Reason::SealedSessionAwaitsSuccessor);
        let ask =
            |head, now| SuccessorAsk::after(None, head, Some(1001)).send(&refresh, SHARD, now);
        assert!(ask(1002, now));
        assert_eq!(requested(), Some(1003));
        refresh.settle(1003);
        assert!(!ask(1006, now + SUCCESSOR_INTERVAL / 2));
        assert!(ask(1006, now + SUCCESSOR_INTERVAL));
        assert_eq!(requested(), Some(1005));
    }

    #[test]
    fn a_membership_change_waits_for_the_pass_after_its_seal_lands() {
        let after = |view, sealed, published| {
            SuccessorAsk::after(Some(MembershipClosing { view, sealed }), 1010, published)
        };
        let pass = |view, landing| SuccessorAsk::Pass { view, landing };
        assert_eq!(after(1000, false, Some(1007)), pass(1000, 1009));
        // A worker outside the closing session does not know when it sealed.
        assert_eq!(after(1000, false, None), pass(1000, 0));
        assert_eq!(after(1009, true, Some(1007)), pass(1009, 0));
    }

    /// The start line of a waited successor gives the time from the header
    /// after its pass to the pull and to the session, once.
    #[test]
    fn a_seated_successor_says_how_long_after_its_pass_the_pull_and_the_start_came() {
        let start = Instant::now();
        let mut session = SessionStart::default();
        session.awaits(
            4,
            true,
            SuccessorAsk::Pass {
                view: 1003,
                landing: 0,
            },
            start,
        );
        let reached = |frame| {
            assert_eq!(frame, 1008);
            Reached {
                header: Some(start + secs(30)),
                pull: Some(PullRecord {
                    reach: 1008,
                    reason: Some(Reason::SealedSessionAwaitsSuccessor),
                    started: start + secs(34),
                    ended: Some(start + secs(56)),
                    held: true,
                }),
            }
        };
        let arrival = session.hosted(5, start + secs(60), reached).unwrap();
        assert_eq!(
            arrival,
            ViewArrival {
                pass: Some(1008),
                header_to_pull: Some(secs(4)),
                header_to_start: Some(secs(30)),
                pull_reason: Reason::SealedSessionAwaitsSuccessor.as_str(),
                pull: Some(secs(22)),
            },
            "seconds from the header after the pass"
        );
        assert_eq!(session.hosted(5, start + secs(61), reached), None);
    }

    /// Each step's time is counted once; a member that has not voted reports
    /// once a minute, and its first vote ends the reports.
    #[test]
    fn a_start_reports_each_minute_and_once_at_its_first_vote() {
        let start = Instant::now();
        let at = |count| start + secs(count);
        let mut session = SessionStart::default();
        let ask = SuccessorAsk::SealFrame { through: 9 };
        session.connecting(start);
        session.connected(at(3));
        session.awaits(4, false, ask, at(3));
        session.awaits(4, false, ask, at(23));
        session.enter(5, Phase::State, at(33));
        session.refused(None, Phase::History, at(38));
        assert_eq!(session.report(at(62)), None);
        let report = session.report(at(63)).unwrap();
        assert_eq!((report.generation, report.retained), (5, Some(false)));
        let spent = |report: &StartReport| {
            [
                Phase::View,
                Phase::State,
                Phase::History,
                Phase::Connections,
                Phase::StartWait,
            ]
            .map(|phase| report.secs(phase))
        };
        assert_eq!(spent(&report), [30, 5, 25, 3, 0]);
        assert_eq!(session.report(at(64)), None);
        session.enter(5, Phase::StartWait, at(70));
        assert_eq!(session.voted(4, at(80)), None);
        let voted = session.voted(5, at(80)).unwrap();
        assert_eq!(spent(&voted), [30, 5, 32, 3, 10]);
        assert_eq!(session.voted(5, at(90)), None);
        // A later host of the session it voted in starts no new count.
        session.enter(5, Phase::StartWait, at(100));
        assert_eq!(
            session.report(at(300)),
            None,
            "this member voted in the session"
        );
    }
}
