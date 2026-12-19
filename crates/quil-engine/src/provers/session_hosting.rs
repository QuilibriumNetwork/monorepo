//! Whether this node's workers host the committee sessions their seats sit in.
//!
//! A seat is renewed only while its worker takes part in the shard's
//! consensus (decided 2026-10-18). A worker bound to a seat whose current
//! session counts it as a member, but that cannot host that session (its
//! start is refused, its data is not staged, its engine stopped), sends
//! nothing: its committee carries a member that never votes, and enough of
//! them keep the committee below quorum (2026-10-18, regular-node workers
//! refused their predecessors' state for hours while their seats renewed).
//! Once such a seat has gone an epoch without its worker hosting, it is not
//! renewed: it lapses to `ExpiredEpoch`, which removes it from committee
//! eligibility, so the shard's next session is drawn without it.
//!
//! Lapsing takes the seat out of its session, which owes it no hosting, so
//! the withheld renewal stays withheld through it (2026-10-21: a lapsed seat
//! renewed three frames after it lapsed, its worker still failing recovery).
//! Outside its session the worker cannot host; it is able to once its start
//! passes every check of the shard's state and is refused only because no
//! session seats it. Until then the seat stays lapsed: the allocator
//! releases its worker after the recovery epoch and the orphan sweep leaves
//! it.
//!
//! The record is in memory, and a restart cannot tell for how long a worker
//! has not hosted (2026-10-21: three such seats renewed 55 s after a
//! restart). A member or lapsed seat whose worker is seen unable to host
//! within a settle period after the start waits; if the worker still cannot
//! host when the period ends, its renewal is withheld as above. Only the
//! worker's current state lifts it, so a restart that fixed the worker
//! renews the seat. A seat not yet seated owes no hosting and renews.
//!
//! A member seat whose worker was seen hosting, before the restart, the
//! session that counts it now skips that wait ([`SessionHosting::resume`];
//! the observation is kept in the store, `hosted_sessions`): its run counts
//! from the last frame the worker was seen hosting, as if the node had kept
//! running. Observations are saved every `hosted_sessions::save_step`
//! frames (10 on mainnet), so a resumed run may count from up to 9 frames
//! before the worker last hosted, and is due that much sooner. The
//! observation counts only for the same worker and session, and only when
//! the seat's first observation after the start is at most a settle period
//! after it: the run is then due no sooner than an epoch less a settle
//! period after the start. A seat not bound to a worker yet keeps its
//! observation until then. A seat whose session ended or that lapsed while
//! the node was down, rebound to another worker, or down longer waits as
//! before.
//!
//! A worker recovering its shard is unable to host until its archive replay
//! reaches the shard's head, which may take longer than the settle period or
//! the epoch: withheld, its seat lapsed, the node joined elsewhere and the
//! worker recovered again there (2026-11-13, a regular node after a restart:
//! nine workers 1,400 to 2,500 shard frames behind, replaying at about 20
//! to 70 a minute net of the chain's 4.3 over the next hour; six seats
//! withheld, no seat credited in two epochs). A due withholding waits
//! ([`Hold::Deferred`]) while the worker's start waits on its shard state
//! ([`RECOVERING`]), its reported replay has not stalled
//! ([`Replay::stalled`]), and, when the deferral begins, its pace between
//! two gains seen at different frames reaches the head before the
//! deferral's cap. A replay stalls once it has gained nothing within
//! [`pace_window`] and, since its latest gain, its worker's recovery has
//! counted a failure or its latest replay reached no further than the one
//! before. A wait of this node's own, a GLOBAL state sync install or proof
//! verification, is neither: on 2026-11-13, five of the nine replays went
//! 1,576 to 2,223 s between gains while the node waited on both, and four
//! of them resumed further behind than before, the head having moved on. The pace
//! counts from the first gain seen, not the first report: a report may
//! show progress made long before it was seen. The head is the
//! highest archive or committed tip any of its replays named in the run, or
//! this node's GLOBAL state committed for the shard when it observed one, so
//! an archive or a worker's GLOBAL view that lags shows no gain. The
//! deferral lasts at most until the
//! epoch after the one it began in, so the committee carries at most one
//! non-voting member for one more epoch instead of a leave, a join elsewhere
//! and another recovery. A replay that stalls or would not reach the head
//! by then, a start refused on anything else, or that epoch withholds
//! the renewal as before. At their pace of 2026-11-13 those replays needed
//! about 35 to 100 minutes, within the deferral's one epoch or more (two
//! hours on mainnet). A deferred run keeps its cap while its seat reads
//! outside its session or lapsed; another worker bound to the seat, or none,
//! ends it, and the caller reports that end.
//!
//! Only this node's own observations count, and only against its own seats.
//! A standalone worker that does not answer its report request, or that the
//! node holds no connection to, hosts nothing (2026-10-21: provers silent in
//! every committee that seated them reconfirmed all their seats each epoch,
//! while a worker that does not answer gave no report, and no report held no
//! seat back). A worker that cannot report (a build without the call) or
//! whose report is stale is not observed and never held against its seat.
//!
//! Hosting is not voting (decided 2026-10-22): provers whose workers
//! reported serving were silent in nearly every below-quorum session of a
//! regular node, connected and subscribed to each shard's topic, while their
//! seats renewed every epoch. A worker reports the votes its session host
//! sent and received ([`crate::own_votes`]). A seat whose worker serves or
//! closes the session that counts it, and hands the node no new vote while
//! the other members' votes reach it, is silent. Its renewal is withheld as
//! above once its worker has been silent for an epoch: by the worker's clock
//! ([`SessionHosting::stopped_voting`] for a host that voted earlier), which
//! pauses while nobody's votes arrive, so a network outage lapses no one, and
//! by observed GLOBAL frames, credited at most a settle period per
//! observation, so a GLOBAL catch-up after a restart does not stand in for
//! time. A new engine starts the run over and lifts a withheld renewal, so an
//! operator who fixes and restarts the worker keeps the seat; so does a vote.
//! A new consensus host does neither (2026-11-02): each session starts a host,
//! and a run a host ended made withholding a race. The seat was withheld only
//! if one host outlived an epoch before its renewal landed, and 56% of 552
//! mainnet sessions ended sooner; a host that had voted and stopped was never
//! counted, and renewed (devnet, same day). An observation where the worker
//! does not serve or the seat is outside its session neither adds to the run
//! nor ends it. A present
//! member sends a nullify vote whenever a view times out, so members of a
//! stalled committee are not silent. A build that does not report its votes
//! is never silent.
//!
//! This measures the worker, not its timing. How often a member's signature
//! is in its committee's certificates mostly ranks latency: a certificate
//! holds exactly a quorum, so a voter after the quorum never appears (measured
//! 2026-11-02: seats named in 10-25% of certificates voted in a median 91% of
//! the views one regular node saw). A late voter is not silent here. A seat
//! that sent nothing is in no certificate either, and none of the seats that
//! one node saw send nothing for an epoch (151 seat-epochs) was named in any.
//!
//! Silence withholds nothing where it would cost the network
//! ([`SilenceShield`]): on a seat an operator pinned, during a coverage halt,
//! where the shard's size is unknown or it would be left at the halt-risk
//! prover count. A seat already withheld renews once one of these applies. No
//! quorum check is needed: a seat that sends nothing is in no quorum, and
//! leaving only lowers the quorum of the next session.
//!
//! A seat withheld for silence lapses, the allocator releases its worker and
//! the orphan sweep leaves the seat. That worker is then held back from new
//! seats: otherwise a broken engine would join, sit silent, lapse and leave
//! again every few epochs, each time adding chain traffic and a pending join
//! to every other prover's planning. It is released when it is seen voting,
//! when its engine on the withheld seat restarts while still bound to it,
//! after [`HELD_BACK_EPOCHS`] epochs, which also ends the withholding of a
//! seat it still holds, or when this node restarts. The node itself starts an
//! engine on a seat being left, so a start while the seat is outside its
//! session is no restart (2026-11-02, devnet: that start released the worker,
//! the score rule rejected the leave of a seat whose worker could host, and
//! the seat came back silent every four epochs). Until the hold ends the seat
//! counts as unable to host for that leave, and its run outlasts an unbinding. A
//! released worker that is still broken may join once more and must again
//! be silent for an epoch, so it costs at most one leave in about five epochs. A
//! worker released by the allocator reports nothing (an idle worker runs no
//! engine), so restarting it shows only once the hold expires or it votes
//! after binding to another seat; the allocator binds held-back workers last.
//!

use std::collections::{HashMap, HashSet};

use quil_types::proto::node::WorkerExecution;

use super::hosted_sessions::Hosted;

/// A report older than this says nothing about the worker now. Engines
/// refresh their report on every state change and start attempt, and a
/// standalone worker's report is fetched every few seconds.
const FRESH_MS: u64 = 2 * 60 * 1000;

/// The blocker a worker reports once its start passed every check of the
/// shard's state and only the committee refused its key
/// (`worker_execution::BLOCKERS`): seated, it would host.
const REFUSED_FOR_SEAT_ONLY: &str = "committee admission unavailable";

/// The other members vote while one of their votes reached the worker this
/// recently ([`crate::own_votes::PEERS_VOTING`]).
const PEERS_VOTING_MS: u64 = crate::own_votes::PEERS_VOTING.as_millis() as u64;

/// Epochs a worker stays held back from new seats after its seat was
/// withheld for silence, unless it votes or restarts first.
pub(crate) const HELD_BACK_EPOCHS: u64 = 4;

/// The wall-clock time `epoch_frames` take at the ideal GLOBAL frame time:
/// the interval at this process's latest GLOBAL frame throughout
/// ([`quil_types::consensus::ideal_frame_time_ms`]).
pub(crate) fn epoch_ms(epoch_frames: u64) -> u64 {
    epoch_frames.saturating_mul(quil_types::consensus::ideal_frame_time_ms())
}

/// How long after a start a worker seen unable to host may still be
/// starting: a twelfth of an epoch, 60 frames on mainnet.
pub(crate) fn settle_frames(epoch_frames: u64) -> u64 {
    (epoch_frames / 12).max(1)
}

/// The blockers of a worker whose start waits on its shard state: a start
/// refused on the predecessor's state or outgoing history, its own outgoing
/// history or the shard's state not yet recovered names its check this way
/// (`app_engine::refused_check`), and a host whose shard data is not staged
/// the last. Only these defer a withholding ([`Hold::Deferred`]); the
/// replay's gain is what shows the recovery. The catch-all "consensus
/// startup unavailable" names no recovery and does not defer.
const RECOVERING: [&str; 5] = [
    "predecessor state unrecovered",
    "predecessor history unrecovered",
    "outgoing history unrecovered",
    "shard state not ready",
    "staging shard data",
];

/// The GLOBAL frame from which a deferral begun at GLOBAL frame `from` no
/// longer applies: the start of the epoch after `from`'s.
fn deferral_cap(from: u64, epoch_frames: u64) -> u64 {
    let epoch_frames = epoch_frames.max(1);
    (from / epoch_frames + 1).saturating_mul(epoch_frames)
}

/// How long a recovering worker's replay may go without a gain on its
/// shard's head before a counted failure or a replay reaching no further
/// than the one before shows it stalled ([`Replay::stalled`]): two settle
/// periods, 120 GLOBAL frames on mainnet, about 20 minutes. Time alone shows no stall: the
/// replays of 2026-11-13 (13:20 to 14:19 UTC, nine workers) gained on the
/// head until five of them went 1,576 to 2,223 s between gains, all
/// within 13:40 to 14:19, while the node waited on its own GLOBAL state
/// sync installs and proof verification.
pub(crate) fn pace_window(epoch_frames: u64) -> u64 {
    settle_frames(epoch_frames).saturating_mul(2)
}

/// What one report says about the worker hosting its session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Hosting {
    /// It hosts the session (`serving` or `closing`), or saw it sealed and
    /// awaits its successor (`handoff`), and its votes are not observed: an
    /// older build, a sealed session, or no other member's votes arrive.
    Hosting,
    /// It hosts the session and has sent a vote since its host started.
    Voting,
    /// It hosts the session and has sent no vote since its host started, or
    /// none since an earlier vote ([`SessionHosting::stopped_voting`]), while
    /// the other members' votes reach it (`peer_votes` so far), for
    /// `silent_ms`.
    Silent { peer_votes: u64, silent_ms: u64 },
    /// It does not: startup refused or stopped, or the host is up but gated
    /// on unstaged data, so it neither proposes nor votes.
    Absent { state: String, blocker: String },
    /// No usable report.
    Unknown,
}

/// Classify the latest `execution` report of a worker at `now_ms`.
pub(crate) fn classify(execution: Option<&WorkerExecution>, now_ms: u64) -> Hosting {
    let Some(execution) = execution else {
        return Hosting::Unknown;
    };
    if execution.observed_unix_ms == 0
        || now_ms.saturating_sub(execution.observed_unix_ms) > FRESH_MS
    {
        return Hosting::Unknown;
    }
    match execution.state.as_str() {
        "serving" | "closing" => match execution.own_votes {
            Some(0)
                if execution.last_peer_vote_unix_ms != 0
                    && now_ms.saturating_sub(execution.last_peer_vote_unix_ms)
                        <= PEERS_VOTING_MS =>
            {
                Hosting::Silent {
                    peer_votes: execution.peer_votes,
                    silent_ms: execution.silent_ms,
                }
            }
            Some(own) if own > 0 => Hosting::Voting,
            _ => Hosting::Hosting,
        },
        // "running" is the name builds before the lifecycle phases reported.
        "handoff" | "running" => Hosting::Hosting,
        "" | "unknown" => Hosting::Unknown,
        state => Hosting::Absent {
            state: state.to_string(),
            blocker: execution.blocker.clone(),
        },
    }
}

impl Hosting {
    /// Whether the worker can host the session of a seat standing at `seat`:
    /// it hosts, or, outside the session, its start passed every check of
    /// the shard's state and only the committee refused its key. A worker
    /// still syncing or recovering the shard has not passed those checks.
    pub(crate) fn able(&self, seat: Seat) -> bool {
        match self {
            Hosting::Hosting | Hosting::Voting | Hosting::Silent { .. } => true,
            Hosting::Absent { blocker, .. } => {
                seat != Seat::Member && blocker == REFUSED_FOR_SEAT_ONLY
            }
            Hosting::Unknown => false,
        }
    }

    /// Whether the report shows the worker unable to host at `seat`. An
    /// unknown report is never held against its seat.
    pub(crate) fn seen_unable(&self, seat: Seat) -> bool {
        matches!(self, Hosting::Absent { .. }) && !self.able(seat)
    }
}

/// Which engine and consensus host of a worker a report comes from: when
/// each started, on the worker's own clock (0: not reported).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Instance {
    pub engine: u64,
    pub host: u64,
}

impl Instance {
    pub fn of(execution: Option<&WorkerExecution>) -> Self {
        execution.map_or_else(Self::default, |execution| Self {
            engine: execution.engine_started_unix_ms,
            host: execution.host_started_unix_ms,
        })
    }

    /// Whether `self` names another engine than `before`: a restart of the
    /// worker. A new session starts a new host of the same engine.
    fn engine_restarted_since(&self, before: &Self) -> Option<&'static str> {
        (self.engine != 0 && before.engine != 0 && self.engine != before.engine)
            .then_some("its engine restarted")
    }
}

/// A standalone worker that did not answer its report request for `reason`.
pub(crate) fn unanswered(reason: &str) -> Hosting {
    Hosting::Absent {
        state: "unreachable".into(),
        blocker: reason.into(),
    }
}

/// Where a seat stands with its shard's current committee session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Seat {
    /// The session counts this prover.
    Member,
    /// It does not, and the seat missed its epoch renewal (`ExpiredEpoch`).
    Lapsed,
    /// It does not, and the seat is current: not yet seated, or its
    /// session is closed.
    Outside,
}

/// Since when a seat's worker has failed to host the session that counts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unhosted {
    pub core_id: u32,
    /// The GLOBAL frame of the first observation in this run.
    pub since: u64,
    /// The latest observation.
    pub state: String,
    pub blocker: String,
    /// First seen within the settle period after this process started: the
    /// run may have begun before the start.
    pub from_start: bool,
    /// The worker's archive replay, from its reports in this run.
    pub replay: Option<Replay>,
    /// The GLOBAL frame at which this run's due withholding was first
    /// deferred ([`Hold::Deferred`]).
    pub deferred: Option<u64>,
    /// Whether this run has withheld its seat's renewal.
    withheld: bool,
}

impl Unhosted {
    /// Whether this run has withheld its seat's renewal.
    pub(crate) fn was_withheld(&self) -> bool {
        self.withheld
    }

    /// Whether this run has withheld its seat's renewal or deferred
    /// withholding it: it then ends only through [`SessionHosting::withhold`]
    /// or as an end returned for the caller to report.
    pub(crate) fn decided(&self) -> bool {
        self.withheld || self.deferred.is_some()
    }

    /// Whether this run's due withholding waits at GLOBAL `frame`, or why a
    /// deferral it began, if any, ends.
    fn deferral(&self, frame: u64, epoch_frames: u64) -> Result<(), DeferralEnd> {
        let cap = deferral_cap(self.deferred.unwrap_or(frame), epoch_frames);
        if frame >= cap {
            return Err(DeferralEnd::Capped);
        }
        if !RECOVERING.contains(&self.blocker.as_str()) {
            return Err(DeferralEnd::Blocked);
        }
        let replay = self.replay.as_ref();
        if replay.is_none_or(|replay| replay.stalled(frame, epoch_frames)) {
            return Err(DeferralEnd::Stalled);
        }
        let in_time = replay
            .and_then(|replay| replay.reaches_head_at(frame))
            .is_some_and(|at| at < cap);
        if self.deferred.is_none() && !in_time {
            return Err(DeferralEnd::Slow);
        }
        Ok(())
    }
}

/// A worker's archive replay as its reports showed it in one run: the
/// highest shard frame it reached, and the highest head any of them named
/// (archive or committed tip) or this node's committed GLOBAL state held
/// when it observed one, so an archive or a worker's view that lags shows
/// no gain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Replay {
    pub reached: u64,
    pub head: u64,
    /// The least distance from `reached` to `head` seen.
    pub least_behind: u64,
    /// The GLOBAL frame of the latest observation that lowered
    /// `least_behind`.
    pub gained_at: Option<u64>,
    /// The GLOBAL frame of the first observation that lowered
    /// `least_behind`, and how far behind the head the replay was after it
    /// and any other gain seen at that frame: the pace counts from there,
    /// as a report may show progress made at any time before it was seen.
    pub paced_from: Option<(u64, u64)>,
    /// When the worker's latest replay outcome seen ended, on its clock
    /// (`last_outcome_unix_ms`): a later one is another attempt's.
    pub outcome_ms: u64,
    /// Whether the latest replay outcome seen reached no further than the
    /// one before it, however far the head moved.
    pub idle: bool,
    /// Whether the latest report counted a failure of the worker's recovery
    /// since its last outcome (`consecutive_failures`).
    pub failing: bool,
}

impl Replay {
    /// Shard frames between the reached frame and the head.
    pub(crate) fn behind(&self) -> u64 {
        self.head.saturating_sub(self.reached)
    }

    /// Whether the replay stalled at GLOBAL `frame`: it never gained, or it
    /// gained nothing within [`pace_window`] and, since its latest gain, its
    /// worker's recovery counted a failure or its latest replay reached no
    /// further than the one before. A replay that advances is no stall
    /// while it stays further behind a head that moved on, as one does
    /// after a wait; the cap bounds its deferral. A wait of this node's own
    /// counts as neither: an attempt waiting on a GLOBAL state sync install
    /// or on proof verification fails without counting (`worker_execution`'s
    /// expected waits), and a deferred one reports nothing, so such a wait
    /// ends no deferral before its cap. An outcome other than a replay names no frame and is not
    /// read; a build that reports no outcome time shows no idle replay.
    pub(crate) fn stalled(&self, frame: u64, epoch_frames: u64) -> bool {
        let Some(gained_at) = self.gained_at else {
            return true;
        };
        frame.saturating_sub(gained_at) >= pace_window(epoch_frames) && (self.failing || self.idle)
    }

    /// The GLOBAL frame at which the replay reaches the head if, from
    /// where it is at GLOBAL `frame`, it keeps the pace it gained at from
    /// its first gain seen to its latest; `None` until it has gained again
    /// at a later frame ([`Self::sample`] moves `paced_from` with a gain at
    /// its frame). The span between those gains includes any wait of this
    /// node's own, so the pace errs slow; the projection starts at `frame`,
    /// as far behind as the replay is there, so the head's motion since the
    /// latest gain counts and it errs late: toward withholding.
    pub(crate) fn reaches_head_at(&self, frame: u64) -> Option<u64> {
        let gained_at = self.gained_at?;
        let (since, was_behind) = self.paced_from?;
        let gained = u128::from(was_behind.checked_sub(self.least_behind)?);
        if gained == 0 {
            return None;
        }
        let span = u128::from(gained_at.saturating_sub(since));
        let rest = (u128::from(self.behind()) * span).div_ceil(gained);
        Some(
            frame
                .max(gained_at)
                .saturating_add(u64::try_from(rest).unwrap_or(u64::MAX)),
        )
    }

    /// A report at GLOBAL `frame` of a replay that `reached` a shard frame
    /// and named `head`, or whose shard this node holds committed to `head`,
    /// in an outcome the worker reported at `outcome_ms`. A new outcome is
    /// idle when it reaches no further than the one before, not when it
    /// misses a new least distance: the head moves on through a wait of
    /// this node's own, so a replay resuming after one is further behind
    /// while it still advances.
    fn sample(&mut self, frame: u64, reached: u64, head: u64, outcome_ms: u64) {
        let advanced = reached > self.reached;
        self.reached = self.reached.max(reached);
        self.head = self.head.max(head).max(self.reached);
        let gained = self.behind() < self.least_behind;
        if outcome_ms != self.outcome_ms {
            self.outcome_ms = outcome_ms;
            self.idle = !advanced;
        }
        if gained {
            self.idle = false;
            self.least_behind = self.behind();
            self.gained_at = Some(frame);
            // A gain seen at the frame the pace counts from moves its start:
            // two observations of one frame (`evaluate` runs from two paths)
            // span no time.
            if self.paced_from.is_none_or(|(since, _)| since >= frame) {
                self.paced_from = Some((frame, self.least_behind));
            }
        }
    }
}

/// Why a deferred withholding ([`Hold::Deferred`]) ends with the renewal
/// withheld.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeferralEnd {
    /// The epoch after the one the deferral began in.
    Capped,
    /// At its pace so far, the replay would not reach the head before the
    /// cap; only a deferral about to begin checks.
    Slow,
    /// The replay stalled ([`Replay::stalled`]).
    Stalled,
    /// The worker's start is refused on something other than its shard
    /// state ([`RECOVERING`]).
    Blocked,
}

impl DeferralEnd {
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Capped => "the deferral reached its one-epoch cap",
            Self::Slow => "its archive replay would not reach the shard's head before the cap",
            Self::Stalled => {
                "its archive replay gained nothing on the shard's head within the pace window, and \
                 its recovery has since counted a failure or its latest replay reached no further"
            }
            Self::Blocked => "its start is now refused on something other than its shard state",
        }
    }
}

/// Since when a seat's worker has hosted the session that counts it without
/// sending a vote while the other members vote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unvoted {
    pub core_id: u32,
    /// The worker's engine this run observed, and its latest host.
    pub instance: Instance,
    /// The GLOBAL frame of the first silent observation in this run.
    pub since: u64,
    /// GLOBAL frames between consecutive silent observations, each step
    /// credited at most a settle period, summed.
    pub silent_frames: u64,
    /// How long its hosts have been silent by the worker's clock, at the
    /// latest silent observation.
    pub silent_ms: u64,
    /// That silence up to the latest host's start.
    earlier_hosts_ms: u64,
    /// Votes the worker had received from the other members at the latest
    /// silent observation.
    pub peer_votes: u64,
    /// The frame of the previous observation, when it was silent.
    last: Option<u64>,
    /// Whether this run has withheld its seat's renewal.
    withheld: bool,
}

/// Why a silent seat's renewal is not withheld: see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SilenceShield {
    /// An operator pinned the seat's worker to it.
    Pinned,
    /// A shard's coverage is halted.
    CoverageHalt,
    /// The shard's size is unknown: no archive sizes yet, or it has no data.
    ShardUnknown,
    /// Once this seat left, its shard would hold no more active provers than
    /// the halt-risk count (`active` includes this seat).
    HaltRisk { active: u64 },
}

impl SilenceShield {
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Pinned => "an operator pinned its worker to this seat",
            Self::CoverageHalt => "a shard's coverage is halted",
            Self::ShardUnknown => "its shard's size is not known",
            Self::HaltRisk { .. } => "its shard would be left at the halt-risk prover count",
        }
    }
}

/// The latest report of a seat's host that had sent a vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VotesSeen {
    host: u64,
    own: u64,
    observed_ms: u64,
    /// How long `own` has stood still while the other members voted.
    stopped_ms: u64,
}

/// A worker whose seat was withheld for silence: it takes no new seats
/// until it votes, restarts on that seat or the hold expires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeldBack {
    /// The seat withheld, and the GLOBAL frame it was withheld at.
    pub filter: Vec<u8>,
    pub since: u64,
    instance: Instance,
}

/// What [`SessionHosting::observe_votes`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VoteEvent {
    /// A renewal withheld for silence is no longer withheld, `how`.
    Lifted { run: Unvoted, how: &'static str },
    /// Worker `core_id` takes new seats again, `how`.
    Released {
        core_id: u32,
        held: HeldBack,
        how: &'static str,
    },
}

/// Per seat (by filter), how long its bound worker has not hosted the
/// session that counts this prover, or has hosted it without voting; and
/// the workers held back from new seats for silence. In memory: after a
/// restart, see [`settle_frames`] and [`Self::resume`]; silence is counted
/// afresh and no worker is held back.
#[derive(Debug, Default)]
pub(crate) struct SessionHosting {
    unhosted: HashMap<Vec<u8>, Unhosted>,
    unvoted: HashMap<Vec<u8>, Unvoted>,
    votes_seen: HashMap<Vec<u8>, VotesSeen>,
    held_back: HashMap<u32, HeldBack>,
    /// The GLOBAL frame of this process's first observation.
    started: Option<u64>,
    /// Whether renewals waiting for the settle period have been reported.
    settling_reported: bool,
    /// Hosting observations saved before this process started, by seat,
    /// until each seat's first observation here ([`Self::resume`]).
    restored: HashMap<Vec<u8>, Hosted>,
    /// Member seats whose worker hosted, until this node stopped, the
    /// session that counts them: the worker, and the GLOBAL frame it was
    /// last seen hosting.
    hosted_until_stop: HashMap<Vec<u8>, (u32, u64)>,
    /// Runs begun from [`Self::hosted_until_stop`] instead of the settle
    /// period, for the caller to report ([`Self::take_resumed`]).
    resumed: Vec<(Vec<u8>, Unhosted)>,
}

impl SessionHosting {
    /// Record the observation at GLOBAL `frame` of the worker `core_id`
    /// bound to `filter`, whose seat stands at `seat`. A seat outside its
    /// session owes no hosting, unless the run already withheld its renewal
    /// or deferred withholding it ([`Unhosted::decided`]) or began within
    /// the settle period; a worker able to host, or another worker bound to
    /// the seat, ends the run; an unknown report leaves it as it is. Returns
    /// the run it ends when that run had decided the renewal: its `core_id`
    /// then names the worker before when another is bound.
    pub fn observe(
        &mut self,
        frame: u64,
        epoch_frames: u64,
        filter: &[u8],
        core_id: u32,
        seat: Seat,
        hosting: Hosting,
    ) -> Option<Unhosted> {
        let started = *self.started.get_or_insert(frame);
        // Another worker took the seat: its run starts over.
        let rebound = if self
            .unhosted
            .get(filter)
            .is_some_and(|run| run.core_id != core_id)
        {
            self.unhosted.remove(filter).filter(Unhosted::decided)
        } else {
            None
        };
        if hosting.able(seat) {
            self.hosted_until_stop.remove(filter);
            return self
                .unhosted
                .remove(filter)
                .filter(Unhosted::decided)
                .or(rebound);
        }
        if seat != Seat::Member
            && self
                .unhosted
                .get(filter)
                .is_some_and(|run| !run.decided() && !run.from_start)
        {
            self.unhosted.remove(filter);
        }
        let Hosting::Absent { state, blocker } = hosting else {
            return rebound;
        };
        let from_start = frame < started.saturating_add(settle_frames(epoch_frames));
        match self.unhosted.get_mut(filter) {
            Some(run) => {
                run.state = state;
                run.blocker = blocker;
            }
            None if seat == Seat::Member || (from_start && seat == Seat::Lapsed) => {
                // Its worker hosted this session until the node stopped.
                let hosted_until = if from_start && seat == Seat::Member {
                    self.hosted_until_stop
                        .remove(filter)
                        .filter(|(core, _)| *core == core_id)
                        .map(|(_, hosted)| hosted)
                } else {
                    None
                };
                let run = Unhosted {
                    core_id,
                    since: hosted_until.unwrap_or(frame),
                    state,
                    blocker,
                    from_start: from_start && hosted_until.is_none(),
                    replay: None,
                    deferred: None,
                    withheld: false,
                };
                if hosted_until.is_some() {
                    self.resumed.push((filter.to_vec(), run.clone()));
                }
                self.unhosted.insert(filter.to_vec(), run);
            }
            None => {}
        }
        rebound
    }

    /// Whether worker `core_id` bound to `filter` has a run without hosting
    /// there, whose replay [`Self::observe_replay`] records.
    pub fn counts_replay(&self, filter: &[u8], core_id: u32) -> bool {
        self.unhosted
            .get(filter)
            .is_some_and(|run| run.core_id == core_id)
    }

    /// Record the archive replay that worker `core_id`'s `report` at GLOBAL
    /// `frame` shows, for the run of `filter` it is bound to, if any
    /// ([`crate::prover_tree_syncer::replayed_to`]), against the higher of
    /// the head it names and `committed`, the frame this node's GLOBAL state
    /// at `frame` committed the shard to: a worker reads its own committed
    /// tip once a replay attempt, and a view of its that lags would show a
    /// gain on a head that does not move. The report's outcome time and
    /// failure count tell a stall from a wait ([`Replay::stalled`]). Call
    /// after [`Self::observe`].
    pub fn observe_replay(
        &mut self,
        frame: u64,
        filter: &[u8],
        core_id: u32,
        report: Option<&WorkerExecution>,
        committed: Option<u64>,
    ) {
        let Some(run) = self
            .unhosted
            .get_mut(filter)
            .filter(|run| run.core_id == core_id)
        else {
            return;
        };
        let Some(recovery) = report.and_then(|report| report.recovery.as_ref()) else {
            return;
        };
        let Some((reached, named)) = crate::prover_tree_syncer::replayed_to(&recovery.last_outcome)
        else {
            return;
        };
        let head = named.max(committed.unwrap_or(0));
        let outcome_ms = recovery.last_outcome_unix_ms;
        let failing = recovery.consecutive_failures > 0;
        match run.replay.as_mut() {
            Some(replay) => {
                replay.sample(frame, reached, head, outcome_ms);
                replay.failing = failing;
            }
            None => {
                let head = head.max(reached);
                run.replay = Some(Replay {
                    reached,
                    head,
                    least_behind: head - reached,
                    gained_at: None,
                    paced_from: None,
                    outcome_ms,
                    idle: false,
                    failing,
                });
            }
        }
    }

    /// The hosting observations saved before this process started
    /// (`hosted_sessions`), each checked at its seat's first observation.
    pub fn restore(&mut self, seats: HashMap<Vec<u8>, Hosted>) {
        self.restored = seats;
    }

    /// Forget the restored observations that can no longer spare a seat at
    /// GLOBAL `frame` ([`Self::resume`]): over a settle period old. Until
    /// then a seat keeps its own while no worker is bound to it, so a worker
    /// bound to it a few frames after the start still resumes.
    pub fn expire_restored(&mut self, frame: u64, epoch_frames: u64) {
        let settle = settle_frames(epoch_frames);
        self.restored
            .retain(|_, before| frame <= before.frame.saturating_add(settle));
    }

    /// Check `filter`'s restored observation, if any, at the seat's first
    /// observation since the start, at GLOBAL `frame`, bound to worker
    /// `core_id` and counted by the session `session` (`None`: no session
    /// counts it). Only the same worker, seen hosting the same session at
    /// most a settle period before `frame`, spares the seat the settle
    /// period: [`Self::observe`] then counts a run of it from that frame.
    /// Call before [`Self::observe`].
    pub fn resume(
        &mut self,
        frame: u64,
        epoch_frames: u64,
        filter: &[u8],
        core_id: u32,
        session: Option<&[u8; 32]>,
    ) {
        let Some(before) = self.restored.remove(filter) else {
            return;
        };
        let fresh = before.frame <= frame && frame - before.frame <= settle_frames(epoch_frames);
        if fresh && before.core_id == core_id && session == Some(&before.session) {
            self.hosted_until_stop
                .insert(filter.to_vec(), (core_id, before.frame));
        }
    }

    /// The runs begun since the last call from a seat whose worker hosted
    /// its session until this node stopped, instead of waiting out the
    /// settle period, by seat.
    pub fn take_resumed(&mut self) -> Vec<(Vec<u8>, Unhosted)> {
        std::mem::take(&mut self.resumed)
    }

    /// What `observed`, classified from `report` at `now_ms`, means once the
    /// seat's earlier reports are read with it: a host that voted and has
    /// not voted since, while the other members' votes reach it, has stopped
    /// voting and is silent for as long as that lasted; while none reach it,
    /// that says nothing ([`Hosting::Hosting`]). A present member's count
    /// keeps growing: each view that times out gets its nullify vote, again
    /// every retry period.
    pub fn stopped_voting(
        &mut self,
        filter: &[u8],
        report: Option<&WorkerExecution>,
        observed: Hosting,
        now_ms: u64,
    ) -> Hosting {
        let (Hosting::Voting, Some(report)) = (&observed, report) else {
            return observed;
        };
        let Some(own) = report.own_votes else {
            return observed;
        };
        let host = report.host_started_unix_ms;
        let fresh = VotesSeen {
            host,
            own,
            observed_ms: now_ms,
            stopped_ms: 0,
        };
        let seen = self.votes_seen.entry(filter.to_vec()).or_insert(fresh);
        if seen.host != host || seen.own != own {
            *seen = fresh;
            return observed;
        }
        if seen.observed_ms == now_ms && seen.stopped_ms == 0 {
            return observed;
        }
        let elapsed = now_ms.saturating_sub(seen.observed_ms);
        seen.observed_ms = now_ms;
        if report.last_peer_vote_unix_ms == 0
            || now_ms.saturating_sub(report.last_peer_vote_unix_ms) > PEERS_VOTING_MS
        {
            return Hosting::Hosting;
        }
        seen.stopped_ms = seen.stopped_ms.saturating_add(elapsed.min(PEERS_VOTING_MS));
        Hosting::Silent {
            peer_votes: report.peer_votes,
            silent_ms: seen.stopped_ms,
        }
    }

    /// Record whether the worker `core_id` bound to `filter`, whose seat
    /// stands at `seat`, votes in the session it hosts, as observed at GLOBAL
    /// `frame` from the report of its engine and host `instance`. A silent
    /// observation of a member seat adds the frames since the previous one,
    /// if that was silent too, at most a settle period, whichever host it
    /// comes from. A vote or a new engine ends the run, and lifts a renewal
    /// it withheld; a vote of a held-back worker anywhere, or its restart on
    /// the seat it was held back for, releases it; a new engine on another
    /// seat (the allocator bound it there) does not. Any other observation
    /// leaves the run as it is.
    pub fn observe_votes(
        &mut self,
        frame: u64,
        epoch_frames: u64,
        filter: &[u8],
        core_id: u32,
        seat: Seat,
        hosting: &Hosting,
        instance: Instance,
    ) -> Vec<VoteEvent> {
        let mut events = Vec::new();
        // Outside its session the seat's engine is the node's own doing: a
        // seat being left gets one started. Later reports compare with it.
        if seat == Seat::Outside {
            if let Some(held) = self
                .held_back
                .get_mut(&core_id)
                .filter(|held| held.filter == filter)
            {
                held.instance.engine = instance.engine;
            }
            if let Some(run) = self
                .unvoted
                .get_mut(filter)
                .filter(|run| run.core_id == core_id)
            {
                run.instance.engine = instance.engine;
            }
        }
        let release = self.held_back.get(&core_id).and_then(|held| {
            if *hosting == Hosting::Voting {
                Some("it votes")
            } else if held.filter == filter {
                instance.engine_restarted_since(&held.instance)
            } else {
                None
            }
        });
        if let Some(how) = release {
            if let Some(held) = self.held_back.remove(&core_id) {
                // It voted on another seat: the one it was held for is free.
                if held.filter != filter
                    && self
                        .unvoted
                        .get(&held.filter)
                        .is_some_and(|run| run.withheld && run.core_id == core_id)
                {
                    self.unvoted.remove(&held.filter);
                }
                events.push(VoteEvent::Released { core_id, held, how });
            }
        }
        // Another worker took the seat: its run starts over.
        if self
            .unvoted
            .get(filter)
            .is_some_and(|run| run.core_id != core_id)
        {
            self.unvoted.remove(filter);
        }
        let ended = match hosting {
            Hosting::Voting => Some("it votes"),
            _ => self
                .unvoted
                .get(filter)
                .and_then(|run| instance.engine_restarted_since(&run.instance)),
        };
        if let Some(how) = ended {
            if let Some(run) = self.unvoted.remove(filter).filter(|run| run.withheld) {
                events.push(VoteEvent::Lifted { run, how });
            }
        }
        match hosting {
            Hosting::Silent {
                peer_votes,
                silent_ms,
            } if seat == Seat::Member => {
                let run = self
                    .unvoted
                    .entry(filter.to_vec())
                    .or_insert_with(|| Unvoted {
                        core_id,
                        instance,
                        since: frame,
                        silent_frames: 0,
                        silent_ms: 0,
                        earlier_hosts_ms: 0,
                        peer_votes: 0,
                        last: None,
                        withheld: false,
                    });
                if run.instance.host != instance.host {
                    run.earlier_hosts_ms = run.silent_ms;
                    run.instance = instance;
                }
                if let Some(last) = run.last {
                    let step = frame.saturating_sub(last).min(settle_frames(epoch_frames));
                    run.silent_frames = run.silent_frames.saturating_add(step);
                }
                run.last = Some(frame);
                run.silent_ms = run.earlier_hosts_ms.saturating_add(*silent_ms);
                run.peer_votes = *peer_votes;
            }
            _ => {
                if let Some(run) = self.unvoted.get_mut(filter) {
                    run.last = None;
                }
            }
        }
        events
    }

    /// The workers held back from new seats for silence.
    pub fn held_back(&self) -> HashSet<u32> {
        self.held_back.keys().copied().collect()
    }

    /// Hold `core_id` back from `since`, as a withhold of `filter`'s seat
    /// for silence does, for tests that need a held-back worker alone.
    #[cfg(test)]
    pub(crate) fn hold_back(&mut self, core_id: u32, filter: &[u8], since: u64) {
        self.held_back.insert(
            core_id,
            HeldBack {
                filter: filter.to_vec(),
                since,
                instance: Instance::default(),
            },
        );
    }

    /// Release the workers held back for [`HELD_BACK_EPOCHS`] epochs by
    /// GLOBAL `frame`, and end the withholding of the seats they were held
    /// back for: no renewal is refused for ever, and a seat that renews and
    /// stays silent is withheld again after an epoch.
    pub fn expire_held_back(&mut self, frame: u64, epoch_frames: u64) -> Vec<(u32, HeldBack)> {
        let span = epoch_frames.saturating_mul(HELD_BACK_EPOCHS);
        let expired: Vec<u32> = self
            .held_back
            .iter()
            .filter(|(_, held)| frame.saturating_sub(held.since) >= span)
            .map(|(core_id, _)| *core_id)
            .collect();
        expired
            .into_iter()
            .filter_map(|core_id| {
                let held = self.held_back.remove(&core_id)?;
                if self
                    .unvoted
                    .get(&held.filter)
                    .is_some_and(|run| run.withheld && run.core_id == core_id)
                {
                    self.unvoted.remove(&held.filter);
                }
                Some((core_id, held))
            })
            .collect()
    }

    /// Whether `filter`'s renewal is withheld for silence, its hold running.
    pub fn withheld_for_silence(&self, filter: &[u8]) -> bool {
        self.unvoted.get(filter).is_some_and(|run| run.withheld)
    }

    /// Forget seats no worker is bound to any more, but for a run withheld for
    /// silence while its worker's hold lasts: a worker released from the seat
    /// may be bound to it again while it is being left. Restored observations
    /// expire by age instead ([`Self::expire_restored`]). Returns, by seat,
    /// the runs without hosting it ends that had decided their seat's renewal
    /// ([`Unhosted::decided`]).
    pub fn retain_bound(&mut self, bound: &HashSet<Vec<u8>>) -> Vec<(Vec<u8>, Unhosted)> {
        let unbound: Vec<Vec<u8>> = self
            .unhosted
            .keys()
            .filter(|filter| !bound.contains(*filter))
            .cloned()
            .collect();
        let ended = unbound
            .into_iter()
            .filter_map(|filter| {
                let run = self.unhosted.remove(&filter)?;
                run.decided().then_some((filter, run))
            })
            .collect();
        self.hosted_until_stop
            .retain(|filter, _| bound.contains(filter));
        let held_back = &self.held_back;
        self.unvoted.retain(|filter, run| {
            bound.contains(filter)
                || (run.withheld
                    && held_back
                        .get(&run.core_id)
                        .is_some_and(|held| held.filter == *filter))
        });
        self.votes_seen.retain(|filter, _| bound.contains(filter));
        ended
    }

    /// Whether `filter`'s renewal is held back at GLOBAL `frame`: withheld
    /// once its worker's run without hosting has lasted `epoch_frames`, or,
    /// for a run from this process's start, the settle period, which it
    /// waits out first; or once its worker's host was observed silent for
    /// `epoch_frames` and [`epoch_ms`]. A run due while its worker catches
    /// up with its shard defers instead, until the epoch after the one the
    /// deferral began in (see the module docs). A withheld run stays
    /// withheld until [`Self::observe`] or [`Self::observe_votes`] ends it;
    /// a run withheld for silence holds its worker back from new seats.
    /// Under `shield`, a seat silent that long is not withheld, and one that
    /// was renews and its worker is released.
    pub fn withhold(
        &mut self,
        filter: &[u8],
        frame: u64,
        epoch_frames: u64,
        shield: Option<SilenceShield>,
    ) -> Option<Hold> {
        let settled = self
            .started
            .get_or_insert(frame)
            .saturating_add(settle_frames(epoch_frames));
        if let Some(run) = self.unhosted.get_mut(filter) {
            let due = if run.from_start {
                frame >= settled
            } else {
                frame.saturating_sub(run.since) >= epoch_frames
            };
            let mut deferral = None;
            if due && !run.withheld {
                match run.deferral(frame, epoch_frames) {
                    Ok(()) => {
                        let first = run.deferred.is_none();
                        let from = *run.deferred.get_or_insert(frame);
                        return Some(Hold::Deferred(Deferred {
                            run: run.clone(),
                            first,
                            until: deferral_cap(from, epoch_frames),
                        }));
                    }
                    Err(end) => deferral = run.deferred.map(|_| end),
                }
            }
            if run.withheld || due {
                let first = !run.withheld;
                run.withheld = true;
                return Some(Hold::Withheld(Withheld {
                    run: run.clone(),
                    first,
                    deferral,
                }));
            }
            if run.from_start {
                return Some(Hold::Settling { until: settled });
            }
        }
        let run = self.unvoted.get_mut(filter)?;
        let due = run.silent_frames >= epoch_frames && run.silent_ms >= epoch_ms(epoch_frames);
        if !run.withheld && !due {
            return None;
        }
        if let Some(why) = shield {
            run.withheld = false;
            let core_id = run.core_id;
            let run = run.clone();
            if self
                .held_back
                .get(&core_id)
                .is_some_and(|held| held.filter == filter)
            {
                self.held_back.remove(&core_id);
            }
            return Some(Hold::Shielded { run, why });
        }
        let first = !run.withheld;
        run.withheld = true;
        if first {
            self.held_back
                .entry(run.core_id)
                .or_insert_with(|| HeldBack {
                    filter: filter.to_vec(),
                    since: frame,
                    instance: run.instance,
                });
        }
        Some(Hold::Unvoted(UnvotedHold {
            run: run.clone(),
            first,
        }))
    }

    /// True the first time renewals wait for the settle period, for the
    /// caller to report it once.
    pub fn report_settling(&mut self) -> bool {
        !std::mem::replace(&mut self.settling_reported, true)
    }
}

/// A renewal [`SessionHosting::withhold`] holds back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Hold {
    /// Its worker was seen unable to host within the settle period after
    /// this process started, which lasts until GLOBAL frame `until`.
    Settling {
        until: u64,
    },
    Withheld(Withheld),
    /// Its worker cannot host the session for as long as would withhold the
    /// renewal, but recovers its shard and gains on its head: it renews.
    Deferred(Deferred),
    /// Its worker hosts the session but has been silent for an epoch; the
    /// worker is held back from new seats.
    Unvoted(UnvotedHold),
    /// Its worker has been silent for an epoch, and `why` keeps it renewing.
    Shielded {
        run: Unvoted,
        why: SilenceShield,
    },
}

/// A renewal withheld because its seat's worker cannot host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Withheld {
    pub run: Unhosted,
    /// The first time this run withholds a renewal.
    pub first: bool,
    /// Why the deferral this run began ended, if it began one.
    pub deferral: Option<DeferralEnd>,
}

/// A renewal whose withholding waits while its seat's worker catches up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Deferred {
    pub run: Unhosted,
    /// The first time this run defers.
    pub first: bool,
    /// The GLOBAL frame from which the deferral no longer applies: the start
    /// of the epoch after the one it began in.
    pub until: u64,
}

/// A renewal withheld because its seat's worker hosts its session without
/// voting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnvotedHold {
    pub run: Unvoted,
    /// The first time this run withholds a renewal.
    pub first: bool,
}

/// Why this node's lifecycle withholds a seat's renewal, as the seat's
/// worker names it when its lapsed seat refuses its start
/// (`app_engine::classify_start_refusal`): no prover confirmation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RenewalWithheld {
    /// Its worker cannot host the committee session ([`Hold::Withheld`]).
    Unhosted,
    /// Its worker hosts that session and sent no vote for an epoch
    /// ([`Hold::Unvoted`]).
    Unvoted,
}

impl RenewalWithheld {
    pub(crate) fn of(hold: &Hold) -> Option<Self> {
        match hold {
            Hold::Withheld(_) => Some(Self::Unhosted),
            Hold::Unvoted(_) => Some(Self::Unvoted),
            Hold::Settling { .. } | Hold::Deferred(_) | Hold::Shielded { .. } => None,
        }
    }

    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Unhosted => "its worker could not host the committee session",
            Self::Unvoted => {
                "its worker sent no vote for an epoch while the session's other members voted"
            }
        }
    }

    /// What renews the seat, and what then seats it.
    pub(crate) fn action(self) -> &'static str {
        match self {
            Self::Unhosted => {
                "no prover confirmation failed: this node withheld the seat's renewal on purpose ('seat \
                renewal withheld' in the master log); it renews once this worker passes its shard state \
                checks, and the first GLOBAL session pass of the epoch after that seats it (the frame \
                named above for a renewal this epoch); otherwise the seat stays lapsed and is left"
            }
            Self::Unvoted => {
                "no prover confirmation failed: this node withheld the seat's renewal on purpose ('seat \
                renewal withheld' in the master log); it renews once this worker votes or its engine \
                restarts on the seat, and the first GLOBAL session pass of the epoch after that seats \
                it (the frame named above for a renewal this epoch); otherwise the seat stays lapsed \
                and is left"
            }
        }
    }
}

/// The seats whose renewal this node's lifecycle withheld at its latest
/// renewal decision, by filter, with that decision's GLOBAL frame. Workers
/// of this process (thread workers) read it ([`renewal_withheld`]); a
/// standalone worker process sees none, and names a lapse as before.
static WITHHELD_RENEWALS: std::sync::LazyLock<
    std::sync::Mutex<HashMap<Vec<u8>, (u64, RenewalWithheld)>>,
> = std::sync::LazyLock::new(Default::default);

/// When the lifecycle last decided renewals.
static RENEWALS_DECIDED: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// The lifecycle's renewal decision at GLOBAL `frame` withheld `withheld`,
/// and no other seat's renewal.
pub(crate) fn note_renewals_withheld(
    frame: u64,
    withheld: impl IntoIterator<Item = (Vec<u8>, RenewalWithheld)>,
) {
    *RENEWALS_DECIDED.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::time::Instant::now());
    let mut seats = WITHHELD_RENEWALS.lock().unwrap_or_else(|e| e.into_inner());
    seats.clear();
    seats.extend(
        withheld
            .into_iter()
            .map(|(filter, why)| (filter, (frame, why))),
    );
}

/// Why this node withholds the renewal of its seat on `filter`, as its
/// latest renewal decision had it, if that decision is no older than an
/// epoch at GLOBAL `frame`.
pub(crate) fn renewal_withheld(filter: &[u8], frame: u64) -> Option<RenewalWithheld> {
    let epoch_frames = quil_types::consensus::epoch_length_frames();
    WITHHELD_RENEWALS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(filter)
        .filter(|(decided, _)| frame.saturating_sub(*decided) <= epoch_frames)
        .map(|(_, why)| *why)
}

/// Whether this node's latest renewal decision, if made within an epoch's
/// time, withheld the renewal of its seat on `filter` for silence: what the
/// worker view shows the manager
/// ([`crate::worker_execution::with_renewal_state`]).
pub(crate) fn silent_renewal_withheld(filter: &[u8]) -> bool {
    let epoch =
        std::time::Duration::from_millis(epoch_ms(quil_types::consensus::epoch_length_frames()));
    let fresh = RENEWALS_DECIDED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some_and(|decided| decided.elapsed() <= epoch);
    fresh
        && WITHHELD_RENEWALS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(filter)
            .is_some_and(|(_, why)| *why == RenewalWithheld::Unvoted)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPOCH: u64 = 720;

    /// The worker view names only a silence decision, and only a seat of the
    /// latest one.
    #[test]
    fn the_worker_view_reads_a_silence_decision() {
        let (silent, unhosted) = (vec![0xe1; 32], vec![0xe2; 32]);
        note_renewals_withheld(
            1_000,
            [
                (silent.clone(), RenewalWithheld::Unvoted),
                (unhosted.clone(), RenewalWithheld::Unhosted),
            ],
        );
        assert!(silent_renewal_withheld(&silent));
        assert!(!silent_renewal_withheld(&unhosted));
        note_renewals_withheld(1_001, []);
        assert!(!silent_renewal_withheld(&silent));
    }

    /// A report with `own` votes of host `host`, the others' last vote
    /// `peer_age_ms` before `now_ms`.
    fn counted(own: u64, host: u64, now_ms: u64, peer_age_ms: Option<u64>) -> WorkerExecution {
        WorkerExecution {
            state: "serving".into(),
            observed_unix_ms: now_ms,
            own_votes: Some(own),
            peer_votes: 90,
            last_peer_vote_unix_ms: peer_age_ms.map_or(0, |age| now_ms - age),
            host_started_unix_ms: host,
            engine_started_unix_ms: 1,
            ..Default::default()
        }
    }

    /// A host that voted and stopped is silent for as long as its count
    /// stands still while the others vote: time while they do not is not
    /// counted, a grown count or a new host starts over, and a build that
    /// reports no count is never silent.
    #[test]
    fn a_host_that_stopped_voting_is_silent_while_the_others_vote() {
        let filter = vec![1; 32];
        let mut hosting = running();
        let mut read = |report: &WorkerExecution, now_ms: u64| {
            let observed = classify(Some(report), now_ms);
            hosting.stopped_voting(&filter, Some(report), observed, now_ms)
        };
        let silent = |silent_ms: u64| Hosting::Silent {
            peer_votes: 90,
            silent_ms,
        };
        let minute = 60_000;
        assert_eq!(
            read(&counted(5, 7, minute, Some(1)), minute),
            Hosting::Voting
        );
        assert_eq!(
            read(&counted(5, 7, 2 * minute, Some(1)), 2 * minute),
            silent(minute),
            "the count stood still"
        );
        assert_eq!(
            read(&counted(5, 7, 12 * minute, Some(1)), 12 * minute),
            silent(3 * minute),
            "a step counts at most the two minutes others' votes are fresh for"
        );
        assert_eq!(
            read(&counted(5, 7, 13 * minute, None), 13 * minute),
            Hosting::Hosting,
            "nobody votes: says nothing"
        );
        assert_eq!(
            read(&counted(5, 7, 14 * minute, Some(1)), 14 * minute),
            silent(4 * minute),
            "only the time while they vote counts"
        );
        assert_eq!(
            read(&counted(6, 7, 15 * minute, Some(1)), 15 * minute),
            Hosting::Voting,
            "it voted"
        );
        assert_eq!(
            read(&counted(6, 7, 16 * minute, Some(1)), 16 * minute),
            silent(minute),
            "a grown count starts the time over"
        );
        assert_eq!(
            read(&counted(6, 8, 17 * minute, Some(1)), 17 * minute),
            Hosting::Voting,
            "another host's count is its own"
        );
        let older = WorkerExecution {
            own_votes: None,
            ..counted(6, 8, 18 * minute, Some(1))
        };
        assert_eq!(read(&older, 18 * minute), Hosting::Hosting);
        assert_eq!(
            hosting.stopped_voting(&filter, None, Hosting::Unknown, 18 * minute),
            Hosting::Unknown
        );
    }

    /// A seat silent across the hosts of its sessions is withheld once that
    /// silence has lasted an epoch: a session rotating every epoch starts a
    /// new host each time, and that says nothing about the worker. A vote of
    /// the new host still ends the run.
    #[test]
    fn silence_across_session_hosts_withholds_after_an_epoch() {
        let filter = vec![1; 32];
        let mut hosting = running();
        // A host's silence by its clock from its start, at 10 s a frame.
        let host_silence = |started: u64| {
            move |frame: u64| Hosting::Silent {
                peer_votes: 90,
                silent_ms: (frame - started) * epoch_ms(EPOCH) / EPOCH,
            }
        };
        let instance = |host: u64| Instance { engine: 1, host };
        // Sessions of 720 frames with a 15 frame handoff between their hosts.
        observe_each(
            &mut hosting,
            &filter,
            (15..720).step_by(10),
            Seat::Member,
            host_silence(15),
            instance(1),
        );
        assert!(
            hosting.withhold(&filter, 720, EPOCH, None).is_none(),
            "not an epoch yet: this renewal goes out"
        );
        observe_each(
            &mut hosting,
            &filter,
            (735..1_440).step_by(10),
            Seat::Member,
            host_silence(735),
            instance(2),
        );
        let hold = unvoted(hosting.withhold(&filter, 1_440, EPOCH, None)).expect("two hosts");
        assert_eq!(hold.run.since, 15);
        assert!(hold.run.silent_ms >= epoch_ms(EPOCH), "{:?}", hold.run);
        assert_eq!(hosting.held_back(), HashSet::from([1]));

        // The worker's next host votes.
        let events = observe_each(
            &mut hosting,
            &filter,
            [1_450],
            Seat::Member,
            |_| Hosting::Voting,
            instance(3),
        );
        assert!(
            matches!(
                &events[..],
                [
                    VoteEvent::Released { .. },
                    VoteEvent::Lifted {
                        how: "it votes",
                        ..
                    }
                ]
            ),
            "{events:?}"
        );
        assert!(hosting.withhold(&filter, 1_450, EPOCH, None).is_none());
    }

    /// Under a shield a silent seat is not withheld, one already withheld
    /// renews and its worker takes seats again, and without the shield the
    /// seat is withheld again.
    #[test]
    fn a_shield_keeps_a_silent_seat_renewing() {
        let filter = vec![1; 32];
        let mut hosting = running();
        observe_each(
            &mut hosting,
            &filter,
            (0..=EPOCH).step_by(20),
            Seat::Member,
            |f| silent_since(0, f),
            HOST,
        );
        let shield = Some(SilenceShield::HaltRisk { active: 4 });
        let hold = hosting.withhold(&filter, EPOCH, EPOCH, shield);
        assert!(
            matches!(hold, Some(Hold::Shielded { why, .. }) if Some(why) == shield),
            "{hold:?}"
        );
        assert!(hosting.held_back().is_empty(), "nothing withheld");
        assert!(RenewalWithheld::of(&hold.unwrap()).is_none());

        assert!(unvoted(hosting.withhold(&filter, EPOCH + 1, EPOCH, None)).is_some());
        assert_eq!(hosting.held_back(), HashSet::from([1]));
        assert!(matches!(
            hosting.withhold(&filter, EPOCH + 2, EPOCH, shield),
            Some(Hold::Shielded { .. })
        ));
        assert!(
            hosting.held_back().is_empty(),
            "the seat renews, its worker takes seats"
        );
    }

    /// An engine the node starts on a seat being left is no restart of the
    /// worker: it lifts nothing and releases no one, also when later reports
    /// name it. A restart of the worker on the lapsed seat still does.
    #[test]
    fn an_engine_started_on_a_seat_being_left_is_no_restart() {
        let filter = vec![1; 32];
        let mut hosting = running();
        held_back(&mut hosting, &filter);
        let started = Instance {
            engine: 4_000,
            host: 0,
        };
        let events = observe_each(
            &mut hosting,
            &filter,
            [EPOCH + 10],
            Seat::Outside,
            |_| Hosting::Hosting,
            started,
        );
        assert!(events.is_empty(), "{events:?}");
        assert!(hosting.withheld_for_silence(&filter));
        assert_eq!(hosting.held_back(), HashSet::from([1]));
        let events = observe_each(
            &mut hosting,
            &filter,
            [EPOCH + 20],
            Seat::Lapsed,
            |_| absent(),
            started,
        );
        assert!(events.is_empty(), "the same engine, seen again: {events:?}");
        let events = observe_each(
            &mut hosting,
            &filter,
            [EPOCH + 30],
            Seat::Lapsed,
            |_| absent(),
            Instance {
                engine: 5_000,
                host: 0,
            },
        );
        assert_eq!(events.len(), 2, "the worker restarted: {events:?}");
        assert!(!hosting.withheld_for_silence(&filter));
        assert!(hosting.held_back().is_empty());
    }

    /// A run withheld for silence outlasts its worker's unbinding while the
    /// hold lasts, and no longer; any other run goes with the binding.
    #[test]
    fn a_withheld_run_outlasts_an_unbinding_for_its_hold() {
        let (filter, other) = (vec![1; 32], vec![2; 32]);
        let mut hosting = running();
        held_back(&mut hosting, &filter);
        hosting.retain_bound(&HashSet::new());
        assert!(hosting.withheld_for_silence(&filter));
        // It votes on another seat: the hold on this one ends.
        let events = hosting.observe_votes(
            EPOCH + 1,
            EPOCH,
            &other,
            1,
            Seat::Member,
            &Hosting::Voting,
            HOST,
        );
        assert!(
            matches!(&events[..], [VoteEvent::Released { .. }]),
            "{events:?}"
        );
        assert!(!hosting.withheld_for_silence(&filter));
        assert!(hosting.withhold(&filter, EPOCH + 2, EPOCH, None).is_none());

        let mut hosting = running();
        observe_each(
            &mut hosting,
            &filter,
            [10, 20],
            Seat::Member,
            |f| silent_since(0, f),
            HOST,
        );
        hosting.retain_bound(&HashSet::new());
        assert!(hosting.unvoted.is_empty(), "not withheld yet");
    }

    /// The hold's bound: after its epochs a worker takes new seats and the
    /// seat renews, however silent, so no renewal is refused for ever; it
    /// must then be silent for another epoch to be withheld again.
    #[test]
    fn a_withheld_seat_renews_when_its_hold_expires() {
        let filter = vec![1; 32];
        let mut hosting = running();
        held_back(&mut hosting, &filter);
        let end = EPOCH + HELD_BACK_EPOCHS * EPOCH;
        assert!(hosting.expire_held_back(end - 1, EPOCH).is_empty());
        assert!(unvoted(hosting.withhold(&filter, end - 1, EPOCH, None)).is_some());
        assert_eq!(hosting.expire_held_back(end, EPOCH).len(), 1);
        assert!(hosting.held_back().is_empty());
        assert!(
            hosting.withhold(&filter, end, EPOCH, None).is_none(),
            "the seat renews"
        );
        observe_each(
            &mut hosting,
            &filter,
            (end..end + EPOCH).step_by(20),
            Seat::Member,
            |f| silent_since(end, f),
            HOST,
        );
        assert!(hosting
            .withhold(&filter, end + EPOCH, EPOCH, None)
            .is_none());
        observe_each(
            &mut hosting,
            &filter,
            [end + EPOCH],
            Seat::Member,
            |f| silent_since(end, f),
            HOST,
        );
        assert!(unvoted(hosting.withhold(&filter, end + EPOCH, EPOCH, None)).is_some());
    }

    /// The latest renewal decision's withheld seats are what a worker reads,
    /// for an epoch: a later decision replaces them, and one older than an
    /// epoch says nothing.
    #[test]
    fn a_withheld_renewal_is_read_from_the_latest_decision_for_an_epoch() {
        let epoch = quil_types::consensus::epoch_length_frames();
        let (unhosted, unvoted) = (vec![0xd1; 32], vec![0xd2; 32]);
        note_renewals_withheld(
            1_000,
            [
                (unhosted.clone(), RenewalWithheld::Unhosted),
                (unvoted.clone(), RenewalWithheld::Unvoted),
            ],
        );
        assert_eq!(
            renewal_withheld(&unhosted, 1_000 + epoch),
            Some(RenewalWithheld::Unhosted)
        );
        assert_eq!(
            renewal_withheld(&unvoted, 1_001),
            Some(RenewalWithheld::Unvoted)
        );
        assert_eq!(renewal_withheld(&unhosted, 1_001 + epoch), None, "stale");
        assert_eq!(renewal_withheld(&[0xd3; 32], 1_001), None);
        note_renewals_withheld(1_010, [(unvoted.clone(), RenewalWithheld::Unvoted)]);
        assert_eq!(renewal_withheld(&unhosted, 1_010), None, "renewed since");
        assert_eq!(
            RenewalWithheld::of(&Hold::Settling { until: 9 }),
            None,
            "a settling seat is not withheld yet"
        );
        note_renewals_withheld(1_020, []);
    }

    fn report(state: &str, observed_unix_ms: u64) -> WorkerExecution {
        WorkerExecution {
            state: state.into(),
            blocker: "predecessor state".into(),
            observed_unix_ms,
            ..Default::default()
        }
    }

    /// Serving, closing and handoff host the session; a refused start, a
    /// host gated on unstaged data and a stopped engine do not; a missing or
    /// stale report says nothing.
    #[test]
    fn reports_classify_by_phase_and_age() {
        let now = 10 * FRESH_MS;
        for state in ["serving", "closing", "handoff", "running"] {
            assert_eq!(
                classify(Some(&report(state, now)), now),
                Hosting::Hosting,
                "{state}"
            );
        }
        for state in ["blocked", "syncing", "starting", "stopped", "waiting"] {
            assert!(
                matches!(
                    classify(Some(&report(state, now)), now),
                    Hosting::Absent { .. }
                ),
                "{state}"
            );
        }
        assert_eq!(classify(None, now), Hosting::Unknown);
        assert_eq!(
            classify(Some(&report("blocked", now - FRESH_MS - 1)), now),
            Hosting::Unknown
        );
        assert_eq!(classify(Some(&report("blocked", 0)), now), Hosting::Unknown);
        assert_eq!(
            classify(Some(&report("unknown", now)), now),
            Hosting::Unknown
        );
    }

    /// A worker is able to host when it hosts, whether seen voting, silent
    /// or unobserved, or, outside its session, is refused only for its
    /// seat; only a report of another blocker shows it unable, and an
    /// unknown one shows nothing.
    #[test]
    fn a_worker_refused_only_for_its_seat_is_able_outside_its_session() {
        for seat in [Seat::Member, Seat::Lapsed, Seat::Outside] {
            for hosts in [
                Hosting::Hosting,
                Hosting::Voting,
                Hosting::Silent {
                    peer_votes: 40,
                    silent_ms: 9_000,
                },
            ] {
                assert!(
                    hosts.able(seat) && !hosts.seen_unable(seat),
                    "{hosts:?} {seat:?}"
                );
            }
            assert!(
                !absent().able(seat) && absent().seen_unable(seat),
                "{seat:?}"
            );
            assert!(
                !Hosting::Unknown.able(seat) && !Hosting::Unknown.seen_unable(seat),
                "{seat:?}"
            );
            let outside = seat != Seat::Member;
            assert_eq!(
                (
                    refused_for_seat_only().able(seat),
                    refused_for_seat_only().seen_unable(seat)
                ),
                (outside, !outside),
                "{seat:?}"
            );
        }
    }

    fn voted(
        state: &str,
        own: Option<u64>,
        last_peer_vote_unix_ms: u64,
        now: u64,
    ) -> WorkerExecution {
        WorkerExecution {
            own_votes: own,
            peer_votes: 40,
            last_peer_vote_unix_ms,
            silent_ms: 9_000,
            ..report(state, now)
        }
    }

    /// A serving or closing worker that has sent no vote while the other
    /// members' votes reach it is silent; one that sent any vote votes; one
    /// whose build does not report votes, that hears no other member (an
    /// outage) or whose session is sealed hosts as before.
    #[test]
    fn hosting_reports_classify_by_own_votes_against_the_others() {
        let now = 10 * FRESH_MS;
        let silent = Hosting::Silent {
            peer_votes: 40,
            silent_ms: 9_000,
        };
        for state in ["serving", "closing"] {
            assert_eq!(
                classify(Some(&voted(state, Some(0), now - 1_000, now)), now),
                silent
            );
            assert_eq!(
                classify(Some(&voted(state, Some(1), now - 1_000, now)), now),
                Hosting::Voting,
                "a single nullify"
            );
            assert_eq!(
                classify(Some(&voted(state, None, now - 1_000, now)), now),
                Hosting::Hosting,
                "an older build"
            );
            assert_eq!(
                classify(Some(&voted(state, Some(0), 0, now)), now),
                Hosting::Hosting,
                "no other member heard"
            );
            assert_eq!(
                classify(
                    Some(&voted(state, Some(0), now - PEERS_VOTING_MS - 1, now)),
                    now
                ),
                Hosting::Hosting,
                "the others stopped voting"
            );
        }
        assert_eq!(
            classify(Some(&voted("handoff", Some(0), now, now)), now),
            Hosting::Hosting,
            "sealed"
        );
        assert!(matches!(
            classify(Some(&voted("syncing", Some(0), now, now)), now),
            Hosting::Absent { .. }
        ));
    }

    const HOST: Instance = Instance {
        engine: 1_000,
        host: 2_000,
    };

    /// A silent observation at GLOBAL `frame` of a host silent since `from`
    /// (frame), on the ideal frame clock.
    fn silent_since(from: u64, frame: u64) -> Hosting {
        Hosting::Silent {
            peer_votes: 7,
            silent_ms: frame.saturating_sub(from) * epoch_ms(1),
        }
    }

    fn unvoted(hold: Option<Hold>) -> Option<UnvotedHold> {
        match hold {
            Some(Hold::Unvoted(hold)) => Some(hold),
            _ => None,
        }
    }

    /// Observe `filter`'s worker 1 at each frame of `frames` as `observed`
    /// from `instance`; the events.
    fn observe_each(
        hosting: &mut SessionHosting,
        filter: &[u8],
        frames: impl IntoIterator<Item = u64>,
        seat: Seat,
        observed: impl Fn(u64) -> Hosting,
        instance: Instance,
    ) -> Vec<VoteEvent> {
        let mut events = Vec::new();
        for frame in frames {
            let observation = observed(frame);
            hosting.observe(frame, EPOCH, filter, 1, seat, observation.clone());
            events.extend(hosting.observe_votes(
                frame,
                EPOCH,
                filter,
                1,
                seat,
                &observation,
                instance,
            ));
        }
        events
    }

    /// One host silent for an epoch of frames and of its own time withholds
    /// a member seat's renewal and holds its worker back; frames observed in
    /// an outage, without hosting or outside the session add nothing and end
    /// nothing; a vote ends the run and releases the worker; a rebound or
    /// unbound seat starts over, while the worker stays held back.
    #[test]
    fn a_member_seat_silent_for_an_epoch_is_withheld_until_it_votes() {
        let filter = vec![1; 32];
        let mut hosting = running();
        let silent = |frame| silent_since(100, frame);
        assert!(observe_each(
            &mut hosting,
            &filter,
            (100..=500).step_by(10),
            Seat::Member,
            silent,
            HOST
        )
        .is_empty());
        // An outage, a host gated on unstaged data and a seat outside its
        // session: frames that do not count.
        for (frame, seat, observed) in [
            (600, Seat::Member, Hosting::Hosting),
            (700, Seat::Member, absent()),
            (800, Seat::Outside, silent(800)),
            (900, Seat::Member, Hosting::Unknown),
        ] {
            assert!(observe_each(
                &mut hosting,
                &filter,
                [frame],
                seat,
                |_| observed.clone(),
                HOST
            )
            .is_empty());
            assert!(
                hosting.withhold(&filter, frame, EPOCH, None).is_none(),
                "{frame}"
            );
        }
        observe_each(
            &mut hosting,
            &filter,
            (1_000..=1_310).step_by(10),
            Seat::Member,
            silent,
            HOST,
        );
        assert!(
            hosting.withhold(&filter, 1_310, EPOCH, None).is_none(),
            "710 silent frames"
        );
        observe_each(&mut hosting, &filter, [1_320], Seat::Member, silent, HOST);
        let first =
            unvoted(hosting.withhold(&filter, 1_320, EPOCH, None)).expect("an epoch silent");
        assert!(
            first.first
                && first.run.since == 100
                && first.run.silent_frames == 720
                && first.run.peer_votes == 7
        );
        assert!(
            !unvoted(hosting.withhold(&filter, 1_330, EPOCH, None))
                .unwrap()
                .first,
            "reported once per run"
        );
        assert_eq!(
            hosting.held_back(),
            HashSet::from([1]),
            "its worker takes no new seats"
        );
        for (frame, seat, observed) in [
            (1_440, Seat::Lapsed, absent()),
            (1_450, Seat::Lapsed, Hosting::Hosting),
        ] {
            observe_each(
                &mut hosting,
                &filter,
                [frame],
                seat,
                |_| observed.clone(),
                HOST,
            );
            assert!(
                unvoted(hosting.withhold(&filter, frame, EPOCH, None)).is_some(),
                "lapsing lifts nothing"
            );
        }
        let events = observe_each(
            &mut hosting,
            &filter,
            [1_460],
            Seat::Member,
            |_| Hosting::Voting,
            HOST,
        );
        assert!(
            matches!(&events[..], [VoteEvent::Released { core_id: 1, how: "it votes", .. },
            VoteEvent::Lifted { run, how: "it votes" }] if run.since == 100),
            "{events:?}"
        );
        assert!(hosting.withhold(&filter, 1_460, EPOCH, None).is_none());
        assert!(hosting.held_back().is_empty());

        observe_each(
            &mut hosting,
            &filter,
            (2_000..=2_720).step_by(20),
            Seat::Member,
            |f| silent_since(2_000, f),
            HOST,
        );
        assert!(unvoted(hosting.withhold(&filter, 2_720, EPOCH, None)).is_some());
        hosting.observe(2_730, EPOCH, &filter, 2, Seat::Member, silent(2_730));
        hosting.observe_votes(2_730, EPOCH, &filter, 2, Seat::Member, &silent(2_730), HOST);
        assert!(
            hosting.withhold(&filter, 2_730, EPOCH, None).is_none(),
            "a rebound seat starts over"
        );
        hosting.retain_bound(&HashSet::new());
        assert!(hosting.unvoted.is_empty(), "an unbound seat is forgotten");
        assert_eq!(hosting.held_back(), HashSet::from([1]), "its worker is not");
    }

    /// GLOBAL frames passing faster than the host's own time, as in a
    /// catch-up after a restart, withhold nothing: two observations an epoch
    /// apart credit a settle period, and many of them minutes apart do not
    /// reach the host's epoch of silence.
    #[test]
    fn a_frame_jump_with_little_silent_time_withholds_nothing() {
        let filter = vec![1; 32];
        let mut hosting = running();
        let minutes = |minutes: u64| {
            move |_: u64| Hosting::Silent {
                peer_votes: 7,
                silent_ms: minutes * 60_000,
            }
        };
        observe_each(
            &mut hosting,
            &filter,
            [5, 725],
            Seat::Member,
            minutes(10),
            HOST,
        );
        assert!(
            hosting.withhold(&filter, 725, EPOCH, None).is_none(),
            "an epoch apart: one settle period credited"
        );
        observe_each(
            &mut hosting,
            &filter,
            (730..=1_500).step_by(10),
            Seat::Member,
            minutes(15),
            HOST,
        );
        assert!(
            hosting.withhold(&filter, 1_500, EPOCH, None).is_none(),
            "an epoch of frames in fifteen minutes"
        );
        observe_each(
            &mut hosting,
            &filter,
            [1_510],
            Seat::Member,
            minutes(120),
            HOST,
        );
        assert!(
            hosting.withhold(&filter, 1_510, EPOCH, None).is_some(),
            "both an epoch of frames and of time"
        );
    }

    /// A new engine starts the run over: silence spanning a restart of the
    /// worker withholds nothing, and such a restart lifts a withheld renewal
    /// and releases the worker. A new host of the same engine does neither.
    #[test]
    fn an_engine_restart_starts_the_run_over_and_lifts_a_withheld_renewal() {
        let filter = vec![1; 32];
        let mut hosting = running();
        let restarted_host = Instance {
            host: 3_000,
            ..HOST
        };
        let restarted_engine = Instance {
            engine: 2_500,
            ..restarted_host
        };
        observe_each(
            &mut hosting,
            &filter,
            (100..=500).step_by(10),
            Seat::Member,
            |f| silent_since(100, f),
            HOST,
        );
        observe_each(
            &mut hosting,
            &filter,
            (510..=900).step_by(10),
            Seat::Member,
            |f| silent_since(100, f),
            restarted_engine,
        );
        assert!(
            hosting.withhold(&filter, 900, EPOCH, None).is_none(),
            "the new engine's run is 390 frames old"
        );
        observe_each(
            &mut hosting,
            &filter,
            (910..=1_230).step_by(10),
            Seat::Member,
            |f| silent_since(100, f),
            Instance {
                host: 3_500,
                ..restarted_engine
            },
        );
        assert!(
            unvoted(hosting.withhold(&filter, 1_230, EPOCH, None)).is_some(),
            "an epoch of that engine, across two of its hosts"
        );
        let restarted_host = Instance {
            host: 3_500,
            ..restarted_engine
        };

        // The seat lapsed out of its session: no host runs, the engine is
        // the same until the operator restarts the worker.
        let no_host = Instance {
            host: 0,
            ..restarted_host
        };
        assert!(observe_each(
            &mut hosting,
            &filter,
            [1_500],
            Seat::Lapsed,
            |_| absent(),
            no_host
        )
        .is_empty());
        assert!(unvoted(hosting.withhold(&filter, 1_500, EPOCH, None)).is_some());
        let restarted = Instance {
            engine: 4_000,
            host: 0,
        };
        let events = observe_each(
            &mut hosting,
            &filter,
            [1_510],
            Seat::Lapsed,
            |_| absent(),
            restarted,
        );
        assert!(
            matches!(
                &events[..],
                [
                    VoteEvent::Released {
                        how: "its engine restarted",
                        ..
                    },
                    VoteEvent::Lifted {
                        how: "its engine restarted",
                        ..
                    }
                ]
            ),
            "{events:?}"
        );
        assert!(
            hosting.withhold(&filter, 1_510, EPOCH, None).is_none()
                && hosting.held_back().is_empty()
        );
    }

    /// The step cap alone: a host silent for an epoch by its own clock,
    /// observed twice an epoch of GLOBAL frames apart, is credited one settle
    /// period, not the epoch.
    #[test]
    fn the_frame_step_cap_alone_keeps_a_frame_jump_from_withholding() {
        let filter = vec![1; 32];
        let mut hosting = running();
        let epoch_silent = |_: u64| Hosting::Silent {
            peer_votes: 7,
            silent_ms: epoch_ms(EPOCH),
        };
        observe_each(
            &mut hosting,
            &filter,
            [5, 725],
            Seat::Member,
            epoch_silent,
            HOST,
        );
        assert!(
            hosting.withhold(&filter, 725, EPOCH, None).is_none(),
            "one settle period credited"
        );
        observe_each(
            &mut hosting,
            &filter,
            (785..=1_385).step_by(60),
            Seat::Member,
            epoch_silent,
            HOST,
        );
        assert!(
            hosting.withhold(&filter, 1_385, EPOCH, None).is_some(),
            "an epoch credited in settle periods"
        );
    }

    /// Hold `filter`'s worker 1 back: one host silent for an epoch from
    /// frame 0, withheld at `EPOCH`.
    fn held_back(hosting: &mut SessionHosting, filter: &[u8]) {
        observe_each(
            hosting,
            filter,
            (0..=EPOCH).step_by(60),
            Seat::Member,
            |f| silent_since(0, f),
            HOST,
        );
        assert!(
            unvoted(hosting.withhold(filter, EPOCH, EPOCH, None)).is_some_and(|hold| hold.first)
        );
        assert_eq!(hosting.held_back(), HashSet::from([1]));
    }

    /// A held-back worker that is never observed again (the allocator
    /// released it once its seat lapsed) is released after four epochs.
    #[test]
    fn a_held_back_worker_is_released_after_four_epochs() {
        let mut hosting = running();
        held_back(&mut hosting, &[1; 32]);
        hosting.retain_bound(&HashSet::new());
        let expires = EPOCH + HELD_BACK_EPOCHS * EPOCH;
        assert!(hosting.expire_held_back(expires - 1, EPOCH).is_empty());
        assert_eq!(hosting.held_back(), HashSet::from([1]));
        let released = hosting.expire_held_back(expires, EPOCH);
        assert!(
            matches!(&released[..], [(1, held)] if held.filter == vec![1; 32] && held.since == EPOCH)
        );
        assert!(hosting.held_back().is_empty());
    }

    /// A held-back worker the allocator binds to another seat runs a new
    /// engine there, which is no restart of the worker that was withheld:
    /// it stays held back until it votes, or restarts on its own seat.
    #[test]
    fn a_rebound_held_back_worker_stays_held_back_until_it_votes() {
        let (own, other) = (vec![1; 32], vec![2; 32]);
        let rebound = Instance {
            engine: 9_000,
            host: 9_500,
        };
        let mut hosting = running();
        held_back(&mut hosting, &own);
        for observed in [Hosting::Hosting, absent(), silent_since(0, 800)] {
            assert!(observe_each(
                &mut hosting,
                &other,
                [800],
                Seat::Member,
                |_| observed.clone(),
                rebound
            )
            .is_empty());
            assert_eq!(hosting.held_back(), HashSet::from([1]), "{observed:?}");
        }
        let events = observe_each(
            &mut hosting,
            &other,
            [810],
            Seat::Member,
            |_| Hosting::Voting,
            rebound,
        );
        assert!(
            matches!(
                &events[..],
                [VoteEvent::Released {
                    core_id: 1,
                    how: "it votes",
                    ..
                }]
            ),
            "{events:?}"
        );

        let mut hosting = running();
        held_back(&mut hosting, &own);
        let events = observe_each(
            &mut hosting,
            &own,
            [800],
            Seat::Lapsed,
            |_| absent(),
            rebound,
        );
        assert!(
            matches!(
                &events[..],
                [
                    VoteEvent::Released {
                        how: "its engine restarted",
                        ..
                    },
                    VoteEvent::Lifted { .. }
                ]
            ),
            "restarted on its own seat: {events:?}"
        );
    }

    /// A worker that votes, even once in a session that stalls, is never
    /// silent; nor is one in an outage, or of a build that does not report.
    #[test]
    fn voting_members_outages_and_older_builds_renew() {
        let now = 10 * FRESH_MS;
        let mut hosting = running();
        let cases = [
            (
                "a member that nullified once",
                voted("serving", Some(1), now, now),
            ),
            ("an outage", voted("serving", Some(0), 0, now)),
            ("an older build", voted("serving", None, now, now)),
        ];
        for (filter, (case, report)) in cases.iter().enumerate() {
            let filter = vec![filter as u8 + 2; 32];
            for frame in (0..=2 * EPOCH).step_by(10) {
                let observed = classify(Some(report), now);
                hosting.observe(frame, EPOCH, &filter, 1, Seat::Member, observed.clone());
                hosting.observe_votes(
                    frame,
                    EPOCH,
                    &filter,
                    1,
                    Seat::Member,
                    &observed,
                    Instance::of(Some(report)),
                );
                assert!(
                    hosting.withhold(&filter, frame, EPOCH, None).is_none(),
                    "{case} at {frame}"
                );
            }
        }
        assert!(hosting.held_back().is_empty());
    }

    /// Engines report the seat-only refusal under this name.
    #[test]
    fn the_seat_only_refusal_is_a_reported_blocker() {
        assert!(crate::worker_execution::BLOCKERS.contains(&REFUSED_FOR_SEAT_ONLY));
    }

    fn absent() -> Hosting {
        Hosting::Absent {
            state: "blocked".into(),
            blocker: "predecessor state".into(),
        }
    }

    fn refused_for_seat_only() -> Hosting {
        Hosting::Absent {
            state: "blocked".into(),
            blocker: REFUSED_FOR_SEAT_ONLY.into(),
        }
    }

    /// Hosting that started long before the frames observed below.
    fn running() -> SessionHosting {
        let mut hosting = SessionHosting::default();
        hosting.observe(0, EPOCH, &[0; 32], 0, Seat::Member, Hosting::Hosting);
        hosting
    }

    fn withheld(hold: Option<Hold>) -> Option<Withheld> {
        match hold {
            Some(Hold::Withheld(withheld)) => Some(withheld),
            _ => None,
        }
    }

    /// A member seat is withheld only after a full epoch without its worker
    /// hosting; hosting, leaving the session before that, rebinding or
    /// unbinding resets it, and an unknown report neither starts nor ends
    /// the run.
    #[test]
    fn a_member_seat_is_withheld_after_an_epoch_unhosted() {
        let filter = vec![1; 32];
        let mut hosting = running();
        hosting.observe(100, EPOCH, &filter, 1, Seat::Member, Hosting::Unknown);
        assert!(
            hosting.withhold(&filter, 2_000, EPOCH, None).is_none(),
            "unknown starts nothing"
        );
        hosting.observe(100, EPOCH, &filter, 1, Seat::Member, absent());
        hosting.observe(500, EPOCH, &filter, 1, Seat::Member, Hosting::Unknown);
        assert!(hosting.withhold(&filter, 819, EPOCH, None).is_none());
        let first =
            withheld(hosting.withhold(&filter, 820, EPOCH, None)).expect("an epoch unhosted");
        assert_eq!(
            (first.run.core_id, first.run.since, first.run.state.as_str()),
            (1, 100, "blocked")
        );
        assert!(first.first && !first.run.from_start);
        assert!(
            !withheld(hosting.withhold(&filter, 821, EPOCH, None))
                .unwrap()
                .first,
            "reported once per run"
        );

        let ended = hosting.observe(830, EPOCH, &filter, 1, Seat::Member, Hosting::Hosting);
        assert_eq!(
            ended.map(|run| run.since),
            Some(100),
            "the withheld run is returned as it ends"
        );
        assert!(
            hosting.withhold(&filter, 5_000, EPOCH, None).is_none(),
            "hosting ends the run"
        );

        hosting.observe(900, EPOCH, &filter, 1, Seat::Member, absent());
        hosting.observe(1_000, EPOCH, &filter, 2, Seat::Member, absent());
        assert!(
            hosting.withhold(&filter, 1_700, EPOCH, None).is_none(),
            "a rebound seat starts over"
        );
        assert!(hosting.withhold(&filter, 1_720, EPOCH, None).is_some());

        hosting.observe(1_800, EPOCH, &filter, 3, Seat::Member, absent());
        hosting.observe(1_900, EPOCH, &filter, 3, Seat::Outside, absent());
        hosting.observe(1_900, EPOCH, &filter, 3, Seat::Lapsed, absent());
        assert!(
            hosting.withhold(&filter, 5_000, EPOCH, None).is_none(),
            "a seat that leaves its session before its renewal is withheld owes no hosting"
        );

        hosting.observe(2_000, EPOCH, &filter, 3, Seat::Member, absent());
        hosting.retain_bound(&HashSet::new());
        assert!(
            hosting.withhold(&filter, 5_000, EPOCH, None).is_none(),
            "an unbound seat is forgotten"
        );
    }

    /// A withheld renewal stays withheld when the seat lapses and leaves its
    /// session, until the worker passes its state checks and is refused only
    /// for its seat; another worker bound to the seat starts over.
    #[test]
    fn a_withheld_seat_stays_withheld_after_it_lapses() {
        let filter = vec![1; 32];
        let mut hosting = running();
        hosting.observe(100, EPOCH, &filter, 1, Seat::Member, absent());
        assert!(
            withheld(hosting.withhold(&filter, 820, EPOCH, None))
                .unwrap()
                .first
        );
        for (frame, seat, observed) in [
            (1_440, Seat::Lapsed, absent()),
            (1_450, Seat::Lapsed, Hosting::Unknown),
            (1_460, Seat::Outside, absent()),
            (1_470, Seat::Member, refused_for_seat_only()),
        ] {
            assert!(hosting
                .observe(frame, EPOCH, &filter, 1, seat, observed)
                .is_none());
            let still =
                withheld(hosting.withhold(&filter, frame, EPOCH, None)).expect("still withheld");
            assert!(!still.first && still.run.since == 100, "{frame}");
        }
        let ended = hosting.observe(
            1_480,
            EPOCH,
            &filter,
            1,
            Seat::Lapsed,
            refused_for_seat_only(),
        );
        assert_eq!(
            ended.map(|run| run.since),
            Some(100),
            "refused only for its seat, it can host again"
        );
        assert!(hosting.withhold(&filter, 1_480, EPOCH, None).is_none());

        hosting.observe(1_500, EPOCH, &filter, 1, Seat::Member, absent());
        assert!(hosting.withhold(&filter, 2_220, EPOCH, None).is_some());
        hosting.observe(2_400, EPOCH, &filter, 1, Seat::Lapsed, absent());
        hosting.observe(2_410, EPOCH, &filter, 2, Seat::Lapsed, absent());
        assert!(
            hosting.withhold(&filter, 2_410, EPOCH, None).is_none(),
            "a newly bound worker starts over"
        );
    }

    /// A start refused only for the seat is reported as a wait for the
    /// boundary that seats the worker; with the same blocker it shows a
    /// worker able to host, as the refusal did.
    #[test]
    fn a_seat_only_wait_shows_a_worker_able_to_host() {
        let now = 10 * FRESH_MS;
        let wait = WorkerExecution {
            state: "waiting".into(),
            blocker: REFUSED_FOR_SEAT_ONLY.into(),
            observed_unix_ms: now,
            awaited_frame: Some(919_440),
            ..Default::default()
        };
        let filter = vec![1; 32];
        let mut hosting = running();
        hosting.observe(100, EPOCH, &filter, 1, Seat::Member, absent());
        assert!(withheld(hosting.withhold(&filter, 820, EPOCH, None)).is_some());
        let ended = hosting.observe(
            1_440,
            EPOCH,
            &filter,
            1,
            Seat::Lapsed,
            classify(Some(&wait), now),
        );
        assert_eq!(ended.map(|run| run.since), Some(100));
    }

    /// After a start, a member or lapsed seat whose worker is seen unable to
    /// host waits out the settle period and is then withheld until the
    /// worker can host; a seat not yet seated, an unobservable worker, one
    /// that hosts and a seat first seen after the period renew as before.
    #[test]
    fn after_a_start_a_seat_whose_worker_cannot_host_waits_then_is_withheld() {
        let settled = 1_000 + settle_frames(EPOCH);
        let [member, lapsed, outside, unknown, hosts, late] =
            [1u8, 2, 3, 4, 5, 6].map(|b| vec![b; 32]);
        let mut hosting = SessionHosting::default();
        hosting.observe(1_000, EPOCH, &member, 1, Seat::Member, absent());
        hosting.observe(1_000, EPOCH, &lapsed, 2, Seat::Lapsed, absent());
        hosting.observe(1_000, EPOCH, &outside, 3, Seat::Outside, absent());
        hosting.observe(1_000, EPOCH, &unknown, 4, Seat::Lapsed, Hosting::Unknown);
        hosting.observe(1_000, EPOCH, &hosts, 5, Seat::Member, Hosting::Hosting);
        for frame in [1_000, settled - 1] {
            for filter in [&member, &lapsed] {
                assert_eq!(
                    hosting.withhold(filter, frame, EPOCH, None),
                    Some(Hold::Settling { until: settled })
                );
            }
            for filter in [&outside, &unknown, &hosts] {
                assert!(hosting.withhold(filter, frame, EPOCH, None).is_none());
            }
        }
        assert!(
            hosting.report_settling() && !hosting.report_settling(),
            "reported once"
        );
        for filter in [&member, &lapsed] {
            let first = withheld(hosting.withhold(filter, settled, EPOCH, None))
                .expect("withheld once settled");
            assert!(first.first && first.run.from_start && first.run.since == 1_000);
        }
        assert!(hosting
            .observe(settled, EPOCH, &member, 1, Seat::Member, Hosting::Hosting)
            .is_some());
        assert!(hosting
            .observe(
                settled,
                EPOCH,
                &lapsed,
                2,
                Seat::Lapsed,
                refused_for_seat_only()
            )
            .is_some());
        for filter in [&member, &lapsed] {
            assert!(
                hosting.withhold(filter, settled, EPOCH, None).is_none(),
                "the worker's current state lifts it"
            );
        }

        hosting.observe(settled, EPOCH, &late, 6, Seat::Lapsed, absent());
        assert!(
            hosting.withhold(&late, settled, EPOCH, None).is_none(),
            "first seen after the settle period"
        );
        hosting.observe(settled, EPOCH, &late, 6, Seat::Member, absent());
        assert!(hosting
            .withhold(&late, settled + EPOCH - 1, EPOCH, None)
            .is_none());
        assert!(hosting
            .withhold(&late, settled + EPOCH, EPOCH, None)
            .is_some());
    }

    /// After a restart, a member seat whose worker hosted the session that
    /// counts it until the node stopped, at most a settle period before its
    /// first observation here, skips the settle period: its run counts from
    /// that frame and withholds an epoch after it. A stale observation, a
    /// session that changed, another worker or a lapsed seat waits as before.
    #[test]
    fn a_seat_hosted_until_a_restart_skips_the_settle_period_unless_stale() {
        let settle = settle_frames(EPOCH);
        let start = 1_000;
        let [fresh, edge, stale, moved, rebound, lapsed, unbound, future] =
            [1u8, 2, 3, 4, 5, 6, 7, 8].map(|b| vec![b; 32]);
        let hosted = |core_id: u32, b: u8, frame: u64| Hosted {
            core_id,
            session: [b; 32],
            frame,
        };
        let mut hosting = SessionHosting::default();
        hosting.restore(HashMap::from([
            (fresh.clone(), hosted(1, 1, start - 5)),
            (edge.clone(), hosted(2, 2, start - settle)),
            (stale.clone(), hosted(3, 3, start - settle - 1)),
            (moved.clone(), hosted(4, 4, start - 5)),
            (rebound.clone(), hosted(5, 5, start - 5)),
            (lapsed.clone(), hosted(6, 6, start - 5)),
            (unbound.clone(), hosted(7, 7, start - 5)),
            (future.clone(), hosted(8, 8, start + 1)),
        ]));
        for (filter, core_id, session, seat) in [
            (&fresh, 1, Some([1; 32]), Seat::Member),
            (&edge, 2, Some([2; 32]), Seat::Member),
            (&stale, 3, Some([3; 32]), Seat::Member),
            // The session ended while the node was down; a new one counts it.
            (&moved, 4, Some([9; 32]), Seat::Member),
            (&rebound, 50, Some([5; 32]), Seat::Member),
            (&lapsed, 6, None, Seat::Lapsed),
            (&future, 8, Some([8; 32]), Seat::Member),
        ] {
            hosting.resume(start, EPOCH, filter, core_id, session.as_ref());
            hosting.observe(start, EPOCH, filter, core_id, seat, absent());
        }
        for filter in [&fresh, &edge] {
            assert!(
                hosting.withhold(filter, start, EPOCH, None).is_none(),
                "settle_hold_not_skipped: {}",
                filter[0]
            );
        }
        for filter in [&stale, &moved, &rebound, &lapsed, &future] {
            assert_eq!(
                hosting.withhold(filter, start, EPOCH, None),
                Some(Hold::Settling {
                    until: start + settle
                }),
                "stale_record_skipped_the_hold: {}",
                filter[0]
            );
        }
        // No worker is bound to `unbound` at the first evaluation; one is
        // three frames later.
        let seen = [&fresh, &edge, &stale, &moved, &rebound, &lapsed, &future];
        let bound: HashSet<Vec<u8>> = seen.into_iter().cloned().collect();
        hosting.retain_bound(&bound);
        hosting.expire_restored(start, EPOCH);
        hosting.resume(start + 3, EPOCH, &unbound, 7, Some(&[7; 32]));
        hosting.observe(start + 3, EPOCH, &unbound, 7, Seat::Member, absent());
        assert!(
            hosting.withhold(&unbound, start + 3, EPOCH, None).is_none(),
            "unbound_seat_record_dropped: a seat bound after the first evaluation resumes"
        );
        let mut resumed: Vec<(u8, u64)> = hosting
            .take_resumed()
            .into_iter()
            .map(|(filter, run)| (filter[0], run.since))
            .collect();
        resumed.sort_unstable();
        assert_eq!(
            resumed,
            vec![(1, start - 5), (2, start - settle), (7, start - 5)]
        );
        assert!(hosting.take_resumed().is_empty(), "reported once");

        // A restored observation expires once it can spare no seat.
        let mut expiring = SessionHosting::default();
        expiring.restore(HashMap::from([(fresh.clone(), hosted(1, 1, start))]));
        expiring.expire_restored(start + settle, EPOCH);
        assert_eq!(expiring.restored.len(), 1);
        expiring.expire_restored(start + settle + 1, EPOCH);
        assert!(expiring.restored.is_empty());
        assert!(hosting
            .withhold(&fresh, start - 5 + EPOCH - 1, EPOCH, None)
            .is_none());
        let due = withheld(hosting.withhold(&fresh, start - 5 + EPOCH, EPOCH, None))
            .expect("withheld an epoch after the last hosted frame");
        assert!(due.first && !due.run.from_start && due.run.since == start - 5);
    }

    fn recovering(blocker: &str) -> Hosting {
        Hosting::Absent {
            state: "blocked".into(),
            blocker: blocker.into(),
        }
    }

    /// A worker report whose last recovery attempt replayed to `reached`
    /// with the archive tip `head`, its outcome reported at `reached` ms:
    /// another frame reached is another attempt's.
    fn replayed(reached: u64, head: u64) -> WorkerExecution {
        attempted(reached, head, reached, 0)
    }

    /// A worker report whose last recovery outcome, at `outcome_ms`,
    /// replayed to `reached` with the archive tip `head`, followed by
    /// `failures` counted failed attempts.
    fn attempted(reached: u64, head: u64, outcome_ms: u64, failures: u32) -> WorkerExecution {
        WorkerExecution {
            recovery: Some(quil_types::proto::node::ShardRecovery {
                last_outcome: format!(
                    "replayed to frame {reached} (archive tip {head}, committed tip none)"
                ),
                last_outcome_unix_ms: outcome_ms,
                consecutive_failures: failures,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// The report of a worker whose replay reached `gaining(820)` and whose
    /// attempts since waited on this node's GLOBAL state sync install:
    /// failed, and not counted (`worker_execution`'s expected waits).
    fn waiting_on_global_sync(frame: u64) -> WorkerExecution {
        let (reached, head) = gaining(820);
        let mut report = replayed(reached, head);
        if let Some(recovery) = report.recovery.as_mut() {
            recovery.last_error =
                quil_execution::global_intrinsic::handoff::GLOBAL_SYNC_IN_PROGRESS.into();
            recovery.last_error_unix_ms = 100_000 + frame;
        }
        report
    }

    /// [`waiting_on_global_sync`] observed at `frame` on worker 1's member
    /// seat `filter` while the shard head moves on: this node's committed
    /// tip shows it at `gaining`'s half a frame a GLOBAL frame.
    fn wait_as_the_head_moves(hosting: &mut SessionHosting, filter: &[u8], frame: u64) {
        hosting.observe(
            frame,
            EPOCH,
            filter,
            1,
            Seat::Member,
            recovering(UNRECOVERED),
        );
        let report = waiting_on_global_sync(frame);
        hosting.observe_replay(frame, filter, 1, Some(&report), Some(10_500 + frame / 2));
    }

    /// After `gaining`'s frame 820 and a wait to 1,040 in which the head
    /// moved on at half a frame a GLOBAL frame, a replay gaining three
    /// quarters of a frame a GLOBAL frame: it advances with each outcome
    /// but stays further behind than at 820 through 1,440.
    fn resumed(frame: u64) -> (u64, u64) {
        (10_820 + (frame - 1_040) * 3 / 4, 10_500 + frame / 2)
    }

    /// Observe worker 1 on member seat `filter` at `frame`, refused with
    /// `blocker`, its replay at `reached` with the archive tip `head`.
    fn replaying(
        hosting: &mut SessionHosting,
        filter: &[u8],
        frame: u64,
        blocker: &str,
        (reached, head): (u64, u64),
    ) {
        hosting.observe(frame, EPOCH, filter, 1, Seat::Member, recovering(blocker));
        hosting.observe_replay(frame, filter, 1, Some(&replayed(reached, head)), None);
    }

    const UNRECOVERED: &str = "predecessor state unrecovered";
    const CATCH_ALL: &str = "consensus startup unavailable";
    const STAGING: &str = "staging shard data";
    const STOPPED: &str = crate::worker_execution::STORAGE_WRITE_FAILED;

    /// One shard frame a GLOBAL frame against half a frame of chain growth,
    /// 450 frames behind at frame 100 and 90 at 820: at that pace it
    /// reaches the head at 1,000, before the cap at 1,440.
    fn gaining(frame: u64) -> (u64, u64) {
        (10_000 + frame, 10_500 + frame / 2)
    }

    /// After `gaining`'s frame 820, a tenth of a shard frame a GLOBAL frame
    /// against a twentieth of chain growth: still behind at 1,440.
    fn creeping(frame: u64) -> (u64, u64) {
        let since = frame - 820;
        (10_820 + since / 10, 10_910 + since / 20)
    }

    fn deferred(hold: Option<Hold>) -> Option<Deferred> {
        match hold {
            Some(Hold::Deferred(deferred)) => Some(deferred),
            _ => None,
        }
    }

    /// Defer `filter`'s withholding at frame 820 on worker 1's replay.
    fn defer(hosting: &mut SessionHosting, filter: &[u8]) {
        for frame in (100..=820).step_by(20) {
            replaying(hosting, filter, frame, UNRECOVERED, gaining(frame));
        }
        assert!(deferred(hosting.withhold(filter, 820, EPOCH, None)).is_some());
    }

    /// A deferred run outlasts its seat reading outside its session
    /// (committee sessions unreadable) or lapsed (a missed reconfirm): its
    /// cap still withholds the renewal in the next epoch.
    #[test]
    fn a_deferral_outlasts_an_outside_or_lapsed_reading() {
        for seat in [Seat::Outside, Seat::Lapsed] {
            let filter = vec![1; 32];
            let mut hosting = running();
            defer(&mut hosting, &filter);
            let ended = hosting.observe(840, EPOCH, &filter, 1, seat, recovering(UNRECOVERED));
            assert!(ended.is_none(), "{seat:?}");
            hosting.observe_replay(840, &filter, 1, Some(&replayed(10_840, 10_920)), None);
            let end = withheld(hosting.withhold(&filter, 2 * EPOCH, EPOCH, None))
                .unwrap_or_else(|| panic!("deferral_dropped: {seat:?}"));
            assert!(
                end.first
                    && end.deferral == Some(DeferralEnd::Capped)
                    && end.run.since == 100
                    && end.run.deferred == Some(820),
                "{end:?}"
            );
        }
    }

    /// Another worker bound to a seat, or none, ends a run that deferred or
    /// withheld its renewal: the run is returned for its end line, naming
    /// the worker before, and a new worker's run counts afresh.
    #[test]
    fn a_seat_its_worker_leaves_ends_its_deferral() {
        let [rebound, held, unbound] = [1u8, 2, 3].map(|b| vec![b; 32]);
        let mut hosting = running();
        defer(&mut hosting, &rebound);
        defer(&mut hosting, &unbound);
        hosting.observe(100, EPOCH, &held, 1, Seat::Member, absent());
        assert!(withheld(hosting.withhold(&held, 820, EPOCH, None)).is_some());

        for filter in [&rebound, &held] {
            let ended = hosting
                .observe(840, EPOCH, filter, 2, Seat::Member, recovering(UNRECOVERED))
                .unwrap_or_else(|| panic!("rebound_end_dropped: {}", filter[0]));
            assert_eq!((ended.core_id, ended.since), (1, 100), "{}", filter[0]);
            assert_eq!(ended.was_withheld(), *filter == held);
            assert_eq!(ended.deferred.is_some(), *filter == rebound);
        }
        assert!(hosting.withhold(&rebound, 2 * EPOCH, EPOCH, None).is_none());
        let fresh = withheld(hosting.withhold(&rebound, 840 + EPOCH, EPOCH, None))
            .expect("the new worker's run comes due");
        assert_eq!((fresh.run.core_id, fresh.run.since), (2, 840));
        assert!(fresh.first && fresh.deferral.is_none());

        let bound = HashSet::from([rebound.clone(), held.clone()]);
        let ended = hosting.retain_bound(&bound);
        assert_eq!(
            ended
                .iter()
                .map(|(filter, run)| (filter.clone(), run.deferred))
                .collect::<Vec<_>>(),
            vec![(unbound.clone(), Some(820))],
            "unbound_end_dropped"
        );
        assert!(hosting.retain_bound(&bound).is_empty(), "reported once");
    }

    /// Every blocker that defers is one engines report.
    #[test]
    fn the_recovering_blockers_are_reported_blockers() {
        for blocker in RECOVERING {
            assert!(
                crate::worker_execution::BLOCKERS.contains(&blocker),
                "{blocker}"
            );
        }
    }

    /// A member seat whose worker cannot host for an epoch while its replay
    /// gains on the shard's head renews: its withholding is deferred until
    /// the epoch after the one the deferral began in, then withheld; a
    /// worker that hosts before that ends the deferral, and the run it ends
    /// is returned.
    #[test]
    fn a_catching_up_replay_defers_the_withholding_for_one_epoch() {
        let [capped, hosts] = [1u8, 2].map(|b| vec![b; 32]);
        let mut hosting = running();
        for filter in [&capped, &hosts] {
            for frame in (100..=820).step_by(20) {
                replaying(&mut hosting, filter, frame, UNRECOVERED, gaining(frame));
            }
            let first = deferred(hosting.withhold(filter, 820, EPOCH, None))
                .expect("deferral_not_applied: a replay gaining on the head defers");
            assert!(first.first && first.until == 2 * EPOCH, "{first:?}");
            assert_eq!(first.run.deferred, Some(820));
            let replay = first.run.replay.expect("replay recorded");
            assert_eq!(
                (replay.reached, replay.head, replay.gained_at),
                (10_820, 10_910, Some(820))
            );
            assert_eq!(replay.reaches_head_at(820), Some(1_000));
        }

        let ended = hosting
            .observe(830, EPOCH, &hosts, 1, Seat::Member, Hosting::Hosting)
            .expect("deferral_end_not_returned: the deferred run ends as its worker hosts");
        assert!(!ended.was_withheld() && ended.deferred == Some(820));
        assert!(hosting.withhold(&hosts, 900, EPOCH, None).is_none());

        for frame in (840..2 * EPOCH).step_by(20) {
            replaying(&mut hosting, &capped, frame, UNRECOVERED, creeping(frame));
            let more = deferred(hosting.withhold(&capped, frame, EPOCH, None))
                .unwrap_or_else(|| panic!("deferral_not_applied at {frame}"));
            assert!(!more.first);
        }
        replaying(
            &mut hosting,
            &capped,
            2 * EPOCH,
            UNRECOVERED,
            creeping(2 * EPOCH),
        );
        let end = withheld(hosting.withhold(&capped, 2 * EPOCH, EPOCH, None))
            .expect("cap_not_applied: the next epoch withholds");
        assert!(
            end.first && end.deferral == Some(DeferralEnd::Capped),
            "{end:?}"
        );
        assert!(
            withheld(hosting.withhold(&capped, 2 * EPOCH + 1, EPOCH, None)).is_some(),
            "cap_not_applied: withheld stays withheld"
        );
    }

    /// A replay that never gained, or fell behind, withholds when due as
    /// before, as does a start refused on anything but the shard state; a
    /// deferral ends withheld once its replay has gained nothing for the
    /// pace window and then replays without gaining, or its start is
    /// refused on something else.
    #[test]
    fn a_stalled_or_falling_replay_or_another_blocker_withholds() {
        let [stalled, falling, stops, blocked, turns, unnamed] =
            [1u8, 2, 3, 4, 5, 6].map(|b| vec![b; 32]);
        let mut hosting = running();
        for frame in (100..=820).step_by(20) {
            let falls = (10_000 + frame, 11_000 + 2 * frame);
            replaying(&mut hosting, &stalled, frame, UNRECOVERED, (10_000, 11_000));
            replaying(&mut hosting, &falling, frame, UNRECOVERED, falls);
            replaying(&mut hosting, &stops, frame, STAGING, gaining(frame));
            replaying(&mut hosting, &blocked, frame, STOPPED, gaining(frame));
            replaying(&mut hosting, &turns, frame, UNRECOVERED, gaining(frame));
            replaying(&mut hosting, &unnamed, frame, CATCH_ALL, gaining(frame));
        }
        for filter in [&stalled, &falling, &blocked, &unnamed] {
            let held = withheld(hosting.withhold(filter, 820, EPOCH, None))
                .unwrap_or_else(|| panic!("deferred_when_not_catching_up: {}", filter[0]));
            assert!(held.first && held.deferral.is_none(), "{held:?}");
        }
        for filter in [&stops, &turns] {
            assert!(
                deferred(hosting.withhold(filter, 820, EPOCH, None)).is_some(),
                "deferral_not_applied: {}",
                filter[0]
            );
        }
        let window = pace_window(EPOCH);
        for frame in (840..820 + window).step_by(20) {
            replaying(&mut hosting, &stops, frame, STAGING, gaining(820));
            assert!(
                deferred(hosting.withhold(&stops, frame, EPOCH, None)).is_some(),
                "deferral_not_applied: within the window at {frame}"
            );
        }
        let again = attempted(10_820, 10_910, 1, 0);
        hosting.observe(
            820 + window,
            EPOCH,
            &stops,
            1,
            Seat::Member,
            recovering(STAGING),
        );
        hosting.observe_replay(820 + window, &stops, 1, Some(&again), None);
        let end = withheld(hosting.withhold(&stops, 820 + window, EPOCH, None))
            .expect("stall_not_withheld: a replay without gain past the pace window withholds");
        assert_eq!(end.deferral, Some(DeferralEnd::Stalled));

        replaying(&mut hosting, &turns, 840, STOPPED, gaining(840));
        let end = withheld(hosting.withhold(&turns, 840, EPOCH, None))
            .expect("other_blocker_deferred: another refusal withholds");
        assert_eq!(end.deferral, Some(DeferralEnd::Blocked));
    }

    /// A wait of this node's own (here a GLOBAL state sync install) that
    /// outlasts the pace window is no stall: its attempts fail uncounted
    /// and report no outcome, so a withholding falling due during it
    /// defers, and the deferral lasts through it to its cap. A counted
    /// failure or a replay without gain past the window is a stall: it
    /// withholds when due, and ends a deferral.
    #[test]
    fn a_wait_of_this_node_outlasting_the_pace_window_is_no_stall() {
        let [waits, fails, idles, ends] = [1u8, 2, 3, 4].map(|b| vec![b; 32]);
        let mut hosting = running();
        let all = [&waits, &fails, &idles, &ends];
        for frame in (100..=820).step_by(20) {
            for filter in all {
                replaying(&mut hosting, filter, frame, UNRECOVERED, gaining(frame));
            }
        }
        // The renewal falls due 220 frames into the wait, past the window.
        let due = 1_040;
        assert!(due - 820 > pace_window(EPOCH));
        fn wait(hosting: &mut SessionHosting, filter: &[u8], frame: u64) {
            hosting.observe(
                frame,
                EPOCH,
                filter,
                1,
                Seat::Member,
                recovering(UNRECOVERED),
            );
            let report = waiting_on_global_sync(frame);
            hosting.observe_replay(frame, filter, 1, Some(&report), None);
        }
        for frame in (840..due).step_by(20) {
            for filter in all {
                wait(&mut hosting, filter, frame);
            }
        }
        for filter in [&waits, &ends] {
            wait(&mut hosting, filter, due);
            let first = deferred(hosting.withhold(filter, due, EPOCH, None)).unwrap_or_else(|| {
                panic!(
                    "deferral_not_applied: a wait past the window is no stall: {}",
                    filter[0]
                )
            });
            assert!(first.first && first.until == 2 * EPOCH, "{first:?}");
        }
        let (reached, head) = gaining(820);
        let failed = attempted(reached, head, reached, 1);
        let idle = attempted(reached, head, 100_000 + due, 0);
        for (filter, report) in [(&fails, &failed), (&idles, &idle)] {
            hosting.observe(due, EPOCH, filter, 1, Seat::Member, recovering(UNRECOVERED));
            hosting.observe_replay(due, filter, 1, Some(report), None);
            let held = withheld(hosting.withhold(filter, due, EPOCH, None)).unwrap_or_else(|| {
                panic!(
                    "stall_not_withheld: a stall past the window withholds: {}",
                    filter[0]
                )
            });
            assert!(held.first && held.deferral.is_none(), "{held:?}");
        }

        for frame in (due + 20..2 * EPOCH).step_by(20) {
            wait(&mut hosting, &waits, frame);
            assert!(
                deferred(hosting.withhold(&waits, frame, EPOCH, None)).is_some(),
                "deferral_not_applied: still waiting at {frame}"
            );
        }
        wait(&mut hosting, &waits, 2 * EPOCH);
        let capped = withheld(hosting.withhold(&waits, 2 * EPOCH, EPOCH, None))
            .expect("cap_not_applied: the wait's deferral ends at its cap");
        assert_eq!(capped.deferral, Some(DeferralEnd::Capped));

        wait(&mut hosting, &ends, due + 20);
        assert!(deferred(hosting.withhold(&ends, due + 20, EPOCH, None)).is_some());
        hosting.observe(
            due + 40,
            EPOCH,
            &ends,
            1,
            Seat::Member,
            recovering(UNRECOVERED),
        );
        hosting.observe_replay(due + 40, &ends, 1, Some(&failed), None);
        let end = withheld(hosting.withhold(&ends, due + 40, EPOCH, None))
            .expect("stall_not_withheld: a counted failure past the window ends the deferral");
        assert_eq!(end.deferral, Some(DeferralEnd::Stalled));
    }

    /// A deferred replay that waits on this node's GLOBAL state sync
    /// install past the pace window while the shard head moves on resumes
    /// further behind than before the wait: each outcome that advances its
    /// reached frame is no stall, so the deferral lasts to its cap; an
    /// outcome that reaches no further than the one before ends it.
    #[test]
    fn a_replay_advancing_behind_a_head_that_moved_while_it_waited_stays_deferred() {
        let [advances, stays] = [1u8, 2].map(|b| vec![b; 32]);
        let mut hosting = running();
        let resumes = 1_060;
        assert!(resumes - 820 > pace_window(EPOCH));
        for filter in [&advances, &stays] {
            defer(&mut hosting, filter);
            for frame in (840..resumes).step_by(20) {
                wait_as_the_head_moves(&mut hosting, filter, frame);
                assert!(
                    deferred(hosting.withhold(filter, frame, EPOCH, None)).is_some(),
                    "deferral_not_applied: waiting at {frame}: {}",
                    filter[0]
                );
            }
        }
        for frame in (resumes..2 * EPOCH).step_by(20) {
            replaying(&mut hosting, &advances, frame, UNRECOVERED, resumed(frame));
            let replay = hosting.unhosted[&advances]
                .replay
                .clone()
                .expect("replay recorded");
            assert!(
                replay.behind() > replay.least_behind && replay.gained_at == Some(820),
                "{replay:?}"
            );
            assert!(
                deferred(hosting.withhold(&advances, frame, EPOCH, None)).is_some(),
                "deferral_not_applied: a replay advancing behind a moved head at {frame}"
            );
        }
        replaying(
            &mut hosting,
            &advances,
            2 * EPOCH,
            UNRECOVERED,
            resumed(2 * EPOCH),
        );
        let capped = withheld(hosting.withhold(&advances, 2 * EPOCH, EPOCH, None))
            .expect("cap_not_applied: the deferral ends at its cap");
        assert_eq!(capped.deferral, Some(DeferralEnd::Capped));

        let (reached, _) = gaining(820);
        let (_, head) = resumed(resumes);
        let again = attempted(reached, head, 100_000 + resumes, 0);
        hosting.observe(
            resumes,
            EPOCH,
            &stays,
            1,
            Seat::Member,
            recovering(UNRECOVERED),
        );
        hosting.observe_replay(resumes, &stays, 1, Some(&again), None);
        let end = withheld(hosting.withhold(&stays, resumes, EPOCH, None))
            .expect("stall_not_withheld: an outcome reaching no further ends the deferral");
        assert_eq!(end.deferral, Some(DeferralEnd::Stalled));
    }

    /// The pace projects from where the replay is when read, not from its
    /// latest gain: a renewal falling due after a wait of this node's own
    /// in which the shard head moved on defers only if, at its pace, the
    /// replay reaches the moved head from there before the cap. 230 frames
    /// behind at 1,100 it reaches it at 1,560; with the head still, 90
    /// behind, at 1,280.
    #[test]
    fn a_head_that_moved_since_the_latest_gain_delays_the_projection() {
        let [moved, still] = [1u8, 2].map(|b| vec![b; 32]);
        let mut hosting = running();
        for frame in (100..=820).step_by(20) {
            for filter in [&moved, &still] {
                replaying(&mut hosting, filter, frame, UNRECOVERED, gaining(frame));
            }
        }
        let due = 1_100;
        for frame in (840..=due).step_by(20) {
            wait_as_the_head_moves(&mut hosting, &moved, frame);
            hosting.observe(
                frame,
                EPOCH,
                &still,
                1,
                Seat::Member,
                recovering(UNRECOVERED),
            );
            let report = waiting_on_global_sync(frame);
            hosting.observe_replay(frame, &still, 1, Some(&report), None);
        }
        let held = withheld(hosting.withhold(&moved, due, EPOCH, None))
            .expect("deferred_when_not_catching_up: too slow from where it is");
        assert!(held.first && held.deferral.is_none(), "{held:?}");
        let replay = held.run.replay.expect("replay recorded");
        assert_eq!(
            (
                replay.behind(),
                replay.least_behind,
                replay.reaches_head_at(due)
            ),
            (230, 90, Some(1_560))
        );
        let first = deferred(hosting.withhold(&still, due, EPOCH, None))
            .expect("deferral_not_applied: in time from where it is");
        let replay = first.run.replay.expect("replay recorded");
        assert_eq!(replay.reaches_head_at(due), Some(1_280));
    }

    /// A replay gaining on the head defers only when, at its pace since its
    /// first gain seen, it reaches the head before the deferral's cap:
    /// one that would reach it at the cap or later is withheld when due.
    #[test]
    fn a_replay_too_slow_to_reach_the_head_by_the_cap_withholds() {
        let [in_time, at_cap, slow] = [1u8, 2, 3].map(|b| vec![b; 32]);
        let mut hosting = running();
        // Half a frame a GLOBAL frame gained from `behind` at frame 100.
        let pace = |behind: u64, frame: u64| (10_000 + frame, 10_000 + behind + 50 + frame / 2);
        for frame in (100..=820).step_by(20) {
            replaying(&mut hosting, &in_time, frame, UNRECOVERED, pace(669, frame));
            replaying(&mut hosting, &at_cap, frame, UNRECOVERED, pace(670, frame));
            replaying(&mut hosting, &slow, frame, UNRECOVERED, pace(950, frame));
        }
        let early = deferred(hosting.withhold(&in_time, 820, EPOCH, None))
            .expect("deferral_not_applied: a replay reaching the head before the cap defers");
        let reaches = early.run.replay.and_then(|r| r.reaches_head_at(820));
        assert_eq!((reaches, early.until), (Some(1_438), 2 * EPOCH));
        for (filter, reaches) in [(&at_cap, 1_440), (&slow, 2_000)] {
            let held = withheld(hosting.withhold(filter, 820, EPOCH, None)).unwrap_or_else(|| {
                panic!("deferred_when_not_catching_up: too slow: {}", filter[0])
            });
            assert!(held.first && held.deferral.is_none(), "{held:?}");
            let replay = held.run.replay.expect("replay recorded");
            assert_eq!(replay.reaches_head_at(820), Some(reaches), "{}", filter[0]);
        }
    }

    /// The head is the highest any replay named: a last attempt that read
    /// an archive behind the others shows no gain of a replay falling
    /// behind.
    #[test]
    fn an_archive_lagging_behind_shows_no_gain() {
        let filter = vec![1; 32];
        let mut hosting = running();
        // The chain grows a frame a GLOBAL frame, the replay half a frame.
        for frame in (100..=800).step_by(20) {
            replaying(
                &mut hosting,
                &filter,
                frame,
                UNRECOVERED,
                (10_000 + frame / 2, 11_000 + frame),
            );
        }
        replaying(
            &mut hosting,
            &filter,
            820,
            UNRECOVERED,
            (10_410, 11_820 - 500),
        );
        let held = withheld(hosting.withhold(&filter, 820, EPOCH, None))
            .expect("lagging_archive_gain: a lagging archive deferred the withholding");
        assert_eq!(
            held.run.replay.map(|r| (r.head, r.gained_at)),
            Some((11_800, None)),
            "lagging_archive_gain: a lagging archive's tip lowered the head"
        );
    }

    /// The pace counts from the first gain seen, not the first report,
    /// which may show a batch finished long before: seen from this node's
    /// start 1,400 frames behind, then a 32-frame batch gaining 3 on the
    /// head a frame later, the replay shows no pace when the renewal falls
    /// due, and it is withheld. Counted from the first report, that one
    /// gain would put it at the head 467 frames later, before the cap, on a
    /// pace no gain seen at a later frame showed.
    #[test]
    fn a_stale_first_report_shows_no_pace() {
        let filter = vec![1; 32];
        let mut hosting = SessionHosting::default();
        let (start, due) = (100, 100 + settle_frames(EPOCH));
        replaying(&mut hosting, &filter, start, UNRECOVERED, (10_000, 11_400));
        for frame in start + 1..=due {
            replaying(&mut hosting, &filter, frame, UNRECOVERED, (10_032, 11_429));
        }
        let held = withheld(hosting.withhold(&filter, due, EPOCH, None))
            .expect("overstated_pace: one gain after a stale report deferred");
        assert!(held.first && held.run.from_start, "{held:?}");
        let replay = held.run.replay.clone().expect("replay recorded");
        assert_eq!(
            (
                replay.behind(),
                replay.gained_at,
                replay.reaches_head_at(due)
            ),
            (1_397, Some(start + 1), None),
            "overstated_pace"
        );
        assert_eq!(
            held.run.deferral(due, EPOCH),
            Err(DeferralEnd::Slow),
            "overstated_pace"
        );
    }

    /// `evaluate` runs from two paths a GLOBAL frame, so one frame may see
    /// two reports: two gains seen at one frame span no time and show no
    /// pace, and it is withheld; a gain at a later frame paces from the
    /// last of them.
    #[test]
    fn two_gains_seen_at_one_frame_show_no_pace() {
        let filter = vec![1; 32];
        let mut hosting = SessionHosting::default();
        let (start, due) = (100, 100 + settle_frames(EPOCH));
        replaying(&mut hosting, &filter, start, UNRECOVERED, (10_000, 11_400));
        for batch in [(10_032, 11_429), (10_064, 11_458)] {
            replaying(&mut hosting, &filter, start + 1, UNRECOVERED, batch);
        }
        for frame in start + 2..=due {
            replaying(&mut hosting, &filter, frame, UNRECOVERED, (10_064, 11_458));
        }
        let held = withheld(hosting.withhold(&filter, due, EPOCH, None))
            .expect("overstated_pace: two gains at one frame deferred");
        let replay = held.run.replay.clone().expect("replay recorded");
        assert_eq!(
            (
                replay.paced_from,
                replay.gained_at,
                replay.reaches_head_at(due)
            ),
            (Some((start + 1, 1_394)), Some(start + 1), None),
            "overstated_pace"
        );
        assert_eq!(
            held.run.deferral(due, EPOCH),
            Err(DeferralEnd::Slow),
            "overstated_pace"
        );
        // Three frames gained in the 60 frames since: 1,391 more take
        // 27,820.
        replaying(
            &mut hosting,
            &filter,
            due + 1,
            UNRECOVERED,
            (10_096, 11_487),
        );
        let replay = hosting.unhosted[&filter]
            .replay
            .clone()
            .expect("replay recorded");
        assert_eq!(replay.reaches_head_at(due + 1), Some(due + 1 + 27_820));
    }

    /// The head is also the frame this node's GLOBAL state committed the
    /// shard to: a worker whose own view stopped at an old committed tip
    /// shows its replay gaining a frame a GLOBAL frame on a head that does
    /// not move, while the shard grows nine tenths of a frame a GLOBAL
    /// frame, a pace that does not reach the head before the cap.
    #[test]
    fn a_worker_view_lagging_behind_this_nodes_shows_no_gain() {
        let filter = vec![1; 32];
        let mut hosting = running();
        let committed = |frame: u64| 11_000 + 9 * frame / 10;
        for frame in (100..=820).step_by(20) {
            let report = WorkerExecution {
                recovery: Some(quil_types::proto::node::ShardRecovery {
                    last_outcome: format!(
                        "replayed to frame {} (archive tip none, committed tip {})",
                        10_000 + frame,
                        committed(100)
                    ),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let unable = recovering(UNRECOVERED);
            hosting.observe(frame, EPOCH, &filter, 1, Seat::Member, unable);
            hosting.observe_replay(frame, &filter, 1, Some(&report), Some(committed(frame)));
        }
        let held = withheld(hosting.withhold(&filter, 820, EPOCH, None))
            .expect("lagging_view_gain: a worker's lagging view deferred");
        let replay = held.run.replay.clone().expect("replay recorded");
        assert_eq!(
            (replay.head, replay.behind(), replay.reaches_head_at(820)),
            (committed(820), 918, Some(10_000)),
            "lagging_view_gain"
        );
        assert_eq!(
            held.run.deferral(820, EPOCH),
            Err(DeferralEnd::Slow),
            "lagging_view_gain"
        );
    }
}
