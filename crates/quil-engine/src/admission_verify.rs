//! Confidential proofs verified as submissions arrive.
//!
//! A member verified a submission's confidential proofs only once a frame
//! carrying it was proposed, and materializing that frame waited for the
//! verdict: a 96-source batch shield held its shard's engine for five to
//! fourteen minutes, during which the members built no storage snapshot and
//! were kicked for the missing epoch proof (devnet, 2026-10-29). Verdicts are a
//! pure function of the operation bytes and the network policy, cached
//! process-wide, so computing them on arrival changes only when they are
//! computed: proposals then carry operations whose verdicts are cached, and
//! materializing them verifies nothing.
//!
//! Five lanes, verified in this order. Submissions a finalized frame waits
//! on ([`AdmissionQueue::offer`] with `front`), in the order frames asked for
//! them. Then the proofs GLOBAL consensus lacks: those a proposal's or a
//! vote's execution of an unfinalized ancestor missed, and those of the frame
//! a vote is on ([`AdmissionQueue::offer_ancestor`]): the leader proposes, and
//! the member votes, once it gets past them. Then vote-time warm-ups of a
//! shard proposal's long operations ([`AdmissionQueue::offer_warmup`]):
//! speculative, since the proposal may never finalize. Then a joining
//! worker's seat prewarm
//! ([`AdmissionQueue::offer_seat`]): the submissions of the frames its
//! replay of its predecessor session must materialize before its own session
//! starts. Then the rest, oldest first. Every member receives a
//! submission at about the same time and verifies in the same order, so the
//! members finish it at about the same time and a proposal carrying it right
//! after its leader verified it finds the others ready. The queue verifies up
//! to [`background_threads`] at once: one fewer than the proof worker admits,
//! so a slot stays free for the frames and proposals that verify inline. One
//! at a time verified about 16 batch shields an hour (240 s each) while more
//! arrived, and frames waiting on them failed (mainnet, 2026-10-31); two at
//! once on a 16-core node took 4% longer each. Across the node's processes,
//! verifications no frame waits on stay off the first node-wide worker slot
//! ([`verifying_for_frame`]), which frames and inline verifications share.
//!
//! Every shard of an application collects a submission, but one shard is
//! designated to propose it first; the others may carry it past the routing
//! fallback. Frames of a node's other shards waited 2-4 minutes on bundles
//! that had reached the node minutes earlier, unverified because those
//! shards were not designated (mainnet, 2026-11-10: 49 of 49 waits on one
//! node). So an arrival on any shard is verified, once per node however
//! many of its shards collect it (by digest), but an undesignated one only
//! within half the arrival budget ([`AdmissionQueue::admit_undesignated`])
//! and behind the designated ones: designated arrivals keep the other half,
//! go first, and push undesignated ones out at the queue's bounds. The
//! summary counts undesignated arrivals that no frame of this node carried
//! within [`UNNEEDED_AFTER`]: the verification time spent for nothing.
//!
//! Bounds and recovery: a submission no frame waits on is dropped from the
//! queue past its count or byte bound and offered again by the proposal that
//! holds it or the frame that needs it; one whose verification found no
//! worker slot is tried [`MAX_ATTEMPTS`] times per offer. An arrival refused
//! each time (a host short of memory refuses for minutes) then waits here
//! for one more try at a time, until it arrived [`ARRIVAL_WINDOW`] ago or
//! this node holds it no longer: one try per [`REFUSED_RETRY`] for the whole
//! queue, at the back of the arrivals, so never ahead of what a frame waits
//! on. At most [`MAX_REFUSED`] wait so, and they leave before those that wait
//! after a failure. A proposal or frame that asks for one meanwhile queues it
//! at once, as any other. Warm-ups are
//! bounded by [`MAX_WARMUPS`] (the oldest goes first) and dropped once queued
//! for [`WARMUP_TTL`], or once their shard materialized their frame
//! ([`AdmissionQueue::end_warmups`]); a warm-up a finalized frame then needs
//! is offered again by that frame and joins the frames' lane. A warm-up of a
//! proposal that never finalizes therefore holds at most one queue thread for
//! one verification. Seat prewarms are bounded by [`MAX_SEAT_PREWARMS`]
//! (further offers are refused: the replay needs the earliest first), never
//! push out a warm-up or a submission a frame waits on, go before both at the
//! bounds, and are dropped once queued for [`SEAT_PREWARM_TTL`], once their
//! shard materialized their frame, or once their prewarm ends
//! ([`AdmissionQueue::end_seat_prewarm`]). A submission a frame waits on is never dropped for the
//! bounds (frames waiting are bounded by the frames this node holds: only
//! finalized frames wait, besides one bundle per shard that its proposals
//! held past their hold bound) and is retried while the worker is busy, at
//! the front: a worker slot frees within one verification's wall timeout. The
//! proofs GLOBAL consensus lacks never join that lane: a leader chose them, so
//! past the one a proposal stopped at each frame's are held to
//! [`MAX_ANCESTOR_PROOFS`] and [`MAX_ANCESTOR_BYTES`], all of them to
//! [`MAX_HELD_PROOFS`] and [`MAX_HELD_BYTES`], and frames waiting go before
//! them. Each is kept by its operation, not by the view that asked, while
//! this node's pool or a frame it holds carries it ([`Hold`]). A submission
//! or proof whose verification failed in the worker (crash, timeout, resource
//! cap, panic) is retried until it failed [`MAX_FAILURES`] times. Then this
//! node's proposals leave it out, its shard votes wait for no verdict on it (a
//! GLOBAL vote waits its patience out), and it is verified again
//! [`FIRST_RETRY`] later, then after twice as long each time, up to
//! [`LAST_RETRY`], while this node still holds it. Only a finalized frame's
//! verification takes the slot kept for finalized frames, however often one
//! failed.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use quil_execution::manager::{CheckSpent, CheckTimes, FrameCheck, PreverifyCounts};
use tracing::{info, warn};

use crate::message_collector::MessageCollector;

/// Verifies one submission's confidential proofs, filling the verdict cache.
pub type AdmissionJob = Arc<dyn Fn() -> PreverifyCounts + Send + Sync>;

/// Submissions waiting, and bytes of them. Past either bound the oldest no
/// frame waits on is dropped (counted); its proofs are verified when a
/// proposal or frame needs them, as before.
pub const MAX_BUNDLES: usize = 256;
pub const MAX_BYTES: usize = 64 << 20;
/// Proofs one GLOBAL frame carries queued at once, and bytes of them
/// ([`AdmissionQueue::offer_ancestor`]). The first is queued whatever these
/// say, so they bound the time spent on what the frame's leader put beside it,
/// not whether proposals and votes get past it.
pub const MAX_ANCESTOR_PROOFS: usize = 16;
pub const MAX_ANCESTOR_BYTES: usize = 8 << 20;
/// Proofs GLOBAL consensus lacks queued at once, whatever frames carry them,
/// and bytes of them. Past either the oldest this node's pool does not hold
/// goes, and without one the new proof is refused: the next vote or proposal
/// asks again. A proof a proposal stopped at is queued whatever these say.
pub const MAX_HELD_PROOFS: usize = 4 * MAX_ANCESTOR_PROOFS;
pub const MAX_HELD_BYTES: usize = 4 * MAX_ANCESTOR_BYTES;
/// Vote-time warm-ups queued at once. A member trailing its leader is the
/// only one a warm-up helps (a leader carries a long operation only once it
/// verified it), and the frame that finalizes asks for its own operations
/// anyway, so a few proposals' worth suffices; past it the oldest goes.
pub const MAX_WARMUPS: usize = 16;
/// A warm-up still queued after this is dropped: its proposal's view has
/// long ended, and if the proposal finalized, its frame asked for it.
pub const WARMUP_TTL: Duration = Duration::from_secs(120);
/// Seat prewarm submissions queued at once ([`AdmissionQueue::offer_seat`]).
pub const MAX_SEAT_PREWARMS: usize = 32;
/// A seat prewarm submission still queued after this is dropped: a joiner's
/// session starts minutes after its seat shows, and its replay then asks for
/// what it still needs.
pub const SEAT_PREWARM_TTL: Duration = Duration::from_secs(900);
/// Attempts per submission no frame waits on whose verification found no
/// worker slot.
const MAX_ATTEMPTS: u8 = 3;
/// Verifications of one submission that may fail in the worker before this
/// node's proposals leave it out and [`FIRST_RETRY`] sets in.
pub const MAX_FAILURES: u8 = 3;
/// How long after its last failure a submission that failed [`MAX_FAILURES`]
/// times is verified again while this node still holds it, doubling with each
/// further failure up to [`LAST_RETRY`].
pub const FIRST_RETRY: Duration = Duration::from_secs(60);
pub const LAST_RETRY: Duration = Duration::from_secs(600);
/// Submissions waiting for that retry, and bytes of them. Past either the
/// oldest this node's pool did not hold when it was offered goes, else the
/// oldest: it is taken up again when offered next.
const MAX_SET_ASIDE: usize = 64;
const MAX_SET_ASIDE_BYTES: usize = 32 << 20;
/// Of them, those the worker refused busy [`MAX_ATTEMPTS`] times: the one
/// that waited longest is tried again this long after the last such try ...
const REFUSED_RETRY: Duration = Duration::from_secs(15);
/// ... and at most this many wait, the first set aside leaving first.
const MAX_REFUSED: usize = 16;
/// Submissions whose failures are remembered; past it the oldest is
/// forgotten (and may be verified again).
const FAILURE_ENTRIES: usize = 1024;
/// Pause after a verification found no worker slot.
const BUSY_PAUSE: Duration = Duration::from_secs(1);
/// How often the queue logs what it did.
const SUMMARY_INTERVAL: Duration = Duration::from_secs(600);
/// Arrivals ([`offer_arrival`]) are verified up to the queue's threads times
/// this much estimated worker time per this window: at most what the queue
/// verifies meanwhile, so arrivals never queue more work than it finishes in
/// one window ahead of the proposals and frames that offer theirs. Past it
/// an arrival is not queued; a proposal or frame needing it verifies it.
const ARRIVAL_WINDOW: Duration = Duration::from_secs(600);
/// The share of the arrival budget an undesignated arrival leaves to the
/// designated ones: it is admitted only while the credit left after it stays
/// at least this share of the budget.
const DESIGNATED_RESERVE: f64 = 0.5;
/// An undesignated arrival no frame of this node carried within this long
/// is counted as verified for nothing (bundles reached a node 42-528 s
/// before the frame carrying them, mainnet 2026-11-10).
pub const UNNEEDED_AFTER: Duration = Duration::from_secs(1800);
/// Undesignated arrivals followed at once; past it the oldest is forgotten
/// uncounted.
const UNDESIGNATED_ENTRIES: usize = 4096;
/// The proof worker admits at most this many verifications at once.
const MAX_THREADS: usize = 64;

/// Verifications the queue runs at once for a proof worker admitting
/// `concurrency` (`proofWorker.maxConcurrent`): one fewer, so a slot stays
/// free for frames and proposals verifying inline, and at least one.
pub fn background_threads(concurrency: Option<usize>) -> usize {
    concurrency
        .map_or(1, |slots| slots.saturating_sub(1))
        .clamp(1, MAX_THREADS)
}

thread_local! {
    static FOR_FRAME: Cell<bool> = const { Cell::new(false) };
    static TIMES: RefCell<Option<CheckTimes>> = const { RefCell::new(None) };
}

/// Whether a finalized frame waits on the submission the admission job running
/// on this thread verifies. Jobs pass it to the proof worker: the others are
/// background verifications, which leave the first node-wide worker slot to
/// frames and inline verifications in every node process.
pub fn verifying_for_frame() -> bool {
    FOR_FRAME.with(Cell::get)
}

/// Where the admission job running on this thread records what its
/// verifications take of the proof worker.
fn check_times() -> Option<CheckTimes> {
    TIMES.with(|times| times.borrow().clone())
}

/// What keeps an operation's verification worth its worker time here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// This node's own pool holds it.
    Pool,
    /// Only a frame this node holds and has not published past carries it:
    /// another leader chose it.
    Frame,
    /// This node's GLOBAL execution waits for it at a finalized frame
    /// ([`AdmissionQueue::offer_finalized`]).
    Finalized,
    /// None of them.
    Nothing,
}

/// Asks what holds an operation now. Called without the queue's lock.
pub type HeldBy = Arc<dyn Fn() -> Hold + Send + Sync>;

/// How the queue finds out what holds an item.
#[derive(Clone)]
enum Holder {
    /// A pool it watches ([`AdmissionQueue::watch`]), by this pool key.
    Pools([u8; 32]),
    By(HeldBy),
}

/// The failures of one submission, and when it is verified again once they
/// reached [`MAX_FAILURES`].
struct Failures {
    count: u8,
    pause: Duration,
    due: Instant,
}

/// The proposal a warm-up was queued for, or the predecessor frame a seat
/// prewarm was.
struct Warm {
    shard: Vec<u8>,
    frame: u64,
    expires: Instant,
    /// The seat prewarm run that queued it ([`AdmissionQueue::begin_seat_prewarm`]);
    /// `None` for a warm-up.
    run: Option<u64>,
    /// When the submission first arrived, for a warm-up of one this node
    /// holds itself: once the proposal's time passed it waits among the
    /// arrivals again, in that order, instead of being dropped.
    held: Option<Instant>,
}

/// The proposal a warm-up verifies a submission for.
#[derive(Clone, Copy, Debug)]
pub struct WarmFor<'a> {
    pub shard: &'a [u8],
    pub frame: u64,
    /// The GLOBAL frame it is anchored at, if any.
    pub anchor: Option<u64>,
    /// This node holds the submission in its own pool.
    pub held: bool,
}

struct Item {
    digest: [u8; 32],
    /// When it was queued here, or first arrived ([`Warm::held`]).
    arrived: Instant,
    bytes: usize,
    attempts: u8,
    operations: usize,
    job: AdmissionJob,
    /// Set for a vote-time warm-up or a seat prewarm no frame waits on yet.
    warm: Option<Warm>,
    /// A seat prewarm ([`Lane::Seat`]): queued behind the warm-ups.
    seat: bool,
    /// An arrival on a shard not designated to propose it, queued behind
    /// the designated ones ([`Lane::Undesignated`]).
    undesignated: bool,
    /// A proof GLOBAL consensus lacks ([`Lane::Ancestor`]).
    ancestor: bool,
    /// Among those, one this node's pool holds or a proposal stopped at:
    /// ahead of what only another leader's frame carries.
    ahead: bool,
    /// Set aside because the worker refused it, not because it failed
    /// ([`REFUSED_RETRY`]).
    refused: bool,
}

/// A long submission that arrived here, until its check ends or is given up
/// ([`State::end_long`]).
struct LongArrival {
    /// The filter of the shard it arrived on first.
    shard: Vec<u8>,
    arrived: Instant,
    /// How long its verifications here ran, and what they took of the worker.
    running: Duration,
    spent: CheckSpent,
}

/// How the check of an arrival ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckEnd {
    /// The worker gave its verdict.
    Checked,
    /// Another caller of this process was verifying it meanwhile.
    Joined,
    /// Its verdict was known by its turn.
    Known,
    /// Nothing was left to verify by its turn.
    Moot,
    /// The worker refused it busy each time, the last [`ARRIVAL_WINDOW`]
    /// after it arrived.
    Refused,
    /// The queue dropped it before its turn: its bounds, or the proposal it
    /// was queued for passed.
    Dropped,
    /// The proposal it was verified for passed between two tries.
    Passed,
    /// This node holds it no longer.
    Unheld,
    /// Too many submissions wait for another try.
    Displaced,
    /// The queue has no thread.
    NoThread,
}

impl CheckEnd {
    /// The end of a check that left nothing unverified.
    fn of(counts: &PreverifyCounts) -> Self {
        if counts.verified > 0 {
            Self::Checked
        } else if counts.joined > 0 {
            Self::Joined
        } else if counts.cached > 0 {
            Self::Known
        } else {
            Self::Moot
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Checked => "checked",
            Self::Joined => "checked with another caller of this process",
            Self::Known => "verdict already known",
            Self::Moot => "nothing left to check",
            Self::Refused => "given up: the proof worker refused it each time",
            Self::Dropped => "dropped from the queue before its turn",
            Self::Passed => "given up: the proposal it was checked for passed",
            Self::Unheld => "given up: this node holds it no longer",
            Self::Displaced => "given up: too many wait for another try",
            Self::NoThread => "given up: no thread could be started to check it",
        }
    }

    fn action(self) -> &'static str {
        match self {
            Self::Checked | Self::Joined | Self::Known | Self::Moot | Self::Unheld => {
                "none needed; if slot_secs is most of the time and this repeats, check the host's free \
                 memory and its other proof workers (refused_by)"
            }
            Self::Refused | Self::Displaced => {
                "a proposal or frame that carries it checks it then; check the host's free memory and \
                 its other proof workers (refused_by)"
            }
            Self::Dropped | Self::Passed => {
                "a proposal or frame that carries it checks it then; if this repeats, check this \
                 process's proof worker (proofWorker settings, memory, CPU)"
            }
            Self::NoThread => "check this process's thread limit",
        }
    }
}

/// Which admissions refused a check busy, and how often each.
fn refused_by(spent: &CheckSpent) -> String {
    let parts: Vec<String> = [
        ("memory", spent.refused_memory),
        ("this process's slots", spent.refused_local_slot),
        ("the node's shared slots", spent.refused_shared_slot),
    ]
    .iter()
    .filter(|(_, count)| *count > 0)
    .map(|(name, count)| format!("{name} {count}"))
    .collect();
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join(", ")
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmissionStats {
    pub queued: usize,
    pub requeued: usize,
    pub dropped: usize,
    /// Submissions no frame waits on given up because the worker refused
    /// them busy each time.
    pub given_up: usize,
    /// Tries of a submission the worker had refused [`MAX_ATTEMPTS`] times
    /// ([`REFUSED_RETRY`]).
    pub refused_retried: usize,
    /// Submissions that reached [`MAX_FAILURES`].
    pub released: usize,
    /// Submissions verified again after that ([`FIRST_RETRY`]).
    pub retried: usize,
    /// Proofs GLOBAL consensus lacked queued, and those dropped (nothing
    /// here holds them any longer, or the bounds).
    pub ancestors: usize,
    pub ancestors_dropped: usize,
    /// Warm-ups queued, and those dropped (bound, age, frame materialized).
    pub warmups: usize,
    pub warmups_dropped: usize,
    /// Seat prewarms queued, and those dropped (bounds, age, frame
    /// materialized, prewarm ended).
    pub seat_prewarms: usize,
    pub seat_prewarms_dropped: usize,
    pub counts: PreverifyCounts,
    /// Arrivals not queued because they need no verification: the collector
    /// already held them or a finalized frame consumed them, they fail
    /// dispatch's checks before native work, or the global commit decided
    /// them ([`note_arrival_skipped`](AdmissionQueue::note_arrival_skipped)).
    pub arrival_skipped: usize,
    /// Arrivals not queued past the [`ARRIVAL_WINDOW`] budget.
    pub arrival_over_budget: usize,
    /// Estimated worker-seconds of the arrivals admitted.
    pub arrival_secs: u64,
    /// Undesignated arrivals queued, and those not queued past their share
    /// of the budget ([`AdmissionQueue::admit_undesignated`]).
    pub undesignated_queued: usize,
    pub undesignated_over_share: usize,
    /// Undesignated arrivals queued that a frame of this node carried
    /// ([`AdmissionQueue::note_needed`]), and those none carried within
    /// [`UNNEEDED_AFTER`], with their estimated worker-seconds.
    pub undesignated_needed: usize,
    pub undesignated_unneeded: usize,
    pub undesignated_unneeded_secs: u64,
    /// Long bundles seen in a first proposal of their shard, here or by
    /// another leader, and those of them proposed again later: the first
    /// proposal did not finalize ([`AdmissionQueue::note_proposed`]).
    pub first_carries: usize,
    pub first_carries_failed: usize,
}

#[derive(Default)]
struct State {
    /// Submissions frames wait on first, in the order frames asked for
    /// them, then the proofs GLOBAL consensus lacks, then warm-ups, then the
    /// rest.
    queue: VecDeque<Item>,
    /// Submissions that failed [`MAX_FAILURES`] times, oldest first, each
    /// until its next verification is due, and those the worker refused
    /// ([`Item::refused`]).
    aside: VecDeque<Item>,
    /// When one of the refused may be tried again (`None`: now), and the one
    /// tried last, which is still being tried while it is pending.
    next_refused: Option<Instant>,
    refused_try: Option<[u8; 32]>,
    /// Digest → what holds it, of those queued, verifying or set aside.
    holders: HashMap<[u8; 32], Holder>,
    /// Digests queued or verifying.
    pending: HashSet<[u8; 32]>,
    /// Digests queued or verifying that a frame waits on.
    wanted: HashSet<[u8; 32]>,
    /// Digest → the finalized GLOBAL frame this node's execution waits at for
    /// it, of those queued, verifying or set aside. Nothing evicts them: the
    /// wait ends on their verdict alone.
    finalized: HashMap<[u8; 32], u64>,
    /// The long arrivals among those queued, verifying or set aside.
    long: HashMap<[u8; 32], LongArrival>,
    bytes: usize,
    /// Verifying threads started, and how many to run.
    threads: usize,
    target_threads: usize,
    window: AdmissionStats,
    summarized: Option<Instant>,
    /// Estimated worker-seconds arrivals may still take, and when it was
    /// last refilled (`None`: full).
    arrival_credit: f64,
    arrival_refilled: Option<Instant>,
    /// Digest → verifications of it that failed in the worker, oldest first.
    failures: HashMap<[u8; 32], Failures>,
    failure_order: VecDeque<[u8; 32]>,
    /// Digest → how long its verifications here took, oldest first.
    took: HashMap<[u8; 32], Duration>,
    took_order: VecDeque<[u8; 32]>,
    /// Shard filter → the latest frame it materialized: warm-ups of it and
    /// earlier frames are no longer needed.
    ended: HashMap<Vec<u8>, u64>,
    /// Undesignated arrivals queued that no frame of this node carried yet
    /// → when they were queued and their estimated worker-seconds; and
    /// their digests oldest first, with that time (an entry whose time no
    /// longer matches was carried, or queued again later).
    undesignated: HashMap<[u8; 32], (Instant, f64)>,
    undesignated_order: VecDeque<([u8; 32], Instant)>,
    /// Shard filter → its running seat prewarm, and the last run begun.
    seat_runs: HashMap<Vec<u8>, u64>,
    last_seat_run: u64,
}

impl State {
    fn failed(&self, digest: &[u8; 32]) -> u8 {
        self.failures.get(digest).map_or(0, |failed| failed.count)
    }

    /// Count a verification of `digest` that failed at `now`; its new count.
    /// From [`MAX_FAILURES`] on it is due again after its pause.
    fn note_failure(&mut self, digest: [u8; 32], now: Instant, capacity: usize) -> u8 {
        if !self.failures.contains_key(&digest) {
            while self.failure_order.len() >= capacity.max(1) {
                let mut order = self.failure_order.iter();
                let oldest = order.position(|digest| !self.finalized.contains_key(digest));
                // Only what a finalized frame waits on is left: at most that
                // frame's operations.
                let Some(oldest) = oldest.and_then(|at| self.failure_order.remove(at)) else {
                    break;
                };
                self.failures.remove(&oldest);
                crate::bounded_warn::note_full(
                    "admission proof failures",
                    capacity,
                    "the proof worker fails many bundles: a forgotten one is tried again from its first attempt",
                );
            }
            self.failure_order.push_back(digest);
        }
        let failed = self.failures.entry(digest).or_insert(Failures {
            count: 0,
            pause: Duration::ZERO,
            due: now,
        });
        failed.count = failed.count.saturating_add(1);
        if failed.count >= MAX_FAILURES {
            failed.pause = (failed.pause * 2).clamp(FIRST_RETRY, LAST_RETRY);
            failed.due = now + failed.pause;
        }
        failed.count
    }

    /// Keep `item`, which failed [`MAX_FAILURES`] times, until its next
    /// verification is due ([`AdmissionQueue::readmit_due`]), or one the
    /// worker refused ([`Item::refused`]). Those over the bounds leave, the
    /// refused first, then the ones only another leader's frame carries; what
    /// a finalized frame waits on stays. A refused one pushes out no other
    /// kind.
    fn set_aside(&mut self, item: Item) {
        if self.aside.iter().any(|other| other.digest == item.digest) {
            return;
        }
        while item.refused && self.refused_aside().count() >= MAX_REFUSED {
            self.displace_refused();
        }
        let over = |aside: &VecDeque<Item>| {
            let bytes: usize = aside.iter().map(|other| other.bytes).sum();
            aside.len() >= MAX_SET_ASIDE || bytes + item.bytes > MAX_SET_ASIDE_BYTES
        };
        while !self.aside.is_empty() && over(&self.aside) {
            if self.displace_refused() {
                continue;
            }
            if item.refused {
                self.window.given_up += 1;
                self.finish(&item.digest, CheckEnd::Displaced);
                return;
            }
            let evictable = |other: &Item| !self.finalized.contains_key(&other.digest);
            let foreign = |other: &Item| evictable(other) && other.ancestor && !other.ahead;
            let index = self.aside.iter().position(foreign);
            let Some(index) = index.or_else(|| self.aside.iter().position(evictable)) else {
                break;
            };
            if let Some(dropped) = self.aside.remove(index) {
                self.holders.remove(&dropped.digest);
                self.end_long(&dropped.digest, CheckEnd::Displaced);
                crate::bounded_warn::note_full(
                    "bundles set aside after worker failures",
                    MAX_SET_ASIDE,
                    "the proof worker fails many bundles: check its memory and CPU; a dropped one is verified only when sent again",
                );
            }
        }
        self.aside.push_back(Item {
            attempts: 0,
            warm: None,
            seat: false,
            ..item
        });
    }

    /// Those set aside because the worker refused them, the one that waited
    /// longest first.
    fn refused_aside(&self) -> impl Iterator<Item = &Item> {
        self.aside.iter().filter(|item| item.refused)
    }

    /// Give up the refused submission that waited longest. False when none
    /// waits.
    fn displace_refused(&mut self) -> bool {
        let Some(index) = self.aside.iter().position(|item| item.refused) else {
            return false;
        };
        self.end_refused(index, CheckEnd::Displaced);
        true
    }

    /// Give up the refused submission at `index` of those set aside.
    fn end_refused(&mut self, index: usize, end: CheckEnd) {
        if let Some(item) = self.aside.remove(index) {
            self.window.given_up += 1;
            self.finish(&item.digest, end);
        }
    }

    /// Give up the refused submissions that arrived [`ARRIVAL_WINDOW`] ago.
    fn expire_refused(&mut self, now: Instant) {
        let expired = |item: &Item| {
            item.refused && now.saturating_duration_since(item.arrived) >= ARRIVAL_WINDOW
        };
        while let Some(index) = self.aside.iter().position(expired) {
            self.end_refused(index, CheckEnd::Refused);
        }
    }

    /// Take `digest` from the refused submissions set aside, to queue it
    /// otherwise; when it arrived.
    fn take_refused(&mut self, digest: &[u8; 32]) -> Option<Instant> {
        let refused = |item: &Item| item.refused && item.digest == *digest;
        let index = self.aside.iter().position(refused)?;
        self.aside.remove(index).map(|item| item.arrived)
    }

    /// The worker refused `item` [`MAX_ATTEMPTS`] times, or again: it waits
    /// for its turn among the others refused. A newcomer among them delays no
    /// turn.
    fn refuse_later(&mut self, item: Item, again: bool, now: Instant) {
        if again || self.refused_aside().next().is_none() {
            self.next_refused = Some(now + REFUSED_RETRY);
        }
        self.pending.remove(&item.digest);
        self.set_aside(Item {
            refused: true,
            ..item
        });
    }

    /// When one of the refused submissions is next tried; `None` while none
    /// waits, and while one is being tried.
    fn refused_due(&self, now: Instant) -> Option<Instant> {
        let trying = self.refused_try.as_ref();
        if trying.is_some_and(|digest| self.pending.contains(digest)) {
            return None;
        }
        self.refused_aside().next()?;
        Some(self.next_refused.unwrap_or(now))
    }

    /// When something set aside is next verified or given up.
    fn aside_due(&self, now: Instant) -> Option<Instant> {
        let failed = self.aside.iter().filter(|item| !item.refused);
        let failed = failed.filter_map(|item| self.due(&item.digest)).min();
        let expiry = self.refused_aside().map(|item| item.arrived).min();
        let expiry = expiry.map(|arrived| arrived + ARRIVAL_WINDOW);
        let due = [failed, self.refused_due(now), expiry];
        due.into_iter().flatten().min()
    }

    /// When `digest`, set aside after its failures, is verified again.
    fn due(&self, digest: &[u8; 32]) -> Option<Instant> {
        self.failures.get(digest).map(|failed| failed.due)
    }

    /// Add `elapsed` to what verifying `digest` took here, remembering the
    /// newest `capacity` submissions.
    fn note_took(&mut self, digest: [u8; 32], elapsed: Duration, capacity: usize) {
        if !self.took.contains_key(&digest) {
            while self.took_order.len() >= capacity.max(1) {
                if let Some(oldest) = self.took_order.pop_front() {
                    self.took.remove(&oldest);
                }
                crate::bounded_warn::note_full(
                    "admission verification times",
                    capacity,
                    "expected on a long-running node: a forgotten bundle's logged verification time starts again at 0",
                );
            }
            self.took_order.push_back(digest);
        }
        *self.took.entry(digest).or_default() += elapsed;
    }

    fn forget_failures(&mut self, digest: &[u8; 32]) {
        if self.failures.remove(digest).is_some() {
            self.failure_order.retain(|d| d != digest);
        }
    }

    /// Queued submissions frames wait on: the head of the queue.
    fn wanted_queued(&self) -> usize {
        self.queue
            .iter()
            .take_while(|item| self.wanted.contains(&item.digest))
            .count()
    }

    /// Queued proofs GLOBAL consensus lacks: right behind the submissions
    /// frames wait on.
    fn ancestors_queued(&self) -> usize {
        self.queue
            .iter()
            .skip(self.wanted_queued())
            .take_while(|item| item.ancestor)
            .count()
    }

    /// Queued warm-ups: right behind the proofs GLOBAL consensus lacks.
    fn warm_queued(&self) -> usize {
        self.queue
            .iter()
            .skip(self.wanted_queued() + self.ancestors_queued())
            .take_while(|item| item.warm.is_some() && !item.seat)
            .count()
    }

    /// Queued seat prewarms: right behind the warm-ups.
    fn seat_queued(&self) -> usize {
        self.queue
            .iter()
            .skip(self.wanted_queued() + self.ancestors_queued() + self.warm_queued())
            .take_while(|item| item.seat)
            .count()
    }

    /// Queued designated arrivals: right behind the seat prewarms.
    fn arrivals_queued(&self) -> usize {
        self.queue
            .iter()
            .skip(self.wanted_queued() + self.ancestors_queued())
            .skip(self.warm_queued() + self.seat_queued())
            .take_while(|item| !item.undesignated)
            .count()
    }

    /// Queue `item` behind the submissions frames already wait on.
    fn queue_wanted(&mut self, mut item: Item) {
        item.warm = None;
        item.seat = false;
        item.undesignated = false;
        item.ancestor = false;
        let at = self.wanted_queued();
        self.queue.insert(at, item);
    }

    /// Queue `item`, a proof GLOBAL consensus lacks: right behind the
    /// submissions frames wait on when `first`, else behind the others, those
    /// it goes [`Item::ahead`] of excepted.
    fn queue_ancestor(&mut self, item: Item, first: bool) {
        let start = self.wanted_queued();
        let queued = self.ancestors_queued();
        let others = if first {
            0
        } else if item.ahead {
            let lane = self.queue.iter().skip(start).take(queued);
            lane.take_while(|other| other.ahead).count()
        } else {
            queued
        };
        self.queue.insert(start + others, item);
    }

    /// Queue warm-up `item` behind the others, ahead of seat prewarms.
    fn queue_warm(&mut self, mut item: Item) {
        item.seat = false;
        item.undesignated = false;
        let at = self.wanted_queued() + self.ancestors_queued() + self.warm_queued();
        self.queue.insert(at, item);
    }

    /// Queue seat prewarm `item` behind the others, ahead of arrivals.
    fn queue_seat(&mut self, mut item: Item) {
        item.seat = true;
        item.undesignated = false;
        let at = self.wanted_queued()
            + self.ancestors_queued()
            + self.warm_queued()
            + self.seat_queued();
        self.queue.insert(at, item);
    }

    /// Queue arrival `item`: a designated one behind the other designated
    /// arrivals, ahead of the undesignated ones; an undesignated one last.
    fn queue_arrival(&mut self, item: Item) {
        if item.undesignated {
            self.queue.push_back(item);
        } else {
            let at = self.wanted_queued()
                + self.ancestors_queued()
                + self.warm_queued()
                + self.seat_queued()
                + self.arrivals_queued();
            self.queue.insert(at, item);
        }
    }

    /// Move the queued warm-up at `index`, of a submission this node holds,
    /// among the designated arrivals: behind those that arrived before it.
    fn back_to_arrivals(&mut self, index: usize) {
        let Some(mut item) = self.queue.remove(index) else {
            return;
        };
        item.warm = None;
        item.undesignated = false;
        let first = self.wanted_queued()
            + self.ancestors_queued()
            + self.warm_queued()
            + self.seat_queued();
        let earlier = self
            .queue
            .iter()
            .skip(first)
            .take(self.arrivals_queued())
            .take_while(|other| other.arrived <= item.arrived)
            .count();
        self.queue.insert(first + earlier, item);
    }

    /// The oldest queued warm-up of a submission this node does not hold.
    fn oldest_foreign_warmup(&self) -> Option<usize> {
        let first = self.wanted_queued() + self.ancestors_queued();
        (first..first + self.warm_queued()).find(|index| {
            self.queue[*index]
                .warm
                .as_ref()
                .is_some_and(|warm| warm.held.is_none())
        })
    }

    /// Make room for one more warm-up: the oldest of a submission this node
    /// does not hold leaves, then, for one it holds (`held`), the oldest,
    /// which waits among the arrivals again. False when the new one is
    /// refused.
    fn evict_warmup(&mut self, held: bool) -> bool {
        if let Some(index) = self.oldest_foreign_warmup() {
            self.drop_at(index);
            return true;
        }
        if held {
            self.back_to_arrivals(self.wanted_queued() + self.ancestors_queued());
        } else {
            self.window.dropped += 1;
        }
        held
    }

    /// Follow undesignated arrival `digest`, queued at `now` and estimated
    /// at `cost_secs`, until a frame of this node carries it or
    /// [`UNNEEDED_AFTER`] passed.
    fn follow_undesignated(&mut self, digest: [u8; 32], cost_secs: f64, now: Instant) {
        if self.undesignated.contains_key(&digest) {
            return;
        }
        while self.undesignated_order.len() >= UNDESIGNATED_ENTRIES {
            let Some((oldest, at)) = self.undesignated_order.pop_front() else {
                break;
            };
            if self.follows(&oldest, at) {
                self.undesignated.remove(&oldest);
                crate::bounded_warn::note_full(
                    "undesignated arrivals followed",
                    UNDESIGNATED_ENTRIES,
                    "a flood of confidential bundles: the count of arrivals no frame carried is too low",
                );
            }
        }
        self.undesignated.insert(digest, (now, cost_secs));
        self.undesignated_order.push_back((digest, now));
    }

    /// Whether undesignated arrival `digest` queued at `at` is still
    /// followed: no frame carried it, and it was not queued again since.
    fn follows(&self, digest: &[u8; 32], at: Instant) -> bool {
        self.undesignated
            .get(digest)
            .is_some_and(|(queued, _)| *queued == at)
    }

    /// Count the undesignated arrivals no frame of this node carried within
    /// [`UNNEEDED_AFTER`] of `now`.
    fn sweep_undesignated(&mut self, now: Instant) {
        while let Some(&(digest, at)) = self.undesignated_order.front() {
            if now.saturating_duration_since(at) < UNNEEDED_AFTER {
                break;
            }
            self.undesignated_order.pop_front();
            if !self.follows(&digest, at) {
                continue;
            }
            if let Some((_, cost)) = self.undesignated.remove(&digest) {
                self.window.undesignated_unneeded += 1;
                self.window.undesignated_unneeded_secs = self
                    .window
                    .undesignated_unneeded_secs
                    .saturating_add(cost.round() as u64);
            }
        }
    }

    /// Whether warm-up or seat prewarm `warm` is still worth verifying at
    /// `now`: a seat prewarm only while its run goes on.
    fn warm_live(&self, warm: &Warm, now: Instant) -> bool {
        now < warm.expires
            && self
                .ended
                .get(&warm.shard)
                .is_none_or(|ended| *ended < warm.frame)
            && warm
                .run
                .is_none_or(|run| self.seat_runs.get(&warm.shard) == Some(&run))
    }

    /// Queue a new item in `lane`.
    fn enqueue(
        &mut self,
        digest: [u8; 32],
        bytes: usize,
        operations: usize,
        job: AdmissionJob,
        lane: Lane,
        warm: Option<Warm>,
    ) {
        let refused = self.take_refused(&digest);
        let item = Item {
            digest,
            arrived: warm
                .as_ref()
                .and_then(|warm| warm.held)
                .or(refused)
                .unwrap_or_else(Instant::now),
            bytes,
            attempts: 0,
            operations,
            job,
            warm,
            seat: lane == Lane::Seat,
            undesignated: lane == Lane::Undesignated,
            ancestor: lane == Lane::Ancestor,
            ahead: false,
            refused: false,
        };
        match lane {
            Lane::Frame => {
                self.wanted.insert(digest);
                self.queue_wanted(item);
            }
            Lane::Ancestor => {
                self.window.ancestors += 1;
                self.queue_ancestor(item, false);
            }
            Lane::Warm => {
                self.window.warmups += 1;
                self.queue_warm(item);
            }
            Lane::Seat => {
                self.window.seat_prewarms += 1;
                self.queue_seat(item);
            }
            Lane::Arrival => self.queue_arrival(item),
            Lane::Undesignated => {
                self.window.undesignated_queued += 1;
                self.queue_arrival(item);
            }
        }
        self.pending.insert(digest);
        self.bytes += bytes;
        self.window.queued += 1;
    }

    /// Take the queued item at `index` out of the queue.
    fn unqueue(&mut self, index: usize) -> Option<Item> {
        let item = self.queue.remove(index)?;
        self.bytes -= item.bytes;
        self.pending.remove(&item.digest);
        self.holders.remove(&item.digest);
        Some(item)
    }

    /// Remove the queued item at `index` (dropped, not verified).
    fn drop_at(&mut self, index: usize) {
        if let Some(dropped) = self.unqueue(index) {
            self.window.dropped += 1;
            if dropped.ancestor {
                self.window.ancestors_dropped += 1;
            } else if dropped.seat {
                self.window.seat_prewarms_dropped += 1;
            } else if dropped.warm.is_some() {
                self.window.warmups_dropped += 1;
            }
            // Not verified: an undesignated arrival dropped costs nothing,
            // whether a frame needs it or not.
            self.undesignated.remove(&dropped.digest);
            self.end_long(&dropped.digest, CheckEnd::Dropped);
        }
    }

    /// Drop the queued warm-ups and seat prewarms no longer worth verifying;
    /// a warm-up of a submission this node holds goes back to the arrivals.
    fn prune_warm(&mut self, now: Instant) {
        let start = self.wanted_queued() + self.ancestors_queued();
        let mut index = start;
        while index < start + self.warm_queued() + self.seat_queued() {
            let live = self.queue[index]
                .warm
                .as_ref()
                .is_some_and(|warm| self.warm_live(warm, now));
            let held = |item: &Item| item.warm.as_ref().is_some_and(|warm| warm.held.is_some());
            if live {
                index += 1;
            } else if held(&self.queue[index]) {
                self.back_to_arrivals(index);
            } else {
                self.drop_at(index);
            }
        }
    }

    /// Drop `digest` from the proofs GLOBAL consensus lacks, if queued there.
    fn drop_ancestor(&mut self, digest: &[u8; 32]) {
        let queued = |item: &Item| item.ancestor && &item.digest == digest;
        if let Some(index) = self.queue.iter().position(queued) {
            self.drop_at(index);
        }
    }

    /// Whether `bytes` more fit [`MAX_HELD_PROOFS`] and [`MAX_HELD_BYTES`],
    /// after dropping of `foreign` as many as that takes.
    fn held_room(&mut self, bytes: usize, foreign: &mut impl Iterator<Item = [u8; 32]>) -> bool {
        loop {
            let lane = self.queue.iter().filter(|item| item.ancestor);
            let (count, held) = lane.fold((0, 0), |(n, sum), item| (n + 1, sum + item.bytes));
            if count < MAX_HELD_PROOFS && held + bytes <= MAX_HELD_BYTES {
                return true;
            }
            let Some(oldest) = foreign.next() else {
                return false;
            };
            self.drop_ancestor(&oldest);
        }
    }

    /// Nothing verifies `digest` any longer: its check ended as `end` says.
    fn finish(&mut self, digest: &[u8; 32], end: CheckEnd) {
        self.pending.remove(digest);
        self.wanted.remove(digest);
        self.holders.remove(digest);
        self.finalized.remove(digest);
        self.end_long(digest, end);
    }

    /// Report how the check of long arrival `digest` ended, once.
    fn end_long(&mut self, digest: &[u8; 32], end: CheckEnd) {
        let Some(long) = self.long.remove(digest) else {
            return;
        };
        let total = long.arrived.elapsed();
        let spent = long.spent;
        info!(
            filter = %hex::encode(&long.shard),
            bundle = %hex::encode(&digest[..4]),
            total_secs = total.as_secs(),
            queued_secs = total.saturating_sub(long.running).as_secs(),
            slot_secs = spent.slot_wait.as_secs(),
            worker_secs = spent.worker.as_secs(),
            refused = spent.refused_memory + spent.refused_local_slot + spent.refused_shared_slot,
            refused_by = refused_by(&spent),
            outcome = end.as_str(),
            scope = "this node",
            action = end.action(),
            "the check of a long confidential bundle that arrived here ended (total: since it arrived; \
             queued: waiting in this queue; slot: waiting for the proof worker; worker: verifying)"
        );
    }

    /// `held` is what holds `digest` from now on, unless a finalized frame
    /// waits on it: a vote or proposal asking for it too ends no wait.
    fn held_by(&mut self, digest: [u8; 32], held: HeldBy) {
        if !self.finalized.contains_key(&digest) {
            self.holders.insert(digest, Holder::By(held));
        }
    }

    /// `item` failed [`MAX_FAILURES`] times: nothing waits on it any longer,
    /// and it is verified again once due.
    fn retry_later(&mut self, item: Item) {
        self.pending.remove(&item.digest);
        self.wanted.remove(&item.digest);
        self.set_aside(item);
    }
}

/// Where an offer goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lane {
    /// A finalized frame waits on it.
    Frame,
    /// A GLOBAL proposal or vote lacked it
    /// ([`AdmissionQueue::offer_ancestor`]).
    Ancestor,
    /// A vote-time warm-up.
    Warm,
    /// A joining worker's seat prewarm.
    Seat,
    /// Everything else: arrivals on their designated shard, and what
    /// proposals offer.
    Arrival,
    /// An arrival on a shard not designated to propose it: last.
    Undesignated,
}

/// One proof a GLOBAL proposal or vote lacks: of the frame voted on, or missed
/// by executing an unfinalized ancestor ([`AdmissionQueue::offer_ancestor`]).
pub struct AncestorProof {
    /// The operation's own identity, never a submission's digest.
    pub digest: [u8; 32],
    pub bytes: usize,
    pub job: AdmissionJob,
    /// It is verified while something here holds it.
    pub held: HeldBy,
}

/// One bounded queue of submissions whose proofs background threads verify:
/// those frames wait on first, then GLOBAL consensus's, then warm-ups, then the
/// rest oldest first.
pub struct AdmissionQueue {
    state: Mutex<State>,
    wake: Condvar,
    max_bundles: usize,
    max_bytes: usize,
    max_warmups: usize,
    warmup_ttl: Duration,
    failure_entries: usize,
    /// The pools whose submissions stay worth verifying ([`Self::watch`]).
    pools: Mutex<Vec<Weak<MessageCollector>>>,
    /// Whether offers start the background threads (tests drive it by hand).
    spawn: bool,
}

impl AdmissionQueue {
    pub fn new(max_bundles: usize, max_bytes: usize, spawn: bool) -> Arc<Self> {
        Self::build(
            max_bundles,
            max_bytes,
            FAILURE_ENTRIES,
            MAX_WARMUPS,
            WARMUP_TTL,
            spawn,
        )
    }

    fn build(
        max_bundles: usize,
        max_bytes: usize,
        failure_entries: usize,
        max_warmups: usize,
        warmup_ttl: Duration,
        spawn: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                target_threads: 1,
                ..State::default()
            }),
            wake: Condvar::new(),
            max_bundles: max_bundles.max(1),
            max_bytes,
            max_warmups: max_warmups.max(1),
            warmup_ttl,
            failure_entries,
            pools: Mutex::default(),
            spawn,
        })
    }

    /// Verify the submissions `pool` holds again after [`MAX_FAILURES`]
    /// ([`FIRST_RETRY`]), as long as it holds them.
    pub fn watch(&self, pool: &Arc<MessageCollector>) {
        let mut pools = self.pools.lock().unwrap_or_else(|p| p.into_inner());
        pools.retain(|pool| pool.strong_count() > 0);
        pools.push(Arc::downgrade(pool));
    }

    /// The canonical submission `digest`, queued, verifying or set aside
    /// here, is worth verifying while a watched pool holds it.
    fn keep_while_pooled(&self, digest: [u8; 32], canonical: &[u8]) {
        let known = |state: &State| {
            state.holders.contains_key(&digest)
                || !(state.pending.contains(&digest)
                    || state.aside.iter().any(|item| item.digest == digest))
        };
        if known(&self.state.lock().unwrap_or_else(|p| p.into_inner())) {
            return;
        }
        let key = crate::message_collector::message_key(canonical);
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !known(&state) {
            state.holders.insert(digest, Holder::Pools(key));
        }
    }

    /// What `holder` says holds its item now. Never under the queue's lock:
    /// it takes a pool's.
    fn hold(&self, holder: Option<&Holder>) -> Hold {
        match holder {
            None => Hold::Nothing,
            Some(Holder::By(held)) => held(),
            Some(Holder::Pools(key)) => {
                let pools = self.pools.lock().unwrap_or_else(|p| p.into_inner()).clone();
                let holds = |pool: Arc<MessageCollector>| pool.holds_key(key);
                if pools.iter().filter_map(Weak::upgrade).any(holds) {
                    Hold::Pool
                } else {
                    Hold::Nothing
                }
            }
        }
    }

    /// Admit an arrival estimated at `cost_secs` worker-seconds under the
    /// [`ARRIVAL_WINDOW`] budget: the queue's threads times the window,
    /// refilled at one second per thread per second. One is admitted while
    /// any credit is left, so the work admitted per window exceeds the
    /// budget by at most one arrival. False (counted) past it.
    pub fn admit_arrival(&self, cost_secs: f64, now: Instant) -> bool {
        self.admit(cost_secs, now, true)
    }

    /// [`Self::admit_arrival`] for an arrival on a shard not designated to
    /// propose it: admitted only while the credit left after it stays at
    /// least [`DESIGNATED_RESERVE`] of the budget, so undesignated arrivals
    /// never take the share designated ones keep. False (counted) past it.
    pub fn admit_undesignated(&self, cost_secs: f64, now: Instant) -> bool {
        self.admit(cost_secs, now, false)
    }

    fn admit(&self, cost_secs: f64, now: Instant, designated: bool) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let threads = state.target_threads.max(1) as f64;
        let capacity = threads * ARRIVAL_WINDOW.as_secs_f64();
        let credit = match state.arrival_refilled {
            None => capacity,
            Some(at) => (state.arrival_credit
                + now.saturating_duration_since(at).as_secs_f64() * threads)
                .min(capacity),
        };
        state.arrival_refilled = Some(now);
        let cost = if cost_secs.is_finite() {
            cost_secs.max(0.0)
        } else {
            capacity
        };
        let admitted = if designated {
            credit > 0.0
        } else {
            credit - cost >= capacity * DESIGNATED_RESERVE
        };
        if admitted {
            state.arrival_credit = credit - cost;
            state.window.arrival_secs = state
                .window
                .arrival_secs
                .saturating_add(cost.round() as u64);
        } else {
            state.arrival_credit = credit;
            if designated {
                state.window.arrival_over_budget += 1;
            } else {
                state.window.undesignated_over_share += 1;
            }
        }
        Self::summarize(&mut state);
        admitted
    }

    /// Give back an admitted arrival's credit when it was not queued.
    pub fn refund_arrival(&self, cost_secs: f64) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.arrival_refilled.is_some() && cost_secs.is_finite() {
            let capacity = state.target_threads.max(1) as f64 * ARRIVAL_WINDOW.as_secs_f64();
            state.arrival_credit = (state.arrival_credit + cost_secs.max(0.0)).min(capacity);
            state.window.arrival_secs = state
                .window
                .arrival_secs
                .saturating_sub(cost_secs.max(0.0).round() as u64);
        }
    }

    /// Whether `digest`, which arrived again, waits here for another try
    /// after the worker refused it: its checks are charged already. On its
    /// designated shard it joins the designated arrivals from its next turn.
    fn awaits_try(&self, digest: &[u8; 32], designated: bool) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let mut aside = state.aside.iter_mut();
        let Some(item) = aside.find(|item| item.refused && item.digest == *digest) else {
            return false;
        };
        item.undesignated &= !designated;
        true
    }

    /// Report the end of long arrival `digest`'s check, which reached shard
    /// `shard` at `now` ([`State::end_long`]). Called before it is offered:
    /// its check may end before the offer returns.
    fn follow_long(&self, digest: [u8; 32], shard: &[u8], now: Instant) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.long.entry(digest).or_insert_with(|| LongArrival {
            shard: shard.to_vec(),
            arrived: now,
            running: Duration::ZERO,
            spent: CheckSpent::default(),
        });
    }

    /// Long arrival `digest` was not queued: no check of it ends, unless it
    /// waits for another try already.
    fn unfollow_long(&self, digest: &[u8; 32]) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let kept =
            state.pending.contains(digest) || state.aside.iter().any(|item| item.digest == *digest);
        if !kept {
            state.long.remove(digest);
        }
    }

    /// A proposal of one of this node's shards, by whichever leader, carries
    /// `first` long bundles for the first time seen here and `failed` for
    /// the second: the first proposal of those did not finalize.
    pub fn note_proposed(&self, first: usize, failed: usize) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.window.first_carries += first;
        state.window.first_carries_failed += failed;
        Self::summarize(&mut state);
    }

    /// Count an arrival not queued because it needs no verification.
    pub fn note_arrival_skipped(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.window.arrival_skipped += 1;
        Self::summarize(&mut state);
    }

    /// Run up to `threads` verifications at once ([`background_threads`]);
    /// threads start with the next offer.
    pub fn set_threads(&self, threads: usize) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .target_threads = threads.clamp(1, MAX_THREADS);
    }

    /// Whether `digest`'s verification failed in the worker [`MAX_FAILURES`]
    /// times: proposals leave it out, and a vote must not wait for it the way
    /// execution does. It lasts until a later verification
    /// ([`FIRST_RETRY`]) gives a verdict.
    pub fn released(&self, digest: &[u8; 32]) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .failed(digest)
            >= MAX_FAILURES
    }

    /// How long this queue took to verify `digest`'s proofs, its wait for a
    /// thread not counted; `None` when it verified none of them (or forgot).
    pub fn check_took(&self, digest: &[u8; 32]) -> Option<Duration> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .took
            .get(digest)
            .copied()
    }

    /// Note that verifying `digest` took `elapsed` here.
    #[cfg(test)]
    pub(crate) fn note_check_took(&self, digest: [u8; 32], elapsed: Duration) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.note_took(digest, elapsed, self.failure_entries);
    }

    /// Queue a submission's verification of `operations` confidential
    /// operations, at the back or, for a finalized frame that waits on it
    /// (`front`), behind the submissions frames already wait on. False when
    /// it is already queued or verifying (a queued one a frame now waits on
    /// moves up), when it alone exceeds the byte bound, when it was released
    /// ([`Self::released`]), or when the queue is full of submissions frames
    /// wait on and warm-ups and no frame waits on this one.
    pub fn offer(
        self: &Arc<Self>,
        digest: [u8; 32],
        bytes: usize,
        operations: usize,
        job: AdmissionJob,
        front: bool,
    ) -> bool {
        let lane = if front { Lane::Frame } else { Lane::Arrival };
        self.offer_in(digest, bytes, operations, job, lane, None)
    }

    /// [`Self::offer`] for a finalized frame that waits on it, `job`
    /// verifying it as that frame executes it: a queued verification of it
    /// takes `job` in its place, so the frame's wait ends on what the frame
    /// verifies (an operation a gate refuses only after the frame's
    /// anchor), not on what a frame not known yet would.
    pub fn offer_for_frame(
        self: &Arc<Self>,
        digest: [u8; 32],
        bytes: usize,
        operations: usize,
        job: AdmissionJob,
    ) -> bool {
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(item) = state.queue.iter_mut().find(|item| item.digest == digest) {
                item.job = job.clone();
            }
        }
        self.offer(digest, bytes, operations, job, true)
    }

    /// Queue `proof`, which this node's GLOBAL execution waits for at
    /// finalized frame `frame`, among the submissions frames wait on. It
    /// stays in this queue until it has a verdict or `proof.held` holds it no
    /// longer: no bound evicts it, and after [`MAX_FAILURES`] failures it is
    /// verified again in the same lane once its pause passed.
    pub(crate) fn offer_finalized(self: &Arc<Self>, frame: u64, proof: AncestorProof) {
        let AncestorProof {
            digest,
            bytes,
            job,
            held,
        } = proof;
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.finalized.insert(digest, frame);
        state.holders.insert(digest, Holder::By(held));
        // One the worker refused is queued now, not at its turn.
        state.take_refused(&digest);
        if let Some(item) = state.aside.iter_mut().find(|item| item.digest == digest) {
            // It paused for a vote or proposal: due when it was.
            item.job = job;
            item.ancestor = false;
            return;
        }
        if state.failed(&digest) >= MAX_FAILURES && !state.pending.contains(&digest) {
            state.set_aside(Item {
                digest,
                arrived: Instant::now(),
                bytes,
                attempts: 0,
                operations: 1,
                job,
                warm: None,
                seat: false,
                undesignated: false,
                ancestor: false,
                ahead: false,
                refused: false,
            });
            // All: the one that waits for the next due pause is not known.
            self.wake_threads(state, true);
            return;
        }
        if let Some(item) = state.queue.iter_mut().find(|item| item.digest == digest) {
            item.job = job.clone();
        }
        drop(state);
        self.offer(digest, bytes, 1, job, true);
    }

    /// Whether `digest`, offered for a finalized frame
    /// ([`Self::offer_finalized`]), is still queued, verifying or paused.
    pub(crate) fn keeps_finalized(&self, digest: &[u8; 32]) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .finalized
            .contains_key(digest)
    }

    /// Queue a vote-time warm-up of a proposal for `frame` of `shard`:
    /// behind the submissions frames wait on, ahead of arrivals, at most
    /// [`MAX_WARMUPS`] (the oldest is dropped), dropped once queued for
    /// [`WARMUP_TTL`] or once the shard materialized `frame`
    /// ([`Self::end_warmups`]), and retried [`MAX_ATTEMPTS`] times while the
    /// worker is busy. False when it is already queued or verifying (a
    /// queued arrival moves up; a queued warm-up takes the newer proposal),
    /// when the shard already materialized `frame`, and as [`Self::offer`].
    pub fn offer_warmup(
        self: &Arc<Self>,
        digest: [u8; 32],
        bytes: usize,
        operations: usize,
        job: AdmissionJob,
        shard: &[u8],
        frame: u64,
    ) -> bool {
        self.offer_warmup_held(digest, bytes, operations, job, (shard, frame), None)
    }

    /// [`Self::offer_warmup`] for `proposal` (its shard and frame) of a
    /// submission this node holds since `held`: where a warm-up is dropped,
    /// it waits among the arrivals again, and at the bound the submissions
    /// this node does not hold leave first.
    pub fn offer_warmup_held(
        self: &Arc<Self>,
        digest: [u8; 32],
        bytes: usize,
        operations: usize,
        job: AdmissionJob,
        (shard, frame): (&[u8], u64),
        held: Option<Instant>,
    ) -> bool {
        let warm = Warm {
            shard: shard.to_vec(),
            frame,
            expires: Instant::now() + self.warmup_ttl,
            run: None,
            held,
        };
        self.offer_in(digest, bytes, operations, job, Lane::Warm, Some(warm))
    }

    /// Queue a joining worker's seat prewarm of a submission of `frame` of
    /// `shard`, which its replay of its predecessor session materializes
    /// before its session starts: behind the warm-ups, ahead of arrivals,
    /// at most [`MAX_SEAT_PREWARMS`], dropped once queued for
    /// [`SEAT_PREWARM_TTL`], once the shard materialized `frame`
    /// ([`Self::end_warmups`]) or once the prewarm ends
    /// ([`Self::end_seat_prewarm`]), and retried [`MAX_ATTEMPTS`] times while
    /// the worker is busy. A queued arrival moves up to it; a warm-up or a
    /// submission a frame waits on stays where it is. Refused once `run`
    /// ([`Self::begin_seat_prewarm`]) ended, checked under the queue's lock:
    /// a fetch still offering after its prewarm ended queues nothing.
    pub fn offer_seat(
        self: &Arc<Self>,
        digest: [u8; 32],
        bytes: usize,
        operations: usize,
        job: AdmissionJob,
        run: &SeatRun,
        frame: u64,
    ) -> SeatOffer {
        let warm = Warm {
            shard: run.shard.clone(),
            frame,
            expires: Instant::now() + SEAT_PREWARM_TTL,
            run: Some(run.id),
            held: None,
        };
        {
            let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if state.failed(&digest) >= MAX_FAILURES
                || bytes > self.max_bytes
                || !state.warm_live(&warm, Instant::now())
            {
                return SeatOffer::Refused;
            }
            if state.pending.contains(&digest) {
                drop(state);
                self.offer_in(digest, bytes, operations, job, Lane::Seat, Some(warm));
                return SeatOffer::Pending;
            }
        }
        if self.offer_in(digest, bytes, operations, job, Lane::Seat, Some(warm)) {
            SeatOffer::Queued
        } else {
            SeatOffer::Full
        }
    }

    /// A seat prewarm of `shard` begins, ending any earlier one: the run
    /// its offers name ([`Self::offer_seat`]).
    pub fn begin_seat_prewarm(&self, shard: &[u8]) -> SeatRun {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.last_seat_run += 1;
        let id = state.last_seat_run;
        state.seat_runs.insert(shard.to_vec(), id);
        state.prune_warm(Instant::now());
        SeatRun {
            shard: shard.to_vec(),
            id,
        }
    }

    /// Seat prewarm `run` ended: later offers of it are refused and its
    /// queued submissions dropped. Their count.
    pub fn end_seat_prewarm(&self, run: &SeatRun) -> usize {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.seat_runs.get(&run.shard) == Some(&run.id) {
            state.seat_runs.remove(&run.shard);
        }
        let start = state.wanted_queued() + state.ancestors_queued() + state.warm_queued();
        let mut index = start;
        let mut dropped = 0;
        while index < start + state.seat_queued() {
            let of_run = state.queue[index]
                .warm
                .as_ref()
                .is_some_and(|warm| warm.shard == run.shard && warm.run == Some(run.id));
            if of_run {
                state.drop_at(index);
                dropped += 1;
            } else {
                index += 1;
            }
        }
        dropped
    }

    /// Queue an arrival on a shard not designated to propose it
    /// ([`Self::admit_undesignated`]), estimated at `cost_secs`: behind the
    /// designated arrivals, and dropped first at the bounds, where it never
    /// pushes out a designated one. It is followed until a frame of this
    /// node carries it ([`Self::note_needed`]) or [`UNNEEDED_AFTER`]
    /// passed. False as [`Self::offer`], and when only submissions frames
    /// wait on, warm-ups and designated arrivals fill the queue.
    pub fn offer_undesignated(
        self: &Arc<Self>,
        digest: [u8; 32],
        bytes: usize,
        operations: usize,
        job: AdmissionJob,
        cost_secs: f64,
    ) -> bool {
        let queued = self.offer_in(digest, bytes, operations, job, Lane::Undesignated, None);
        if queued {
            self.state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .follow_undesignated(digest, cost_secs, Instant::now());
        }
        queued
    }

    /// The submission `digest` arrived on its designated shard: queued
    /// behind the designated arrivals, an undesignated arrival of it joins
    /// them.
    pub fn designate(&self, digest: &[u8; 32]) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.pending.contains(digest) {
            self.promote(&mut state, *digest, Lane::Arrival, None);
        }
    }

    /// A frame of this node carries the submission `digest`: an
    /// undesignated arrival of it was needed (counted once).
    pub fn note_needed(&self, digest: &[u8; 32]) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.undesignated.remove(digest).is_some() {
            state.window.undesignated_needed += 1;
        }
    }

    /// `shard` materialized `frame`: its warm-ups of that frame and earlier
    /// are dropped, and later offers of them refused. Those the frame needs
    /// it asked for first, which moved them to the frames' lane.
    pub fn end_warmups(&self, shard: &[u8], frame: u64) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let ended = state.ended.entry(shard.to_vec()).or_insert(frame);
        *ended = (*ended).max(frame);
        state.prune_warm(Instant::now());
    }

    fn offer_in(
        self: &Arc<Self>,
        digest: [u8; 32],
        bytes: usize,
        operations: usize,
        job: AdmissionJob,
        lane: Lane,
        warm: Option<Warm>,
    ) -> bool {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let failed = state.failed(&digest);
        // A finalized frame's operation has the frame's own bound: refused
        // here, GLOBAL execution would wait for it for good.
        if bytes > self.max_bytes && !state.finalized.contains_key(&digest) {
            state.window.dropped += 1;
            return false;
        }
        if failed >= MAX_FAILURES && !state.pending.contains(&digest) {
            // Verified again once due. A finalized frame verifies it itself.
            if lane != Lane::Frame {
                state.set_aside(Item {
                    digest,
                    arrived: now,
                    bytes,
                    attempts: 0,
                    operations,
                    job,
                    warm: None,
                    seat: false,
                    undesignated: lane == Lane::Undesignated,
                    ancestor: false,
                    ahead: false,
                    refused: false,
                });
            }
            return false;
        }
        state.prune_warm(now);
        if warm
            .as_ref()
            .is_some_and(|warm| !state.warm_live(warm, now))
        {
            return false;
        }
        if state.pending.contains(&digest) {
            self.promote(&mut state, digest, lane, warm);
            return false;
        }
        if lane == Lane::Warm && state.warm_queued() >= self.max_warmups {
            let held = warm.as_ref().is_some_and(|warm| warm.held.is_some());
            if !state.evict_warmup(held) {
                return false;
            }
        }
        if lane == Lane::Seat && state.seat_queued() >= MAX_SEAT_PREWARMS {
            // The replay needs the earliest first: refused, offered again.
            return false;
        }
        if !self.make_room(&mut state, bytes, lane) {
            return false;
        }
        state.enqueue(digest, bytes, operations, job, lane, warm);
        self.wake_threads(state, false)
    }

    /// Queue the proofs a GLOBAL proposal or vote lacks: behind the
    /// submissions finalized frames wait on, ahead of the rest, those this
    /// node's pool holds before the others and, for a proposal (`stopped`),
    /// the first, which its attempt stopped at, before all. Each stays queued
    /// while something here holds it, whichever view asks next, and a proof
    /// that keeps failing leaves the others queued. A leader chose them, so at
    /// most [`MAX_ANCESTOR_PROOFS`] and [`MAX_ANCESTOR_BYTES`] of one offer
    /// are queued at once, at most [`MAX_HELD_PROOFS`] and [`MAX_HELD_BYTES`]
    /// in all, and none past the queue's bounds; the one a proposal stopped at
    /// always is. So every attempt clears the proof that stopped it, however
    /// many the ancestor carries, and a finalized frame waits for the
    /// verifications already running, never for these. How many of `proofs`
    /// are queued or verifying.
    pub fn offer_ancestor(self: &Arc<Self>, proofs: Vec<AncestorProof>, stopped: bool) -> usize {
        self.drop_unheld();
        let proofs: Vec<(AncestorProof, Hold)> = proofs
            .into_iter()
            .map(|proof| {
                let hold = (proof.held)();
                (proof, hold)
            })
            .collect();
        let asked: HashSet<[u8; 32]> = proofs.iter().map(|(proof, _)| proof.digest).collect();
        let foreign = self.foreign_queued(&asked);
        let mut foreign = foreign.into_iter();
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.prune_warm(Instant::now());
        let (mut taken, mut taken_bytes) = (0, 0);
        for (index, (proof, hold)) in proofs.into_iter().enumerate() {
            let first = stopped && index == 0;
            let ahead = first || hold == Hold::Pool;
            let digest = proof.digest;
            if state.pending.contains(&digest) {
                // Queued or verifying since an earlier attempt or view, which
                // may have asked for another frame.
                state.held_by(digest, proof.held);
                if first && !state.wanted.contains(&digest) {
                    let index = state.queue.iter().position(|item| item.digest == digest);
                    if let Some(item) = index.and_then(|index| state.queue.remove(index)) {
                        state.queue_ancestor(
                            Item {
                                warm: None,
                                seat: false,
                                undesignated: false,
                                ancestor: true,
                                ahead,
                                ..item
                            },
                            true,
                        );
                    }
                }
                taken += 1;
                taken_bytes += proof.bytes;
                continue;
            }
            let item = Item {
                digest,
                arrived: Instant::now(),
                bytes: proof.bytes,
                attempts: 0,
                operations: 1,
                job: proof.job,
                warm: None,
                seat: false,
                undesignated: false,
                ancestor: true,
                ahead,
                refused: false,
            };
            if state.failed(&digest) >= MAX_FAILURES {
                // Verified again once due; the others do not wait for it.
                state.held_by(digest, proof.held);
                state.set_aside(item);
                continue;
            }
            if taken > 0
                && (taken >= MAX_ANCESTOR_PROOFS || taken_bytes + proof.bytes > MAX_ANCESTOR_BYTES)
            {
                break;
            }
            let room = state.held_room(proof.bytes, &mut foreign)
                && self.make_room(&mut state, proof.bytes, Lane::Ancestor);
            if !room && !first {
                break;
            }
            state.take_refused(&digest);
            state.queue_ancestor(item, first);
            state.holders.insert(digest, Holder::By(proof.held));
            state.pending.insert(digest);
            state.bytes += proof.bytes;
            state.window.ancestors += 1;
            state.window.queued += 1;
            taken += 1;
            taken_bytes += proof.bytes;
        }
        if self.wake_threads(state, true) {
            taken
        } else {
            0
        }
    }

    /// Queued proofs GLOBAL consensus lacks, each with what holds it now.
    fn ancestor_holds(&self) -> Vec<([u8; 32], Hold)> {
        let queued: Vec<_> = {
            let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let lane = state.queue.iter().filter(|item| item.ancestor);
            lane.map(|item| (item.digest, state.holders.get(&item.digest).cloned()))
                .collect()
        };
        queued
            .into_iter()
            .map(|(digest, holder)| (digest, self.hold(holder.as_ref())))
            .collect()
    }

    /// Drop the queued proofs GLOBAL consensus lacked that nothing here holds
    /// any longer.
    fn drop_unheld(&self) {
        for (digest, hold) in self.ancestor_holds() {
            if hold != Hold::Nothing {
                continue;
            }
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.drop_ancestor(&digest);
        }
    }

    /// The queued proofs only another leader's frame carries, oldest first,
    /// but for those `asked` for now.
    fn foreign_queued(&self, asked: &HashSet<[u8; 32]>) -> Vec<[u8; 32]> {
        let holds = self.ancestor_holds().into_iter();
        holds
            .filter(|(digest, hold)| *hold == Hold::Frame && !asked.contains(digest))
            .map(|(digest, _)| digest)
            .collect()
    }

    /// Take the submissions due for another verification after
    /// [`MAX_FAILURES`], and the refused one whose turn it is
    /// ([`REFUSED_RETRY`]), back into the queue, at the back of their lane,
    /// what a finalized frame waits on in the frames' lane; one nothing here
    /// holds any longer is forgotten.
    fn readmit_due(&self) {
        let now = Instant::now();
        let due: Vec<_> = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.expire_refused(now);
            let failed = |item: &&Item| {
                !item.refused && state.due(&item.digest).is_none_or(|due| due <= now)
            };
            let turn = state.refused_due(now).is_some_and(|due| due <= now);
            let refused = state.refused_aside().take(usize::from(turn));
            let aside = state.aside.iter().filter(failed).chain(refused);
            aside
                .map(|item| (item.digest, state.holders.get(&item.digest).cloned()))
                .collect()
        };
        for (digest, holder) in due {
            let hold = self.hold(holder.as_ref());
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let Some(index) = state.aside.iter().position(|item| item.digest == digest) else {
                continue;
            };
            let Some(mut item) = state.aside.remove(index) else {
                continue;
            };
            if state.pending.contains(&digest) {
                // Offered again meanwhile.
                continue;
            }
            if hold == Hold::Nothing {
                state.finish(&digest, CheckEnd::Unheld);
                continue;
            }
            state.pending.insert(digest);
            state.bytes += item.bytes;
            if item.refused {
                // One try: refused again, it waits for its next turn.
                item.refused = false;
                item.attempts = MAX_ATTEMPTS - 1;
                state.refused_try = Some(digest);
                state.next_refused = Some(now + REFUSED_RETRY);
                state.window.refused_retried += 1;
            } else {
                state.window.retried += 1;
            }
            if state.finalized.contains_key(&digest) {
                state.wanted.insert(digest);
                state.queue_wanted(item);
            } else if item.ancestor {
                state.queue_ancestor(item, false);
            } else {
                state.queue_arrival(item);
            }
        }
    }

    /// What the verifications of long arrival `digest` took of the worker so
    /// far; `None` once its check ended.
    #[cfg(test)]
    pub(crate) fn long_spent(&self, digest: &[u8; 32]) -> Option<CheckSpent> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.long.get(digest).map(|long| long.spent)
    }

    /// Have this node hold `digest` for as long as the queue lives.
    #[cfg(test)]
    pub(crate) fn hold_here(&self, digest: [u8; 32]) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state
            .holders
            .insert(digest, Holder::By(Arc::new(|| Hold::Pool)));
    }

    /// Make every submission set aside due now, as if its pause had passed.
    #[cfg(test)]
    pub(crate) fn end_pauses(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        state
            .failures
            .values_mut()
            .for_each(|failed| failed.due = now);
        drop(state);
        self.wake.notify_all();
    }

    /// Let `by` pass for the submissions the worker refused.
    #[cfg(test)]
    pub(crate) fn age_refused(&self, by: Duration) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let earlier = |at: Instant| at.checked_sub(by).expect("the host ran for that long");
        state.next_refused = state.next_refused.map(earlier);
        let refused = state.aside.iter_mut().filter(|item| item.refused);
        refused.for_each(|item| item.arrived = earlier(item.arrived));
        drop(state);
        self.wake.notify_all();
    }

    /// The submissions that wait here after the worker refused them.
    #[cfg(test)]
    pub(crate) fn refused_waiting(&self) -> Vec<[u8; 32]> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.refused_aside().map(|item| item.digest).collect()
    }

    /// The worker-seconds arrivals may still take.
    #[cfg(test)]
    pub(crate) fn arrival_credit(&self) -> f64 {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.arrival_credit
    }

    /// The pause before `digest`'s next verification, if it is set aside.
    #[cfg(test)]
    pub(crate) fn pause_of(&self, digest: &[u8; 32]) -> Option<Duration> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let aside = state.aside.iter().any(|item| &item.digest == digest);
        aside.then(|| state.failures.get(digest).map(|failed| failed.pause))?
    }

    /// Drop what `lane` may push out until `bytes` more fit the queue's
    /// bounds. False when `lane` is refused instead.
    fn make_room(&self, state: &mut State, bytes: usize, lane: Lane) -> bool {
        while !state.queue.is_empty()
            && (state.queue.len() >= self.max_bundles || state.bytes + bytes > self.max_bytes)
        {
            let ahead = state.wanted_queued() + state.ancestors_queued();
            let warming = state.warm_queued();
            let seating = state.seat_queued();
            let arriving = state.arrivals_queued();
            let before_warmups = matches!(lane, Lane::Frame | Lane::Ancestor | Lane::Warm);
            if ahead + warming + seating + arriving < state.queue.len() {
                // The oldest undesignated arrival goes first.
                state.drop_at(ahead + warming + seating + arriving);
            } else if lane == Lane::Undesignated {
                // It never pushes out what this node's shards propose.
                state.window.dropped += 1;
                return false;
            } else if arriving > 0 {
                // Then the oldest arrival.
                state.drop_at(ahead + warming + seating);
            } else if before_warmups && seating > 0 {
                // Then the newest seat prewarm.
                state.drop_at(ahead + warming + seating - 1);
            } else if before_warmups && warming > 0 {
                // Then the oldest warm-up, first of what it does not hold.
                let oldest = state.oldest_foreign_warmup().unwrap_or(ahead);
                state.drop_at(oldest);
            } else if lane == Lane::Frame {
                // Only submissions finalized frames wait on, bounded by the
                // finalized frames this node holds, and the bounded proofs
                // GLOBAL consensus lacks are queued: admit this one too.
                break;
            } else {
                // A seat prewarm is offered again once there is room, a
                // proof GLOBAL consensus lacks by the next attempt or vote: a
                // refusal, not a drop.
                if !matches!(lane, Lane::Seat | Lane::Ancestor) {
                    state.window.dropped += 1;
                }
                return false;
            }
        }
        true
    }

    /// Start the threads still missing and wake one, or `all`, for what was
    /// just queued. False when no thread runs: the queue is emptied.
    fn wake_threads(self: &Arc<Self>, mut state: MutexGuard<'_, State>, all: bool) -> bool {
        let start = if self.spawn {
            state.target_threads.saturating_sub(state.threads)
        } else {
            0
        };
        state.threads += start;
        drop(state);
        let mut started = 0;
        for _ in 0..start {
            let queue = self.clone();
            let spawned = std::thread::Builder::new()
                .name("proof-admission".into())
                .spawn(move || queue.run());
            if spawned.is_err() {
                break;
            }
            started += 1;
        }
        if started < start {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.threads -= start - started;
            if state.threads == 0 {
                // Nothing verifies the queue: give its entries back to the
                // proposals and frames that verify them anyway.
                state.queue.clear();
                state.pending.clear();
                state.wanted.clear();
                state.finalized.clear();
                state.aside.clear();
                state.holders.clear();
                state.bytes = 0;
                let long: Vec<[u8; 32]> = state.long.keys().copied().collect();
                for digest in &long {
                    state.end_long(digest, CheckEnd::NoThread);
                }
                return false;
            }
        }
        if all {
            self.wake.notify_all();
        } else {
            self.wake.notify_one();
        }
        true
    }

    /// A pending `digest` offered again in `lane`: a frame now waiting on it
    /// moves it to the frames' lane; a warm-up moves a queued arrival up
    /// (within [`MAX_WARMUPS`]) or gives a queued warm-up its newer proposal.
    fn promote(&self, state: &mut State, digest: [u8; 32], lane: Lane, warm: Option<Warm>) {
        if state.wanted.contains(&digest) {
            return;
        }
        let index = state.queue.iter().position(|item| item.digest == digest);
        // Once held it stays so, whoever offers it again.
        let warm = warm.map(|warm| Warm {
            held: warm.held.or_else(|| {
                let queued = state.queue[index?].warm.as_ref()?;
                queued.held
            }),
            ..warm
        });
        match lane {
            Lane::Frame => {
                state.wanted.insert(digest);
                // A frame now waits on it: a queued one moves up.
                if let Some(item) = index.and_then(|index| state.queue.remove(index)) {
                    state.queue_wanted(item);
                }
            }
            Lane::Warm => {
                let Some(index) = index else { return };
                if state.queue[index].warm.is_some() && !state.queue[index].seat {
                    state.queue[index].warm = warm;
                } else if state.warm_queued() < self.max_warmups {
                    if let Some(mut item) = state.queue.remove(index) {
                        item.warm = warm;
                        state.window.warmups += 1;
                        state.queue_warm(item);
                    }
                }
            }
            Lane::Seat => {
                // A queued arrival moves up to the seat prewarms; a warm-up
                // or a seat prewarm stays.
                let Some(index) = index.filter(|index| state.queue[*index].warm.is_none()) else {
                    return;
                };
                if state.seat_queued() < MAX_SEAT_PREWARMS {
                    if let Some(mut item) = state.queue.remove(index) {
                        item.warm = warm;
                        state.undesignated.remove(&digest);
                        state.window.seat_prewarms += 1;
                        state.queue_seat(item);
                    }
                }
            }
            Lane::Arrival => {
                // Its designated shard now offers it: it joins the
                // designated arrivals.
                let Some(index) = index.filter(|index| state.queue[*index].undesignated) else {
                    return;
                };
                if let Some(mut item) = state.queue.remove(index) {
                    item.undesignated = false;
                    state.queue_arrival(item);
                }
            }
            Lane::Undesignated | Lane::Ancestor => {}
        }
    }

    /// How many verifications of `digest` failed here.
    pub(crate) fn failures(&self, digest: &[u8; 32]) -> u8 {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .failed(digest)
    }

    /// Whether `digest` is queued or verifying.
    pub fn pending(&self, digest: &[u8; 32]) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pending
            .contains(digest)
    }

    /// Verifications running now, how many may run at once
    /// ([`Self::set_threads`]) and submissions queued.
    pub fn proof_load(&self) -> (usize, usize, usize) {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let queued = state.queue.len();
        (
            state.pending.len().saturating_sub(queued),
            state.target_threads.max(1),
            queued,
        )
    }

    /// Submissions queued ahead of `digest`; `None` when it is not queued
    /// (verifying, or not pending).
    pub fn queued_ahead(&self, digest: &[u8; 32]) -> Option<usize> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .queue
            .iter()
            .position(|item| &item.digest == digest)
    }

    /// Submissions queued ahead of the last queued of `digests` (a frame's
    /// waiting on this queue); 0 when none of them is queued.
    pub fn queued_ahead_of_any<'a>(
        &self,
        digests: impl IntoIterator<Item = &'a [u8; 32]>,
    ) -> usize {
        digests
            .into_iter()
            .filter_map(|digest| self.queued_ahead(digest))
            .max()
            .unwrap_or(0)
    }

    /// Verify the first queued submission. False when none is queued.
    pub fn run_one(&self) -> bool {
        self.run_next().is_some()
    }

    /// [`Self::run_one`], with what the verification found.
    fn run_next(&self) -> Option<PreverifyCounts> {
        self.readmit_due();
        let (mut item, for_frame) = loop {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.prune_warm(Instant::now());
            let item = state.queue.pop_front()?;
            state.bytes -= item.bytes;
            if state.wanted.contains(&item.digest) {
                break (item, true);
            }
            if !item.ancestor {
                break (item, false);
            }
            let holder = state.holders.get(&item.digest).cloned();
            drop(state);
            if self.hold(holder.as_ref()) != Hold::Nothing {
                break (item, false);
            }
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if state.wanted.contains(&item.digest) {
                break (item, true);
            }
            state.finish(&item.digest, CheckEnd::Unheld);
            state.window.dropped += 1;
            state.window.ancestors_dropped += 1;
        };
        // A panicking verification counts as one failed in the worker, so
        // the thread keeps verifying the queue frames wait on.
        let previous = FOR_FRAME.with(|cell| cell.replace(for_frame));
        let times = CheckTimes::default();
        let outer = TIMES.with(|cell| cell.replace(Some(times.clone())));
        let started = Instant::now();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (item.job)()));
        FOR_FRAME.with(|cell| cell.set(previous));
        TIMES.with(|cell| *cell.borrow_mut() = outer);
        let spent = *times.lock().unwrap_or_else(|p| p.into_inner());
        let counts = outcome.unwrap_or_else(|_| {
            warn!(
                scope = "this node",
                submission = %hex::encode(&item.digest[..8]),
                operations = item.operations,
                action = "counted as a failed verification and retried; a defect to report",
                "confidential proof verification panicked in the admission queue"
            );
            PreverifyCounts {
                operations: item.operations,
                unavailable: item.operations.max(1),
                ..Default::default()
            }
        });
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.window.counts.add(counts);
        if let Some(long) = state.long.get_mut(&item.digest) {
            long.running += now.saturating_duration_since(started);
            long.spent.add(&spent);
        }
        // An attempt that found no worker slot, or its verdict cached, says
        // nothing of how long the proofs take.
        if counts.verified > 0 {
            let elapsed = now.saturating_duration_since(started);
            state.note_took(item.digest, elapsed, self.failure_entries);
        }
        let tried_again = state.refused_try == Some(item.digest);
        if tried_again {
            state.refused_try = None;
            if counts.busy == 0 && counts.unavailable == 0 {
                // The worker admits again: the next one's turn is now.
                state.next_refused = None;
            }
        }
        let wanted = state.wanted.contains(&item.digest);
        // A warm-up or seat prewarm no frame waits on goes back only while
        // worth verifying, and within its lane's bound. A proof GLOBAL
        // consensus lacks does while something here holds it, which its next
        // turn asks.
        let mut goes_back = match item.warm.as_ref() {
            Some(warm) if !wanted => {
                state.warm_live(warm, now)
                    && if item.seat {
                        state.seat_queued() < MAX_SEAT_PREWARMS
                    } else {
                        state.warm_queued() < self.max_warmups
                    }
            }
            _ => true,
        };
        if !goes_back && item.warm.as_ref().is_some_and(|warm| warm.held.is_some()) {
            // This node holds it: it waits among the arrivals instead.
            item.warm = None;
            goes_back = true;
        }
        let failures = if counts.unavailable > 0 {
            state.note_failure(item.digest, now, self.failure_entries)
        } else {
            if counts.busy == 0 {
                state.forget_failures(&item.digest);
            }
            0
        };
        if failures >= MAX_FAILURES {
            let retry_secs = state
                .due(&item.digest)
                .map_or(0, |due| due.saturating_duration_since(now).as_secs());
            if let Some(frame) = state.finalized.get(&item.digest).copied() {
                if failures == MAX_FAILURES {
                    state.window.released += 1;
                }
                warn!(
                    scope = "this process's proof worker",
                    operation = %hex::encode(&item.digest[..8]),
                    frame,
                    failures,
                    retry_secs,
                    action = "this node's GLOBAL execution waits at this frame; the proof is verified again after \
                              retry_secs, then after twice as long each time, up to 600 s; check this process's proof \
                              worker (proofWorker settings, memory, CPU)",
                    "a confidential proof of a finalized GLOBAL frame failed to verify in this process's proof worker"
                );
            } else if failures == MAX_FAILURES {
                state.window.released += 1;
                warn!(
                    scope = "this process's proof worker",
                    submission = %hex::encode(&item.digest[..8]),
                    operations = item.operations,
                    failures,
                    retry_secs,
                    action = if item.ancestor {
                        "this node declines the GLOBAL frames carrying it, and proposes over one only once it \
                         finalizes; it is verified again after retry_secs while this node holds it, then after \
                         twice as long each time, up to 600 s; check this process's proof worker (proofWorker \
                         settings, memory, CPU)"
                    } else {
                        "this node's proposals leave the submission out and it declines the proposals carrying it; \
                         it is verified again after retry_secs while this node holds it, then after twice as long \
                         each time, up to 600 s; check this process's proof worker (proofWorker settings, memory, \
                         CPU)"
                    },
                    "confidential proofs of a submission failed to verify in this process's proof worker"
                );
            } else {
                info!(
                    scope = "this process's proof worker",
                    submission = %hex::encode(&item.digest[..8]),
                    operations = item.operations,
                    failures,
                    retry_secs,
                    check = "this process's proof worker (proofWorker settings, memory, CPU)",
                    "confidential proofs of a submission failed to verify here again"
                );
            }
            state.retry_later(item);
        } else if (failures > 0 || counts.busy > 0) && !goes_back {
            // A warm-up whose proposal's time passed: left to the frame that
            // needs it, if one does.
            state.finish(&item.digest, CheckEnd::Passed);
            if item.seat {
                state.window.seat_prewarms_dropped += 1;
            } else {
                state.window.warmups_dropped += 1;
            }
        } else if failures > 0 {
            // Failed in the worker (counted above): try again after the
            // rest of its lane.
            state.window.requeued += 1;
            state.bytes += item.bytes;
            if wanted {
                state.queue_wanted(item);
            } else if item.ancestor {
                state.queue_ancestor(item, false);
            } else if item.seat {
                state.queue_seat(item);
            } else if item.warm.is_some() {
                state.queue_warm(item);
            } else {
                state.queue_arrival(item);
            }
        } else if counts.busy > 0 && wanted {
            // Found no worker slot while a frame waits on it: first again.
            state.window.requeued += 1;
            state.bytes += item.bytes;
            state.queue.push_front(Item {
                warm: None,
                seat: false,
                undesignated: false,
                ancestor: false,
                ..item
            });
        } else if counts.busy > 0 && (item.ancestor || item.attempts + 1 < MAX_ATTEMPTS) {
            // Found no worker slot: try again after the rest of its lane.
            state.window.requeued += 1;
            state.bytes += item.bytes;
            let item = Item {
                attempts: item.attempts.saturating_add(1),
                ..item
            };
            if item.ancestor {
                // The one a proposal stopped at stays ahead of the others.
                let first = item.ahead;
                state.queue_ancestor(item, first);
            } else if item.seat {
                state.queue_seat(item);
            } else if item.warm.is_some() {
                state.queue_warm(item);
            } else {
                state.queue_arrival(item);
            }
        } else if counts.busy > 0 && state.failed(&item.digest) >= MAX_FAILURES {
            // Its retry found no worker slot: after another pause.
            if let Some(failed) = state.failures.get_mut(&item.digest) {
                failed.due = now + failed.pause;
            }
            state.retry_later(item);
        } else if counts.busy > 0 {
            // A warm-up of what only its proposal carries, and a seat prewarm,
            // are left to the frame that needs them.
            let arrival = !item.seat && item.warm.as_ref().is_none_or(|warm| warm.held.is_some());
            if arrival && now.saturating_duration_since(item.arrived) < ARRIVAL_WINDOW {
                state.refuse_later(item, tried_again, now);
            } else {
                state.window.given_up += 1;
                state.finish(&item.digest, CheckEnd::Refused);
            }
        } else {
            state.finish(&item.digest, CheckEnd::of(&counts));
        }
        Self::summarize(&mut state);
        Some(counts)
    }

    fn run(self: Arc<Self>) {
        loop {
            {
                let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                while state.queue.is_empty() {
                    let now = Instant::now();
                    let wait = state.aside_due(now).map_or(SUMMARY_INTERVAL, |due| {
                        due.saturating_duration_since(now).min(SUMMARY_INTERVAL)
                    });
                    if wait.is_zero() {
                        break;
                    }
                    state = self
                        .wake
                        .wait_timeout(state, wait)
                        .unwrap_or_else(|p| p.into_inner())
                        .0;
                    Self::summarize(&mut state);
                }
            }
            if self.run_next().is_some_and(|counts| counts.busy > 0) {
                std::thread::sleep(BUSY_PAUSE);
            }
        }
    }

    /// What the queue did since its last summary.
    pub fn stats(&self) -> AdmissionStats {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).window
    }

    /// One line per [`SUMMARY_INTERVAL`] while submissions are queued or
    /// verified.
    fn summarize(state: &mut State) {
        let now = Instant::now();
        let since = *state.summarized.get_or_insert(now);
        if now.duration_since(since) < SUMMARY_INTERVAL {
            return;
        }
        state.summarized = Some(now);
        state.sweep_undesignated(now);
        let window = std::mem::take(&mut state.window);
        if window == AdmissionStats::default() && state.queue.is_empty() {
            return;
        }
        info!(
            scope = "this node",
            queued = window.queued,
            operations = window.counts.operations,
            verified = window.counts.verified,
            joined = window.counts.joined,
            cached = window.counts.cached,
            busy = window.counts.busy,
            failed = window.counts.unavailable,
            requeued = window.requeued,
            dropped = window.dropped,
            given_up = window.given_up,
            refused_retried = window.refused_retried,
            refused_waiting = state.refused_aside().count(),
            released = window.released,
            retried = window.retried,
            awaiting_retry = state.aside.len(),
            ancestors = window.ancestors,
            ancestors_dropped = window.ancestors_dropped,
            warmups = window.warmups,
            warmups_dropped = window.warmups_dropped,
            seat_prewarms = window.seat_prewarms,
            seat_prewarms_dropped = window.seat_prewarms_dropped,
            pending = state.queue.len(),
            frames_waiting = state.wanted_queued(),
            ancestors_waiting = state.ancestors_queued(),
            warming = state.warm_queued(),
            seat_prewarming = state.seat_queued(),
            threads = state.threads,
            arrival_skipped = window.arrival_skipped,
            arrival_over_budget = window.arrival_over_budget,
            arrival_secs = window.arrival_secs,
            arrival_budget_secs =
                (state.target_threads.max(1) as u64).saturating_mul(ARRIVAL_WINDOW.as_secs()),
            undesignated_queued = window.undesignated_queued,
            undesignated_over_share = window.undesignated_over_share,
            undesignated_needed = window.undesignated_needed,
            undesignated_unneeded = window.undesignated_unneeded,
            undesignated_unneeded_secs = window.undesignated_unneeded_secs,
            unneeded_after_secs = UNNEEDED_AFTER.as_secs(),
            first_carries = window.first_carries,
            first_carries_failed = window.first_carries_failed,
            interval_secs = SUMMARY_INTERVAL.as_secs(),
            "confidential proof admission summary: proofs of arriving submissions verified before a frame \
             carries them, those finalized frames wait on first, then the proofs GLOBAL proposals and \
             votes lack (bounded, dropped when nothing here holds them), then vote-time warm-ups (bounded, dropped \
             when their proposal's time passed), then a joining worker's seat prewarm of its predecessor \
             session's frames (bounded, dropped when its session starts or its seat goes), then arrivals on \
             their designated shard, then arrivals on \
             this node's other shards (within half the arrival budget; unneeded: no frame of this node \
             carried them within unneeded_after_secs, worker time spent for nothing); dropped ones, and \
             arrivals past the budget or needing no verification (skipped), verify when a proposal or frame \
             needs them, as do those the proof worker refused each time (given_up: check the host's free \
             memory and its other proof workers), after one more try at a time while they wait here \
             (refused_waiting, refused_retried); first_carries: long bundles a proposal of this node's \
             shards carried for the first time, failed: proposed again later"
        );
    }
}

/// This process's count of the node's shared proof worker slots and where
/// it came from ([`use_worker_slots`]). A process takes at most its own
/// count of the shared slot files; the node's processes together run at
/// most the largest count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerSlots {
    /// The shared slots this process's proof worker takes at most at once.
    pub slots: usize,
    /// `proofWorker.maxConcurrent` set the count.
    pub configured: bool,
    /// The count this process would size itself to with `maxConcurrent`
    /// unset; `None` when it could not be read.
    pub automatic: Option<usize>,
}

static WORKER_SLOTS: Mutex<Option<WorkerSlots>> = Mutex::new(None);

/// Size this process's queue to a proof worker taking up to `slots.slots`
/// of the node's shared slots at once ([`background_threads`]) and keep
/// `slots` for the proof wait warnings ([`proof_queue_wait`]); logged once
/// per call (at startup).
pub fn use_worker_slots(slots: WorkerSlots) {
    let background = background_threads(Some(slots.slots));
    // The GLOBAL proof lane's threads are its own: frames, warm-ups and
    // seat prewarms queued here never take them.
    let lane_threads = crate::global_proof_lane::lane_threads(Some(slots.slots));
    let threads = background.saturating_sub(lane_threads).max(1);
    global().set_threads(threads);
    crate::global_proof_lane::global().set_threads(lane_threads);
    *WORKER_SLOTS.lock().unwrap_or_else(|p| p.into_inner()) = Some(slots);
    info!(
        scope = "this process",
        worker_slots = slots.slots,
        worker_slots_source = slots.slots_source(),
        worker_slots_automatic = %or_unknown(slots.automatic),
        threads,
        global_lane_threads = lane_threads,
        "confidential proof admission queue sized: it verifies up to `threads` submissions at once, the \
         GLOBAL proof lane up to `global_lane_threads` GLOBAL messages, and leaves the rest of this \
         process's `worker_slots` to frames and proposals verifying inline"
    );
}

impl WorkerSlots {
    /// Where the count came from, as the warnings name it.
    pub fn slots_source(&self) -> &'static str {
        if self.configured {
            "proofWorker.maxConcurrent"
        } else {
            "automatic"
        }
    }
}

fn or_unknown(value: Option<usize>) -> String {
    value.map_or_else(|| "unknown".to_string(), |n| n.to_string())
}

/// What a busy refusal of the proof worker (`PROOF_WORKER_BUSY`) can mean,
/// as the warnings say it: every way the worker client refuses busy (no
/// slot of this process's or of the node's shared ones came free within the
/// admission wait, the slot waiter list was full, or the memory admission
/// refused). It claims none of them for a given frame.
pub const PROOF_WORKER_REFUSAL: &str = "the proof worker refused admission: no slot came free in \
    the wait, the slot waiter list was full, or memory admission refused";

/// This process's proof queue and slot count as a frame waiting on them
/// sees them, for the warnings of a frame still waiting for its proof
/// verification and of a worker behind its shard on such a frame (mainnet,
/// 2026-11-22: a node with `proofWorker.maxConcurrent: 2` on 128 CPUs
/// waited up to 4700 s per frame behind 4-21 queued verifications, and its
/// warnings named only memory, which was plentiful). These are facts of
/// this process; the warnings infer no cause from them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofQueueWait {
    /// Verifications the queue runs now.
    pub verifying: usize,
    /// Verifications it runs at once: the process's slots less one.
    pub threads: usize,
    /// Submissions queued in all.
    pub queued: usize,
    /// Submissions queued ahead of the frame's.
    pub queued_ahead: usize,
    /// The proof worker refused the frame busy (`PROOF_WORKER_BUSY`;
    /// [`PROOF_WORKER_REFUSAL`]), rather than its proofs verifying on the
    /// queue (`PROOF_VERIFICATION_PENDING`).
    pub busy: bool,
    /// This process's slot count; `None` before the worker was built.
    pub slots: Option<WorkerSlots>,
}

/// [`ProofQueueWait`] now, for a frame whose submissions have `queued_ahead`
/// queued ahead of them; `busy`: the proof worker refused it busy.
pub fn proof_queue_wait(queued_ahead: usize, busy: bool) -> ProofQueueWait {
    let (verifying, threads, queued) = global().proof_load();
    ProofQueueWait {
        verifying,
        threads,
        queued,
        queued_ahead,
        busy,
        slots: *WORKER_SLOTS.lock().unwrap_or_else(|p| p.into_inner()),
    }
}

impl ProofQueueWait {
    /// The slot count, `unknown` before the worker was built.
    pub fn slots_text(&self) -> String {
        or_unknown(self.slots.map(|slots| slots.slots))
    }

    /// Where the slot count came from.
    pub fn slots_source(&self) -> &'static str {
        self.slots.map_or("unknown", |slots| slots.slots_source())
    }

    /// The count this process would size itself to with `maxConcurrent`
    /// unset, `unknown` when not read.
    pub fn automatic_text(&self) -> String {
        or_unknown(self.slots.and_then(|slots| slots.automatic))
    }

    /// The one setting the warnings can name with certainty: a
    /// `proofWorker.maxConcurrent` below the count this process would size
    /// itself to with `maxConcurrent` unset. `None` otherwise. It never
    /// depends on the queue or a busy refusal: several processes share the
    /// slots and a refusal has several sources, so neither shows what holds
    /// a frame.
    pub fn check(&self) -> Option<String> {
        let slots = self.slots.filter(|slots| slots.configured)?;
        let automatic = slots
            .automatic
            .filter(|&automatic| automatic > slots.slots)?;
        Some(format!(
            "proofWorker.maxConcurrent={configured} is below the {automatic} this process would \
             size itself to with maxConcurrent unset; this process uses up to {configured} of the \
             node's shared slots; unset it or raise it toward {automatic} (keep maxConcurrent x \
             nativeThreads within the CPUs)",
            configured = slots.slots,
        ))
    }

    /// [`PROOF_WORKER_REFUSAL`] when the proof worker refused the frame
    /// busy.
    pub fn refusal(&self) -> Option<&'static str> {
        self.busy.then_some(PROOF_WORKER_REFUSAL)
    }
}

impl std::fmt::Display for ProofQueueWait {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "queue verifying {} of {}, {} queued, {} ahead; proof_slots {} ({}, automatic {})",
            self.verifying,
            self.threads,
            self.queued,
            self.queued_ahead,
            self.slots_text(),
            self.slots_source(),
            self.automatic_text(),
        )?;
        if let Some(check) = self.check() {
            write!(f, "; {check}")?;
        }
        if let Some(refusal) = self.refusal() {
            write!(f, "; {refusal}")?;
        }
        Ok(())
    }
}

/// This process's queue.
pub fn global() -> &'static Arc<AdmissionQueue> {
    static QUEUE: std::sync::OnceLock<Arc<AdmissionQueue>> = std::sync::OnceLock::new();
    QUEUE.get_or_init(|| AdmissionQueue::new(MAX_BUNDLES, MAX_BYTES, true))
}

/// The digest submissions are known by: SHA3-256 of their canonical bytes.
pub fn digest(canonical: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    Sha3_256::digest(canonical).into()
}

/// A canonical submission's confidential operation count, digest and
/// verification job on `exec`'s worker, one operation at a time per queue
/// thread, ahead of `executing`; `None` without confidential operations.
fn submission_job(
    exec: &Arc<quil_execution::ExecutionEngineManager>,
    application: &[u8],
    canonical: &[u8],
    executing: quil_execution::manager::ExecutingFrame,
) -> Option<(usize, [u8; 32], AdmissionJob)> {
    let application = application[..application.len().min(32)].to_vec();
    let operations = quil_execution::ExecutionEngineManager::confidential_operation_count(
        &application,
        canonical,
    );
    if operations == 0 {
        return None;
    }
    let digest = digest(canonical);
    let pair = vec![(application, canonical.to_vec())];
    let exec = exec.clone();
    let job: AdmissionJob =
        Arc::new(move || exec.preverify_bundles_paced(&pair, &queue_pacing(executing)));
    Some((operations, digest, job))
}

/// How a job verifies on this queue thread: one operation at a time, and for
/// the frame that waits on it if one does.
fn queue_pacing(
    executing: quil_execution::manager::ExecutingFrame,
) -> quil_execution::manager::PreverifyPacing<'static> {
    let for_frame = verifying_for_frame();
    quil_execution::manager::PreverifyPacing {
        parallelism: Some(1),
        background: !for_frame,
        frame: if for_frame {
            FrameCheck::Queued
        } else {
            FrameCheck::No
        },
        executing,
        times: check_times(),
        ..Default::default()
    }
}

/// Queue the verification of a canonical submission's confidential proofs on
/// `exec`'s worker, one operation at a time per queue thread (one fewer
/// thread than the worker's slots, [`use_worker_slots`]), so the worker
/// keeps a slot for the frames it materializes. Submissions without confidential
/// operations are not queued. True when it is queued or verifying now.
pub fn offer_submission(
    queue: &Arc<AdmissionQueue>,
    exec: &Arc<quil_execution::ExecutionEngineManager>,
    application: &[u8],
    canonical: &[u8],
    front: bool,
) -> bool {
    let later = quil_execution::manager::ExecutingFrame::Later;
    let Some((operations, digest, job)) = submission_job(exec, application, canonical, later)
    else {
        return false;
    };
    let queued = queue.offer(digest, canonical.len(), operations, job, front);
    queue.keep_while_pooled(digest, canonical);
    queued || queue.pending(&digest)
}

/// [`offer_submission`] for a finalized app-shard frame anchored at GLOBAL
/// frame `anchor` (`None`: without an anchor) that waits on it, verified
/// as that frame executes it ([`AdmissionQueue::offer_for_frame`]): what
/// execution there admits is verified, whatever GLOBAL frame this node saw
/// since, and what it refuses before the proof is not.
pub fn offer_frame_submission(
    queue: &Arc<AdmissionQueue>,
    exec: &Arc<quil_execution::ExecutionEngineManager>,
    application: &[u8],
    canonical: &[u8],
    anchor: Option<u64>,
) -> bool {
    let executing = quil_execution::manager::ExecutingFrame::App(anchor);
    let Some((operations, digest, job)) = submission_job(exec, application, canonical, executing)
    else {
        return false;
    };
    let queued = queue.offer_for_frame(digest, canonical.len(), operations, job);
    queue.keep_while_pooled(digest, canonical);
    queued || queue.pending(&digest)
}

/// Queue the proofs a GLOBAL proposal or vote lacks, each with what holds it
/// ([`AdmissionQueue::offer_ancestor`]; `stopped`: a proposal's attempt
/// stopped at the first). They run as recorded: nothing here routes or judges
/// them again. No finalized frame waits on them, so none takes the slot or
/// the turn kept for one. How many are queued or verifying now.
pub fn offer_missed_proofs(
    queue: &Arc<AdmissionQueue>,
    missed: Vec<(quil_execution::manager::MissedProof, HeldBy)>,
    stopped: bool,
) -> usize {
    let proofs = missed.into_iter().map(|(missed, held)| {
        let proofs = missed.proofs;
        let job: AdmissionJob = Arc::new(move || {
            proofs.verify(&quil_execution::manager::PreverifyPacing {
                parallelism: Some(1),
                background: true,
                frame: FrameCheck::No,
                ..Default::default()
            })
        });
        AncestorProof {
            digest: missed.digest,
            bytes: missed.bytes,
            job,
            held,
        }
    });
    queue.offer_ancestor(proofs.collect(), stopped)
}

/// Queue operation `digest` of `bytes`, ready to verify as `proofs`, for the
/// finalized GLOBAL `frame` this node's execution waits at
/// ([`AdmissionQueue::offer_finalized`]). It takes the turn and the worker
/// slot kept for frames.
pub(crate) fn offer_finalized_proof(
    queue: &Arc<AdmissionQueue>,
    frame: u64,
    (digest, bytes): ([u8; 32], usize),
    proofs: Arc<quil_execution::manager::ResolvedProofs>,
    held: HeldBy,
) {
    let job: AdmissionJob = Arc::new(move || {
        proofs.verify(&queue_pacing(
            quil_execution::manager::ExecutingFrame::Global(frame),
        ))
    });
    queue.offer_finalized(
        frame,
        AncestorProof {
            digest,
            bytes,
            job,
            held,
        },
    );
}

/// A running seat prewarm of a shard ([`AdmissionQueue::begin_seat_prewarm`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatRun {
    shard: Vec<u8>,
    id: u64,
}

/// What became of a seat prewarm offer ([`AdmissionQueue::offer_seat`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeatOffer {
    /// Queued now.
    Queued,
    /// Already queued or verifying.
    Pending,
    /// No room in the seat lane or the queue: offer it again later.
    Full,
    /// Never worth queueing: released, past the byte bound, or of a frame
    /// its shard already materialized.
    Refused,
}

/// [`offer_frame_submission`] for seat prewarm `run` of `frame` of its
/// shard, anchored at GLOBAL frame `anchor`, as its replay will execute it
/// ([`AdmissionQueue::offer_seat`]). The offer and the submission's
/// confidential operations; `None` without any.
pub fn offer_seat_submission(
    queue: &Arc<AdmissionQueue>,
    exec: &Arc<quil_execution::ExecutionEngineManager>,
    application: &[u8],
    canonical: &[u8],
    anchor: Option<u64>,
    run: &SeatRun,
    frame: u64,
) -> Option<(SeatOffer, usize)> {
    let executing = quil_execution::manager::ExecutingFrame::App(anchor);
    let (operations, digest, job) = submission_job(exec, application, canonical, executing)?;
    let offer = queue.offer_seat(digest, canonical.len(), operations, job, run, frame);
    queue.keep_while_pooled(digest, canonical);
    Some((offer, operations))
}

/// What became of a confidential submission when it reached this node, for
/// the line of a frame that later waits on its proofs ([`note_arrival`]).
/// Ordered by how far it got: across this node's shards the furthest counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ArrivalVerdict {
    /// The collector of the shard it arrived on did not take it as new.
    NotCollected,
    /// Nothing left to verify, or it failed dispatch's checks first.
    Skipped,
    /// Admitted under the budget, but the queue did not take it.
    NotQueued,
    /// On a shard not designated to propose it, past the share of the
    /// arrival budget such arrivals may take
    /// ([`AdmissionQueue::admit_undesignated`]).
    OverShare,
    /// Past the arrival budget ([`ARRIVAL_WINDOW`]).
    OverBudget,
    /// Queued, or already verifying, on arrival.
    Queued,
}

impl ArrivalVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotCollected => "not collected",
            Self::Skipped => "skipped",
            Self::NotQueued => "not queued",
            Self::OverShare => "undesignated, over its share",
            Self::OverBudget => "over budget",
            Self::Queued => "queued",
        }
    }
}

/// When a submission first reached this node, and the furthest it got.
pub type Arrival = (Instant, ArrivalVerdict);

/// Submissions whose arrival this node remembers ([`note_arrival`]); past it
/// the oldest is forgotten.
pub const ARRIVAL_ENTRIES: usize = 4096;
/// An arrival forgotten sooner than this is worth a line.
const ARRIVAL_KEPT: Duration = Duration::from_secs(600);

/// Bundles one line describes ([`describe_arrivals`]); the rest are counted.
pub const DESCRIBED_BUNDLES: usize = 4;

/// When each confidential submission first reached this node and the
/// furthest it got on arrival, bounded to its newest entries.
pub struct ArrivalLog {
    entries: HashMap<[u8; 32], Arrival>,
    order: VecDeque<[u8; 32]>,
    max: usize,
}

impl ArrivalLog {
    pub fn new(max: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max: max.max(1),
        }
    }

    /// Record an arrival of `digest` at `now`: the first arrival's time is
    /// kept, and the furthest verdict.
    pub fn note(&mut self, digest: [u8; 32], verdict: ArrivalVerdict, now: Instant) {
        if let Some((_, kept)) = self.entries.get_mut(&digest) {
            *kept = (*kept).max(verdict);
            return;
        }
        if self.order.len() >= self.max {
            let oldest = self.order.pop_front();
            let gone = oldest.and_then(|oldest| self.entries.remove(&oldest));
            // Older ones leave in normal running.
            if gone.is_some_and(|(at, _)| now.saturating_duration_since(at) < ARRIVAL_KEPT) {
                crate::bounded_warn::note_full(
                    "confidential bundle arrivals",
                    self.max,
                    "a flood of confidential bundles: a waiting frame's line may call a forgotten one not seen arriving",
                );
            }
        }
        self.order.push_back(digest);
        self.entries.insert(digest, (now, verdict));
    }

    pub fn get(&self, digest: &[u8; 32]) -> Option<Arrival> {
        self.entries.get(digest).copied()
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

fn arrival_log() -> &'static Mutex<ArrivalLog> {
    static LOG: std::sync::OnceLock<Mutex<ArrivalLog>> = std::sync::OnceLock::new();
    LOG.get_or_init(|| Mutex::new(ArrivalLog::new(ARRIVAL_ENTRIES)))
}

/// Remember that the submission `digest` reached one of this node's shards
/// at `now`, and what became of it there.
pub fn note_arrival(digest: [u8; 32], verdict: ArrivalVerdict, now: Instant) {
    arrival_log()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .note(digest, verdict, now);
}

/// When the submission `digest` first reached this node, and the furthest it
/// got on arrival; `None` if it never arrived here (or was forgotten).
pub fn arrival(digest: &[u8; 32]) -> Option<Arrival> {
    arrival_log()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(digest)
}

/// One line's account of the bundles a frame waits on: for each of the
/// first [`DESCRIBED_BUNDLES`], its digest's first four bytes, how long
/// before `now` it first reached this node and what became of it then
/// (`9ac09df9 seen 312 s ago (queued)`), or that it never arrived
/// here (`9ac09df9 not seen arriving`); then `+N more`.
pub fn describe_arrivals(bundles: &[([u8; 32], Option<Arrival>)], now: Instant) -> String {
    let mut parts: Vec<String> = bundles
        .iter()
        .take(DESCRIBED_BUNDLES)
        .map(|(digest, seen)| {
            let short: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
            match seen {
                Some((at, verdict)) => format!(
                    "{short} seen {} s ago ({})",
                    now.saturating_duration_since(*at).as_secs(),
                    verdict.as_str()
                ),
                None => format!("{short} not seen arriving"),
            }
        })
        .collect();
    if bundles.len() > DESCRIBED_BUNDLES {
        parts.push(format!("+{} more", bundles.len() - DESCRIBED_BUNDLES));
    }
    parts.join("; ")
}

/// [`describe_arrivals`] of the submissions `digests` as this node saw them
/// arrive ([`arrival`]): the `bundles` of a frame waiting on their proofs.
pub fn describe_waiting(digests: &[[u8; 32]], now: Instant) -> String {
    let bundles: Vec<_> = digests
        .iter()
        .map(|digest| (*digest, arrival(digest)))
        .collect();
    describe_arrivals(&bundles, now)
}

/// Queue an arriving canonical submission's verification under the
/// [`ARRIVAL_WINDOW`] budget: at the back of the designated arrivals when
/// the shard it arrived on is `designated` to propose it first
/// ([`offer_submission`]), else behind them within the undesignated share
/// ([`AdmissionQueue::offer_undesignated`]). One already queued or
/// verifying is charged nothing, whichever of this node's shards it reaches
/// next, and its designated shard moves it up. `sizes`: the bytes of each
/// of its confidential operations still to verify
/// (`ExecutionEngineManager::arrival_operations`), charged at their
/// estimated verification time. `long_on`: a long one's shard filter, whose
/// check is reported when it ends. Returns what became of it.
pub fn offer_arrival(
    queue: &Arc<AdmissionQueue>,
    exec: &Arc<quil_execution::ExecutionEngineManager>,
    application: &[u8],
    canonical: &[u8],
    (sizes, designated, long_on): (&[usize], bool, Option<&[u8]>),
    now: Instant,
) -> ArrivalVerdict {
    if sizes.is_empty() {
        queue.note_arrival_skipped();
        return ArrivalVerdict::Skipped;
    }
    let digest = digest(canonical);
    if queue.pending(&digest) {
        if designated {
            queue.designate(&digest);
        }
        return ArrivalVerdict::Queued;
    }
    if queue.awaits_try(&digest, designated) {
        return ArrivalVerdict::Queued;
    }
    let cost: f64 = sizes
        .iter()
        .map(|bytes| quil_execution::ExecutionEngineManager::estimated_verify_secs(*bytes))
        .sum();
    if designated && !queue.admit_arrival(cost, now) {
        return ArrivalVerdict::OverBudget;
    }
    if !designated && !queue.admit_undesignated(cost, now) {
        return ArrivalVerdict::OverShare;
    }
    if let Some(shard) = long_on {
        queue.follow_long(digest, shard, now);
    }
    if designated {
        if offer_submission(queue, exec, application, canonical, false) {
            return ArrivalVerdict::Queued;
        }
    } else {
        let later = quil_execution::manager::ExecutingFrame::Later;
        if let Some((operations, digest, job)) = submission_job(exec, application, canonical, later)
        {
            let queued = queue.offer_undesignated(digest, canonical.len(), operations, job, cost);
            queue.keep_while_pooled(digest, canonical);
            if queued || queue.pending(&digest) {
                return ArrivalVerdict::Queued;
            }
        }
    }
    queue.unfollow_long(&digest);
    queue.refund_arrival(cost);
    ArrivalVerdict::NotQueued
}

/// [`offer_submission`] as a vote-time warm-up of `proposal`
/// ([`AdmissionQueue::offer_warmup_held`]), verified as that proposal
/// executes it once finalized.
pub fn offer_warmup_submission(
    queue: &Arc<AdmissionQueue>,
    exec: &Arc<quil_execution::ExecutionEngineManager>,
    application: &[u8],
    canonical: &[u8],
    proposal: WarmFor<'_>,
) -> bool {
    let executing = quil_execution::manager::ExecutingFrame::App(proposal.anchor);
    let Some((operations, digest, job)) = submission_job(exec, application, canonical, executing)
    else {
        return false;
    };
    let held = proposal
        .held
        .then(|| arrival(&digest).map_or_else(Instant::now, |(at, _)| at));
    let of = (proposal.shard, proposal.frame);
    let queued = queue.offer_warmup_held(digest, canonical.len(), operations, job, of, held);
    queue.keep_while_pooled(digest, canonical);
    queued || queue.pending(&digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn job(runs: &Arc<AtomicUsize>, counts: PreverifyCounts) -> AdmissionJob {
        let runs = runs.clone();
        Arc::new(move || {
            runs.fetch_add(1, Ordering::SeqCst);
            counts
        })
    }

    fn verified() -> PreverifyCounts {
        PreverifyCounts {
            operations: 1,
            verified: 1,
            ..Default::default()
        }
    }

    #[test]
    fn a_submission_is_verified_once_and_pending_until_then() {
        let queue = AdmissionQueue::new(8, 1 << 20, false);
        let runs = Arc::new(AtomicUsize::new(0));
        assert!(queue.offer([1; 32], 10, 1, job(&runs, verified()), false));
        assert!(
            !queue.offer([1; 32], 10, 1, job(&runs, verified()), false),
            "a second offer is not queued again"
        );
        assert!(queue.pending(&[1; 32]));
        assert!(queue.run_one());
        assert!(!queue.pending(&[1; 32]));
        assert!(!queue.run_one());
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(queue.stats().counts.verified, 1);
    }

    #[test]
    fn the_admission_queue_drops_its_oldest_past_its_bounds_and_frames_go_first() {
        let queue = AdmissionQueue::new(2, 100, false);
        let runs = Arc::new(AtomicUsize::new(0));
        assert!(queue.offer([1; 32], 10, 1, job(&runs, verified()), false));
        assert!(queue.offer([2; 32], 10, 1, job(&runs, verified()), false));
        // Past the count bound the oldest goes.
        assert!(queue.offer([3; 32], 10, 1, job(&runs, verified()), false));
        assert!(!queue.pending(&[1; 32]));
        assert_eq!(queue.stats().dropped, 1);
        // Past the byte bound too; one larger than the bound is refused.
        assert!(!queue.offer([4; 32], 101, 1, job(&runs, verified()), false));
        assert!(queue.offer([5; 32], 85, 1, job(&runs, verified()), false));
        assert!(!queue.pending(&[2; 32]));
        // A frame's submission goes first, past the bounds dropping the
        // oldest arrival ([3]); a queued one a frame now waits on moves up
        // behind the frames already waiting.
        assert!(queue.offer([6; 32], 1, 1, job(&runs, verified()), true));
        assert!(!queue.pending(&[3; 32]));
        assert!(!queue.offer([5; 32], 85, 1, job(&runs, verified()), true));
        let order = |queue: &AdmissionQueue| -> Vec<[u8; 32]> {
            queue
                .state
                .lock()
                .unwrap()
                .queue
                .iter()
                .map(|item| item.digest)
                .collect()
        };
        assert_eq!(order(&queue), vec![[6; 32], [5; 32]]);
        assert_eq!(queue.queued_ahead(&[5; 32]), Some(1));
        assert_eq!(queue.queued_ahead_of_any(&[[6; 32], [5; 32], [3; 32]]), 1);
        assert_eq!(queue.queued_ahead_of_any(&[[3; 32]]), 0);
        // Full of submissions frames wait on, the queue refuses an arrival
        // (it verifies when a proposal or frame needs it) and takes it
        // again once one of them verified.
        assert!(!queue.offer([1; 32], 10, 1, job(&runs, verified()), false));
        assert!(queue.run_one());
        assert!(queue.offer([1; 32], 10, 1, job(&runs, verified()), false));
        assert_eq!(order(&queue), vec![[5; 32], [1; 32]]);
        while queue.run_one() {}
        assert!(!queue.pending(&[1; 32]));
        assert_eq!(runs.load(Ordering::SeqCst), 3, "[6], [5] and [1]");
    }

    /// The queue verifies one fewer submission at once than the proof
    /// worker admits, at least one, so a slot stays free for inline
    /// verifications; its threads verify concurrently.
    #[test]
    fn the_admission_queue_verifies_as_many_at_once_as_the_worker_spares() {
        assert_eq!(background_threads(None), 1);
        assert_eq!(background_threads(Some(1)), 1);
        assert_eq!(background_threads(Some(2)), 1);
        assert_eq!(background_threads(Some(3)), 2);
        assert_eq!(background_threads(Some(1000)), MAX_THREADS);
        let queue = AdmissionQueue::new(8, 1 << 20, true);
        queue.set_threads(background_threads(Some(3)));
        let started = Arc::new(AtomicUsize::new(0));
        let overlapped = Arc::new(AtomicUsize::new(0));
        let job = || -> AdmissionJob {
            let started = started.clone();
            let overlapped = overlapped.clone();
            Arc::new(move || {
                started.fetch_add(1, Ordering::SeqCst);
                let deadline = Instant::now() + Duration::from_secs(10);
                while started.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
                if started.load(Ordering::SeqCst) >= 2 {
                    overlapped.fetch_add(1, Ordering::SeqCst);
                }
                verified()
            })
        };
        assert!(queue.offer([1; 32], 10, 1, job(), false));
        assert!(queue.offer([2; 32], 10, 1, job(), false));
        let deadline = Instant::now() + Duration::from_secs(30);
        while (queue.pending(&[1; 32]) || queue.pending(&[2; 32])) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            overlapped.load(Ordering::SeqCst),
            2,
            "with three worker slots the queue verified one submission at a time"
        );
        assert_eq!(queue.state.lock().unwrap().threads, 2);
    }

    /// A verification that panics counts as one failed in the worker: the
    /// submission is retried, then released, and the queue, background
    /// thread included, goes on verifying the rest.
    #[test]
    fn a_panicking_verification_counts_as_failed_and_the_queue_goes_on() {
        let runs = Arc::new(AtomicUsize::new(0));
        let panicking: AdmissionJob = Arc::new(|| panic!("verifier fault (test)"));
        let queue = AdmissionQueue::new(8, 1 << 20, false);
        assert!(queue.offer([1; 32], 10, 1, panicking.clone(), true));
        assert!(queue.offer([2; 32], 10, 1, job(&runs, verified()), false));
        while queue.run_one() {}
        assert!(queue.released(&[1; 32]) && !queue.pending(&[1; 32]));
        assert_eq!(queue.stats().counts.unavailable, MAX_FAILURES as usize);
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        let queue = AdmissionQueue::new(8, 1 << 20, true);
        assert!(queue.offer([3; 32], 10, 1, panicking, false));
        assert!(queue.offer([4; 32], 10, 1, job(&runs, verified()), false));
        let deadline = Instant::now() + Duration::from_secs(10);
        while queue.pending(&[4; 32]) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!queue.pending(&[4; 32]), "the background thread stopped");
        assert_eq!(runs.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_busy_verification_is_retried_a_bounded_number_of_times() {
        let queue = AdmissionQueue::new(8, 1 << 20, false);
        let runs = Arc::new(AtomicUsize::new(0));
        let busy = PreverifyCounts {
            operations: 1,
            busy: 1,
            ..Default::default()
        };
        assert!(queue.offer([7; 32], 10, 1, job(&runs, busy), false));
        while queue.run_one() {}
        // Retried until the bound, then left to the frame that needs it.
        assert_eq!(runs.load(Ordering::SeqCst), MAX_ATTEMPTS as usize);
        assert!(!queue.pending(&[7; 32]));
        assert_eq!(queue.stats().requeued, MAX_ATTEMPTS as usize - 1);
    }

    /// The line of a long arrival's check that ended.
    const ENDED: &str = "the check of a long confidential bundle that arrived here ended";

    /// A job whose run `n` records `spent(n)` of the worker and ends as
    /// `counts(n)`.
    fn spending(
        spent: impl Fn(usize) -> CheckSpent + Send + Sync + 'static,
        counts: impl Fn(usize) -> PreverifyCounts + Send + Sync + 'static,
    ) -> AdmissionJob {
        let runs = AtomicUsize::new(0);
        Arc::new(move || {
            let run = runs.fetch_add(1, Ordering::SeqCst);
            let times = check_times().expect("a job records its times");
            times.lock().unwrap().add(&spent(run));
            counts(run)
        })
    }

    /// The check of a long arrival ends in one line: where it arrived, how
    /// long it waited here, for the worker and in it, who refused it, and how
    /// it ended. Other submissions have none.
    #[test]
    fn a_long_arrivals_check_ends_in_one_line_with_its_times() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install();
        let queue = AdmissionQueue::new(8, 1 << 20, false);
        let arrived = Instant::now()
            .checked_sub(Duration::from_secs(100))
            .unwrap();
        queue.follow_long([0xcd; 32], &[0xab; 4], arrived);
        // Refused for want of memory, then verified.
        let job = spending(
            |run| CheckSpent {
                slot_wait: Duration::from_secs(if run == 0 { 5 } else { 30 }),
                worker: Duration::from_secs(if run == 0 { 0 } else { 12 }),
                refused_memory: u32::from(run == 0),
                ..Default::default()
            },
            |run| if run == 0 { busy() } else { verified() },
        );
        assert!(queue.offer([0xcd; 32], 10, 1, job, false));
        assert!(queue.run_one());
        assert!(logs.lines_with(ENDED).is_empty(), "its check goes on");
        assert!(queue.run_one());
        let short = Arc::new(AtomicUsize::new(0));
        assert!(queue.offer([2; 32], 10, 1, job_of(&short), false));
        assert!(queue.run_one());
        let lines = logs.lines_with(ENDED);
        assert_eq!(lines.len(), 1, "one line, of the long arrival: {lines:?}");
        for field in [
            "filter=abababab",
            "bundle=cdcdcdcd",
            "total_secs=100",
            "queued_secs=",
            "slot_secs=35",
            "worker_secs=12",
            "refused=1",
            "refused_by=\"memory 1\"",
            "outcome=\"checked\"",
            "scope=\"this node\"",
            "action=",
        ] {
            assert!(
                lines[0].contains(field),
                "ARRIVAL LINE WITHOUT {field}: {}",
                lines[0]
            );
        }
        assert_eq!(queue.stats().given_up, 0);
    }

    /// A queue, and an offer of `n` held submissions the worker refuses until
    /// the count returned with it reaches `frees`; each is set aside.
    fn refused_queue(n: u8, frees: usize) -> (Arc<AdmissionQueue>, Arc<AtomicUsize>) {
        let queue = AdmissionQueue::new(MAX_BUNDLES, MAX_BYTES, false);
        let runs = Arc::new(AtomicUsize::new(0));
        for digest in 1..=n {
            let count = runs.clone();
            let job: AdmissionJob = Arc::new(move || {
                let run = count.fetch_add(1, Ordering::SeqCst);
                if run < frees {
                    busy()
                } else {
                    verified()
                }
            });
            assert!(queue.offer([digest; 32], 1, 1, job, false));
            queue.hold_here([digest; 32]);
        }
        for _ in 0..usize::from(n) * usize::from(MAX_ATTEMPTS) {
            assert!(queue.run_one(), "setup: each is tried");
        }
        (queue, runs)
    }

    /// An arrival the worker refused three times is verified once memory
    /// frees, once, and the next one's turn follows at once.
    #[test]
    fn a_refused_arrival_is_verified_once_the_worker_admits_it() {
        let (queue, runs) = refused_queue(2, 7);
        assert_eq!(
            queue.refused_waiting(),
            [[1; 32], [2; 32]],
            "REFUSED ARRIVAL FORGOTTEN"
        );
        assert!(!queue.run_one(), "not before its turn");
        queue.age_refused(REFUSED_RETRY);
        assert!(queue.run_one());
        assert_eq!(runs.load(Ordering::SeqCst), 7, "refused once more");
        assert!(!queue.run_one(), "one try per turn");
        queue.age_refused(REFUSED_RETRY);
        assert!(queue.run_one());
        assert!(queue.run_one(), "the next one's turn follows at once");
        assert_eq!(runs.load(Ordering::SeqCst), 9);
        assert!(queue.refused_waiting().is_empty());
        queue.age_refused(REFUSED_RETRY);
        assert!(!queue.run_one(), "each was verified once");
        let stats = queue.stats();
        assert_eq!((stats.given_up, stats.refused_retried), (0, 3));
    }

    /// However many the worker refuses, one is tried per [`REFUSED_RETRY`],
    /// each in its turn, and all are given up [`ARRIVAL_WINDOW`] after they
    /// arrived.
    #[test]
    fn refused_arrivals_are_tried_one_at_a_time_and_end() {
        let (queue, runs) = refused_queue(10, usize::MAX);
        let turns = (ARRIVAL_WINDOW.as_secs() / REFUSED_RETRY.as_secs()) as usize;
        for turn in 1..turns {
            let (before, first) = (runs.load(Ordering::SeqCst), queue.refused_waiting()[0]);
            queue.age_refused(REFUSED_RETRY);
            while queue.run_one() {}
            let tried = runs.load(Ordering::SeqCst) - before;
            assert_eq!(tried, 1, "REFUSED TRIED TOGETHER: turn {turn}");
            assert_eq!(queue.refused_waiting()[9], first, "in turn");
        }
        queue.age_refused(REFUSED_RETRY);
        assert!(!queue.run_one(), "REFUSED WITHOUT END");
        assert!(queue.refused_waiting().is_empty());
        let stats = queue.stats();
        assert_eq!((stats.given_up, stats.refused_retried), (10, turns - 1));
        assert!(queue.state.lock().unwrap().holders.is_empty());
    }

    /// A refused arrival leaves once nothing here holds it, unverified.
    #[test]
    fn a_refused_arrival_leaves_with_its_pool() {
        let (queue, runs) = refused_queue(1, 3);
        let mut state = queue.state.lock().unwrap();
        state.held_by([1; 32], Arc::new(|| Hold::Nothing));
        drop(state);
        queue.age_refused(REFUSED_RETRY);
        assert!(!queue.run_one(), "REFUSED KEPT: nothing here holds it");
        assert_eq!(runs.load(Ordering::SeqCst), 3);
        assert!(queue.refused_waiting().is_empty());
    }

    /// What a frame waits on is verified before a refused arrival whose turn
    /// has come, and so are the arrivals queued before.
    #[test]
    fn a_frames_check_goes_before_a_refused_arrivals_turn() {
        let (queue, retried) = refused_queue(1, 3);
        queue.age_refused(REFUSED_RETRY);
        let (framed, arrived) = (Arc::default(), Arc::default());
        assert!(queue.offer([8; 32], 1, 1, job_of(&arrived), false));
        assert!(queue.offer_for_frame([9; 32], 1, 1, job_of(&framed)));
        let ran = || [&framed, &arrived, &retried].map(|runs| runs.load(Ordering::SeqCst));
        assert!(queue.run_one());
        assert_eq!(ran(), [1, 0, 3], "FRAME WAITS FOR A RETRY");
        assert!(queue.run_one());
        assert_eq!(ran(), [1, 1, 3], "an arrival queued before goes first");
        assert!(queue.run_one());
        assert_eq!(ran(), [1, 1, 4]);
    }

    /// A finalized frame, or a proposal's offer, queues a refused arrival at
    /// once; it stays as old as it was.
    #[test]
    fn a_frame_that_needs_a_refused_arrival_verifies_it_at_once() {
        let (queue, _) = refused_queue(2, usize::MAX);
        let runs = Arc::new(AtomicUsize::new(0));
        queue.offer_finalized(
            5,
            AncestorProof {
                digest: [1; 32],
                bytes: 1,
                job: job_of(&runs),
                held: Arc::new(|| Hold::Frame),
            },
        );
        assert!(queue.run_one(), "FRAME WAITS FOR ITS TURN");
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(queue.refused_waiting(), [[2; 32]]);

        queue.age_refused(ARRIVAL_WINDOW - Duration::from_secs(60));
        let refused = job(&runs, busy());
        assert!(queue.offer([2; 32], 1, 1, refused, false));
        assert!(queue.refused_waiting().is_empty(), "queued, not waiting");
        queue.hold_here([2; 32]);
        for _ in 0..MAX_ATTEMPTS {
            assert!(queue.run_one());
        }
        assert_eq!(queue.refused_waiting(), [[2; 32]]);
        queue.age_refused(Duration::from_secs(60));
        assert!(!queue.run_one());
        assert!(queue.refused_waiting().is_empty(), "its time was not reset");
    }

    /// Refused arrivals keep to their own bound and leave before any that
    /// waits after a failure.
    #[test]
    fn refused_arrivals_push_out_no_failed_one() {
        let (queue, runs) = refused_queue(MAX_REFUSED as u8 + 4, usize::MAX);
        assert_eq!(
            queue.refused_waiting().len(),
            MAX_REFUSED,
            "REFUSED UNBOUNDED"
        );
        assert_eq!(queue.refused_waiting()[0], [5; 32], "the first left first");
        assert_eq!(queue.stats().given_up, 4);
        for n in 0..MAX_SET_ASIDE as u8 {
            spend(&queue, [100 + n; 32]);
        }
        assert!(
            queue.refused_waiting().is_empty(),
            "FAILED PUSHED OUT: by refused ones"
        );
        assert!(queue.pause_of(&[100; 32]).is_some(), "the failed stay");
        assert!(queue.offer([99; 32], 1, 1, job(&runs, busy()), false));
        for _ in 0..MAX_ATTEMPTS {
            assert!(queue.run_one());
        }
        assert!(
            queue.pause_of(&[100; 32]).is_some(),
            "FAILED PUSHED OUT: by a refused newcomer"
        );
        assert!(queue.refused_waiting().is_empty());
        assert!(!queue.pending(&[99; 32]));
    }

    /// An idle queue's thread wakes for a refused arrival's turn.
    #[test]
    fn an_idle_queue_wakes_for_a_refused_arrival() {
        let queue = AdmissionQueue::new(8, 1 << 20, true);
        let (runs, free) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (count, admits) = (runs.clone(), free.clone());
        let job: AdmissionJob = Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
            if admits.load(Ordering::SeqCst) == 0 {
                busy()
            } else {
                verified()
            }
        });
        let until = |what: &str, done: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(120);
            while !done() {
                assert!(Instant::now() < deadline, "NEVER: {what}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        assert!(queue.offer([1; 32], 1, 1, job, false));
        queue.hold_here([1; 32]);
        until("set aside", &|| !queue.refused_waiting().is_empty());
        let tried = runs.load(Ordering::SeqCst);
        free.store(1, Ordering::SeqCst);
        queue.age_refused(REFUSED_RETRY);
        until("tried again", &|| runs.load(Ordering::SeqCst) > tried);
        until("its end", &|| !queue.pending(&[1; 32]));
        assert!(queue.refused_waiting().is_empty());
    }

    fn job_of(runs: &Arc<AtomicUsize>) -> AdmissionJob {
        job(runs, verified())
    }

    /// A long arrival dropped from the full queue says so, and one never
    /// queued has no line.
    #[test]
    fn a_long_arrival_dropped_from_the_queue_says_so() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install();
        let queue = AdmissionQueue::new(1, 1 << 20, false);
        let runs = Arc::new(AtomicUsize::new(0));
        queue.follow_long([1; 32], &[0xab; 4], Instant::now());
        assert!(queue.offer([1; 32], 10, 1, job_of(&runs), false));
        assert!(queue.offer([2; 32], 10, 1, job_of(&runs), false));
        let lines = logs.lines_with(ENDED);
        assert_eq!(lines.len(), 1, "SILENT DROP: {lines:?}");
        assert!(lines[0].contains("dropped from the queue"), "{}", lines[0]);
        queue.follow_long([3; 32], &[0xab; 4], Instant::now());
        queue.unfollow_long(&[3; 32]);
        assert!(queue.long_spent(&[3; 32]).is_none(), "nothing ends later");
        assert_eq!(logs.lines_with(ENDED).len(), 1);
    }

    /// A verification a frame waits on that found no worker slot, having
    /// given back any memory it was granted for want of one, is first again,
    /// ahead of other frames' submissions, not retried after them.
    #[test]
    fn a_busy_verification_a_frame_waits_on_is_first_again() {
        let queue = AdmissionQueue::new(8, 1 << 20, false);
        let runs = Arc::new(AtomicUsize::new(0));
        let tries = Arc::new(AtomicUsize::new(0));
        let counted = tries.clone();
        let busy_once: AdmissionJob = Arc::new(move || {
            if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                busy()
            } else {
                verified()
            }
        });
        assert!(queue.offer([1; 32], 10, 1, busy_once, true));
        assert!(queue.offer([2; 32], 10, 1, job(&runs, verified()), true));
        assert_eq!(
            order(&queue),
            vec![[1; 32], [2; 32]],
            "setup: in arrival order"
        );
        assert!(queue.run_one());
        assert_eq!(tries.load(Ordering::SeqCst), 1, "setup: the first ran once");
        assert_eq!(
            order(&queue),
            vec![[1; 32], [2; 32]],
            "busy_frame_check_not_first_again: a frame's busy verification went behind \
             another frame's"
        );
        assert_eq!(queue.stats().requeued, 1);
        while queue.run_one() {}
        assert_eq!(tries.load(Ordering::SeqCst), 2);
        assert!(!queue.pending(&[1; 32]) && !queue.pending(&[2; 32]));
    }

    /// A verification that fails in the worker is retried after the rest of
    /// the queue until it failed `MAX_FAILURES` times; then the submission
    /// is released: not queued again, and `released` tells proposals to
    /// leave it out. A later success forgets earlier failures.
    #[test]
    fn a_failing_verification_is_retried_then_released() {
        let queue = AdmissionQueue::new(8, 1 << 20, false);
        let runs = Arc::new(AtomicUsize::new(0));
        let failed = PreverifyCounts {
            operations: 1,
            unavailable: 1,
            ..Default::default()
        };
        assert!(queue.offer([8; 32], 10, 1, job(&runs, failed), false));
        assert!(queue.offer([2; 32], 10, 1, job(&runs, verified()), false));
        // The failed one goes behind the other, then is retried.
        assert!(queue.run_one());
        assert!(queue.pending(&[8; 32]) && !queue.released(&[8; 32]));
        while queue.run_one() {}
        // And the other submission's.
        assert_eq!(runs.load(Ordering::SeqCst), MAX_FAILURES as usize + 1);
        assert!(queue.released(&[8; 32]));
        assert!(!queue.pending(&[8; 32]));
        assert_eq!(queue.stats().released, 1);
        assert!(
            !queue.offer([8; 32], 10, 1, job(&runs, verified()), true),
            "a released submission is not queued again"
        );
        // One that fails once and then verifies is not released.
        let flaky = Arc::new(AtomicUsize::new(0));
        let flaky_job: AdmissionJob = {
            let flaky = flaky.clone();
            Arc::new(move || {
                if flaky.fetch_add(1, Ordering::SeqCst) == 0 {
                    failed
                } else {
                    verified()
                }
            })
        };
        assert!(queue.offer([3; 32], 10, 1, flaky_job, false));
        while queue.run_one() {}
        assert_eq!(flaky.load(Ordering::SeqCst), 2);
        assert!(!queue.released(&[3; 32]) && !queue.pending(&[3; 32]));
    }

    /// Failures are remembered for a bounded number of submissions: past
    /// the bound the oldest is forgotten and may be verified again.
    #[test]
    fn remembered_failures_are_bounded() {
        let queue = AdmissionQueue::build(8, 1 << 20, 2, MAX_WARMUPS, WARMUP_TTL, false);
        let runs = Arc::new(AtomicUsize::new(0));
        let failed = PreverifyCounts {
            operations: 1,
            unavailable: 1,
            ..Default::default()
        };
        for digest in [[1u8; 32], [2; 32]] {
            assert!(queue.offer(digest, 10, 1, job(&runs, failed), false));
            while queue.run_one() {}
            assert!(queue.released(&digest));
        }
        assert!(queue.offer([3; 32], 10, 1, job(&runs, failed), false));
        assert!(queue.run_one());
        assert!(!queue.released(&[1; 32]), "the oldest is forgotten");
        assert!(queue.released(&[2; 32]));
        assert!(queue.offer([1; 32], 10, 1, job(&runs, verified()), false));
    }

    #[test]
    fn the_background_thread_verifies_what_is_offered() {
        let queue = AdmissionQueue::new(8, 1 << 20, true);
        let runs = Arc::new(AtomicUsize::new(0));
        assert!(queue.offer([9; 32], 10, 1, job(&runs, verified()), false));
        let deadline = Instant::now() + Duration::from_secs(10);
        while queue.pending(&[9; 32]) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!queue.pending(&[9; 32]));
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    /// Arrivals take at most the queue's threads times the window of
    /// estimated verification time, refilled as time passes, one arrival
    /// past the last credit at most; refused ones are counted, and a refund
    /// gives credit back.
    #[test]
    fn arrivals_are_admitted_within_their_budget_and_refilled_over_time() {
        let queue = AdmissionQueue::new(8, 1 << 20, false);
        let start = Instant::now();
        let window = ARRIVAL_WINDOW.as_secs_f64();
        // One thread: the window's seconds, then one more past the last credit.
        let mut admitted = 0;
        while queue.admit_arrival(100.0, start) {
            admitted += 1;
            assert!(admitted < 1000, "the budget never ran out");
        }
        assert_eq!(admitted, (window / 100.0).ceil() as usize);
        assert_eq!(queue.stats().arrival_over_budget, 1);
        // Refilled at one second per thread per second: one second's credit
        // admits one more, which overdraws it.
        assert!(queue.admit_arrival(100.0, start + Duration::from_secs(1)));
        assert!(!queue.admit_arrival(1.0, start + Duration::from_secs(1)));
        assert!(queue.admit_arrival(100.0, start + Duration::from_secs(200)));
        assert!(!queue.admit_arrival(100.0, start + Duration::from_secs(200)));
        // A refund gives the credit back.
        queue.refund_arrival(150.0);
        assert!(queue.admit_arrival(100.0, start + Duration::from_secs(200)));
        // Never more than one window ahead, however long it was idle.
        let later = start + Duration::from_secs(100_000);
        let mut admitted = 0;
        while queue.admit_arrival(100.0, later) {
            admitted += 1;
        }
        assert_eq!(admitted, (window / 100.0).ceil() as usize);
        // More threads, more budget.
        let queue = AdmissionQueue::new(8, 1 << 20, false);
        queue.set_threads(3);
        let mut admitted = 0;
        while queue.admit_arrival(100.0, start) {
            admitted += 1;
        }
        assert_eq!(admitted, (3.0 * window / 100.0).ceil() as usize);
        // A non-finite estimate takes the whole budget.
        let queue = AdmissionQueue::new(8, 1 << 20, false);
        assert!(queue.admit_arrival(f64::INFINITY, start));
        assert!(!queue.admit_arrival(1.0, start));
    }

    /// Undesignated arrivals take at most the share of the budget the
    /// designated ones leave, never overdrawing it; they queue behind the
    /// designated arrivals, go first at the bounds and never push a
    /// designated one out; an undesignated arrival its designated shard
    /// offers joins the designated ones.
    #[test]
    fn undesignated_arrivals_leave_designated_ones_their_reserve_their_place_and_the_bounds() {
        let queue = AdmissionQueue::new(4, 1 << 20, false);
        let start = Instant::now();
        let window = ARRIVAL_WINDOW.as_secs_f64();
        let share = window * (1.0 - DESIGNATED_RESERVE);
        let mut undesignated = 0;
        while queue.admit_undesignated(100.0, start) {
            undesignated += 1;
            assert!(undesignated < 1000, "the share never ran out");
        }
        assert_eq!(
            undesignated,
            (share / 100.0).floor() as usize,
            "designated_refused: undesignated arrivals took {undesignated} of 100 s each from a \
             budget of {window} s, more than their share"
        );
        assert_eq!(queue.stats().undesignated_over_share, 1);
        let mut designated = 0;
        while queue.admit_arrival(100.0, start) {
            designated += 1;
        }
        assert_eq!(
            designated,
            ((window - share) / 100.0).ceil() as usize,
            "designated_refused: designated arrivals kept {designated} of 100 s each"
        );
        // Their place: designated arrivals go ahead of the undesignated.
        let runs = Arc::new(AtomicUsize::new(0));
        let order = |queue: &AdmissionQueue| -> Vec<u8> {
            queue
                .state
                .lock()
                .unwrap()
                .queue
                .iter()
                .map(|item| item.digest[0])
                .collect()
        };
        assert!(queue.offer_undesignated([1; 32], 10, 1, job(&runs, verified()), 100.0));
        assert!(queue.offer_undesignated([2; 32], 10, 1, job(&runs, verified()), 100.0));
        assert!(queue.offer([3; 32], 10, 1, job(&runs, verified()), false));
        assert_eq!(
            order(&queue),
            vec![3, 1, 2],
            "designated_behind: a designated arrival queued behind undesignated ones"
        );
        queue.designate(&[2; 32]);
        assert_eq!(order(&queue), vec![3, 2, 1]);
        // The bounds: the undesignated go first, and never push out a
        // designated arrival.
        assert!(queue.offer([4; 32], 10, 1, job(&runs, verified()), false));
        assert!(queue.offer([5; 32], 10, 1, job(&runs, verified()), false));
        assert_eq!(order(&queue), vec![3, 2, 4, 5]);
        assert!(!queue.offer_undesignated([6; 32], 10, 1, job(&runs, verified()), 100.0));
        assert_eq!(order(&queue), vec![3, 2, 4, 5]);
        assert_eq!(queue.stats().undesignated_queued, 2);
    }

    /// An undesignated arrival a frame of this node carries is counted as
    /// needed, once; one no frame carried within [`UNNEEDED_AFTER`] is
    /// counted as verified for nothing, with its estimated worker time.
    #[test]
    fn undesignated_arrivals_no_frame_carried_are_counted_once_their_time_passed() {
        let queue = AdmissionQueue::new(8, 1 << 20, false);
        let runs = Arc::new(AtomicUsize::new(0));
        assert!(queue.offer_undesignated([1; 32], 10, 1, job(&runs, verified()), 120.0));
        assert!(queue.offer_undesignated([2; 32], 10, 1, job(&runs, verified()), 80.4));
        assert!(queue.offer([3; 32], 10, 1, job(&runs, verified()), false));
        queue.note_needed(&[1; 32]);
        queue.note_needed(&[1; 32]);
        queue.note_needed(&[3; 32]);
        assert_eq!(
            queue.stats().undesignated_needed,
            1,
            "needed_uncounted: one undesignated arrival a frame carried"
        );
        let now = Instant::now();
        let mut state = queue.state.lock().unwrap();
        state.sweep_undesignated(now);
        assert_eq!(state.window.undesignated_unneeded, 0, "not yet");
        state.sweep_undesignated(now + UNNEEDED_AFTER);
        assert_eq!(
            (
                state.window.undesignated_unneeded,
                state.window.undesignated_unneeded_secs
            ),
            (1, 80),
            "needed_uncounted: the arrival no frame carried, and only it"
        );
        state.sweep_undesignated(now + UNNEEDED_AFTER * 2);
        assert_eq!(state.window.undesignated_unneeded, 1, "counted once");
    }

    fn busy() -> PreverifyCounts {
        PreverifyCounts {
            operations: 1,
            busy: 1,
            ..Default::default()
        }
    }

    fn failed() -> PreverifyCounts {
        PreverifyCounts {
            operations: 1,
            unavailable: 1,
            ..Default::default()
        }
    }

    fn order(queue: &AdmissionQueue) -> Vec<[u8; 32]> {
        queue
            .state
            .lock()
            .unwrap()
            .queue
            .iter()
            .map(|item| item.digest)
            .collect()
    }

    /// Proofs of `bytes` each, named by `digests`, in that order, that `hold`
    /// says something here holds.
    fn proofs(
        digests: std::ops::Range<u8>,
        bytes: usize,
        job: &AdmissionJob,
        hold: Hold,
    ) -> Vec<AncestorProof> {
        digests
            .map(|n| AncestorProof {
                digest: [n; 32],
                bytes,
                job: job.clone(),
                held: Arc::new(move || hold),
            })
            .collect()
    }

    /// Whatever its leader put in an ancestor, the proof a proposal stopped
    /// at is queued first, the others within a bound, all behind frames'
    /// jobs, which are never refused or pushed out for them.
    #[test]
    fn an_ancestors_proofs_are_bounded_behind_frames_and_the_missed_one_first() {
        let runs = Arc::new(AtomicUsize::new(0));
        let job = job(&runs, verified());
        let foreign = |digests, bytes| proofs(digests, bytes, &job, Hold::Frame);
        let queue = AdmissionQueue::new(MAX_BUNDLES, MAX_BYTES, false);
        assert!(queue.offer([200; 32], 1, 1, job.clone(), false));
        assert_eq!(
            queue.offer_ancestor(foreign(0..60, 1), true),
            MAX_ANCESTOR_PROOFS,
            "ANCESTOR PROOFS UNBOUNDED"
        );
        assert!(queue.offer_for_frame([201; 32], 1, 1, job.clone()));
        let expected: Vec<[u8; 32]> = [201]
            .into_iter()
            .chain(0..16)
            .chain([200])
            .map(|n| [n; 32])
            .collect();
        assert_eq!(order(&queue), expected, "frame, ancestor, arrival");

        // Bytes: the first whatever its size, the others within the bound.
        let half = MAX_ANCESTOR_BYTES / 2;
        let bytes = AdmissionQueue::new(MAX_BUNDLES, MAX_BYTES, false);
        assert_eq!(bytes.offer_ancestor(foreign(20..30, half), true), 2);
        let over = MAX_ANCESTOR_BYTES + 1;
        assert_eq!(bytes.offer_ancestor(foreign(30..40, over), true), 1);

        // A queue full of frames' jobs: the first is still queued, and no
        // job of theirs makes room for it; a vote's takes no such place.
        let full = AdmissionQueue::new(2, MAX_BYTES, false);
        for n in 201..203 {
            assert!(full.offer_for_frame([n; 32], 1, 1, job.clone()));
        }
        assert_eq!(full.offer_ancestor(foreign(0..5, 1), false), 0);
        assert_eq!(full.offer_ancestor(foreign(0..5, 1), true), 1);
        assert_eq!(order(&full), [[201; 32], [202; 32], [0; 32]]);
        assert!(full.offer_for_frame([203; 32], 1, 1, job.clone()));
        assert_eq!(full.queued_ahead(&[203; 32]), Some(2));
    }

    /// The next view's vote keeps the checks the last one queued: each stays
    /// while something here holds it. Only when the bound on them all is
    /// reached do those no pool of this node holds leave, the oldest first.
    #[test]
    fn the_next_views_vote_keeps_the_last_ones_checks() {
        let runs = Arc::new(AtomicUsize::new(0));
        let job = job(&runs, verified());
        let queue = AdmissionQueue::new(MAX_BUNDLES, MAX_BYTES, false);
        assert_eq!(
            queue.offer_ancestor(proofs(0..2, 1, &job, Hold::Frame), false),
            2
        );
        assert_eq!(
            queue.offer_ancestor(proofs(10..12, 1, &job, Hold::Frame), false),
            2
        );
        assert_eq!(
            order(&queue),
            [[0; 32], [1; 32], [10; 32], [11; 32]],
            "LAST VIEW'S CHECK DROPPED: another view's vote replaced it"
        );
        // This node's own go ahead of them.
        assert_eq!(
            queue.offer_ancestor(proofs(20..21, 1, &job, Hold::Pool), false),
            1
        );
        assert_eq!(order(&queue)[0], [20; 32]);
        for start in (30..94).step_by(MAX_ANCESTOR_PROOFS) {
            let end = start + MAX_ANCESTOR_PROOFS as u8;
            let more = proofs(start..end, 1, &job, Hold::Pool);
            queue.offer_ancestor(more, false);
        }
        assert_eq!(order(&queue).len(), MAX_HELD_PROOFS, "the bound on all");
        for foreign in [0, 1, 10, 11] {
            assert!(!queue.pending(&[foreign; 32]), "foreign ones leave first");
        }
        assert!(queue.pending(&[20; 32]), "one this node's pool holds left");
    }

    /// A check nothing here holds any longer is not run.
    #[test]
    fn a_check_nothing_holds_is_dropped() {
        let runs = Arc::new(AtomicUsize::new(0));
        let held = Arc::new(Mutex::new(Hold::Frame));
        let queue = AdmissionQueue::new(MAX_BUNDLES, MAX_BYTES, false);
        let mut offered = proofs(0..1, 1, &job(&runs, verified()), Hold::Frame);
        offered[0].held = {
            let held = held.clone();
            Arc::new(move || *held.lock().unwrap())
        };
        assert_eq!(queue.offer_ancestor(offered, false), 1);
        *held.lock().unwrap() = Hold::Nothing;
        assert!(!queue.run_one());
        assert!(!queue.pending(&[0; 32]));
        assert_eq!(runs.load(Ordering::SeqCst), 0);
        assert_eq!(queue.stats().ancestors_dropped, 1);
    }

    /// A proof a proposal stopped at that found no worker slot keeps its
    /// place. One that keeps failing leaves the others queued, and is
    /// verified again only after its pause.
    #[test]
    fn a_spent_proof_leaves_the_others_queued() {
        let runs = Arc::new(AtomicUsize::new(0));
        let queue = AdmissionQueue::new(MAX_BUNDLES, MAX_BYTES, false);
        let none_free = proofs(0..2, 1, &job(&runs, busy()), Hold::Frame);
        assert_eq!(queue.offer_ancestor(none_free, true), 2);
        for _ in 0..2 * MAX_ATTEMPTS {
            assert!(queue.run_one());
            assert_eq!(order(&queue).len(), 2, "a busy check left the queue");
        }

        let queue = AdmissionQueue::new(MAX_BUNDLES, MAX_BYTES, false);
        let failing = proofs(5..6, 1, &job(&runs, failed()), Hold::Frame);
        assert_eq!(queue.offer_ancestor(failing, true), 1);
        for _ in 0..MAX_FAILURES {
            assert!(queue.run_one());
        }
        assert!(order(&queue).is_empty(), "spent");
        let all = proofs(5..9, 1, &job(&runs, verified()), Hold::Frame);
        assert_eq!(
            queue.offer_ancestor(all, false),
            3,
            "SPENT PROOF BLOCKS THE REST"
        );
        assert_eq!(order(&queue), [[6; 32], [7; 32], [8; 32]]);
        assert_eq!(queue.pause_of(&[5; 32]), Some(FIRST_RETRY));
        while queue.run_one() {}
        queue.end_pauses();
        while queue.run_one() {}
        assert_eq!(queue.pause_of(&[5; 32]), Some(FIRST_RETRY * 2));
    }

    /// Offer the check [250; 32], of `bytes`, for a finalized frame that waits
    /// on it, `counts` its outcome each time; how often it ran.
    fn offer_awaited(
        queue: &Arc<AdmissionQueue>,
        bytes: usize,
        counts: PreverifyCounts,
    ) -> Arc<AtomicUsize> {
        let runs = Arc::new(AtomicUsize::new(0));
        let awaited = proofs(250..251, bytes, &job(&runs, counts), Hold::Finalized);
        for proof in awaited {
            queue.offer_finalized(1, proof);
        }
        runs
    }

    /// Offer `digest` and verify it until it is set aside.
    fn spend(queue: &Arc<AdmissionQueue>, digest: [u8; 32]) {
        let job = job(&Arc::new(AtomicUsize::new(0)), failed());
        assert!(queue.offer(digest, 1, 1, job, false));
        for _ in 0..MAX_FAILURES {
            assert!(queue.run_one());
        }
        assert!(queue.pause_of(&digest).is_some(), "set aside");
    }

    /// However many proofs other leaders' frames bring, and whatever its size,
    /// the check a finalized frame waits on stays queued, and first.
    #[test]
    fn a_finalized_frames_check_stays_queued_past_every_bound() {
        let others = job(&Arc::new(AtomicUsize::new(0)), verified());
        let queue = AdmissionQueue::new(MAX_BUNDLES, MAX_BYTES, false);
        let runs = offer_awaited(&queue, 1, verified());
        for start in (0..64).step_by(MAX_ANCESTOR_PROOFS) {
            let end = start + MAX_ANCESTOR_PROOFS as u8;
            queue.offer_ancestor(proofs(start..end, 1, &others, Hold::Pool), false);
        }
        assert_eq!(order(&queue).len(), MAX_HELD_PROOFS + 1);
        assert_eq!(order(&queue)[0], [250; 32], "FINALIZED CHECK NOT FIRST");
        assert!(queue.run_one());
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert!(!queue.keeps_finalized(&[250; 32]), "its verdict is in");

        let small = AdmissionQueue::new(1, 8, false);
        assert!(small.offer_for_frame([1; 32], 8, 1, others));
        offer_awaited(&small, 9, verified());
        assert!(
            small.pending(&[250; 32]),
            "FINALIZED CHECK REFUSED: over the queue's bytes"
        );
    }

    /// Submissions set aside after it do not push out a finalized frame's
    /// failing check: it is verified again once due.
    #[test]
    fn a_finalized_frames_failing_check_is_never_forgotten() {
        let queue = AdmissionQueue::new(MAX_BUNDLES, MAX_BYTES, false);
        let runs = offer_awaited(&queue, 1, failed());
        while queue.run_one() {}
        assert_eq!(runs.load(Ordering::SeqCst), MAX_FAILURES as usize);
        for n in 0..MAX_SET_ASIDE as u8 {
            spend(&queue, [n; 32]);
        }
        assert_eq!(
            queue.pause_of(&[250; 32]),
            Some(FIRST_RETRY),
            "FINALIZED CHECK FORGOTTEN: others set aside pushed it out"
        );
        assert_eq!(queue.pause_of(&[0; 32]), None, "the oldest other left");
        queue.end_pauses();
        assert!(queue.run_one());
        assert_eq!(runs.load(Ordering::SeqCst), MAX_FAILURES as usize + 1);
    }

    /// Nor do the failures of later submissions push out the count of its
    /// own, by which each pause is twice as long as the last.
    #[test]
    fn a_finalized_frames_failures_are_never_forgotten() {
        let queue = AdmissionQueue::build(8, 1 << 20, 2, MAX_WARMUPS, WARMUP_TTL, false);
        offer_awaited(&queue, 1, failed());
        while queue.run_one() {}
        let mut state = queue.state.lock().unwrap();
        for n in 0..4 {
            state.note_failure([n; 32], Instant::now(), queue.failure_entries);
        }
        assert_eq!(state.failed(&[0; 32]), 0, "setup: the oldest other left");
        assert_eq!(
            state.failed(&[250; 32]),
            MAX_FAILURES,
            "FINALIZED FAILURES FORGOTTEN"
        );
    }

    /// A vote that lacks the same proof and then loses interest in it does
    /// not end a finalized frame's wait, whether its check is queued or
    /// paused.
    #[test]
    fn a_vote_that_drops_a_proof_leaves_a_finalized_frames_check() {
        let queue = AdmissionQueue::new(MAX_BUNDLES, MAX_BYTES, false);
        let runs = offer_awaited(&queue, 1, failed());
        let vote = || {
            let job = job(&Arc::new(AtomicUsize::new(0)), failed());
            proofs(250..251, 1, &job, Hold::Nothing)
        };
        queue.offer_ancestor(vote(), false);
        while queue.run_one() {}
        queue.offer_ancestor(vote(), false);
        queue.end_pauses();
        assert!(queue.run_one(), "FINALIZED CHECK DROPPED: the vote's hold");
        assert_eq!(runs.load(Ordering::SeqCst), MAX_FAILURES as usize + 1);
        assert!(queue.keeps_finalized(&[250; 32]));
    }

    fn warm_queue(max_bundles: usize, max_bytes: usize, max_warmups: usize) -> Arc<AdmissionQueue> {
        AdmissionQueue::build(
            max_bundles,
            max_bytes,
            FAILURE_ENTRIES,
            max_warmups,
            WARMUP_TTL,
            false,
        )
    }

    /// Warm-ups queue behind the submissions frames wait on and ahead of
    /// arrivals, at most `max_warmups` of them: past it the oldest goes, and
    /// the queue takes warm-ups again once one verified.
    #[test]
    fn warm_ups_are_bounded_and_queue_between_frames_and_arrivals() {
        let queue = warm_queue(16, 1 << 20, 2);
        let runs = Arc::new(AtomicUsize::new(0));
        assert!(queue.offer([0xa1; 32], 10, 1, job(&runs, verified()), false));
        for n in 1..=3u8 {
            assert!(queue.offer_warmup([n; 32], 10, 1, job(&runs, verified()), b"shard", 5));
        }
        assert!(
            !queue.pending(&[1; 32]),
            "past the bound the oldest warm-up goes"
        );
        assert_eq!(queue.stats().warmups_dropped, 1);
        assert!(queue.offer([0xf1; 32], 10, 1, job(&runs, verified()), true));
        assert_eq!(
            order(&queue),
            vec![[0xf1; 32], [2; 32], [3; 32], [0xa1; 32]],
            "frames first, then warm-ups, then arrivals"
        );
        // An arrival offered as a warm-up moves up only within the bound;
        // a frame waiting on a warm-up takes it into the frames' lane.
        assert!(!queue.offer_warmup([0xa1; 32], 10, 1, job(&runs, verified()), b"shard", 5));
        assert_eq!(queue.queued_ahead(&[0xa1; 32]), Some(3));
        assert!(!queue.offer([3; 32], 10, 1, job(&runs, verified()), true));
        assert_eq!(
            order(&queue),
            vec![[0xf1; 32], [3; 32], [2; 32], [0xa1; 32]]
        );
        assert!(queue.run_one() && queue.run_one());
        assert!(!queue.offer_warmup([0xa1; 32], 10, 1, job(&runs, verified()), b"shard", 5));
        assert_eq!(order(&queue), vec![[2; 32], [0xa1; 32]]);
        while queue.run_one() {}
        assert!(queue.offer_warmup([4; 32], 10, 1, job(&runs, verified()), b"shard", 6));
        assert!(queue.run_one());
        assert_eq!(runs.load(Ordering::SeqCst), 5);
    }

    /// Past the count or byte bound arrivals go first, then the oldest
    /// warm-up (for a frame or a newer warm-up), never a submission a frame
    /// waits on; an arrival never displaces a warm-up.
    #[test]
    fn the_bounds_drop_arrivals_then_warm_ups_never_frames() {
        let queue = warm_queue(3, 1 << 20, 8);
        let runs = Arc::new(AtomicUsize::new(0));
        let ok = || job(&runs, verified());
        assert!(queue.offer_warmup([1; 32], 10, 1, ok(), b"shard", 5));
        assert!(queue.offer([0xa1; 32], 10, 1, ok(), false));
        assert!(queue.offer([0xa2; 32], 10, 1, ok(), false));
        assert!(queue.offer_warmup([2; 32], 10, 1, ok(), b"shard", 5));
        assert_eq!(order(&queue), vec![[1; 32], [2; 32], [0xa2; 32]]);
        assert!(queue.offer([0xf1; 32], 10, 1, ok(), true));
        assert_eq!(order(&queue), vec![[0xf1; 32], [1; 32], [2; 32]]);
        assert!(
            !queue.offer([0xa3; 32], 10, 1, ok(), false),
            "an arrival displaced a warm-up"
        );
        assert!(queue.offer([0xf2; 32], 10, 1, ok(), true));
        assert!(queue.offer([0xf3; 32], 10, 1, ok(), true));
        assert_eq!(order(&queue), vec![[0xf1; 32], [0xf2; 32], [0xf3; 32]]);
        assert!(
            !queue.offer_warmup([3; 32], 10, 1, ok(), b"shard", 5),
            "a warm-up displaced a submission a frame waits on"
        );
        assert!(queue.offer([0xf4; 32], 10, 1, ok(), true));
        assert_eq!(queue.stats().warmups_dropped, 2);
        while queue.run_one() {}
        assert!(queue.offer_warmup([3; 32], 10, 1, ok(), b"shard", 5));
        // The byte bound too: a frame's submission takes a warm-up's bytes.
        let queue = warm_queue(8, 100, 8);
        assert!(queue.offer_warmup([1; 32], 60, 1, ok(), b"shard", 5));
        assert!(queue.offer([0xf1; 32], 60, 1, ok(), true));
        assert!(!queue.pending(&[1; 32]) && queue.pending(&[0xf1; 32]));
        assert!(!queue.offer_warmup([2; 32], 60, 1, ok(), b"shard", 5));
        assert!(queue.run_one());
        assert!(queue.offer_warmup([2; 32], 60, 1, ok(), b"shard", 5));
    }

    /// A shard that materialized a frame needs no warm-up of it or earlier
    /// frames: those queued are dropped and later offers refused, except one
    /// the frame waits on; other shards' and later frames' warm-ups stay.
    #[test]
    fn warm_ups_end_when_their_shard_materializes_their_frame() {
        let queue = warm_queue(16, 1 << 20, 8);
        let runs = Arc::new(AtomicUsize::new(0));
        let ok = || job(&runs, verified());
        assert!(queue.offer_warmup([1; 32], 10, 1, ok(), b"a", 5));
        assert!(queue.offer_warmup([2; 32], 10, 1, ok(), b"a", 5));
        assert!(queue.offer_warmup([3; 32], 10, 1, ok(), b"a", 6));
        assert!(queue.offer_warmup([4; 32], 10, 1, ok(), b"b", 5));
        // Frame 5 of shard a finalized carrying [2]: it asks first.
        assert!(!queue.offer([2; 32], 10, 1, ok(), true));
        queue.end_warmups(b"a", 5);
        assert_eq!(order(&queue), vec![[2; 32], [3; 32], [4; 32]]);
        assert!(
            !queue.offer_warmup([5; 32], 10, 1, ok(), b"a", 5),
            "a warm-up of a materialized frame was queued"
        );
        // A queued warm-up offered again by a newer proposal takes its frame.
        assert!(queue.offer_warmup([6; 32], 10, 1, ok(), b"a", 7));
        assert!(!queue.offer_warmup([3; 32], 10, 1, ok(), b"a", 8));
        queue.end_warmups(b"a", 7);
        assert_eq!(order(&queue), vec![[2; 32], [3; 32], [4; 32]]);
        while queue.run_one() {}
        assert_eq!(runs.load(Ordering::SeqCst), 3);
    }

    /// Offer `digest`, held here since `held`, as a warm-up of `frame`.
    fn offer_held(
        queue: &Arc<AdmissionQueue>,
        runs: &Arc<AtomicUsize>,
        (digest, frame): ([u8; 32], u64),
        held: Instant,
    ) -> bool {
        let job = job(runs, verified());
        queue.offer_warmup_held(digest, 10, 1, job, (b"a", frame), Some(held))
    }

    /// A warm-up of a submission this node holds outlasts the frame it was
    /// for: it waits among the arrivals again, ahead of those that came after
    /// it, and is verified. One this node does not hold is dropped.
    #[test]
    fn a_held_warm_up_goes_back_to_its_place_among_the_arrivals() {
        let queue = warm_queue(16, 1 << 20, 8);
        let runs = Arc::new(AtomicUsize::new(0));
        let first = Instant::now();
        for n in [0xa1, 0xa2] {
            assert!(queue.offer([n; 32], 10, 1, job(&runs, verified()), false));
        }
        assert!(offer_held(&queue, &runs, ([1; 32], 5), first));
        assert!(queue.offer_warmup([2; 32], 10, 1, job(&runs, verified()), b"a", 5));
        // Offered again by one that does not say it is held, it stays held.
        assert!(!queue.offer_warmup([1; 32], 10, 1, job(&runs, verified()), b"a", 5));
        assert!(offer_held(&queue, &runs, ([3; 32], 5), Instant::now()));
        assert_eq!(order(&queue)[..3], [[1; 32], [2; 32], [3; 32]]);
        queue.end_warmups(b"a", 5);
        assert_eq!(
            order(&queue),
            vec![[1; 32], [0xa1; 32], [0xa2; 32], [3; 32]],
            "HELD WARM-UP LOST: another frame at its number ended it"
        );
        assert_eq!(queue.stats().warmups_dropped, 1);
        while queue.run_one() {}
        assert_eq!(runs.load(Ordering::SeqCst), 4);
    }

    /// The warm-ups of a proposal carrying submissions this node does not
    /// hold never cost one it holds its place; of its own, the oldest waits
    /// among the arrivals.
    #[test]
    fn foreign_warm_ups_do_not_displace_a_held_one() {
        let queue = warm_queue(64, 1 << 20, MAX_WARMUPS);
        let runs = Arc::new(AtomicUsize::new(0));
        let at = Instant::now();
        assert!(offer_held(&queue, &runs, ([0xaa; 32], 5), at));
        for n in 0..MAX_WARMUPS as u8 {
            assert!(queue.offer_warmup([n; 32], 10, 1, job(&runs, verified()), b"a", 5));
        }
        assert_eq!(
            order(&queue)[0],
            [0xaa; 32],
            "HELD WARM-UP DISPLACED: by those of submissions this node does not hold"
        );
        assert_eq!(order(&queue).len(), MAX_WARMUPS);
        assert!(!queue.pending(&[0; 32]), "the oldest of the others left");
        for n in 0..MAX_WARMUPS as u8 {
            assert!(offer_held(&queue, &runs, ([0x40 + n; 32], 5), at));
        }
        assert_eq!(order(&queue).len(), MAX_WARMUPS + 1);
        assert_eq!(order(&queue).last(), Some(&[0xaa; 32]));
        assert!(!queue.offer_warmup([0x77; 32], 10, 1, job(&runs, verified()), b"a", 5));
        assert!(queue.pending(&[0xaa; 32]) && !queue.pending(&[0x77; 32]));
    }

    /// Past its last failed attempt a submission this node holds is verified
    /// again after 60 s, then after twice as long each time up to 600 s, and
    /// never as a finalized frame verifies it: no frame waits on it. One
    /// nothing here holds any longer is forgotten.
    #[test]
    fn a_failed_submission_this_node_holds_is_verified_again_later() {
        let queue = AdmissionQueue::new(8, 1 << 20, false);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let job: AdmissionJob = Arc::new(move || {
            let mut seen = log.lock().unwrap();
            seen.push(verifying_for_frame());
            if seen.len() < 9 {
                failed()
            } else {
                verified()
            }
        });
        assert!(queue.offer([7; 32], 10, 1, job.clone(), false));
        queue.hold_here([7; 32]);
        while queue.run_one() {}
        assert_eq!(seen.lock().unwrap().len(), MAX_FAILURES as usize);
        for pause in [60, 120, 240, 480, 600] {
            assert!(queue.released(&[7; 32]));
            assert!(!queue.pending(&[7; 32]), "nothing waits on it");
            assert_eq!(
                queue.pause_of(&[7; 32]),
                Some(Duration::from_secs(pause)),
                "NO TIMED RETRY: the pause after a failure"
            );
            assert!(!queue.offer([7; 32], 10, 1, job.clone(), false));
            assert!(!queue.run_one(), "verified before its pause ended");
            queue.end_pauses();
            assert!(queue.run_one(), "NO TIMED RETRY: not verified when due");
        }
        queue.end_pauses();
        assert!(queue.run_one());
        assert_eq!(
            *seen.lock().unwrap(),
            [false; 9],
            "RUN AS A FRAME: no frame waited on it"
        );
        assert!(!queue.released(&[7; 32]), "a success ends it");
        assert_eq!(queue.stats().retried, 6);

        let runs = Arc::new(AtomicUsize::new(0));
        let spent = self::job(&runs, failed());
        assert!(queue.offer([8; 32], 10, 1, spent, false));
        while queue.run_one() {}
        queue.end_pauses();
        assert!(!queue.run_one(), "nothing here holds it");
        assert_eq!(queue.pause_of(&[8; 32]), None);
        assert_eq!(runs.load(Ordering::SeqCst), MAX_FAILURES as usize);
    }

    /// A joiner's seat prewarm queues behind the submissions frames wait on
    /// and the vote-time warm-ups, ahead of arrivals. Past the bounds it takes
    /// an arrival's room but never a warm-up's or a frame's, which take the
    /// newest seat prewarm's room in turn; past its own bound it is refused,
    /// to be offered again. An arrival it offers moves up to it.
    #[test]
    fn seat_prewarms_queue_behind_frames_and_warm_ups_and_never_push_them_out() {
        let queue = warm_queue(4, 1 << 20, 8);
        let runs = Arc::new(AtomicUsize::new(0));
        let ok = || job(&runs, verified());
        let seat = |queue: &Arc<AdmissionQueue>, run: &SeatRun, digest: [u8; 32], frame: u64| {
            queue.offer_seat(digest, 10, 1, ok(), run, frame)
        };
        let run = queue.begin_seat_prewarm(b"shard");
        assert!(queue.offer([0xa1; 32], 10, 1, ok(), false));
        assert_eq!(seat(&queue, &run, [0x51; 32], 211), SeatOffer::Queued);
        assert!(queue.offer_warmup([1; 32], 10, 1, ok(), b"live", 5));
        assert!(queue.offer([0xf1; 32], 10, 1, ok(), true));
        assert_eq!(
            order(&queue),
            vec![[0xf1; 32], [1; 32], [0x51; 32], [0xa1; 32]],
            "TAG-SEAT-AHEAD: a seat prewarm goes behind frames and warm-ups, ahead of arrivals"
        );
        assert_eq!(
            seat(&queue, &run, [0x52; 32], 212),
            SeatOffer::Queued,
            "a seat prewarm takes an arrival's room"
        );
        assert_eq!(
            seat(&queue, &run, [0x53; 32], 213),
            SeatOffer::Full,
            "TAG-WARM-PUSHED: a seat prewarm took a warm-up's room"
        );
        assert!(
            queue.pending(&[1; 32]) && queue.pending(&[0xf1; 32]),
            "TAG-WARM-PUSHED: a seat prewarm pushed out a warm-up or a frame's submission"
        );
        assert_eq!(seat(&queue, &run, [0x52; 32], 212), SeatOffer::Pending);
        assert!(queue.offer_warmup([2; 32], 10, 1, ok(), b"live", 5));
        assert_eq!(
            order(&queue),
            vec![[0xf1; 32], [1; 32], [2; 32], [0x51; 32]],
            "a warm-up takes the newest seat prewarm's room"
        );
        assert!(queue.offer([0xf2; 32], 10, 1, ok(), true));
        assert_eq!(
            order(&queue),
            vec![[0xf1; 32], [0xf2; 32], [1; 32], [2; 32]]
        );
        assert_eq!(queue.stats().seat_prewarms_dropped, 2);
        while queue.run_one() {}

        let queue = warm_queue(256, 1 << 20, 8);
        let run = queue.begin_seat_prewarm(b"shard");
        for n in 0..MAX_SEAT_PREWARMS {
            assert_eq!(
                seat(&queue, &run, [n as u8; 32], n as u64 + 1),
                SeatOffer::Queued
            );
        }
        assert_eq!(
            seat(&queue, &run, [0xee; 32], 999),
            SeatOffer::Full,
            "TAG-SEAT-UNBOUNDED: {} seat prewarms queued past the seat bound",
            MAX_SEAT_PREWARMS + 1
        );
        assert!(queue.offer_warmup([0xd1; 32], 10, 1, ok(), b"live", 5));
        assert!(queue.offer([0xa1; 32], 10, 1, ok(), false));
        assert!(queue.offer([0xa2; 32], 10, 1, ok(), false));
        assert!(queue.run_one() && queue.run_one());
        assert_eq!(seat(&queue, &run, [0xa2; 32], 999), SeatOffer::Pending);
        assert_eq!(
            queue.queued_ahead(&[0xa2; 32]),
            queue.queued_ahead(&[0xa1; 32]).map(|ahead| ahead - 1),
            "an arrival offered as a seat prewarm moves up to them"
        );
    }

    /// A seat prewarm is dropped once its shard materialized its frame, and
    /// later offers of such a frame refused; ending a shard's prewarm drops
    /// what it still queued, but not another shard's, nor one a frame now
    /// waits on.
    #[test]
    fn seat_prewarms_end_with_their_prewarm_or_once_their_frame_materialized() {
        let queue = warm_queue(16, 1 << 20, 8);
        let runs = Arc::new(AtomicUsize::new(0));
        let ok = || job(&runs, verified());
        let (a, b) = (
            queue.begin_seat_prewarm(b"a"),
            queue.begin_seat_prewarm(b"b"),
        );
        for (digest, run, frame) in [
            ([5; 32], &a, 5),
            ([6; 32], &a, 6),
            ([7; 32], &a, 7),
            ([0xb5; 32], &b, 5),
        ] {
            assert_eq!(
                queue.offer_seat(digest, 10, 1, ok(), run, frame),
                SeatOffer::Queued
            );
        }
        queue.end_warmups(b"a", 6);
        assert_eq!(
            order(&queue),
            vec![[7; 32], [0xb5; 32]],
            "TAG-MATERIALIZED-KEPT: seat prewarms of frames their shard materialized stayed queued"
        );
        assert_eq!(
            queue.offer_seat([8; 32], 10, 1, ok(), &a, 6),
            SeatOffer::Refused
        );
        assert!(!queue.offer([0xb5; 32], 10, 1, ok(), true));
        assert_eq!(
            queue.end_seat_prewarm(&a),
            1,
            "TAG-NOT-ENDED-QUEUE: an ended seat prewarm left its submissions queued"
        );
        assert_eq!(queue.end_seat_prewarm(&b), 0);
        assert_eq!(order(&queue), vec![[0xb5; 32]]);
        while queue.run_one() {}
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(queue.stats().seat_prewarms_dropped, 3);
    }

    /// A fetch caught between its prewarm's end and its abort, mid offer
    /// loop or mid held retry, offers on: from the end its offers are
    /// refused, checked under the queue's lock, and one of its submissions
    /// verifying at the end, its worker busy, does not go back to the queue.
    /// The shard's next prewarm queues again.
    #[test]
    fn an_ended_seat_prewarm_queues_nothing_more() {
        let queue = warm_queue(16, 1 << 20, 8);
        let runs = Arc::new(AtomicUsize::new(0));
        let ok = || job(&runs, verified());
        let run = queue.begin_seat_prewarm(b"a");
        assert_eq!(
            queue.offer_seat([1; 32], 10, 1, ok(), &run, 5),
            SeatOffer::Queued
        );
        assert_eq!(queue.end_seat_prewarm(&run), 1);
        assert_eq!(
            queue.offer_seat([2; 32], 10, 1, ok(), &run, 6),
            SeatOffer::Refused,
            "TAG-QUEUED-AFTER-END: a seat prewarm's offer after its end was not refused"
        );
        assert!(
            order(&queue).is_empty(),
            "TAG-QUEUED-AFTER-END: an ended seat prewarm queued {} submissions",
            order(&queue).len()
        );

        let busy_run = queue.begin_seat_prewarm(b"a");
        let (ending, ended) = (Arc::downgrade(&queue), busy_run.clone());
        let ends: AdmissionJob = Arc::new(move || {
            if let Some(queue) = ending.upgrade() {
                queue.end_seat_prewarm(&ended);
            }
            busy()
        });
        assert_eq!(
            queue.offer_seat([3; 32], 10, 1, ends, &busy_run, 5),
            SeatOffer::Queued
        );
        assert!(queue.run_one());
        assert!(
            order(&queue).is_empty() && !queue.pending(&[3; 32]),
            "TAG-QUEUED-AFTER-END: a submission verifying as its seat prewarm ended went back to \
             the queue"
        );

        let next = queue.begin_seat_prewarm(b"a");
        assert_eq!(
            queue.offer_seat([4; 32], 10, 1, ok(), &next, 5),
            SeatOffer::Queued
        );
        assert_eq!(
            queue.offer_seat([5; 32], 10, 1, ok(), &run, 5),
            SeatOffer::Refused,
            "TAG-QUEUED-AFTER-END: an ended run's offer queued once the shard's next began"
        );
        while queue.run_one() {}
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    /// A seat prewarm the queue has no room for is offered again later,
    /// once a second while a fetch waited for room: each refusal is no
    /// drop, so the summary's dropped counts only what left the queue.
    #[test]
    fn a_seat_prewarm_refused_for_room_counts_as_no_drop() {
        let queue = warm_queue(2, 1 << 20, 8);
        let runs = Arc::new(AtomicUsize::new(0));
        let ok = || job(&runs, verified());
        assert!(queue.offer([0xf1; 32], 10, 1, ok(), true));
        assert!(queue.offer_warmup([1; 32], 10, 1, ok(), b"live", 5));
        let run = queue.begin_seat_prewarm(b"a");
        let offers = 20;
        for _ in 0..offers {
            assert_eq!(
                queue.offer_seat([0x51; 32], 10, 1, ok(), &run, 5),
                SeatOffer::Full
            );
        }
        let stats = queue.stats();
        assert_eq!(
            (
                stats.dropped,
                stats.seat_prewarms,
                stats.seat_prewarms_dropped
            ),
            (0, 0, 0),
            "TAG-REFUSALS-DROPPED: {offers} offers of one seat prewarm the full queue refused \
             counted as drops"
        );
        while queue.run_one() {}
        assert_eq!(runs.load(Ordering::SeqCst), 2);
    }

    /// A warm-up still queued after its time to live is dropped; offered
    /// again (a newer proposal) it is queued afresh.
    #[test]
    fn a_warm_up_past_its_time_to_live_is_dropped() {
        let ttl = Duration::from_secs(1);
        let queue = AdmissionQueue::build(16, 1 << 20, FAILURE_ENTRIES, 8, ttl, false);
        let runs = Arc::new(AtomicUsize::new(0));
        assert!(queue.offer_warmup([1; 32], 10, 1, job(&runs, verified()), b"a", 5));
        assert!(queue.pending(&[1; 32]));
        std::thread::sleep(ttl + Duration::from_millis(200));
        assert!(!queue.run_one(), "an expired warm-up was verified");
        assert!(!queue.pending(&[1; 32]));
        assert_eq!(queue.stats().warmups_dropped, 1);
        assert!(queue.offer_warmup([1; 32], 10, 1, job(&runs, verified()), b"a", 5));
        assert!(queue.run_one());
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    /// A warm-up that finds the worker busy is retried a bounded number of
    /// times, like an arrival, while a submission a frame waits on is
    /// retried first until a slot frees; only the latter verifies as a
    /// frame's, taking any node-wide worker slot.
    #[test]
    fn a_busy_warm_up_is_retried_a_bounded_number_of_times_and_runs_as_background() {
        let queue = warm_queue(16, 1 << 20, 8);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recording = |digest: u8, counts: PreverifyCounts| -> AdmissionJob {
            let seen = seen.clone();
            Arc::new(move || {
                seen.lock().unwrap().push((digest, verifying_for_frame()));
                counts
            })
        };
        assert!(queue.offer_warmup([1; 32], 10, 1, recording(1, busy()), b"a", 5));
        assert!(queue.offer([0xa1; 32], 10, 1, recording(0xa1, verified()), false));
        while queue.run_one() {}
        assert!(!queue.pending(&[1; 32]));
        let seen_warm: Vec<_> = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(d, _)| *d == 1)
            .copied()
            .collect();
        assert_eq!(seen_warm, vec![(1, false); MAX_ATTEMPTS as usize]);
        assert!(!verifying_for_frame());
        seen.lock().unwrap().clear();
        let left = Arc::new(AtomicUsize::new(MAX_ATTEMPTS as usize + 2));
        let frame: AdmissionJob = {
            let (seen, left) = (seen.clone(), left.clone());
            Arc::new(move || {
                seen.lock().unwrap().push((0xf1, verifying_for_frame()));
                if left.fetch_sub(1, Ordering::SeqCst) > 1 {
                    busy()
                } else {
                    verified()
                }
            })
        };
        assert!(queue.offer_warmup([0xf1; 32], 10, 1, frame, b"a", 6));
        // The frame of the warm-up finalized and waits on it.
        assert!(!queue.offer([0xf1; 32], 10, 1, recording(0, verified()), true));
        while queue.run_one() {}
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(0xf1, true); MAX_ATTEMPTS as usize + 2]
        );
        assert!(!queue.pending(&[0xf1; 32]));
    }

    /// A submission's arrival keeps when it first reached this node and the
    /// furthest it got on any of its shards; the log forgets its oldest
    /// entries past its bound.
    #[test]
    fn the_arrival_log_keeps_the_first_arrival_and_the_furthest_verdict() {
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(5);
        let mut log = ArrivalLog::new(3);
        log.note([1; 32], ArrivalVerdict::OverShare, t0);
        log.note([1; 32], ArrivalVerdict::Queued, later);
        log.note([1; 32], ArrivalVerdict::NotCollected, later);
        let (at, verdict) = log.get(&[1; 32]).expect("the arrival is remembered");
        assert_eq!(at, t0, "the first arrival's time is kept");
        assert_eq!(
            verdict,
            ArrivalVerdict::Queued,
            "the furthest verdict is kept"
        );
        for tag in 2..=4 {
            log.note([tag; 32], ArrivalVerdict::OverBudget, later);
        }
        assert_eq!(log.len(), 3, "the arrival log is bounded");
        assert!(log.get(&[1; 32]).is_none(), "the oldest entry went first");
        assert!(log.get(&[4; 32]).is_some());
    }

    /// The `bundles` of a frame waiting on proofs name, for each of the first
    /// four, when it first reached this node and what became of it, or that
    /// it never arrived here; the rest are counted.
    #[test]
    fn a_waiting_frame_names_when_its_bundles_arrived_and_their_verdicts() {
        let now = Instant::now();
        note_arrival(
            [0x9a; 32],
            ArrivalVerdict::OverShare,
            now - Duration::from_secs(312),
        );
        note_arrival([0x9b; 32], ArrivalVerdict::OverBudget, now);
        let mut digests = vec![[0x9a; 32], [0xee; 32], [0x9b; 32]];
        assert_eq!(
            describe_waiting(&digests, now),
            "9a9a9a9a seen 312 s ago (undesignated, over its share); eeeeeeee not seen arriving; \
             9b9b9b9b seen 0 s ago (over budget)",
            "the bundles line names each arrival"
        );
        digests.extend([[0xe1; 32], [0xe2; 32], [0xe3; 32]]);
        let line = describe_waiting(&digests, now);
        assert!(
            line.ends_with("e1e1e1e1 not seen arriving; +2 more"),
            "the bundles line is bounded: {line}"
        );
        assert_eq!(
            line.matches(" s ago (").count(),
            2,
            "two of the bundles were seen: {line}"
        );
    }

    /// A proof wait of `slots` (configured, count, automatic) with the
    /// queue and refusal given.
    fn proof_wait_of(
        slots: Option<(bool, usize, Option<usize>)>,
        verifying: usize,
        queued_ahead: usize,
        busy: bool,
    ) -> ProofQueueWait {
        ProofQueueWait {
            verifying,
            threads: background_threads(slots.map(|(_, slots, _)| slots)),
            queued: queued_ahead,
            queued_ahead,
            busy,
            slots: slots.map(|(configured, slots, automatic)| WorkerSlots {
                slots,
                configured,
                automatic,
            }),
        }
    }

    /// A `proofWorker.maxConcurrent` below the count this process would
    /// size itself to with `maxConcurrent` unset is the one setting a proof
    /// wait's check names: this process uses up to that many of the node's
    /// shared slots. A node with two configured slots on 128 CPUs warned
    /// 846 times naming only memory (mainnet, 2026-11-22).
    #[test]
    fn a_proof_wait_check_names_a_configured_slot_count_below_the_processs() {
        let wait = proof_wait_of(Some((true, 2, Some(16))), 1, 21, false);
        assert_eq!(
            wait.check().as_deref(),
            Some(
                "proofWorker.maxConcurrent=2 is below the 16 this process would size itself to \
                 with maxConcurrent unset; this process uses up to 2 of the node's shared slots; \
                 unset it or raise it toward 16 (keep maxConcurrent x nativeThreads within the \
                 CPUs)"
            ),
            "configured_below_unnamed"
        );
        assert_eq!(
            wait.to_string(),
            format!(
                "queue verifying 1 of 1, 21 queued, 21 ahead; proof_slots 2 \
                 (proofWorker.maxConcurrent, automatic 16); {}",
                wait.check().unwrap()
            ),
            "configured_below_unshown"
        );
    }

    /// Every other proof wait has no check: an automatic count, a
    /// configured one at or above this process's, or an unknown one.
    #[test]
    fn a_proof_wait_has_no_check_unless_configured_below_the_processs() {
        for (case, slots) in [
            ("automatic", Some((false, 16, Some(16)))),
            (
                "automatic below its own reading",
                Some((false, 2, Some(16))),
            ),
            ("configured at this process's", Some((true, 16, Some(16)))),
            (
                "configured above this process's",
                Some((true, 32, Some(16))),
            ),
            ("this process's count unknown", Some((true, 2, None))),
            ("no worker built", None),
        ] {
            let wait = proof_wait_of(slots, 1, 21, false);
            assert_eq!(wait.check(), None, "check_without_a_setting ({case})");
            assert!(
                !wait.to_string().contains("maxConcurrent="),
                "check_without_a_setting ({case}): {wait}"
            );
        }
    }

    /// A busy refusal is named by one fixed sentence listing every source
    /// of the worker client's busy refusal (no slot came free in the wait,
    /// the waiter list was full, memory admission refused) and claiming no
    /// state; a wait that was not refused names none.
    #[test]
    fn a_busy_proof_wait_names_every_source_of_the_refusal() {
        for slots in [Some((true, 2, Some(16))), Some((false, 16, Some(16))), None] {
            let busy = proof_wait_of(slots, 0, 0, true);
            assert_eq!(
                busy.refusal(),
                Some(
                    "the proof worker refused admission: no slot came free in the wait, the \
                     slot waiter list was full, or memory admission refused"
                ),
                "busy_refusal_misnamed"
            );
            assert!(
                busy.to_string().ends_with(PROOF_WORKER_REFUSAL),
                "busy_refusal_unshown: {busy}"
            );
            let verifying = proof_wait_of(slots, 0, 0, false);
            assert_eq!(verifying.refusal(), None, "refusal_without_busy");
            assert!(
                !verifying.to_string().contains("refused"),
                "refusal_without_busy: {verifying}"
            );
        }
    }

    /// A proof wait's check is the same whatever this process's queue
    /// holds and whether the worker refused the frame busy: neither shows
    /// what holds the frame (the slots are shared with the node's other
    /// processes; a refusal has several sources), so the check infers no
    /// cause from them.
    #[test]
    fn a_proof_wait_check_is_the_same_whatever_the_queue_holds_or_the_worker_refused() {
        for slots in [
            Some((true, 2, Some(16))),
            Some((false, 16, Some(16))),
            Some((true, 3, None)),
            None,
        ] {
            let check = proof_wait_of(slots, 0, 0, false).check();
            for verifying in [0, 1, 15] {
                for queued_ahead in [0, 21] {
                    for busy in [false, true] {
                        assert_eq!(
                            proof_wait_of(slots, verifying, queued_ahead, busy).check(),
                            check,
                            "check_infers_a_cause: slots {slots:?}, verifying {verifying}, \
                             queued_ahead {queued_ahead}, busy {busy}"
                        );
                    }
                }
            }
        }
    }
}
