//! The GLOBAL proof lane: confidential proofs of GLOBAL messages verified
//! off the GLOBAL execution lease, before a leader of this node carries them.
//!
//! A leader carries a GLOBAL message with confidential operations only once
//! this node verified its proofs and their settlement margin passed
//! ([`GlobalProofLane::standing`]); until then it holds the message and
//! offers it here. Verifying under the lease held votes and proposals for a
//! verification's whole length (60 s or more per proof).
//!
//! Offers come in two classes:
//! - **P**: submitted by gRPC from an active prover. One queue per prover,
//!   [`Q_P`] deep, served round-robin; a prover any of whose offers was
//!   rejected waits behind the others for [`BACK_TIER`].
//! - **O**: everything else (gossip, other submitters, a leader's hold).
//!   Served in uniformly random order; when full, a random O entry makes
//!   room. An O entry never displaces a P entry.
//!
//! When both classes have work their turns alternate. Each digest gets one
//! turn ([`TURNED_ENTRIES`]), whatever the verdict cache holds, unless it
//! was accepted (an accepted digest's verdict may be evicted from the cache
//! before a leader carries it: it is verified again).
//!
//! An accepted digest waits in the Held set until a frame carries it, the
//! collector drops it, the worker released it, or [`HELD_LIMIT`] past its
//! margin; while held, the collector keeps it past its retention window
//! ([`GlobalProofLane::retains_digest`]), as it keeps pending digests. So it keeps
//! a digest another path verified that a leader here held back for its
//! margin, until the same events; that set is bounded like the Held set.
//!
//! Margins count per operation: one sent again in another bundle has the
//! wait of its first. Full, the waiting set takes a bundle of another
//! operation in place of one of the operation that fills most of it, so
//! bundles around one verified operation, which cost their sender nothing,
//! push no other out. Filled by that many different operations, each with a
//! proof of its own, it keeps no more: a bundle it then has no room for
//! rides at once unless it was itself offered here first
//! ([`GlobalProofLane::settlement_of`]).
//!
//! Bound for a P-class message at position p of its prover's queue, with
//! N_P other provers queued and K_g lane threads ([`lane_threads`]):
//! `ceil(p * (N_P + 1) / K_g) * 2 * v_max + v_h`, v_max the longest turn
//! (174 s, a 4-input transfer) and v_h its own; then `SETTLE_MARGIN` times
//! its wait and a leader rotation. A burst of 4 from one prover at K_g = 1
//! settles within 4 * 348 + 71 = 1463 s, plus 348 s per other prover
//! queued (each flooding seat adds at most one turn ahead per round).

use crate::admission_verify::{background_threads, digest};
use quil_execution::manager::{
    ConfidentialStanding, ExecutingFrame, PreverifyCounts, PreverifyPacing,
};
use quil_execution::ExecutionEngineManager;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// Pending (queued or verifying) digests, both classes together.
pub const MAX_PENDING: usize = 256;
pub const MAX_PENDING_BYTES: usize = 64 << 20;
/// Accepted digests not yet carried.
pub const MAX_HELD: usize = 256;
pub const MAX_HELD_BYTES: usize = 64 << 20;
/// Operations of one unverified bundle whose first offer is remembered; a
/// bundle of more costs its sender as many proofs to verify.
const OFFERED_OPERATIONS: usize = 64;
/// Entries one prover may queue.
pub const Q_P: usize = 8;
/// How long a prover whose offer was rejected waits behind the others.
pub const BACK_TIER: Duration = Duration::from_secs(600);
/// Digests remembered as turned (32 B each).
pub const TURNED_ENTRIES: usize = 8192;
/// Settlement stamps kept: one per verified operation, made at its verdict,
/// so neither an unverified offer nor another bundle of a stamped operation
/// evicts one.
pub const SETTLE_ENTRIES: usize = 4096;
/// A verdict rides once `SETTLE_MARGIN` times its verification time passed
/// since its first offer here: members that verified on arrival had as
/// long.
pub const SETTLE_MARGIN: u32 = 2;
/// How long a held digest stays exempt from retention after its margin
/// passed: any leader of this build carries it at its next turn.
pub const HELD_LIMIT: Duration = Duration::from_secs(600);
/// Worker failures after which a digest is released.
pub const MAX_FAILURES: u8 = 3;
const FAILURE_ENTRIES: usize = 1024;
const BUSY_PAUSE: Duration = Duration::from_secs(1);
const SUMMARY_INTERVAL: Duration = Duration::from_secs(600);

/// Lane threads: half the background verification threads, at least one.
pub fn lane_threads(concurrency: Option<usize>) -> usize {
    (background_threads(concurrency) / 2).max(1)
}

/// What one verification found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaneVerdict {
    Accepted,
    Rejected,
    /// The worker failed it (counted toward release).
    Failed,
    /// No worker slot came free.
    Busy,
    /// Current state refuses it before its proof: nothing was verified, and
    /// it is offered again once state stops refusing it.
    Refused,
}

pub type LaneJob = Arc<dyn Fn() -> LaneVerdict + Send + Sync>;

/// Who sent an offer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Sender {
    /// An active prover, by address, that submitted it by gRPC.
    Prover(Vec<u8>),
    /// Anyone else.
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    O,
    P,
}

/// What became of an offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offered {
    Queued,
    /// Already queued or verifying (its class may have improved).
    Pending,
    /// Accepted and held.
    Held,
    /// It had its turn and was not accepted.
    Turned,
    Released,
    /// Its prover's queue is full: retry later.
    ProverFull,
    /// The lane is full of entries it does not displace.
    Full,
    /// Larger than the byte bound alone.
    TooLarge,
}

impl Offered {
    /// Whether it is queued, verifying or accepted here now.
    pub fn taken(self) -> bool {
        matches!(self, Self::Queued | Self::Pending | Self::Held)
    }
}

/// A digest's standing for a leader whose verdict cache accepted it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    /// Its margin passed: it rides.
    Settled,
    /// Accepted too recently here: held until its margin passes.
    Unsettled,
}

struct Entry {
    class: Class,
    bytes: usize,
    /// Its confidential operations, [`OFFERED_OPERATIONS`] at most.
    operations: Vec<[u8; 32]>,
    job: LaneJob,
    /// Provers that submitted it, in order.
    provers: Vec<Vec<u8>>,
    verifying: bool,
    /// When it was first offered here: its stamp's start at a verdict.
    offered: Instant,
    /// Turns that found no worker slot, and when the first did.
    busy: u32,
    busy_since: Option<Instant>,
}

#[derive(Clone, Copy)]
struct Stamp {
    queued: Instant,
    settled: Option<Instant>,
    /// The bundle whose first offer `queued` is; `None` when the lane only
    /// forgot one that may have been it ([`State::lost_offer`]).
    bundle: Option<[u8; 32]>,
}

impl Stamp {
    fn margin_at(&self) -> Option<Instant> {
        self.settled.map(|settled| {
            self.queued + settled.saturating_duration_since(self.queued) * SETTLE_MARGIN
        })
    }
}

struct HeldEntry {
    class: Class,
    bytes: usize,
    operations: Vec<[u8; 32]>,
    since: Instant,
}

/// A bundle kept until its margin passed.
struct Waiting {
    bytes: usize,
    operations: Vec<[u8; 32]>,
    /// The operation it is counted under: of its own, the one fewest others
    /// were counted under when it came.
    counted: [u8; 32],
}

/// What the waiting set does with a bundle that must wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Room {
    Kept,
    /// It is full, this bundle's operation filling no less of it than any.
    BehindItsOwn,
    /// Other operations alone fill it.
    BehindOthers,
}

/// An evicted O digest's first offer here.
struct FirstOffer {
    offered: Instant,
    operations: Vec<[u8; 32]>,
}

/// Counts since the last summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LaneStats {
    pub offered_p: usize,
    pub offered_o: usize,
    pub turns_p: usize,
    pub turns_o: usize,
    pub accepted: usize,
    pub rejected: usize,
    pub failed: usize,
    /// Turns that ended with current state refusing the operation.
    pub refused_by_state: usize,
    /// Turns that found no worker slot (requeued).
    pub busy: usize,
    /// Entries whose busy wait ended with a verdict.
    pub busy_ended: usize,
    /// The longest of those waits, and the most busy turns one took.
    pub busy_wait_max_secs: u64,
    pub busy_turns_max: u32,
    pub released: usize,
    pub evicted_o: usize,
    pub refused_full: usize,
    pub refused_prover_full: usize,
    pub refused_turned: usize,
    pub held_evicted: usize,
    pub held_refused: usize,
    pub held_carried: usize,
    pub held_gone: usize,
    pub held_expired: usize,
    pub demoted: usize,
}

struct State {
    entries: HashMap<[u8; 32], Entry>,
    bytes: usize,
    /// Prover address → its queued digests, oldest first.
    fifos: HashMap<Vec<u8>, VecDeque<[u8; 32]>>,
    /// Provers in round-robin order.
    rotation: VecDeque<Vec<u8>>,
    /// Prover → when its back-tier wait ends.
    back: HashMap<Vec<u8>, Instant>,
    /// Queued O-class digests.
    others: Vec<[u8; 32]>,
    /// Whether the next turn, when both classes have work, is P's.
    p_next: bool,
    turned: HashSet<[u8; 32]>,
    turned_order: VecDeque<[u8; 32]>,
    /// By operation.
    stamps: HashMap<[u8; 32], Stamp>,
    stamp_order: VecDeque<[u8; 32]>,
    /// Evicted O digests → their first offer here: their margin's start,
    /// offered again or not ([`SETTLE_ENTRIES`] newest evictions).
    first_offers: HashMap<[u8; 32], FirstOffer>,
    first_offer_order: VecDeque<[u8; 32]>,
    /// The earliest and latest first offer, of a digest whose margin had
    /// not passed, forgotten to make room ([`Self::note_lost`]).
    lost: Option<(Instant, Instant)>,
    held: HashMap<[u8; 32], HeldEntry>,
    held_order: VecDeque<[u8; 32]>,
    held_bytes: usize,
    /// Digests [`GlobalProofLane::settlement_of`] held back, oldest last
    /// in `waiting_order`.
    waiting: HashMap<[u8; 32], Waiting>,
    waiting_order: VecDeque<[u8; 32]>,
    waiting_bytes: usize,
    failures: HashMap<[u8; 32], u8>,
    failure_order: VecDeque<[u8; 32]>,
    threads: usize,
    target_threads: usize,
    rng: StdRng,
    window: LaneStats,
    summarized: Option<Instant>,
}

impl State {
    /// A digest first offered at `offered` was forgotten before its margin
    /// passed: anyone can force that with offers nobody verified.
    fn note_lost(&mut self, offered: Instant) {
        self.lost = Some(match self.lost {
            Some((first, last)) if offered.saturating_duration_since(last) < HELD_LIMIT => {
                (first.min(offered), last.max(offered))
            }
            _ => (offered, offered),
        });
    }

    /// The first offer a digest unknown here is given at `now`: the earliest
    /// forgotten one it may have had, at most [`HELD_LIMIT`] ago. `None`:
    /// none was forgotten that lately, so it was never offered here or had
    /// its margin.
    fn lost_offer(&self, now: Instant) -> Option<Instant> {
        let (first, last) = self.lost?;
        if now.saturating_duration_since(last) >= HELD_LIMIT {
            return None;
        }
        let bound = now.checked_sub(HELD_LIMIT).unwrap_or(first);
        Some(first.max(bound))
    }

    /// The earliest first offer known here of each of `operations`, in any
    /// bundle, and that bundle.
    fn known_offers(
        &self,
        operations: &HashSet<[u8; 32]>,
    ) -> HashMap<[u8; 32], (Instant, [u8; 32])> {
        let pending = self
            .entries
            .iter()
            .map(|(bundle, entry)| (bundle, entry.offered, &entry.operations));
        let evicted = self
            .first_offers
            .iter()
            .map(|(bundle, first)| (bundle, first.offered, &first.operations));
        let mut known: HashMap<[u8; 32], (Instant, [u8; 32])> = HashMap::new();
        for (bundle, offered, of) in pending.chain(evicted) {
            for operation in of.iter().filter(|o| operations.contains(*o)) {
                let first = known.entry(*operation).or_insert((offered, *bundle));
                if offered < first.0 {
                    *first = (offered, *bundle);
                }
            }
        }
        known
    }

    /// When the last margin of `operations` passes; `None` when none is
    /// stamped with a verdict.
    fn margin_of(&self, operations: &[[u8; 32]]) -> Option<Instant> {
        operations
            .iter()
            .filter_map(|operation| self.stamps.get(operation)?.margin_at())
            .max()
    }

    /// Whether `digest` was itself offered here before the verdicts of
    /// `operations`.
    fn offered_itself(&self, digest: &[u8; 32], operations: &[[u8; 32]]) -> bool {
        self.entries.contains_key(digest)
            || self.first_offers.contains_key(digest)
            || operations.iter().any(|operation| {
                self.stamps
                    .get(operation)
                    .is_some_and(|stamp| stamp.bundle == Some(*digest))
            })
    }

    /// Whether an unfinished margin of `operations` at `now` starts at a first
    /// offer known here, of any bundle.
    fn waits_for_known(&self, operations: &[[u8; 32]], now: Instant) -> bool {
        operations.iter().any(|operation| {
            self.stamps.get(operation).is_some_and(|stamp| {
                stamp.bundle.is_some() && stamp.margin_at().is_some_and(|at| now < at)
            })
        })
    }

    /// Keep unsettled `digest` for its margin. Full, the set gives it the
    /// place of the newest bundles counted under the operation that fills
    /// most of it, while that is more than its own fills with it.
    fn wait_for_margin(&mut self, digest: [u8; 32], bytes: usize, operations: &[[u8; 32]]) -> Room {
        if self.held.contains_key(&digest) || self.waiting.contains_key(&digest) {
            return Room::Kept;
        }
        loop {
            let over_count = self.waiting.len() >= MAX_HELD;
            let over_bytes = self.waiting_bytes.saturating_add(bytes) > MAX_HELD_BYTES;
            let mut filled: HashMap<[u8; 32], (usize, usize)> = HashMap::new();
            for waiting in self.waiting.values() {
                let (count, size) = filled.entry(waiting.counted).or_default();
                *count += 1;
                *size += waiting.bytes;
            }
            let of = |operation: &[u8; 32]| filled.get(operation).copied().unwrap_or_default();
            let counted = operations.iter().copied().min_by_key(|o| of(o));
            let counted = counted.unwrap_or(digest);
            let own = of(&counted);
            if !over_count && !over_bytes {
                self.waiting.insert(
                    digest,
                    Waiting {
                        bytes,
                        operations: operations.to_vec(),
                        counted,
                    },
                );
                self.waiting_order.push_back(digest);
                self.waiting_bytes += bytes;
                return Room::Kept;
            }
            crate::bounded_warn::note_full(
                "GLOBAL proof lane waiting digests",
                MAX_HELD,
                "more bundles verified elsewhere wait for their margin than it keeps: those of the operation with most go first, others ride without the wait",
            );
            // By count first: making room there frees bytes too.
            let share = |&(count, size): &(usize, usize)| if over_count { count } else { size };
            let with_it = share(&(own.0 + 1, own.1.saturating_add(bytes)));
            let most = filled.iter().max_by_key(|(_, f)| share(f));
            let most = most.filter(|(_, f)| share(f) > with_it).map(|(o, _)| *o);
            let newest = most.and_then(|most| {
                let mut newest = self.waiting_order.iter().rev();
                newest
                    .find(|d| self.waiting.get(*d).is_some_and(|w| w.counted == most))
                    .copied()
            });
            match newest {
                Some(newest) => self.end_waiting(&newest),
                None if own.0 > 0 => return Room::BehindItsOwn,
                None => return Room::BehindOthers,
            }
        }
    }

    fn end_waiting(&mut self, digest: &[u8; 32]) {
        if let Some(gone) = self.waiting.remove(digest) {
            self.waiting_order.retain(|d| d != digest);
            self.waiting_bytes -= gone.bytes;
        }
    }
}

/// The lane ([`global`] for this process's).
pub struct GlobalProofLane {
    state: Mutex<State>,
    wake: Condvar,
    spawn: bool,
}

impl GlobalProofLane {
    /// A lane whose random choices follow `seed`; `spawn`: offers start
    /// its threads (tests drive it by hand with [`Self::run_one`]).
    pub fn new(seed: u64, spawn: bool) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                entries: HashMap::new(),
                bytes: 0,
                fifos: HashMap::new(),
                rotation: VecDeque::new(),
                back: HashMap::new(),
                others: Vec::new(),
                p_next: true,
                turned: HashSet::new(),
                turned_order: VecDeque::new(),
                stamps: HashMap::new(),
                stamp_order: VecDeque::new(),
                first_offers: HashMap::new(),
                first_offer_order: VecDeque::new(),
                lost: None,
                held: HashMap::new(),
                held_order: VecDeque::new(),
                held_bytes: 0,
                waiting: HashMap::new(),
                waiting_order: VecDeque::new(),
                waiting_bytes: 0,
                failures: HashMap::new(),
                failure_order: VecDeque::new(),
                threads: 0,
                target_threads: 1,
                rng: StdRng::seed_from_u64(seed),
                window: LaneStats::default(),
                summarized: None,
            }),
            wake: Condvar::new(),
            spawn,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Run up to `threads` verifications at once; started with the next
    /// offer. These threads are the lane's own: frame, warm-up and seat
    /// work on the admission queue never takes them.
    pub fn set_threads(&self, threads: usize) {
        self.lock().target_threads = threads.clamp(1, 64);
    }

    /// Queue `digest`'s verification (`job`, of the confidential
    /// `operations` in its `bytes`, by identity) from `sender`.
    pub fn offer(
        self: &Arc<Self>,
        digest: [u8; 32],
        bytes: usize,
        mut operations: Vec<[u8; 32]>,
        job: LaneJob,
        sender: Sender,
    ) -> Offered {
        operations.truncate(OFFERED_OPERATIONS);
        let now = Instant::now();
        let mut state = self.lock();
        let class = match sender {
            Sender::Prover(_) => Class::P,
            Sender::Other => Class::O,
        };
        match class {
            Class::P => state.window.offered_p += 1,
            Class::O => state.window.offered_o += 1,
        }
        if state.failures.get(&digest).copied().unwrap_or(0) >= MAX_FAILURES {
            return Offered::Released;
        }
        let settled = |operation: &[u8; 32]| {
            let stamp = state.stamps.get(operation);
            stamp.is_some_and(|s| s.settled.is_some())
        };
        if !operations.is_empty() && operations.iter().all(settled) {
            // Accepted here, offered again: its cached verdict is gone. A
            // valid proof costs no flood a turn; it is verified again.
            state.turned.remove(&digest);
        }
        if bytes > MAX_PENDING_BYTES {
            state.window.refused_full += 1;
            return Offered::TooLarge;
        }
        if state.entries.contains_key(&digest) {
            Self::improve(&mut state, digest, &sender);
            return Offered::Pending;
        }
        if state.turned.contains(&digest) {
            state.window.refused_turned += 1;
            return Offered::Turned;
        }
        if let Sender::Prover(prover) = &sender {
            if state.fifos.get(prover).is_some_and(|f| f.len() >= Q_P) {
                state.window.refused_prover_full += 1;
                return Offered::ProverFull;
            }
        }
        while state.entries.len() >= MAX_PENDING || state.bytes + bytes > MAX_PENDING_BYTES {
            if state.others.is_empty() {
                state.window.refused_full += 1;
                return Offered::Full;
            }
            let others = state.others.len();
            let at = state.rng.gen_range(0..others);
            let evicted = state.others.swap_remove(at);
            if let Some(entry) = state.entries.remove(&evicted) {
                state.bytes -= entry.bytes;
                let first = FirstOffer {
                    offered: entry.offered,
                    operations: entry.operations,
                };
                Self::remember_offer(&mut state, evicted, first);
            }
            state.window.evicted_o += 1;
        }
        // An evicted digest offered again keeps its first offer: a verdict
        // another path caches meanwhile rides only after its full margin.
        let offered = state.first_offers.get(&digest).map_or(now, |f| f.offered);
        let provers = match &sender {
            Sender::Prover(prover) => vec![prover.clone()],
            Sender::Other => Vec::new(),
        };
        state.entries.insert(
            digest,
            Entry {
                class,
                bytes,
                operations,
                job,
                provers,
                verifying: false,
                offered,
                busy: 0,
                busy_since: None,
            },
        );
        state.bytes += bytes;
        match &sender {
            Sender::Prover(prover) => Self::queue_for(&mut state, prover, digest),
            Sender::Other => state.others.push(digest),
        }
        let start = if self.spawn {
            state.target_threads.saturating_sub(state.threads)
        } else {
            0
        };
        state.threads += start;
        drop(state);
        for _ in 0..start {
            let lane = self.clone();
            let spawned = std::thread::Builder::new()
                .name("global-proof-lane".into())
                .spawn(move || lane.run());
            if spawned.is_err() {
                self.lock().threads -= 1;
            }
        }
        self.wake.notify_one();
        Offered::Queued
    }

    fn queue_for(state: &mut State, prover: &[u8], digest: [u8; 32]) {
        let fifo = state.fifos.entry(prover.to_vec()).or_default();
        if !fifo.contains(&digest) {
            fifo.push_back(digest);
        }
        if !state.rotation.iter().any(|p| p == prover) {
            state.rotation.push_back(prover.to_vec());
        }
    }

    /// A pending `digest` offered again by `sender`: the best class wins,
    /// and it joins each submitting prover's queue.
    fn improve(state: &mut State, digest: [u8; 32], sender: &Sender) {
        let Sender::Prover(prover) = sender else {
            return;
        };
        let Some(entry) = state.entries.get_mut(&digest) else {
            return;
        };
        if entry.provers.contains(prover) {
            return;
        }
        entry.provers.push(prover.clone());
        let verifying = entry.verifying;
        let was = std::mem::replace(&mut entry.class, Class::P);
        if verifying {
            return;
        }
        if was == Class::O {
            state.others.retain(|d| *d != digest);
        }
        if state.fifos.get(prover).is_none_or(|f| f.len() < Q_P) {
            Self::queue_for(state, prover, digest);
        } else if was == Class::O {
            // Its prover's queue is full: it keeps its O place.
            if let Some(entry) = state.entries.get_mut(&digest) {
                entry.class = Class::O;
                entry.provers.retain(|p| p != prover);
            }
            state.others.push(digest);
        }
    }

    /// Stamp each of `operations` without a stamp: from its earliest first
    /// offer in any bundle, `own` (this bundle's, `digest`) included, else
    /// from `forgotten`; without either it stays unstamped.
    fn stamp_all(
        state: &mut State,
        digest: &[u8; 32],
        operations: &[[u8; 32]],
        own: Option<Instant>,
        forgotten: Option<Instant>,
        now: Instant,
    ) {
        let unstamped: HashSet<[u8; 32]> = operations
            .iter()
            .filter(|o| !state.stamps.contains_key(*o))
            .copied()
            .collect();
        if unstamped.is_empty() {
            return;
        }
        let known = state.known_offers(&unstamped);
        let own = own.map(|own| (own, *digest));
        for operation in unstamped {
            let first = known.get(&operation).copied().into_iter().chain(own).min();
            let Some((queued, bundle)) = first
                .map(|(queued, bundle)| (queued, Some(bundle)))
                .or(forgotten.map(|queued| (queued, None)))
            else {
                continue;
            };
            let stamp = Stamp {
                queued,
                settled: None,
                bundle,
            };
            Self::stamp(state, operation, stamp, now);
        }
    }

    fn stamp(state: &mut State, operation: [u8; 32], stamp: Stamp, now: Instant) {
        if state.stamps.insert(operation, stamp).is_none() {
            state.stamp_order.push_back(operation);
            while state.stamp_order.len() > SETTLE_ENTRIES {
                // Not one of a bundle kept here, whose wait would start
                // again, while another is left.
                let kept: HashSet<&[u8; 32]> = state
                    .held
                    .values()
                    .flat_map(|held| &held.operations)
                    .chain(state.waiting.values().flat_map(|w| &w.operations))
                    .collect();
                let at = state.stamp_order.iter().position(|o| !kept.contains(o));
                let Some(oldest) = state.stamp_order.remove(at.unwrap_or(0)) else {
                    break;
                };
                let Some(stamp) = state.stamps.remove(&oldest) else {
                    continue;
                };
                if stamp.margin_at().is_none_or(|margin| now < margin) {
                    state.note_lost(stamp.queued);
                    crate::bounded_warn::note_full(
                        "GLOBAL proof lane settlement stamps",
                        SETTLE_ENTRIES,
                        "more operations verified than it holds within one margin: one it forgot waits again, 10 minutes at most",
                    );
                }
            }
        }
    }

    /// Remember evicted `digest`'s first offer, the earliest seen.
    fn remember_offer(state: &mut State, digest: [u8; 32], offer: FirstOffer) {
        use std::collections::hash_map::Entry as Slot;
        match state.first_offers.entry(digest) {
            Slot::Occupied(mut first) => {
                if offer.offered < first.get().offered {
                    first.insert(offer);
                }
            }
            Slot::Vacant(slot) => {
                slot.insert(offer);
                state.first_offer_order.push_back(digest);
                while state.first_offer_order.len() > SETTLE_ENTRIES {
                    let Some(oldest) = state.first_offer_order.pop_front() else {
                        break;
                    };
                    let Some(first) = state.first_offers.remove(&oldest) else {
                        continue;
                    };
                    state.note_lost(first.offered);
                    crate::bounded_warn::note_full(
                        "GLOBAL proof lane first offers",
                        SETTLE_ENTRIES,
                        "a flood of unverified confidential bundles: see evicted_o in the lane's summary; bundles verified elsewhere wait 10 minutes at most",
                    );
                }
            }
        }
    }

    fn turn(state: &mut State, digest: [u8; 32]) {
        if state.turned.insert(digest) {
            state.turned_order.push_back(digest);
            while state.turned_order.len() > TURNED_ENTRIES {
                if let Some(oldest) = state.turned_order.pop_front() {
                    state.turned.remove(&oldest);
                }
                crate::bounded_warn::note_full(
                    "GLOBAL proof lane turned digests",
                    TURNED_ENTRIES,
                    "a forgotten digest offered again is verified again: see turns_o and rejected in the lane's summary",
                );
            }
        }
    }

    /// The next digest to verify: P and O turns alternate while both have
    /// work; P round-robin over provers, those in the back tier last; O
    /// uniformly at random.
    fn pick(state: &mut State, now: Instant) -> Option<[u8; 32]> {
        state.back.retain(|_, until| *until > now);
        let has_p = state.fifos.values().any(|f| !f.is_empty());
        let has_o = !state.others.is_empty();
        let take_p = match (has_p, has_o) {
            (false, false) => return None,
            (true, false) => true,
            (false, true) => false,
            (true, true) => state.p_next,
        };
        if has_p && has_o {
            state.p_next = !take_p;
        }
        if take_p {
            let front = state.rotation.iter().position(|p| {
                !state.back.contains_key(p) && state.fifos.get(p).is_some_and(|f| !f.is_empty())
            });
            let at = front.or_else(|| {
                state
                    .rotation
                    .iter()
                    .position(|p| state.fifos.get(p).is_some_and(|f| !f.is_empty()))
            })?;
            let prover = state.rotation.remove(at)?;
            let digest = state.fifos.get_mut(&prover)?.pop_front()?;
            state.rotation.push_back(prover);
            for fifo in state.fifos.values_mut() {
                fifo.retain(|d| *d != digest);
            }
            state.fifos.retain(|_, f| !f.is_empty());
            let fifos = &state.fifos;
            state.rotation.retain(|p| fifos.contains_key(p));
            state.window.turns_p += 1;
            Some(digest)
        } else {
            let at = state.rng.gen_range(0..state.others.len());
            state.window.turns_o += 1;
            Some(state.others.swap_remove(at))
        }
    }

    /// Verify the next queued digest. False when none is queued.
    pub fn run_one(&self) -> bool {
        self.run_next().is_some()
    }

    fn run_next(&self) -> Option<LaneVerdict> {
        let (digest, job, operations) = {
            let mut state = self.lock();
            self.expire_in(&mut state, Instant::now());
            let digest = Self::pick(&mut state, Instant::now())?;
            Self::turn(&mut state, digest);
            let entry = state.entries.get_mut(&digest)?;
            entry.verifying = true;
            (digest, entry.job.clone(), entry.operations.len())
        };
        let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job()))
            .unwrap_or_else(|_| {
                warn!(
                    submission = %hex::encode(&digest[..8]),
                    operations,
                    check = "a defect to report; counted as a worker failure",
                    "GLOBAL proof lane verification panicked"
                );
                LaneVerdict::Failed
            });
        let now = Instant::now();
        let mut state = self.lock();
        let Some(mut entry) = state.entries.remove(&digest) else {
            return Some(verdict);
        };
        state.bytes -= entry.bytes;
        if verdict == LaneVerdict::Busy {
            state.window.busy += 1;
            entry.busy = entry.busy.saturating_add(1);
            entry.busy_since.get_or_insert(now);
        } else if let Some(since) = entry.busy_since.take() {
            // Counted for the summary only: a line per entry floods under
            // garbage offered while the worker is busy.
            let w = &mut state.window;
            w.busy_ended += 1;
            w.busy_wait_max_secs = w
                .busy_wait_max_secs
                .max(now.saturating_duration_since(since).as_secs());
            w.busy_turns_max = w.busy_turns_max.max(entry.busy);
            entry.busy = 0;
        }
        match verdict {
            LaneVerdict::Accepted => {
                state.window.accepted += 1;
                state.failures.remove(&digest);
                // Stamped at its verdict, from its first offer here: an
                // unverified offer stamps nothing, so evicts no margin.
                let operations = entry.operations;
                let own = Some(entry.offered);
                Self::stamp_all(&mut state, &digest, &operations, own, None, now);
                for operation in &operations {
                    if let Some(stamp) = state.stamps.get_mut(operation) {
                        stamp.settled.get_or_insert(now);
                    }
                }
                let held = HeldEntry {
                    class: entry.class,
                    bytes: entry.bytes,
                    operations,
                    since: now,
                };
                Self::hold(&mut state, digest, held, now);
            }
            LaneVerdict::Rejected => {
                state.window.rejected += 1;
                for prover in &entry.provers {
                    if state.back.insert(prover.clone(), now + BACK_TIER).is_none() {
                        state.window.demoted += 1;
                    }
                }
            }
            LaneVerdict::Refused => {
                state.window.refused_by_state += 1;
                state.turned.remove(&digest);
            }
            LaneVerdict::Failed | LaneVerdict::Busy => {
                let failures = if verdict == LaneVerdict::Failed {
                    state.window.failed += 1;
                    if !state.failures.contains_key(&digest) {
                        state.failure_order.push_back(digest);
                        while state.failure_order.len() > FAILURE_ENTRIES {
                            if let Some(oldest) = state.failure_order.pop_front() {
                                state.failures.remove(&oldest);
                            }
                            crate::bounded_warn::note_full(
                                "GLOBAL proof lane worker failures",
                                FAILURE_ENTRIES,
                                "the proof worker fails many bundles: check its memory and CPU",
                            );
                        }
                    }
                    let count = state.failures.entry(digest).or_insert(0);
                    *count = count.saturating_add(1);
                    *count
                } else {
                    0
                };
                if failures >= MAX_FAILURES {
                    state.window.released += 1;
                    Self::end_held(&mut state, &digest, "released", now);
                    state.end_waiting(&digest);
                    warn!(
                        submission = %hex::encode(&digest[..8]),
                        operations,
                        failures,
                        check = "this node's leaders leave it out; check this process's proof worker (memory, CPU)",
                        "GLOBAL proof lane released a submission its proof worker failed to verify"
                    );
                } else {
                    // Not a verdict: it keeps its place in its class.
                    state.turned.remove(&digest);
                    state.bytes += entry.bytes;
                    let provers = entry.provers.clone();
                    let class = entry.class;
                    state.entries.insert(
                        digest,
                        Entry {
                            verifying: false,
                            ..entry
                        },
                    );
                    match class {
                        Class::P => {
                            for prover in &provers {
                                Self::queue_for(&mut state, prover, digest);
                            }
                        }
                        Class::O => state.others.push(digest),
                    }
                }
            }
        }
        self.summarize(&mut state, now);
        Some(verdict)
    }

    /// Hold accepted `digest` until a frame carries it. When full, the
    /// oldest O entry goes first; with only P entries held, this one is
    /// refused.
    fn hold(state: &mut State, digest: [u8; 32], entry: HeldEntry, now: Instant) {
        if state.held.contains_key(&digest) {
            return;
        }
        while state.held.len() >= MAX_HELD || state.held_bytes + entry.bytes > MAX_HELD_BYTES {
            let oldest_o = state
                .held_order
                .iter()
                .position(|d| state.held.get(d).is_some_and(|h| h.class == Class::O));
            match oldest_o {
                Some(at) => {
                    let Some(evicted) = state.held_order.remove(at) else {
                        break;
                    };
                    if let Some(gone) = state.held.remove(&evicted) {
                        state.held_bytes -= gone.bytes;
                        state.window.held_evicted += 1;
                        info!(
                            submission = %hex::encode(&evicted[..8]),
                            reason = "evicted: held set full",
                            age_secs = now.saturating_duration_since(gone.since).as_secs(),
                            "GLOBAL proof lane held entry ended"
                        );
                    }
                }
                None => {
                    state.window.held_refused += 1;
                    info!(
                        submission = %hex::encode(&digest[..8]),
                        reason = "refused: held set full of prover submissions",
                        "GLOBAL proof lane held entry ended"
                    );
                    return;
                }
            }
        }
        state.held_bytes += entry.bytes;
        state.held.insert(digest, entry);
        state.held_order.push_back(digest);
    }

    fn end_held(state: &mut State, digest: &[u8; 32], reason: &'static str, now: Instant) -> bool {
        let Some(gone) = state.held.remove(digest) else {
            return false;
        };
        state.held_order.retain(|d| d != digest);
        state.held_bytes -= gone.bytes;
        match reason {
            "carried" => state.window.held_carried += 1,
            "gone from the collector" => state.window.held_gone += 1,
            "held limit" => state.window.held_expired += 1,
            _ => {}
        }
        info!(
            submission = %hex::encode(&digest[..8]),
            reason,
            age_secs = now.saturating_duration_since(gone.since).as_secs(),
            "GLOBAL proof lane held entry ended"
        );
        true
    }

    /// End held and waiting entries [`HELD_LIMIT`] past their margin.
    fn expire_in(&self, state: &mut State, now: Instant) {
        let expired: Vec<[u8; 32]> = state
            .held_order
            .iter()
            .copied()
            .filter(|d| {
                state.held.get(d).is_some_and(|held| {
                    let from = state.margin_of(&held.operations).unwrap_or(held.since);
                    now.saturating_duration_since(from) >= HELD_LIMIT
                })
            })
            .collect();
        for digest in expired {
            Self::end_held(state, &digest, "held limit", now);
        }
        let waited: Vec<[u8; 32]> = state
            .waiting
            .iter()
            .filter(|(_, waiting)| {
                let margin = state.margin_of(&waiting.operations);
                margin.is_none_or(|from| now.saturating_duration_since(from) >= HELD_LIMIT)
            })
            .map(|(digest, _)| *digest)
            .collect();
        for digest in waited {
            state.end_waiting(&digest);
        }
    }

    /// End held and waiting entries past [`HELD_LIMIT`] at `now`.
    pub fn expire(&self, now: Instant) {
        let mut state = self.lock();
        self.expire_in(&mut state, now);
    }

    /// Whether the collector keeps the message of `digest` past its
    /// retention window: it is pending here, or accepted or waiting for its
    /// margin and not yet carried.
    pub fn retains_digest(&self, digest: &[u8; 32]) -> bool {
        let state = self.lock();
        state.entries.contains_key(digest)
            || state.held.contains_key(digest)
            || state.waiting.contains_key(digest)
    }

    /// [`Self::retains_digest`] of message `raw`.
    #[cfg(test)]
    pub(crate) fn retains(&self, raw: &[u8]) -> bool {
        self.retains_digest(&digest(raw))
    }

    /// Whether `digest` is held (accepted, not carried).
    pub fn held(&self, digest: &[u8; 32]) -> bool {
        self.lock().held.contains_key(digest)
    }

    /// Whether `digest` is queued or verifying.
    pub fn pending(&self, digest: &[u8; 32]) -> bool {
        self.lock().entries.contains_key(digest)
    }

    /// Whether the worker failed `digest` [`MAX_FAILURES`] times.
    pub fn released(&self, digest: &[u8; 32]) -> bool {
        self.lock().failures.get(digest).copied().unwrap_or(0) >= MAX_FAILURES
    }

    /// `raw` was carried by a finalized frame, or left the collector.
    pub fn note_ended(&self, raw: &[u8], carried: bool) {
        let digest = digest(raw);
        let mut state = self.lock();
        let reason = if carried {
            "carried"
        } else {
            "gone from the collector"
        };
        Self::end_held(&mut state, &digest, reason, Instant::now());
        state.end_waiting(&digest);
    }

    /// The settlement of bundle `digest`, of `bytes`, whose `operations`
    /// this node's cache holds verified, at `now`: when the margin of each
    /// passed. An operation whose verdict another path cached (a GLOBAL
    /// frame carrying it, executed or warmed up here) is stamped settled
    /// now, from its earliest first offer here in any bundle. Without a
    /// stamp or a known first offer it has none, as it was cached before any
    /// offer here; unless the lane lately forgot a first offer, which may
    /// have been its own ([`State::lost_offer`]).
    ///
    /// An unsettled bundle the collector keeps until it may ride
    /// ([`Self::retains_digest`]). One the waiting set has no room for would
    /// leave with its rank before that. It waits all the same when it was
    /// itself offered here first, or an operation of it was and other
    /// bundles of that one are kept; else it rides now.
    pub fn settlement_of(
        &self,
        digest: &[u8; 32],
        bytes: usize,
        operations: &[[u8; 32]],
        now: Instant,
    ) -> Settlement {
        let mut state = self.lock();
        let forgotten = state.lost_offer(now);
        Self::stamp_all(&mut state, digest, operations, None, forgotten, now);
        for operation in operations {
            if let Some(stamp) = state.stamps.get_mut(operation) {
                stamp.settled.get_or_insert(now);
            }
        }
        if state.margin_of(operations).is_none_or(|at| now >= at) {
            return Settlement::Settled;
        }
        let waits = match state.wait_for_margin(*digest, bytes, operations) {
            Room::Kept => true,
            Room::BehindItsOwn if state.waits_for_known(operations, now) => true,
            Room::BehindItsOwn | Room::BehindOthers => state.offered_itself(digest, operations),
        };
        if waits {
            Settlement::Unsettled
        } else {
            Settlement::Settled
        }
    }

    /// [`Self::settlement_of`] a bundle of one operation, of the same
    /// digest.
    #[cfg(test)]
    pub(crate) fn settlement(&self, digest: &[u8; 32], now: Instant) -> Settlement {
        self.settlement_of(digest, 10, &[*digest], now)
    }

    /// Stamp operation `digest` as first offered at `queued` in the bundle
    /// of that digest, settled at `settled` (tests of the margin).
    #[cfg(test)]
    pub(crate) fn stamp_at(&self, digest: [u8; 32], queued: Instant, settled: Option<Instant>) {
        let mut state = self.lock();
        state.stamps.remove(&digest);
        let stamp = Stamp {
            queued,
            settled,
            bundle: Some(digest),
        };
        Self::stamp(&mut state, digest, stamp, Instant::now());
    }

    /// `digest`'s stamp: first offered, settled (tests of the margin).
    #[cfg(test)]
    pub(crate) fn stamp_of(&self, digest: &[u8; 32]) -> Option<(Instant, Option<Instant>)> {
        self.lock()
            .stamps
            .get(digest)
            .map(|s| (s.queued, s.settled))
    }

    /// How many bundles are kept for their margin.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.lock().waiting.len()
    }

    /// When pending `digest` was first offered (tests of the margin).
    #[cfg(test)]
    pub(crate) fn offered_of(&self, digest: &[u8; 32]) -> Option<Instant> {
        self.lock().entries.get(digest).map(|e| e.offered)
    }

    /// Hold `digest` as accepted at `since` (tests of the held set).
    #[cfg(test)]
    pub(crate) fn hold_at(&self, digest: [u8; 32], class: Class, bytes: usize, since: Instant) {
        let mut state = self.lock();
        let entry = HeldEntry {
            class,
            bytes,
            operations: vec![digest],
            since,
        };
        Self::hold(&mut state, digest, entry, since);
    }

    /// Whether a prover is in the back tier.
    pub fn demoted(&self, prover: &[u8]) -> bool {
        let now = Instant::now();
        self.lock()
            .back
            .get(prover)
            .is_some_and(|until| *until > now)
    }

    /// What the lane did since its last summary.
    pub fn stats(&self) -> LaneStats {
        self.lock().window
    }

    fn run(self: Arc<Self>) {
        loop {
            {
                let mut state = self.lock();
                while state.entries.values().all(|e| e.verifying) {
                    state = self
                        .wake
                        .wait_timeout(state, SUMMARY_INTERVAL)
                        .unwrap_or_else(|p| p.into_inner())
                        .0;
                    let now = Instant::now();
                    self.expire_in(&mut state, now);
                    self.summarize(&mut state, now);
                }
            }
            if self.run_next() == Some(LaneVerdict::Busy) {
                std::thread::sleep(BUSY_PAUSE);
            }
        }
    }

    fn summarize(&self, state: &mut State, now: Instant) {
        let since = *state.summarized.get_or_insert(now);
        if now.saturating_duration_since(since) < SUMMARY_INTERVAL {
            return;
        }
        state.summarized = Some(now);
        let w = std::mem::take(&mut state.window);
        if w == LaneStats::default()
            && state.entries.is_empty()
            && state.held.is_empty()
            && state.waiting.is_empty()
        {
            return;
        }
        info!(
            offered_p = w.offered_p,
            offered_o = w.offered_o,
            turns_p = w.turns_p,
            turns_o = w.turns_o,
            accepted = w.accepted,
            rejected = w.rejected,
            failed = w.failed,
            refused_by_state = w.refused_by_state,
            busy = w.busy,
            busy_ended = w.busy_ended,
            busy_wait_max_secs = w.busy_wait_max_secs,
            busy_turns_max = w.busy_turns_max,
            released = w.released,
            evicted_o = w.evicted_o,
            refused_full = w.refused_full,
            refused_prover_full = w.refused_prover_full,
            refused_turned = w.refused_turned,
            demoted = w.demoted,
            held_evicted = w.held_evicted,
            held_refused = w.held_refused,
            held_carried = w.held_carried,
            held_gone = w.held_gone,
            held_expired = w.held_expired,
            pending = state.entries.len(),
            held = state.held.len(),
            waiting = state.waiting.len(),
            threads = state.threads,
            interval_secs = SUMMARY_INTERVAL.as_secs(),
            "GLOBAL proof lane summary: confidential proofs of GLOBAL messages verified off the execution \
             lease before this node's leaders carry them; prover submissions (p) round-robin, others (o) \
             at random, one turn per digest; accepted ones held until a frame carries them, ones \
             verified elsewhere (waiting) too"
        );
    }
}

/// This process's lane.
pub fn global() -> &'static Arc<GlobalProofLane> {
    static LANE: std::sync::OnceLock<Arc<GlobalProofLane>> = std::sync::OnceLock::new();
    LANE.get_or_init(|| {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        GlobalProofLane::new(seed, true)
    })
}

/// The verification job of GLOBAL message `canonical`, executed at
/// `address` in GLOBAL frame `frame`, on `exec`'s worker: what it found,
/// read back from the verdict cache. `None` without confidential
/// operations.
pub fn verification_job(
    exec: &Arc<ExecutionEngineManager>,
    address: &[u8],
    canonical: &[u8],
    frame: u64,
) -> Option<(Vec<[u8; 32]>, LaneJob)> {
    let operations = ExecutionEngineManager::confidential_operation_digests(address, canonical);
    if operations.is_empty() {
        return None;
    }
    let pair = vec![(address.to_vec(), canonical.to_vec())];
    let exec = exec.clone();
    let job: LaneJob = Arc::new(move || {
        let executing = ExecutingFrame::Global(frame);
        let counts = exec.preverify_bundles_paced(
            &pair,
            &PreverifyPacing {
                parallelism: Some(1),
                background: true,
                executing,
                ..Default::default()
            },
        );
        lane_verdict(exec.confidential_standing_for(executing, &pair), &counts)
    });
    Some((operations, job))
}

/// What a turn that verified `counts` found, `standing` read after it.
fn lane_verdict(standing: ConfidentialStanding, counts: &PreverifyCounts) -> LaneVerdict {
    match standing {
        ConfidentialStanding::Clear | ConfidentialStanding::Cached => LaneVerdict::Accepted,
        ConfidentialStanding::Rejected => LaneVerdict::Rejected,
        ConfidentialStanding::Refused => LaneVerdict::Refused,
        ConfidentialStanding::Uncached(_) if counts.busy > 0 => LaneVerdict::Busy,
        ConfidentialStanding::Uncached(_) | ConfidentialStanding::NoVerifier => LaneVerdict::Failed,
    }
}

/// [`offer_message`] for a leader's proposal: what `exec`, the proposal's
/// branch, refuses is judged now, so the turn verifies the rest after that
/// branch closed.
pub fn offer_held(
    lane: &Arc<GlobalProofLane>,
    exec: &ExecutionEngineManager,
    address: &[u8],
    canonical: &[u8],
    frame: u64,
) -> Option<Offered> {
    let pair = [(address.to_vec(), canonical.to_vec())];
    let proofs = exec.resolve_proofs(ExecutingFrame::Global(frame), &pair)?;
    let operations = ExecutionEngineManager::confidential_operation_digests(address, canonical);
    let job: LaneJob = Arc::new(move || {
        let counts = proofs.verify(&PreverifyPacing {
            parallelism: Some(1),
            background: true,
            ..Default::default()
        });
        lane_verdict(proofs.standing(), &counts)
    });
    Some(lane.offer(
        digest(canonical),
        canonical.len(),
        operations,
        job,
        Sender::Other,
    ))
}

/// Offer GLOBAL message `canonical` (route `address`, frame `frame`) to
/// `lane` from `sender`.
pub fn offer_message(
    lane: &Arc<GlobalProofLane>,
    exec: &Arc<ExecutionEngineManager>,
    address: &[u8],
    canonical: &[u8],
    frame: u64,
    sender: Sender,
) -> Option<Offered> {
    let (operations, job) = verification_job(exec, address, canonical, frame)?;
    Some(lane.offer(digest(canonical), canonical.len(), operations, job, sender))
}

/// Offer an arriving GLOBAL message (a gRPC submit or a gossip delivery)
/// to this process's lane when it routes to a confidential verifier and
/// its proofs are not cached here: `frame` is the GLOBAL frame it would
/// ride. Cheap otherwise: a decode, a route and a cache probe. A bundle the
/// collector took apart is offered without its shard frame headers, as it is
/// held: a verdict under the whole bundle's digest stamps none a leader asks
/// about ([`GlobalProofLane::settlement_of`]), and what it holds rode at once.
pub fn offer_arrival(
    exec: &Arc<ExecutionEngineManager>,
    registry: &dyn quil_types::consensus::ProverRegistry,
    raw: &[u8],
    frame: u64,
    sender: Sender,
) -> Option<Offered> {
    let companions = crate::message_collector::split_companions(raw);
    let raw = companions.as_deref().unwrap_or(raw);
    let address = match crate::frame_materializer::global_message_route(
        raw,
        frame,
        exec.pricing_network(),
        registry,
    ) {
        Ok(address) => address?,
        // Without its venue nothing says which verifier it needs; the pass of
        // the frame that carries it verifies it.
        Err(error) => {
            crate::frame_materializer::note_registry_unreadable("proof intake", frame, &error);
            return None;
        }
    };
    let pair = [(address.clone(), raw.to_vec())];
    match exec.confidential_standing_for(ExecutingFrame::Global(frame), &pair) {
        ConfidentialStanding::Uncached(_) => {
            offer_message(global(), exec, &address, raw, frame, sender)
        }
        ConfidentialStanding::Clear
        | ConfidentialStanding::Cached
        | ConfidentialStanding::Refused
        | ConfidentialStanding::Rejected
        | ConfidentialStanding::NoVerifier => None,
    }
}

#[cfg(test)]
#[path = "global_proof_lane_tests.rs"]
mod tests;
