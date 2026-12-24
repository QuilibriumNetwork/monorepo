//! What the peer listener holds for requests whose messages are still
//! arriving, and for how long.
//!
//! tonic reserves a message's declared length at its 5-byte prefix and
//! gathers the rest before the handler runs, so a caller that declares
//! large messages and sends little of each holds memory it never sent.
//! [`BudgetedBody`] stands between the connection and tonic: it holds the
//! prefix back, copies what arrives into blocks of at most 64 KiB, filling
//! each before the next whatever the frames' sizes, and hands tonic the
//! prefix and the blocks once the message is whole. Each
//! received byte is charged, times its method's decode weight, to a lane
//! of the caller's class; a request also holds a floor for tonic's codec
//! buffer and its stream state.
//!
//! Classes, from the handshake identity and the method:
//! - Committee: `SubmitGlobalConsensus` from a committee member, charged
//!   to that member's own share and never cut for another caller.
//! - Prover: any other method from a committee member, and any method
//!   from an active prover, pooled by identity.
//! - Other: everyone else, pooled by source network (IPv4 /24, IPv6 /48).
//!
//! The node's own identity is exempt. A full pooled lane cuts the largest
//! request of the holder that holds most, if it holds more than the
//! caller would, or refuses the caller with `ResourceExhausted`. A request
//! that has handed tonic a message is cut only while such requests hold
//! more of the lane than an eighth for its holder, or than half for all
//! holders: a stream may idle between messages for ever, so neither one
//! holder nor many can pin a lane full. A request whose body has ended is
//! never cut: nothing would stop its handler, which keeps the message, and
//! may wait with it until the listener's request timeout. Nor would a cancel
//! stop work the handler gave a task or thread of its own: such work starts
//! through [`spawn`] or [`spawn_blocking`], which hold the request's charge
//! until it ends. A request whose body has ended counts in both
//! shares, and is refused as its body ends, before its handler runs, if its
//! holder's such requests would hold more than a third of what all of them
//! leave of the lane. So one holder has at most a quarter of a lane under
//! its handlers, and each further one a quarter of the rest: a share of
//! what is left, as a cap for all holders would let a few refuse the
//! others. A holder's only such request in a lane is always taken. A
//! request of which only its unread answer's floor is left counts in neither
//! share, as it can be cut (below). A Committee share needs none of these
//! caps: it is no pool, so what a member pins there refuses that member
//! alone.
//!
//! A request's floor outlives its handler until its answer has left the
//! listener (see [`crate::answer_budget`]). One whose answer has gone unread
//! for 15 s is cut like the others, by closing its connection: nothing else
//! would free it. Read again it is no longer cut, unless its holder's
//! requests that nothing can cut have their part of the lane already.
//!
//! Committee and Prover enforce only when configured; otherwise they count
//! what they would refuse and refuse nothing. A message not whole by
//! [`submit_deadline`] of its length plus 15 s ends with
//! `DeadlineExceeded`, which no sender's own deadline is shorter than.

// Refusals are tonic's Status, handed by value to tonic's body decoder
// (the Body impl's Error); boxing it would only be unboxed again.
#![allow(clippy::result_large_err)]

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use futures::task::AtomicWaker;
use hyper::body::{Body, Frame};
use parking_lot::Mutex;
use tonic::body::BoxBody;
use tonic::Status;
use tracing::{info, warn};

use crate::answer_budget::{self, Answers, Closer};
use crate::archive_client::{submit_deadline, REQUEST_TIMEOUT};
use crate::request_limits::{ONE_MESSAGE, SUBMISSION};

const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;

/// Charged at weight 1 to the small lane when a request arrives: tonic's
/// 8 KiB codec buffer and the h2 stream's state.
pub const FLOOR: usize = 16 * KIB;
/// The most one copied block holds.
const BLOCK: usize = 64 * KIB;
/// A block's first capacity; it doubles as bytes arrive, so a block holds
/// at most twice what it received, plus this.
const TAIL_MIN: usize = 64;
/// The largest committee control message (a vote, a certificate): its
/// small lane takes messages up to here.
const CONTROL: usize = MIB;
/// A method weighing this much or more is a heavy read (Other only).
const HEAVY: usize = 20;
/// What a sender's own deadline adds to [`submit_deadline`].
const GRACE: Duration = REQUEST_TIMEOUT;

const SMALL: usize = 0;
const LARGE: usize = 1;

/// The pooled lanes of Prover and Other, and the Committee shares.
const POOL: [usize; 2] = [256 * MIB, 32 * SUBMISSION];
const SHARE: [usize; 2] = [8 * MIB, 6 * SUBMISSION];
/// What one holder's requests that handed tonic a message may hold in a
/// pooled lane and still never be cut.
const PINNED: [usize; 2] = [POOL[SMALL] / 8, POOL[LARGE] / 8];
/// The same for all holders together: four at their own share, and half
/// the lane stays open to callers holding less.
const PINNED_ALL: [usize; 2] = [POOL[SMALL] / 2, POOL[LARGE] / 2];
/// What one holder's requests whose bodies ended may hold of a pooled lane:
/// one part in this many of what all such requests leave of it. At 3 a
/// caller may have two of the largest submissions verified at once while
/// two others are. The large lane fills with full submissions alone from
/// eight holders, and with a mix of sizes from seven.
const CLOSED_PART: usize = 3;

/// Requests that can be cut: those that handed no message over yet, and
/// those that did, whose body is still open, which can be cut only past
/// [`PINNED`] or [`PINNED_ALL`].
const ARRIVING: usize = 0;
const IDLE: usize = 1;

const SUBMIT_GLOBAL_CONSENSUS: &str =
    "/quilibrium.node.global.pb.GlobalService/SubmitGlobalConsensus";

/// Who a request is charged to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    Committee,
    Prover,
    Other,
}

impl Class {
    const ALL: [Class; 3] = [Class::Other, Class::Prover, Class::Committee];

    fn index(self) -> usize {
        match self {
            Class::Other => 0,
            Class::Prover => 1,
            Class::Committee => 2,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Class::Other => "other",
            Class::Prover => "prover",
            Class::Committee => "committee",
        }
    }

    /// The largest message its small lane takes.
    fn small_up_to(self) -> usize {
        match self {
            Class::Committee => CONTROL,
            _ => ONE_MESSAGE,
        }
    }

    /// Its lanes' sizes: a pool, or each identity's share.
    fn sizes(self) -> [usize; 2] {
        match self {
            Class::Committee => SHARE,
            _ => POOL,
        }
    }
}

/// What a caller's identity is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Standing {
    /// A member of the GLOBAL consensus committee.
    pub member: bool,
    /// An active prover.
    pub prover: bool,
}

/// Tells an identity's standing.
pub type Classifier = Arc<dyn Fn(&[u8]) -> Standing + Send + Sync>;

/// The class a request to `path` from a caller of `standing` is charged
/// to: a member's consensus deliveries alone are Committee.
fn class_of(standing: Standing, path: &str) -> Class {
    if standing.member && path == SUBMIT_GLOBAL_CONSENSUS {
        Class::Committee
    } else if standing.member || standing.prover {
        Class::Prover
    } else {
        Class::Other
    }
}

/// Which classes refuse; Other always does.
#[derive(Debug, Clone, Copy, Default)]
pub struct BudgetConfig {
    pub enforce_committee: bool,
    pub enforce_prover: bool,
}

/// A caller's standing, looked up at most once a minute per connection.
#[derive(Debug, Default)]
pub struct StandingCache(Mutex<Option<(Standing, std::time::Instant)>>);

const STANDING_TTL: Duration = Duration::from_secs(60);

impl StandingCache {
    fn get(&self, look_up: impl FnOnce() -> Standing) -> Standing {
        let mut cached = self.0.lock();
        match *cached {
            Some((standing, at)) if at.elapsed() < STANDING_TTL => standing,
            _ => {
                let standing = look_up();
                *cached = Some((standing, std::time::Instant::now()));
                standing
            }
        }
    }
}

/// An identity, or a source network: `[4, a, b, c]` for an IPv4 /24,
/// `[6, six bytes]` for an IPv6 /48, `[0]` unknown.
pub(crate) type Key = Arc<[u8]>;

fn group(source: Option<IpAddr>) -> Key {
    let v4 = |ip: std::net::Ipv4Addr| {
        let [a, b, c, _] = ip.octets();
        Arc::from(&[4, a, b, c][..])
    };
    match source {
        Some(IpAddr::V4(ip)) => v4(ip),
        Some(IpAddr::V6(ip)) => match ip.to_ipv4_mapped() {
            Some(ip) => v4(ip),
            None => {
                let mut key = vec![6];
                key.extend_from_slice(&ip.octets()[..6]);
                Arc::from(key)
            }
        },
        None => Arc::from(&[0][..]),
    }
}

/// A key as an operator reads it.
pub(crate) fn show(class: Class, key: &[u8]) -> String {
    if class != Class::Other {
        return quil_p2p::PeerId::from_bytes(key)
            .map(|peer| peer.to_string())
            .unwrap_or_else(|_| hex::encode(key));
    }
    match key {
        [4, a, b, c] => format!("{a}.{b}.{c}.0/24"),
        [6, rest @ ..] if rest.len() == 6 => {
            let word = |i: usize| u16::from_be_bytes([rest[i], rest[i + 1]]);
            format!("{:x}:{:x}:{:x}::/48", word(0), word(2), word(4))
        }
        _ => "unknown".into(),
    }
}

/// Set when a request is cut for another caller.
#[derive(Default)]
struct Cut {
    preempted: AtomicBool,
    waker: AtomicWaker,
}

struct Request {
    class: Class,
    key: Key,
    heavy: bool,
    floor: usize,
    /// Charged per lane: `retained` plus `gathering`.
    held: [usize; 2],
    /// The largest message handed over, which tonic's buffer keeps.
    retained: [usize; 2],
    /// The message still arriving.
    gathering: [usize; 2],
    /// A message was handed over: tonic holds it, and a cut ends the
    /// request only while its body is still open.
    handed: bool,
    /// Its body ended or was dropped: nothing polls it, so a cut would
    /// free the charge while the handler, or work it started, keeps the
    /// message.
    closed: bool,
    /// Cut or refused: it holds nothing and is charged nothing more.
    ended: bool,
    /// Its would-refuse or would-preempt is counted.
    observed: bool,
    cut: Arc<Cut>,
    /// Its answer goes unread: the connection whose close frees its floor.
    unread: Option<Arc<Closer>>,
}

impl Request {
    fn in_lane(&self, lane: usize) -> usize {
        self.held[lane] + if lane == SMALL { self.floor } else { 0 }
    }

    /// Which of [`ARRIVING`] and [`IDLE`] it is among; neither once its body
    /// closed or only an unread answer's floor is left.
    fn cuttable(&self) -> Option<usize> {
        match (self.closed || self.unread_floor(), self.handed) {
            (true, _) => None,
            (false, false) => Some(ARRIVING),
            (false, true) => Some(IDLE),
        }
    }

    /// Only the floor of an unread answer is left of it: closing its
    /// connection frees that, whether its body closed or not.
    fn unread_floor(&self) -> bool {
        self.unread.is_some() && self.held == [0, 0]
    }

    /// It counts toward [`PINNED`] and [`PINNED_ALL`].
    fn pins(&self) -> bool {
        (self.handed || self.closed) && !self.unread_floor()
    }

    /// Nothing can cut it: it counts toward its holder's [`CLOSED_PART`].
    fn fixed(&self) -> bool {
        self.closed && !self.unread_floor()
    }
}

/// Requests that can be cut, in the order they would be.
#[derive(Debug, Default, PartialEq)]
struct Cuttable {
    /// Per lane, the holders with such a request, by all they hold there.
    by_holding: [BTreeSet<(usize, Key)>; 2],
    /// Per holder and lane, its such requests, by their charge.
    requests: HashMap<Key, [BTreeSet<(usize, u64)>; 2]>,
}

#[derive(Default)]
struct Stats {
    lane_peak: [usize; 2],
    holders_peak: usize,
    holder_peak: usize,
    top_holder: Option<Key>,
    /// Prover: each identity's peak.
    holder_peaks: HashMap<Key, usize>,
    refused: u64,
    /// Refused as their bodies ended, for their holder's share of
    /// [`CLOSED_PART`]; not in `refused`.
    refused_ended: u64,
    preempted: u64,
    would_refuse: u64,
    would_preempt: u64,
    deadlines: u64,
    /// Other: refusals while the lane was below 3/4, which honest
    /// saturation never makes.
    refused_below_3q: u64,
    /// Other: heavy reads live when the small lane peaked.
    heavy_at_peak: usize,
    /// A refusal, cut, would-refuse or lane above 3/4 since the last line.
    event: bool,
}

#[derive(Default)]
struct ClassState {
    used: [usize; 2],
    holders: HashMap<Key, [usize; 2]>,
    /// The [`ARRIVING`] and the [`IDLE`] requests.
    cuttable: [Cuttable; 2],
    /// The floors of unread answers; none of the totals below has them.
    unread: Cuttable,
    /// Per holder and lane, what its requests that handed a message over or
    /// whose body closed hold.
    pinned: HashMap<Key, [usize; 2]>,
    /// The sum of `pinned`.
    pinned_all: [usize; 2],
    /// Per holder and lane, what its requests whose body closed hold.
    closed: HashMap<Key, [usize; 2]>,
    /// The sum of `closed`.
    closed_all: [usize; 2],
    /// A refusal began it; a minute without one ends it.
    refusing: bool,
    heavy_live: usize,
    stats: Stats,
}

#[derive(Default)]
struct State {
    classes: [ClassState; 3],
    requests: HashMap<u64, Request>,
    next_id: u64,
    /// The ten-minute window the counts began in.
    window: Option<u64>,
}

/// Adds what a request of `key` holds to a total per holder and its sum.
fn tally(
    totals: &mut HashMap<Key, [usize; 2]>,
    all: &mut [usize; 2],
    key: &Key,
    charged: [usize; 2],
) {
    let total = totals.entry(key.clone()).or_default();
    for lane in [SMALL, LARGE] {
        total[lane] += charged[lane];
        all[lane] += charged[lane];
    }
}

/// Takes back what [`tally`] added.
fn untally(
    totals: &mut HashMap<Key, [usize; 2]>,
    all: &mut [usize; 2],
    key: &Key,
    charged: [usize; 2],
) {
    let total = totals.get_mut(key).expect("a counted holder");
    for lane in [SMALL, LARGE] {
        total[lane] -= charged[lane];
        all[lane] -= charged[lane];
    }
    if *total == [0, 0] {
        totals.remove(key);
    }
}

impl State {
    fn holding(&self, class: Class, key: &Key, lane: usize) -> usize {
        let holders = &self.classes[class.index()].holders;
        holders.get(key).map_or(0, |held| held[lane])
    }

    fn room(&self, class: Class, key: &Key, lane: usize, amount: usize) -> bool {
        let used = match class {
            Class::Committee => self.holding(class, key, lane),
            _ => self.classes[class.index()].used[lane],
        };
        used + amount <= class.sizes()[lane]
    }

    /// Takes request `id` and its holder out of the cut index, before a
    /// change to what it holds.
    fn unindex(&mut self, id: u64) -> Option<(Class, Key)> {
        let request = self.requests.get(&id)?;
        let (class, key) = (request.class, request.key.clone());
        let charged = [request.in_lane(SMALL), request.in_lane(LARGE)];
        let (pins, fixed, kind) = (request.pins(), request.fixed(), request.cuttable());
        let unread = request.unread_floor();
        let state = &mut self.classes[class.index()];
        let held = state.holders.get(&key).copied().unwrap_or_default();
        for cuttable in state.cuttable.iter_mut().chain([&mut state.unread]) {
            for lane in [SMALL, LARGE] {
                cuttable.by_holding[lane].remove(&(held[lane], key.clone()));
            }
        }
        if pins && charged != [0, 0] {
            untally(&mut state.pinned, &mut state.pinned_all, &key, charged);
        }
        if fixed && charged != [0, 0] {
            untally(&mut state.closed, &mut state.closed_all, &key, charged);
        }
        let cuttable = kind.map(|kind| &mut state.cuttable[kind]);
        for cuttable in cuttable
            .into_iter()
            .chain(unread.then_some(&mut state.unread))
        {
            if let Some(sets) = cuttable.requests.get_mut(&key) {
                for lane in [SMALL, LARGE] {
                    sets[lane].remove(&(charged[lane], id));
                }
                if sets.iter().all(BTreeSet::is_empty) {
                    cuttable.requests.remove(&key);
                }
            }
        }
        Some((class, key))
    }

    /// Puts request `id` and its holder `key` back in the cut index after
    /// a change.
    fn index(&mut self, class: Class, key: &Key, id: u64) {
        let state = &mut self.classes[class.index()];
        if let Some(request) = self.requests.get(&id) {
            let charged = [request.in_lane(SMALL), request.in_lane(LARGE)];
            if request.pins() && charged != [0, 0] {
                tally(&mut state.pinned, &mut state.pinned_all, key, charged);
            }
            if request.fixed() && charged != [0, 0] {
                tally(&mut state.closed, &mut state.closed_all, key, charged);
            }
            let kind = request.cuttable().filter(|_| charged != [0, 0]);
            let unread = request.unread_floor() && charged != [0, 0];
            let cuttable = kind.map(|kind| &mut state.cuttable[kind]);
            for cuttable in cuttable
                .into_iter()
                .chain(unread.then_some(&mut state.unread))
            {
                let sets = cuttable.requests.entry(key.clone()).or_default();
                for lane in [SMALL, LARGE] {
                    if charged[lane] > 0 {
                        sets[lane].insert((charged[lane], id));
                    }
                }
            }
        }
        let held = state.holders.get(key).copied().unwrap_or_default();
        for cuttable in state.cuttable.iter_mut().chain([&mut state.unread]) {
            if let Some(sets) = cuttable.requests.get(key) {
                for lane in [SMALL, LARGE] {
                    if !sets[lane].is_empty() {
                        cuttable.by_holding[lane].insert((held[lane], key.clone()));
                    }
                }
            }
        }
    }

    fn apply(&mut self, id: u64, lane: usize, amount: usize, floor: bool) {
        let (class, key) = self.unindex(id).expect("a live request");
        self.add(id, lane, amount, floor);
        self.index(class, &key, id);
    }

    fn add(&mut self, id: u64, lane: usize, amount: usize, floor: bool) {
        let request = self.requests.get_mut(&id).expect("a live request");
        if floor {
            request.floor += amount;
        } else {
            request.held[lane] += amount;
            request.gathering[lane] += amount;
        }
        let (class, key) = (request.class, request.key.clone());
        let size = class.sizes()[lane];
        let state = &mut self.classes[class.index()];
        state.used[lane] += amount;
        let held = state.holders.entry(key.clone()).or_default();
        held[lane] += amount;
        let (in_lane, total) = (held[lane], held[SMALL] + held[LARGE]);
        // A pool's fill, or for Committee the fullest identity's share.
        let filled = match class {
            Class::Committee => in_lane,
            _ => state.used[lane],
        };
        let stats = &mut state.stats;
        if filled > stats.lane_peak[lane] {
            stats.lane_peak[lane] = filled;
            if lane == SMALL {
                stats.heavy_at_peak = state.heavy_live;
            }
        }
        stats.holders_peak = stats.holders_peak.max(state.holders.len());
        if total > stats.holder_peak {
            stats.holder_peak = total;
            stats.top_holder = Some(key.clone());
        }
        if class == Class::Prover {
            let peak = stats.holder_peaks.entry(key).or_default();
            *peak = (*peak).max(total);
        }
        if filled > size / 4 * 3 {
            stats.event = true;
        }
    }

    fn release(&mut self, class: Class, key: &Key, lane: usize, amount: usize) {
        if amount == 0 {
            return;
        }
        let state = &mut self.classes[class.index()];
        state.used[lane] -= amount;
        if let Some(held) = state.holders.get_mut(key) {
            held[lane] -= amount;
            if *held == [0, 0] {
                state.holders.remove(key);
            }
        }
    }

    fn release_all(&mut self, id: u64) {
        let Some((class, key)) = self.unindex(id) else {
            return;
        };
        let request = self.requests.get_mut(&id).expect("a live request");
        let held = std::mem::take(&mut request.held);
        let floor = std::mem::take(&mut request.floor);
        request.retained = [0, 0];
        request.gathering = [0, 0];
        for lane in [SMALL, LARGE] {
            self.release(class, &key, lane, held[lane]);
        }
        self.release(class, &key, SMALL, floor);
        self.index(class, &key, id);
    }

    /// The request to cut so `key` can take `amount` in `lane`: the
    /// largest one that can be cut of the holder that holds most, if it
    /// holds more than `key` would. It reads the index, so a refusal under
    /// the shared lock costs a few ordered lookups, not a scan: whether an
    /// [`IDLE`] request can be cut is decided here, from what its holder
    /// and all holders pin now, and at most eight holders of a lane that is
    /// not overfilled hold more than [`PINNED`]. Of unread answers' floors
    /// the oldest goes first.
    fn victim(&self, class: Class, lane: usize, key: &Key, amount: usize) -> Option<u64> {
        let mine = self.holding(class, key, lane) + amount;
        let state = &self.classes[class.index()];
        let largest = |kind: usize, holder: &Key| {
            let sets = state.cuttable[kind].requests.get(holder)?;
            sets[lane].last().copied()
        };
        let arriving = state.cuttable[ARRIVING].by_holding[lane]
            .iter()
            .rev()
            .take_while(|(holding, _)| *holding > mine)
            .find(|(_, holder)| holder != key)
            .and_then(|(holding, holder)| Some((*holding, holder, largest(ARRIVING, holder)?)));
        let all_over = state.pinned_all[lane] > PINNED_ALL[lane];
        let over = |held: usize| all_over || held > PINNED[lane];
        let idle = state.cuttable[IDLE].by_holding[lane]
            .iter()
            .rev()
            .take_while(|(holding, _)| *holding > mine && over(*holding))
            .find(|(_, holder)| holder != key && over(state.pinned[holder][lane]))
            .and_then(|(holding, holder)| Some((*holding, holder, largest(IDLE, holder)?)));
        let unread = state.unread.by_holding[lane]
            .iter()
            .rev()
            .take_while(|(holding, _)| *holding > mine)
            .find(|(_, holder)| holder != key)
            .and_then(|(holding, holder)| {
                let sets = state.unread.requests.get(holder)?;
                Some((*holding, holder, sets[lane].first().copied()?))
            });
        arriving.max(idle).max(unread).map(|(_, _, (_, id))| id)
    }

    /// Request `id`, once closed, would take its holder's closed requests
    /// past their part of a lane ([`CLOSED_PART`]), and is not the only one
    /// of them there. What can be cut, unread answers' floors too, leaves
    /// room here: it gives way to a caller holding less, so filling a lane
    /// with it refuses nobody.
    fn past_closed_part(&self, id: u64) -> bool {
        let request = &self.requests[&id];
        let state = &self.classes[request.class.index()];
        let closed = state.closed.get(&request.key).copied();
        let closed = closed.unwrap_or_default();
        [SMALL, LARGE].into_iter().any(|lane| {
            let charged = request.in_lane(lane);
            let left = POOL[lane].saturating_sub(state.closed_all[lane] + charged);
            charged > 0 && closed[lane] > 0 && closed[lane] + charged > left / CLOSED_PART
        })
    }

    /// Request `id` is not cut from now on, until only its unread answer's
    /// floor is left.
    fn close(&mut self, id: u64) {
        let (class, key) = self.unindex(id).expect("a live request");
        self.requests.get_mut(&id).expect("a live request").closed = true;
        self.index(class, &key, id);
    }

    fn cut(&mut self, id: u64) {
        self.release_all(id);
        let request = self.requests.get_mut(&id).expect("a live request");
        request.ended = true;
        let (class, cut) = (request.class, request.cut.clone());
        if let Some(connection) = request.unread.take() {
            connection.close();
        }
        let stats = &mut self.classes[class.index()].stats;
        stats.preempted += 1;
        stats.event = true;
        cut.preempted.store(true, Ordering::Release);
        cut.waker.wake();
    }
}

/// The peer listener's request bytes: one per listener.
pub struct PeerBudget {
    config: BudgetConfig,
    classify: Classifier,
    state: Mutex<State>,
    /// What callers have not read of its answers.
    pub(crate) answers: Arc<Answers>,
}

impl std::fmt::Debug for PeerBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerBudget")
            .field("config", &self.config)
            .field("charged", &self.charged())
            .finish()
    }
}

const REFUSED: &str = "peer listener request bytes: this caller's class is full; retry later";
const PREEMPTED: &str = "peer listener request bytes: cut for a caller holding less; retry later";
const CLOSED: &str = "peer listener request bytes: this caller has too many requests in work; \
                      retry once one is answered";

impl PeerBudget {
    pub fn new(config: BudgetConfig, classify: Classifier) -> Self {
        Self {
            config,
            classify,
            state: Mutex::default(),
            answers: Arc::new(Answers::new(true)),
        }
    }

    /// Whether strangers' answers are refused, dropped and their connections
    /// closed when they go unread; if not, that is counted and logged alone.
    pub fn with_answers_enforced(mut self, enforce: bool) -> Self {
        self.answers = Arc::new(Answers::new(enforce));
        self
    }

    /// Who the answers to a connection's requests are charged to: a prover
    /// or a committee member by identity, else its source network.
    pub(crate) fn answer_holder(
        &self,
        connection: &crate::pqnoise_channel::PqConnectInfo,
    ) -> (Class, Key) {
        let identity = connection.peer_id.to_bytes();
        let standing = connection.standing.get(|| self.standing(&identity));
        if standing.member || standing.prover {
            (Class::Prover, Arc::from(identity))
        } else {
            (Class::Other, group(connection.source))
        }
    }

    /// The budget of a server whose connections carry none: every caller a
    /// stranger.
    pub fn process_default() -> Arc<PeerBudget> {
        static DEFAULT: OnceLock<Arc<PeerBudget>> = OnceLock::new();
        DEFAULT
            .get_or_init(|| {
                Arc::new(PeerBudget::new(
                    BudgetConfig::default(),
                    Arc::new(|_: &[u8]| Standing::default()),
                ))
            })
            .clone()
    }

    pub fn standing(&self, identity: &[u8]) -> Standing {
        (self.classify)(identity)
    }

    fn enforced(&self, class: Class) -> bool {
        match class {
            Class::Other => true,
            Class::Prover => self.config.enforce_prover,
            Class::Committee => self.config.enforce_committee,
        }
    }

    /// Every byte charged now, in all classes.
    pub fn charged(&self) -> usize {
        let state = self.state.lock();
        state
            .classes
            .iter()
            .map(|class| class.used[SMALL] + class.used[LARGE])
            .sum()
    }

    /// What `class` holds now, per lane.
    #[cfg(test)]
    fn charged_in(&self, class: Class) -> [usize; 2] {
        self.state.lock().classes[class.index()].used
    }

    /// A request of a caller of `standing` to `path`, whose method weighs
    /// `weight`, with its floor charged; or its refusal.
    pub fn admit(
        self: &Arc<Self>,
        standing: Standing,
        path: &str,
        identity: Option<&[u8]>,
        source: Option<IpAddr>,
        weight: usize,
    ) -> Result<Arc<Ticket>, Status> {
        let class = class_of(standing, path);
        let key = match (class, identity) {
            (Class::Other, _) | (_, None) => group(source),
            (_, Some(identity)) => Arc::from(identity),
        };
        let heavy = weight >= HEAVY;
        let cut = Arc::new(Cut::default());
        let id = {
            let mut state = self.state.lock();
            let id = state.next_id;
            state.next_id += 1;
            if heavy {
                state.classes[class.index()].heavy_live += 1;
            }
            state.requests.insert(
                id,
                Request {
                    class,
                    key,
                    heavy,
                    floor: 0,
                    held: [0, 0],
                    retained: [0, 0],
                    gathering: [0, 0],
                    handed: false,
                    closed: false,
                    ended: false,
                    observed: false,
                    cut: cut.clone(),
                    unread: None,
                },
            );
            id
        };
        let ticket = Arc::new(Ticket {
            budget: self.clone(),
            id,
            weight,
            small_up_to: class.small_up_to(),
            cut,
            floor: Arc::new(Floor {
                budget: self.clone(),
                id,
            }),
        });
        self.charge(id, SMALL, FLOOR, true)?;
        Ok(ticket)
    }

    fn charge(&self, id: u64, lane: usize, amount: usize, floor: bool) -> Result<(), Status> {
        let mut state = self.state.lock();
        let Some(request) = state.requests.get(&id) else {
            return Err(Status::resource_exhausted(PREEMPTED));
        };
        if request.ended {
            return Err(Status::resource_exhausted(PREEMPTED));
        }
        let (class, key) = (request.class, request.key.clone());
        // A small message may take room in the large lane, never the reverse.
        let lanes: &[usize] = if floor || lane == LARGE {
            &[lane]
        } else {
            &[SMALL, LARGE]
        };
        for &into in lanes {
            if state.room(class, &key, into, amount) {
                state.apply(id, into, amount, floor);
                return Ok(());
            }
        }
        if !self.enforced(class) {
            let request = state.requests.get_mut(&id).expect("a live request");
            if !std::mem::replace(&mut request.observed, true) {
                let would_cut =
                    class != Class::Committee && state.victim(class, lane, &key, amount).is_some();
                let stats = &mut state.classes[class.index()].stats;
                if would_cut {
                    stats.would_preempt += 1;
                } else {
                    stats.would_refuse += 1;
                }
                stats.event = true;
            }
            state.apply(id, lane, amount, floor);
            return Ok(());
        }
        if class != Class::Committee {
            while let Some(victim) = state.victim(class, lane, &key, amount) {
                state.cut(victim);
                if state.room(class, &key, lane, amount) {
                    state.apply(id, lane, amount, floor);
                    return Ok(());
                }
            }
        }
        let used = match class {
            Class::Committee => state.holding(class, &key, lane),
            _ => state.classes[class.index()].used[lane],
        };
        let class_state = &mut state.classes[class.index()];
        let stats = &mut class_state.stats;
        stats.refused += 1;
        stats.event = true;
        if used < class.sizes()[lane] / 4 * 3 {
            stats.refused_below_3q += 1;
        }
        // A refusal starts one: logged once, ended at the next quiet minute.
        let began = (!std::mem::replace(&mut class_state.refusing, true)).then(|| {
            let top = class_state
                .holders
                .iter()
                .max_by_key(|(_, held)| held[lane])
                .map(|(holder, held)| (show(class, holder), held[lane]));
            (show(class, &key), top)
        });
        state.release_all(id);
        state.requests.get_mut(&id).expect("a live request").ended = true;
        drop(state);
        if let Some((caller, top)) = began {
            let (top, top_holds) = top.unwrap_or_else(|| ("none".into(), 0));
            warn!(
                class = class.name(),
                lane = if lane == SMALL { "small" } else { "large" },
                used,
                size = class.sizes()[lane],
                asked = amount,
                caller = %caller,
                top_holder = %top,
                top_holds,
                "peer listener request bytes: refusing callers of this class: the ask does not \
                 fit the lane and no holder holding more has a request to cut; check the top \
                 holder; an info line marks the end"
            );
        }
        Err(Status::resource_exhausted(REFUSED))
    }

    fn message_complete(&self, id: u64) {
        let mut state = self.state.lock();
        let Some((class, key)) = state.unindex(id) else {
            return;
        };
        let request = state.requests.get_mut(&id).expect("a live request");
        request.handed = true;
        let mut excess = [0; 2];
        for lane in [SMALL, LARGE] {
            excess[lane] = request.retained[lane].min(request.gathering[lane]);
            request.retained[lane] = request.retained[lane].max(request.gathering[lane]);
            request.gathering[lane] = 0;
            request.held[lane] -= excess[lane];
        }
        for lane in [SMALL, LARGE] {
            state.release(class, &key, lane, excess[lane]);
        }
        state.index(class, &key, id);
    }

    /// The body was dropped or failed: whatever kept its message still
    /// does, so there is nothing to refuse.
    fn body_closed(&self, id: u64) {
        let mut state = self.state.lock();
        let request = state.requests.get(&id);
        if request.is_some_and(|request| !request.ended) {
            state.close(id);
        }
    }

    /// The body ended and its handler runs next, if this takes it; else the
    /// request was cut before, or its holder has its part of the lane under
    /// handlers already.
    fn body_ended(&self, id: u64) -> Result<(), Status> {
        let mut state = self.state.lock();
        let (class, floor) = match state.requests.get(&id) {
            Some(request) if !request.ended => (request.class, request.unread_floor()),
            _ => return Err(Status::resource_exhausted(PREEMPTED)),
        };
        if class != Class::Committee && !floor && state.past_closed_part(id) {
            let enforced = self.enforced(class);
            if enforced {
                state.release_all(id);
            }
            let request = state.requests.get_mut(&id).expect("a live request");
            request.ended = enforced;
            let observed = std::mem::replace(&mut request.observed, true);
            let stats = &mut state.classes[class.index()].stats;
            stats.event = true;
            if enforced {
                stats.refused_ended += 1;
                return Err(Status::resource_exhausted(CLOSED));
            }
            stats.would_refuse += u64::from(!observed);
        }
        state.close(id);
        Ok(())
    }

    fn deadline_passed(&self, id: u64) {
        let mut state = self.state.lock();
        if let Some(class) = state.requests.get(&id).map(|request| request.class) {
            let stats = &mut state.classes[class.index()].stats;
            stats.deadlines += 1;
            stats.event = true;
        }
    }

    /// The handler is done with the request: only its floor stays, for its
    /// answer.
    fn answered(&self, id: u64) {
        let mut state = self.state.lock();
        let Some((class, key)) = state.unindex(id) else {
            return;
        };
        let request = state.requests.get_mut(&id).expect("a live request");
        let held = std::mem::take(&mut request.held);
        request.retained = [0, 0];
        request.gathering = [0, 0];
        if std::mem::take(&mut request.heavy) {
            state.classes[class.index()].heavy_live -= 1;
        }
        for lane in [SMALL, LARGE] {
            state.release(class, &key, lane, held[lane]);
        }
        state.index(class, &key, id);
    }

    /// Request `id`'s answer goes unread on `connection`; none if it is read
    /// again. Its floor stays on offer then if it would take its holder past
    /// its [`CLOSED_PART`]: else one that leaves its answers unread, asks for
    /// more and reads them all would hold a lane.
    fn offer(&self, id: u64, connection: Option<Arc<Closer>>) {
        let mut state = self.state.lock();
        let pooled = match state.requests.get(&id) {
            Some(request) if !request.ended => request.closed && request.class != Class::Committee,
            _ => return,
        };
        if connection.is_none() && pooled && state.past_closed_part(id) {
            return;
        }
        let (class, key) = state.unindex(id).expect("a live request");
        state.requests.get_mut(&id).expect("a live request").unread = connection;
        state.index(class, &key, id);
    }

    fn end(&self, id: u64) {
        let mut state = self.state.lock();
        state.release_all(id);
        if let Some(request) = state.requests.remove(&id) {
            if request.heavy {
                state.classes[request.class.index()].heavy_live -= 1;
            }
        }
    }

    /// Once a minute: the summary line, every ten minutes and every minute
    /// something happened, which it also logs.
    pub fn tick(&self, unix_secs: u64) -> Option<String> {
        self.answers.minute(unix_secs);
        let window = unix_secs / 600;
        let mut state = self.state.lock();
        let began = *state.window.get_or_insert(window);
        // A class that refused nothing since the last line stops refusing.
        let mut ended = Vec::new();
        for class in Class::ALL {
            let class_state = &mut state.classes[class.index()];
            if class_state.refusing && class_state.stats.refused == 0 {
                class_state.refusing = false;
                ended.push(class.name());
            }
        }
        let event = state.classes.iter().any(|class| class.stats.event);
        if window == began && !event {
            drop(state);
            log_ended(&ended);
            return None;
        }
        let mut parts = Vec::new();
        let mut refusing = Vec::new();
        for class in Class::ALL {
            let enforced = self.enforced(class);
            let part = self.part(&state.classes[class.index()], class, enforced);
            let stats = &state.classes[class.index()].stats;
            if enforced && class != Class::Other && stats.refused + stats.refused_ended > 0 {
                refusing.push(class.name());
            }
            parts.push(part);
        }
        // The next line starts from what is held now.
        for (class, state) in Class::ALL.into_iter().zip(&mut state.classes) {
            let stats = &mut state.stats;
            *stats = Stats {
                holders_peak: state.holders.len(),
                heavy_at_peak: state.heavy_live,
                ..Stats::default()
            };
            for (key, held) in &state.holders {
                let total = held[SMALL] + held[LARGE];
                if total > stats.holder_peak {
                    stats.holder_peak = total;
                    stats.top_holder = Some(key.clone());
                }
                if class == Class::Committee {
                    for lane in [SMALL, LARGE] {
                        stats.lane_peak[lane] = stats.lane_peak[lane].max(held[lane]);
                    }
                }
            }
            if class != Class::Committee {
                stats.lane_peak = state.used;
            }
        }
        state.window = Some(window);
        drop(state);
        log_ended(&ended);
        let window = window_start(began * 600);
        info!(
            window = %window,
            other = %parts[0],
            prover = %parts[1],
            committee = %parts[2],
            "peer listener request bytes"
        );
        for class in refusing {
            warn!(
                window = %window,
                class,
                "peer listener refused requests of an enforced class: callers of this \
                 class hold its budget; check the top holder in the summary line"
            );
        }
        Some(format!(
            "peer listener request bytes window={window} other[{}] prover[{}] committee[{}]",
            parts[0], parts[1], parts[2]
        ))
    }

    fn part(&self, state: &ClassState, class: Class, enforced: bool) -> String {
        let stats = &state.stats;
        let sizes = class.sizes();
        let mut part = format!(
            "mode={} small={}/{} large={}/{}{} holders={} holder_peak={} top={} refused={} \
             preempted={} would_refuse={} would_preempt={} deadlines={} refused_ended={}",
            if enforced { "enforce" } else { "observe" },
            stats.lane_peak[SMALL],
            sizes[SMALL],
            stats.lane_peak[LARGE],
            sizes[LARGE],
            if class == Class::Committee {
                " per_identity"
            } else {
                ""
            },
            stats.holders_peak,
            stats.holder_peak,
            stats
                .top_holder
                .as_deref()
                .map_or("none".into(), |key| show(class, key)),
            stats.refused,
            stats.preempted,
            stats.would_refuse,
            stats.would_preempt,
            stats.deadlines,
            stats.refused_ended,
        );
        match class {
            Class::Other => {
                let _ = write!(
                    part,
                    " heavy_at_peak={} refused_below_3q={}",
                    stats.heavy_at_peak, stats.refused_below_3q
                );
            }
            Class::Prover => {
                let mut peaks: Vec<usize> = stats.holder_peaks.values().copied().collect();
                peaks.sort_unstable();
                let p99 = match peaks.len() {
                    0 => 0,
                    n => peaks[(n * 99).div_ceil(100) - 1],
                };
                let _ = write!(
                    part,
                    " holder_p99={p99} holder_max={}",
                    peaks.last().copied().unwrap_or(0)
                );
            }
            Class::Committee => {}
        }
        part
    }

    /// The start line: classes, modes, sizes, the weights, and the most
    /// the listener holds before decode.
    pub fn log_start(&self, committee: usize) {
        let mode = |class| {
            if self.enforced(class) {
                "enforce"
            } else {
                "observe"
            }
        };
        let bound = self.bound(committee);
        let full = Self::full_bound(committee);
        info!(
            other = mode(Class::Other),
            prover = mode(Class::Prover),
            committee = mode(Class::Committee),
            pool_small = POOL[SMALL],
            pool_large = POOL[LARGE],
            share_small = SHARE[SMALL],
            share_large = SHARE[LARGE],
            floor = FLOOR,
            answers_other = if self.answers.enforced(Class::Other) { "enforce" } else { "count_only" },
            answers_prover = "count_only",
            answer_pool = answer_budget::POOL,
            weights = %crate::request_limits::weights_digest(),
            committee_members = committee,
            bound_bytes = bound,
            full_enforcement_bound_bytes = full,
            "peer listener request bytes: classes and lanes"
        );
        if full > FULL_BOUND {
            warn!(
                full_enforcement_bound_bytes = full,
                stated = FULL_BOUND,
                committee_members = committee,
                "peer listener request bytes: with every class enforced the listener could \
                 hold more than its stated bound; check the committee size"
            );
        }
    }

    /// What one pooled class holds at most: its lanes and one message over
    /// each.
    fn pooled_bound() -> usize {
        POOL[SMALL] + POOL[LARGE] + 2 * SUBMISSION + HEAVY * ONE_MESSAGE + FLOOR
    }

    /// What the enforced classes hold at most, before decode and in unread
    /// answers.
    pub fn bound(&self, committee: usize) -> usize {
        let mut bound = Self::pooled_bound();
        if self.answers.enforced(Class::Other) {
            bound += answer_budget::POOL;
        }
        if self.config.enforce_prover {
            bound += Self::pooled_bound();
        }
        if self.config.enforce_committee {
            bound += committee * (SHARE[SMALL] + SHARE[LARGE]);
        }
        bound
    }

    fn full_bound(committee: usize) -> usize {
        2 * (Self::pooled_bound() + answer_budget::POOL) + committee * (SHARE[SMALL] + SHARE[LARGE])
    }
}

/// The end of each class's refusing.
fn log_ended(classes: &[&str]) {
    for &class in classes {
        info!(
            class,
            "peer listener request bytes: stopped refusing callers of this class: none refused \
             for a minute"
        );
    }
}

/// The stated bound with every class enforced, for a committee of 5.
const FULL_BOUND: usize = 3224 * MIB;

/// `unix_secs` as `YYYY-MM-DDTHH:MM:SSZ`.
pub(crate) fn window_start(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs = unix_secs % 86_400;
    // Civil from days (H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// One admitted request's charge, released when the last holder (its body,
/// its response future and the work its handler started through [`spawn`] or
/// [`spawn_blocking`]) drops it; but for its floor, if its answer keeps that.
pub struct Ticket {
    budget: Arc<PeerBudget>,
    id: u64,
    weight: usize,
    small_up_to: usize,
    cut: Arc<Cut>,
    floor: Arc<Floor>,
}

/// An admitted request's place and its floor, released when its ticket and
/// its answer are both gone.
pub(crate) struct Floor {
    budget: Arc<PeerBudget>,
    id: u64,
}

impl Floor {
    /// The answer it covers goes unread on `connection`, whose close would
    /// free it; none if the answer is read again.
    pub(crate) fn offer(&self, connection: Option<Arc<Closer>>) {
        self.budget.offer(self.id, connection);
    }
}

impl Drop for Floor {
    fn drop(&mut self) {
        self.budget.end(self.id);
    }
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticket")
            .field("id", &self.id)
            .field("weight", &self.weight)
            .field("preempted", &self.preempted())
            .finish()
    }
}

impl Ticket {
    /// Charge `bytes` received of a message declared `declared` long.
    pub fn charge(&self, declared: usize, bytes: usize) -> Result<(), Status> {
        let lane = if declared <= self.small_up_to {
            SMALL
        } else {
            LARGE
        };
        self.budget
            .charge(self.id, lane, self.weight * bytes, false)
    }

    /// The message is handed to tonic.
    pub fn message_complete(&self) {
        self.budget.message_complete(self.id);
    }

    /// The body was dropped or failed.
    fn body_closed(&self) {
        self.budget.body_closed(self.id);
    }

    /// The body ended; or why its handler must not run.
    fn body_ended(&self) -> Result<(), Status> {
        self.budget.body_ended(self.id)
    }

    /// For the request's answer to keep.
    pub(crate) fn floor(&self) -> Arc<Floor> {
        self.floor.clone()
    }

    /// Cut for another caller.
    pub fn preempted(&self) -> bool {
        self.cut.preempted.load(Ordering::Acquire)
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.budget.answered(self.id);
    }
}

/// The admitted request to `path` with its floor charged, or its refusal.
pub(crate) fn admit<B>(
    request: &http::Request<B>,
    path: &str,
    weight: usize,
) -> Result<Arc<Ticket>, Status> {
    let extensions = request.extensions();
    let connection = extensions.get::<crate::pqnoise_channel::PqConnectInfo>();
    let budget = connection
        .and_then(|connection| connection.budget.clone())
        .unwrap_or_else(PeerBudget::process_default);
    let identity = extensions
        .get::<crate::peer_auth_middleware::AuthenticatedPeer>()
        .map(|peer| peer.peer_id.to_bytes());
    let standing = match (&identity, connection) {
        (Some(identity), Some(connection)) => connection.standing.get(|| budget.standing(identity)),
        (Some(identity), None) => budget.standing(identity),
        (None, _) => Standing::default(),
    };
    let source = connection.and_then(|connection| connection.source);
    budget.admit(standing, path, identity.as_deref(), source, weight)
}

/// A request body whose messages reach tonic only once whole, charged as
/// they arrive (see the module docs).
pub struct BudgetedBody {
    inner: BoxBody,
    ticket: Arc<Ticket>,
    /// The method's limit: a longer message passes unread to tonic, which
    /// refuses it at the prefix.
    limit: usize,
    passthrough: bool,
    header: [u8; 5],
    header_len: usize,
    declared: usize,
    remaining: usize,
    blocks: Vec<Bytes>,
    /// The block being filled.
    tail: BytesMut,
    ready: VecDeque<Bytes>,
    started: Option<tokio::time::Instant>,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    trailers: Option<http::HeaderMap>,
    ended: bool,
    failed: bool,
    /// The budget was told that this body ended.
    closed: bool,
}

impl Drop for BudgetedBody {
    fn drop(&mut self) {
        if !self.closed {
            self.ticket.body_closed();
        }
    }
}

impl BudgetedBody {
    pub fn new(inner: BoxBody, ticket: Arc<Ticket>, limit: usize) -> Self {
        Self {
            inner,
            ticket,
            limit,
            passthrough: false,
            header: [0; 5],
            header_len: 0,
            declared: 0,
            remaining: 0,
            blocks: Vec::new(),
            tail: BytesMut::new(),
            ready: VecDeque::new(),
            started: None,
            deadline: None,
            trailers: None,
            ended: false,
            failed: false,
            closed: false,
        }
    }

    /// The deadline of the message begun first, `declared` long.
    fn arm(&mut self, declared: usize) {
        let started = *self.started.get_or_insert_with(tokio::time::Instant::now);
        let at = started + submit_deadline(declared) + GRACE;
        match &mut self.deadline {
            Some(deadline) => deadline.as_mut().reset(at),
            None => self.deadline = Some(Box::pin(tokio::time::sleep_until(at))),
        }
    }

    fn absorb(&mut self, mut data: Bytes) -> Result<(), Status> {
        while !data.is_empty() {
            if self.passthrough {
                self.ready.push_back(data);
                return Ok(());
            }
            if self.header_len < 5 {
                if self.header_len == 0 {
                    self.arm(0);
                }
                let take = (5 - self.header_len).min(data.len());
                self.header[self.header_len..self.header_len + take].copy_from_slice(&data[..take]);
                data.advance(take);
                self.header_len += take;
                if self.header_len == 5 {
                    let declared = u32::from_be_bytes([
                        self.header[1],
                        self.header[2],
                        self.header[3],
                        self.header[4],
                    ]) as usize;
                    if declared > self.limit {
                        // tonic refuses it at the prefix, `OutOfRange`.
                        self.passthrough = true;
                        self.deadline = None;
                        self.ready.push_back(Bytes::copy_from_slice(&self.header));
                        continue;
                    }
                    self.declared = declared;
                    self.remaining = declared;
                    self.arm(declared);
                    if declared == 0 {
                        self.complete();
                    }
                }
                continue;
            }
            let mut piece = data.split_to(self.remaining.min(data.len()));
            self.ticket.charge(self.declared, piece.len())?;
            self.remaining -= piece.len();
            while !piece.is_empty() {
                let take = (BLOCK - self.tail.len()).min(piece.len());
                self.reserve(take, piece.len());
                self.tail.extend_from_slice(&piece[..take]);
                piece.advance(take);
                if self.tail.len() == BLOCK {
                    self.end_block();
                }
            }
            if self.remaining == 0 {
                self.complete();
            }
        }
        Ok(())
    }

    /// Room in the tail for `take` more bytes, `coming` of this frame's
    /// still to copy: doubling, so many small frames copy each byte a few
    /// times and hold at most twice what they sent, never past a block or
    /// the message's end.
    fn reserve(&mut self, take: usize, coming: usize) {
        let needed = self.tail.len() + take;
        if needed <= self.tail.capacity() {
            return;
        }
        // `needed` never passes the ceiling: `take` fits the block and
        // comes from this frame.
        let ceiling = BLOCK.min(self.tail.len() + coming + self.remaining);
        let capacity = (2 * self.tail.capacity())
            .max(TAIL_MIN)
            .min(ceiling)
            .max(needed);
        let mut grown = BytesMut::with_capacity(capacity);
        grown.extend_from_slice(&self.tail);
        self.tail = grown;
    }

    fn end_block(&mut self) {
        if !self.tail.is_empty() {
            self.blocks.push(std::mem::take(&mut self.tail).freeze());
        }
    }

    /// The whole message to tonic: the prefix in a frame of its own, so
    /// tonic reserves the length into an empty buffer, then the blocks.
    fn complete(&mut self) {
        self.end_block();
        self.ready.push_back(Bytes::copy_from_slice(&self.header));
        self.ready.extend(self.blocks.drain(..));
        self.header_len = 0;
        self.started = None;
        self.deadline = None;
        self.ticket.message_complete();
    }

    /// What arrived of an unfinished message, for tonic to report.
    fn flush(&mut self) {
        if self.header_len > 0 {
            self.ready
                .push_back(Bytes::copy_from_slice(&self.header[..self.header_len]));
        }
        self.end_block();
        self.ready.extend(self.blocks.drain(..));
        self.header_len = 0;
        self.deadline = None;
    }

    /// The body ended, `trailers` its last frame. A cut that came first, or
    /// a refusal now, fails it, so tonic drops the message whose charge that
    /// freed.
    fn end(&mut self, trailers: Option<http::HeaderMap>) -> Result<(), Status> {
        self.closed = true;
        self.ticket.body_ended()?;
        self.flush();
        self.trailers = trailers;
        self.ended = true;
        Ok(())
    }

    fn fail(&mut self, status: Status) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        self.failed = true;
        // Nothing of it is read again, so a cut would stop nothing.
        if !std::mem::replace(&mut self.closed, true) {
            self.ticket.body_closed();
        }
        self.blocks.clear();
        self.tail = BytesMut::new();
        self.ready.clear();
        Poll::Ready(Some(Err(status)))
    }
}

impl Body for BudgetedBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        let this = self.get_mut();
        loop {
            if this.failed {
                return Poll::Ready(None);
            }
            if let Some(block) = this.ready.pop_front() {
                return Poll::Ready(Some(Ok(Frame::data(block))));
            }
            if this.ended {
                return Poll::Ready(
                    this.trailers
                        .take()
                        .map(|trailers| Ok(Frame::trailers(trailers))),
                );
            }
            if this.passthrough {
                return Pin::new(&mut this.inner).poll_frame(cx);
            }
            this.ticket.cut.waker.register(cx.waker());
            if this.ticket.preempted() {
                return this.fail(Status::resource_exhausted(PREEMPTED));
            }
            if let Some(deadline) = &mut this.deadline {
                if deadline.as_mut().poll(cx).is_ready() {
                    this.ticket.budget.deadline_passed(this.ticket.id);
                    return this.fail(Status::deadline_exceeded(
                        "peer listener: the message did not arrive by its deadline",
                    ));
                }
            }
            match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                None => {
                    if let Err(status) = this.end(None) {
                        return this.fail(status);
                    }
                }
                Some(Err(status)) => return this.fail(status),
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        if let Err(status) = this.absorb(data) {
                            return this.fail(status);
                        }
                    }
                    Err(frame) => {
                        if let Err(status) = this.end(frame.into_trailers().ok()) {
                            return this.fail(status);
                        }
                    }
                },
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.failed || (self.ended && self.ready.is_empty() && self.trailers.is_none())
    }
}

tokio::task_local! {
    /// The charge of the request being handled: set while its response
    /// future is polled, and in the work started from there.
    static CHARGE: Option<Arc<Ticket>>;
}

fn current_charge() -> Option<Arc<Ticket>> {
    CHARGE.try_with(Clone::clone).ok().flatten()
}

/// `tokio::spawn` for a handler of the peer listener: the task may outlive
/// its request, and holds the request's charge until it ends, panics or is
/// aborted. What it starts through these functions holds it too.
pub fn spawn<F>(work: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(CHARGE.scope(current_charge(), work))
}

/// [`spawn`] for `tokio::task::spawn_blocking`, whose work runs on when its
/// caller is gone.
pub fn spawn_blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    let charge = current_charge();
    tokio::task::spawn_blocking(move || CHARGE.sync_scope(charge, work))
}

/// A response future holding its request's charge until it resolves, and
/// lending it to the work its handler starts.
pub struct Held<F> {
    inner: F,
    ticket: Option<Arc<Ticket>>,
}

impl<F> Held<F> {
    pub(crate) fn new(inner: F, ticket: Option<Arc<Ticket>>) -> Self {
        Self { inner, ticket }
    }
}

impl<F: Future + Unpin> Future for Held<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let this = self.get_mut();
        let inner = Pin::new(&mut this.inner);
        let out = ready!(CHARGE.sync_scope(this.ticket.clone(), || inner.poll(cx)));
        this.ticket = None;
        Poll::Ready(out)
    }
}

#[cfg(test)]
mod tests;
