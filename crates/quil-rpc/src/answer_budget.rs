//! What the peer listener holds for answers their callers have not read,
//! and for how long.
//!
//! hyper polls an answer's body only while the caller grants its stream
//! window, and h2 then queues a whole frame of it whatever the window. So a
//! caller that asks and does not read leaves the answer in memory, in the
//! body or in h2's queue, after its request's charge has ended.
//! [`AnswerLayer`] stands around every service of the listener: it copies
//! each message into pieces of at most 16 KiB, which hold their part of the
//! charge until h2 drops them, sent or not.
//!
//! An answer that fits its request's 16 KiB floor (see
//! [`crate::request_budget`]) keeps that floor until it is read and is never
//! refused: its handler has acted already. Any other is charged to a pool
//! of its caller's class, Prover by identity and Other by source network. A
//! holder takes an answer while it then holds at most a third of what the
//! pool has left, or holds nothing else. Only Other refuses; Prover counts
//! what it would refuse.
//!
//! An answer nobody takes a piece of for a minute is dropped, and its
//! connection closed if anything of it is left a minute after the last piece
//! went out, and five after the drop at the latest: h2's queue and a parked
//! body can be ended in no other way. While the listener has nothing
//! to send, an answer's clock is stopped. A caller refused by a holder of more
//! than it takes that holder's place: answers read slower than 32 KiB/s after
//! 15 s are dropped, slowest first, until the ask fits. What h2 holds of them
//! stays, so if the ask still does not fit, connections with such leftovers
//! are closed until it will: the ask is refused, and served when asked again.
//! That room would go to whoever asks first, so it is kept 10 s for the
//! caller if that holds nothing. No more is kept than the pool has.
//! The clock stops too while the listener's own runtime does.
//!
//! Locks: [`Answers`]' state, then the request bytes' state, never the
//! reverse. Pieces and bodies are dropped with neither held.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures::task::AtomicWaker;
use hyper::body::{Body, Frame};
use parking_lot::Mutex;
use tokio::time::Instant;
use tonic::body::BoxBody;
use tonic::codegen::StdError;
use tonic::Status;
use tracing::{info, warn};

use crate::pqnoise_channel::PqConnectInfo;
use crate::request_budget::{show, window_start, Class, Floor, Key, PeerBudget, FLOOR};

/// The most one piece holds.
const PIECE: usize = 16 << 10;
/// What each class's unread answers may hold.
pub(crate) const POOL: usize = 512 << 20;
/// One holder's answers take one part in this many of what the pool has
/// left: a quarter of it for the first, a quarter of the rest for each next.
const PART: usize = 3;
/// How often the timer looks.
const TICK: Duration = Duration::from_secs(1);
/// The most time one look counts. What passed beyond it is the runtime's own
/// stall, in which no caller could be served.
const TICK_MOST: Duration = Duration::from_secs(2);
/// An answer with no piece taken for this long is dropped, and its
/// connection closed if anything is left and none of it went for this long
/// again.
const STALLED: Duration = Duration::from_secs(60);
/// The most time a caller that still takes what h2 holds of a dropped answer
/// has for it. That is little, so a caller this slow is as good as silent.
const LEFT_MOST: Duration = Duration::from_secs(300);
/// How long the bytes of a connection closed for a caller are awaited before
/// another is closed in its place. They go once its task runs.
const GOING: Duration = Duration::from_secs(5);
/// How long the room of connections closed for a caller is kept for it. It is
/// to ask again within 5 s.
const KEPT: Duration = Duration::from_secs(10);
/// A small answer unread for this long lets its floor go to a caller
/// holding less.
const UNREAD: Duration = Duration::from_secs(15);
/// The bytes per second that keep an answer when its pool is full, once
/// `PACE_FROM` has passed.
const PACE: u64 = 32 << 10;
const PACE_FROM: Duration = Duration::from_secs(15);
/// How many of a full pool's largest holders are looked at for an answer to
/// drop: their parts make nine tenths of it.
const LARGEST: usize = 8;

const REFUSED: &str =
    "peer listener answer bytes: callers of this class have too much unread; retry later";
const DROPPED: &str = "peer listener answer bytes: this answer was not read in time";

/// Closes a connection from outside: its next read or write fails.
#[derive(Debug)]
pub struct Closer {
    /// No later connection's, as its address could be.
    id: ConnId,
    closed: AtomicBool,
    read: AtomicWaker,
    write: AtomicWaker,
}

impl Default for Closer {
    fn default() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            closed: AtomicBool::new(false),
            read: AtomicWaker::new(),
            write: AtomicWaker::new(),
        }
    }
}

impl Closer {
    /// Whether this call closed it.
    pub(crate) fn close(&self) -> bool {
        let first = !self.closed.swap(true, Ordering::AcqRel);
        self.read.wake();
        self.write.wake();
        first
    }

    fn check(&self, waker: &AtomicWaker, cx: &Context<'_>) -> std::io::Result<()> {
        waker.register(cx.waker());
        if self.closed.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "the peer left answers unread",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_read(&self, cx: &Context<'_>) -> std::io::Result<()> {
        self.check(&self.read, cx)
    }

    pub(crate) fn check_write(&self, cx: &Context<'_>) -> std::io::Result<()> {
        self.check(&self.write, cx)
    }
}

/// Time as the timer counts it: at most [`TICK_MOST`] from one look to the
/// next.
struct Clock {
    looked: Instant,
    counted: Duration,
}

impl Clock {
    fn now(&self) -> Duration {
        self.counted + self.looked.elapsed().min(TICK_MOST)
    }

    fn look(&mut self) -> Duration {
        self.counted = self.now();
        self.looked = Instant::now();
        self.counted
    }
}

/// One answer, from its response to the last of it leaving h2.
struct Record {
    class: Class,
    key: Key,
    /// Small enough, it is covered by its request's floor.
    prepaid: bool,
    /// The request's floor, held with the answer.
    floor: Option<Arc<Floor>>,
    closer: Arc<Closer>,
    answer: Arc<Answer>,
    /// The body still exists.
    body: bool,
    /// The body waits for its handler.
    waiting: bool,
    /// Bytes of its pieces that exist, and those of them charged.
    outstanding: usize,
    charged: usize,
    /// It was charged at some time.
    large: bool,
    /// Since when it had something to send without a break, and the bytes h2
    /// let go since.
    since: Duration,
    released: u64,
    /// When a piece last moved.
    moved: Duration,
    /// The floor was offered to other callers.
    unread: bool,
    dropped: Option<Duration>,
    closing: bool,
}

impl Record {
    /// It waits for its caller.
    fn runs(&self) -> bool {
        self.outstanding > 0 || (self.body && !self.waiting)
    }

    /// Called before a change that gives it something to send.
    fn start(&mut self, now: Duration) {
        if !self.runs() {
            self.since = now;
            self.moved = now;
            self.released = 0;
        }
    }

    fn progress(&mut self, now: Duration) {
        self.moved = now;
        if std::mem::take(&mut self.unread) {
            if let Some(floor) = &self.floor {
                floor.offer(None);
            }
        }
    }

    /// Bytes per second since it had something to send.
    fn rate(&self, now: Duration) -> u64 {
        let millis = now.saturating_sub(self.since).as_millis().max(1) as u64;
        self.released.saturating_mul(1000) / millis
    }

    /// Fewer of its bytes went than its caller must take to keep it.
    fn late(&self, now: Duration) -> bool {
        let due = now.saturating_sub(self.since).saturating_sub(PACE_FROM);
        let due = due.as_millis() as u64 * PACE / 1000;
        self.released < due
    }

    fn behind(&self, now: Duration) -> bool {
        self.dropped.is_none() && self.charged > 0 && self.late(now)
    }

    /// Its caller reads it, and not behind pace.
    fn delivers(&self, now: Duration) -> bool {
        self.dropped.is_none() && self.runs() && self.released > 0 && !self.late(now)
    }

    fn conn(&self) -> ConnId {
        self.closer.id
    }
}

/// A connection's number, its [`Closer`]'s.
type ConnId = u64;

/// Room for `len` bytes, kept for the caller others were closed for.
struct Kept {
    len: usize,
    until: Duration,
}

/// A connection with bytes charged to a lane.
struct Conn {
    closer: Arc<Closer>,
    key: Key,
    charged: usize,
    /// Those of its dropped answers: only its end frees them, if its caller
    /// does not read.
    left: usize,
    /// One of its answers was read on pace at the last look.
    delivers: bool,
    /// When it was told to close.
    closed: Option<Duration>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct Counts {
    refused: u64,
    /// Refusals while the pool was below 3/4.
    refused_below_3q: u64,
    would_refuse: u64,
    /// Answers dropped for no progress, and for a caller holding less.
    stalled: u64,
    pressed: u64,
    closed: u64,
}

impl Counts {
    fn add(&mut self, other: &Counts) {
        self.refused += other.refused;
        self.refused_below_3q += other.refused_below_3q;
        self.would_refuse += other.would_refuse;
        self.stalled += other.stalled;
        self.pressed += other.pressed;
        self.closed += other.closed;
    }
}

#[derive(Default)]
struct Lane {
    used: usize,
    held: HashMap<Key, usize>,
    by_held: BTreeSet<(usize, Key)>,
    /// Each holder's answers behind pace at the last look, slowest first.
    behind: HashMap<Key, BTreeSet<(u64, u64)>>,
    conns: HashMap<ConnId, Conn>,
    /// The connections with leftovers in the order they are closed: those
    /// with an answer read on pace last, then by what their holder held.
    leftovers: BTreeSet<(bool, Reverse<usize>, ConnId)>,
    /// Those told to close whose bytes may be here still.
    closing: HashSet<ConnId>,
    /// What is kept for refused callers, and the sum of it.
    kept: HashMap<Key, Kept>,
    kept_bytes: usize,
    // Since the last line:
    peak: usize,
    holders_peak: usize,
    top: Option<(usize, Key)>,
    counts: Counts,
    /// The slowest answer read to its end, in bytes per second.
    slowest: Option<u64>,
    /// The counts since the first event after a quiet minute.
    episode: Option<Counts>,
}

impl Lane {
    fn holding(&self, key: &Key) -> usize {
        self.held.get(key).copied().unwrap_or(0)
    }

    fn set(&mut self, key: &Key, held: usize) {
        let before = self.holding(key);
        self.by_held.remove(&(before, key.clone()));
        self.used = self.used - before + held;
        if held == 0 {
            self.held.remove(key);
            return;
        }
        self.held.insert(key.clone(), held);
        self.by_held.insert((held, key.clone()));
        self.peak = self.peak.max(self.used);
        self.holders_peak = self.holders_peak.max(self.held.len());
        if self.top.as_ref().is_none_or(|(most, _)| held > *most) {
            self.top = Some((held, key.clone()));
        }
    }

    /// `len` bytes more of `record`.
    fn add(&mut self, record: &Record, len: usize) {
        self.set(&record.key, self.holding(&record.key) + len);
        let conn = self.conns.entry(record.conn()).or_insert_with(|| Conn {
            closer: record.closer.clone(),
            key: record.key.clone(),
            charged: 0,
            left: 0,
            delivers: false,
            closed: None,
        });
        conn.charged += len;
        if record.dropped.is_some() {
            conn.left += len;
        }
    }

    /// `len` bytes of `record` are gone.
    fn sub(&mut self, record: &Record, len: usize) {
        self.set(&record.key, self.holding(&record.key) - len);
        let id = record.conn();
        let conn = self.conns.get_mut(&id).expect("a charged connection");
        conn.charged -= len;
        if record.dropped.is_some() {
            conn.left -= len;
        }
        if conn.charged == 0 {
            self.conns.remove(&id);
        }
    }

    /// `record` is dropped: what is left of it is its connection's.
    fn give_up(&mut self, record: &mut Record, now: Duration) {
        record.dropped = Some(now);
        let id = record.conn();
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.left += record.charged;
            let held = self.held.get(&conn.key).copied().unwrap_or(0);
            self.leftovers.insert((conn.delivers, Reverse(held), id));
        }
    }

    fn close(&mut self, id: ConnId, now: Duration) {
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.closed = Some(now);
            self.closing.insert(id);
        }
    }

    /// The bytes on their way out with a closed connection. They are room
    /// once they are gone, not before.
    fn going(&self, now: Duration) -> usize {
        let conns = self.closing.iter().filter_map(|id| self.conns.get(id));
        conns
            .filter(|conn| conn.closed.is_some_and(|at| now.saturating_sub(at) < GOING))
            .map(|conn| conn.charged)
            .sum()
    }

    /// The connection to close for `key`, of a holder of more than it.
    ///
    /// Its caller loses every answer on it, and a forest reader sees a failed
    /// transport: it asks for the same batch again, where a dropped answer's
    /// `Cancelled` has it ask for less. So this comes second to dropping.
    fn next_to_close(&mut self, key: &Key) -> Option<ConnId> {
        let mine = self.holding(key);
        for delivers in [false, true] {
            let from = (delivers, Reverse(usize::MAX), 0);
            while let Some(&next) = self.leftovers.range(from..).next() {
                if next.0 != delivers {
                    break;
                }
                let conn = self.conns.get(&next.2);
                let conn = conn.filter(|conn| conn.left > 0 && conn.closed.is_none());
                if conn.is_some_and(|conn| self.holding(&conn.key) <= mine) {
                    break;
                }
                let found = conn.is_some();
                self.leftovers.remove(&next);
                if found {
                    return Some(next.2);
                }
            }
        }
        None
    }

    /// `key` may take `len` bytes more once `going` others are gone, and leave
    /// what is kept for other callers.
    fn fits(&self, key: &Key, len: usize, going: usize) -> bool {
        let held = self.holding(key);
        let used = self.used.saturating_sub(going) + self.kept_from(key);
        let Some(left) = POOL.checked_sub(used + len) else {
            return false;
        };
        held == 0 || held + len <= left / PART
    }

    /// The bytes kept for others than `key`.
    fn kept_from(&self, key: &Key) -> usize {
        self.kept_bytes - self.kept.get(key).map_or(0, |kept| kept.len)
    }

    /// `key` was refused `len` bytes. If they fit once the closed connections
    /// are gone, that room is kept for it, unless it holds something. Asking
    /// again keeps it no longer: a caller always refused must not hold it.
    fn keep(&mut self, key: &Key, len: usize, now: Duration) {
        let has = self.holding(key) > 0 || self.kept.contains_key(key);
        if has || !self.fits(key, len, self.going(now)) {
            return;
        }
        let until = now + KEPT;
        self.kept.insert(key.clone(), Kept { len, until });
        self.kept_bytes += len;
    }

    /// `key` took its room.
    fn unkeep(&mut self, key: &Key) {
        self.kept_bytes -= self.kept.remove(key).map_or(0, |kept| kept.len);
    }

    fn expire(&mut self, now: Duration) {
        self.kept.retain(|_, kept| kept.until > now);
        self.kept_bytes = self.kept.values().map(|kept| kept.len).sum();
    }

    /// Whether `key` could take `len` more were every other holder gone.
    fn could_fit(&self, key: &Key, len: usize) -> bool {
        let with = self.holding(key) + len;
        with <= POOL && (with == len || with <= (POOL - with) / PART)
    }

    /// An event of `class`: what to say if it began an episode.
    fn event(&mut self, class: Class, cause: &'static str, key: &Key, bytes: usize) -> Began {
        if self.episode.is_some() {
            return Began(None);
        }
        self.episode = Some(Counts::default());
        let top = self.by_held.last();
        Began(Some(Event {
            class,
            cause,
            caller: show(class, key),
            bytes,
            used: self.used,
            top: top.map_or("none".into(), |(_, key)| show(class, key)),
            top_holds: top.map_or(0, |(held, _)| *held),
        }))
    }
}

struct Event {
    class: Class,
    cause: &'static str,
    caller: String,
    bytes: usize,
    used: usize,
    top: String,
    top_holds: usize,
}

/// What came of an answer's ask.
enum Asked {
    Taken,
    /// This one makes room; ask again.
    Dropped(u64, Arc<Answer>),
    /// The same, once the connection is gone.
    Closed(Arc<Closer>),
    Refused,
}

/// The pool has no room for an answer's next bytes.
struct Refused;

/// The first event of an episode, to be logged once no lock is held.
#[must_use]
struct Began(Option<Event>);

impl Began {
    fn log(self) {
        let Some(event) = self.0 else { return };
        warn!(
            class = event.class.name(),
            cause = event.cause,
            used = event.used,
            size = POOL,
            bytes = event.bytes,
            caller = %event.caller,
            top_holder = %event.top,
            top_holds = event.top_holds,
            "peer listener answer bytes: callers of this class leave answers unread; check the \
             top holder; an info line marks the end"
        );
    }
}

struct State {
    lanes: [Lane; 2],
    records: HashMap<u64, Record>,
    next_id: u64,
    clock: Clock,
    /// A timer is looking.
    timed: bool,
    /// The ten-minute window the counts began in.
    window: Option<u64>,
}

/// Its lane, of [`State::lanes`]: a committee member's answers are charged
/// as a prover's.
fn lane_of(class: Class) -> usize {
    usize::from(class != Class::Other)
}

const CLASSES: [Class; 2] = [Class::Other, Class::Prover];

impl State {
    fn charge(&mut self, id: u64, len: usize) {
        let record = self.records.get_mut(&id).expect("a live answer");
        record.charged += len;
        record.large = true;
        self.lanes[lane_of(record.class)].add(record, len);
    }

    /// Takes out the answer if nothing of it is left.
    fn finish(&mut self, id: u64, now: Duration) -> Option<Record> {
        let record = self.records.get(&id)?;
        if record.body || record.outstanding > 0 {
            return None;
        }
        let record = self.records.remove(&id)?;
        if record.large && record.dropped.is_none() {
            let rate = record.rate(now);
            let slowest = &mut self.lanes[lane_of(record.class)].slowest;
            *slowest = Some(slowest.map_or(rate, |slowest| slowest.min(rate)));
        }
        Some(record)
    }

    /// The answer to drop so `key` can take `len` more: of the largest holder
    /// that holds more than `key` and has one behind pace, the slowest.
    fn victim(&mut self, class: Class, key: &Key, now: Duration) -> Option<u64> {
        let lane = &mut self.lanes[lane_of(class)];
        let mine = lane.holding(key);
        for (held, holder) in lane.by_held.iter().rev().take(LARGEST) {
            if *held <= mine {
                break;
            }
            let Some(behind) = lane.behind.get_mut(holder) else {
                continue;
            };
            while let Some((_, id)) = behind.pop_first() {
                let record = self.records.get(&id).filter(|record| record.behind(now));
                // A closed connection's answers go with it.
                if record.is_some_and(|record| !lane.closing.contains(&record.conn())) {
                    return Some(id);
                }
            }
        }
        None
    }

    /// The minute's part of the summary line.
    fn part(&self, class: Class, enforced: bool) -> String {
        let lane = &self.lanes[lane_of(class)];
        let (top_holds, top) = lane
            .top
            .as_ref()
            .map_or((0, "none".into()), |(held, key)| (*held, show(class, key)));
        let counts = &lane.counts;
        format!(
            "mode={} peak={}/{POOL} used={} holders={} holder_peak={top_holds} top={top} \
             refused={} refused_below_3q={} would_refuse={} dropped_no_progress={} \
             dropped_for_smaller={} connections_closed={} slowest_finished_bytes_per_s={}",
            if enforced { "enforce" } else { "count_only" },
            lane.peak,
            lane.used,
            lane.holders_peak,
            counts.refused,
            counts.refused_below_3q,
            counts.would_refuse,
            counts.stalled,
            counts.pressed,
            counts.closed,
            lane.slowest.map_or("none".into(), |rate| rate.to_string()),
        )
    }
}

/// The peer listener's unread answers: one per listener.
pub(crate) struct Answers {
    enforce: bool,
    /// Calls whose handler has not answered yet: what they build is charged
    /// once it is whole.
    arriving: AtomicUsize,
    state: Mutex<State>,
}

impl Answers {
    /// `enforce` false counts and logs, and refuses, drops and closes
    /// nothing.
    pub(crate) fn new(enforce: bool) -> Self {
        Self {
            enforce,
            arriving: AtomicUsize::new(0),
            state: Mutex::new(State {
                lanes: Default::default(),
                records: HashMap::new(),
                next_id: 0,
                clock: Clock {
                    looked: Instant::now(),
                    counted: Duration::ZERO,
                },
                timed: false,
                window: None,
            }),
        }
    }

    /// Whether `class`'s answers can be refused, or dropped for another's.
    pub(crate) fn enforced(&self, class: Class) -> bool {
        self.enforce && class == Class::Other
    }

    /// Every byte charged now, per lane.
    #[cfg(test)]
    fn charged(&self) -> [usize; 2] {
        let state = self.state.lock();
        [state.lanes[0].used, state.lanes[1].used]
    }

    /// A new answer with `inner` as its body.
    fn open(
        self: &Arc<Self>,
        (class, key): (Class, Key),
        closer: Arc<Closer>,
        floor: Option<Arc<Floor>>,
        inner: BoxBody,
    ) -> AnswerBody {
        let answer = Arc::new(Answer {
            parts: Mutex::new(Parts {
                inner: Some(inner),
                pieces: VecDeque::new(),
                last: None,
                dropped: false,
            }),
            waker: AtomicWaker::new(),
        });
        let prepaid = floor.is_some();
        // With no deadline to end it, an unread answer must not keep the
        // floor.
        let floor = floor.filter(|_| self.enforce);
        let (id, start) = {
            let mut state = self.state.lock();
            let start = !std::mem::replace(&mut state.timed, true);
            if start {
                state.clock.looked = Instant::now();
            }
            let now = state.clock.now();
            let id = state.next_id;
            state.next_id += 1;
            state.records.insert(
                id,
                Record {
                    class,
                    key,
                    prepaid,
                    floor,
                    closer,
                    answer: answer.clone(),
                    body: true,
                    waiting: false,
                    outstanding: 0,
                    charged: 0,
                    large: false,
                    since: now,
                    released: 0,
                    moved: now,
                    unread: false,
                    dropped: None,
                    closing: false,
                },
            );
            (id, start)
        };
        if start {
            tokio::spawn(time(Timed {
                answers: Arc::downgrade(self),
                over: false,
            }));
        }
        AnswerBody {
            answers: self.clone(),
            id,
            answer,
            waiting: false,
            finished: false,
        }
    }

    /// `data`, the next bytes of answer `id`, in pieces that hold their
    /// charge; or its refusal.
    fn take(self: &Arc<Self>, id: u64, data: &[u8]) -> Result<Vec<Bytes>, Refused> {
        let charged = self.ask(id, data.len())?;
        Ok(data
            .chunks(PIECE)
            .map(|piece| {
                Bytes::from_owner(Piece {
                    data: piece.into(),
                    _charge: Charge {
                        answers: self.clone(),
                        id,
                        len: piece.len(),
                        charged,
                    },
                })
            })
            .collect())
    }

    /// Takes `len` bytes for answer `id`: whether they are charged, not
    /// covered by its floor.
    ///
    /// An ask that does not fit first drops answers behind pace, until what
    /// they held covers it. If h2 still holds too much of that, connections
    /// with leftovers are closed until what goes with them covers it. That
    /// takes their tasks a moment, so the ask is then refused; one made
    /// meanwhile drops and closes nothing.
    fn ask(&self, id: u64, len: usize) -> Result<bool, Refused> {
        let mut dropped = None;
        // Of the answers this ask dropped, the bytes h2 holds.
        let mut left = 0;
        loop {
            let (class, asked, began) = {
                let mut state = self.state.lock();
                let state = &mut *state;
                let now = state.clock.now();
                let record = state.records.get_mut(&id).expect("a live answer");
                let (class, key) = (record.class, record.key.clone());
                if record.prepaid && record.outstanding + len <= FLOOR {
                    record.start(now);
                    record.outstanding += len;
                    return Ok(false);
                }
                let lane = &mut state.lanes[lane_of(class)];
                let fits = lane.fits(&key, len, 0);
                if fits || !self.enforced(class) {
                    let began = if fits {
                        Began(None)
                    } else {
                        lane.counts.would_refuse += 1;
                        lane.event(class, "would refuse", &key, len)
                    };
                    lane.unkeep(&key);
                    record.start(now);
                    record.outstanding += len;
                    state.charge(id, len);
                    (class, Asked::Taken, began)
                } else {
                    let record = dropped.take().and_then(|id| state.records.get(&id));
                    left += record.map_or(0, |record: &Record| record.charged);
                    let (asked, began) = self.make_room(state, (class, &key), len, left, now);
                    (class, asked, began)
                }
            };
            began.log();
            match asked {
                Asked::Taken => return Ok(true),
                Asked::Dropped(id, answer) => {
                    answer.drop_rest();
                    dropped = Some(id);
                }
                Asked::Closed(closer) => self.close(class, &closer),
                Asked::Refused => return Err(Refused),
            }
        }
    }

    /// The next step to room for `len` bytes of `key`, or its refusal. `left`
    /// is what h2 holds of the answers already dropped for it.
    fn make_room(
        &self,
        state: &mut State,
        (class, key): (Class, &Key),
        len: usize,
        left: usize,
        now: Duration,
    ) -> (Asked, Began) {
        let lane = &state.lanes[lane_of(class)];
        let going = lane.going(now);
        if lane.could_fit(key, len) && !lane.fits(key, len, going) {
            let victim = if lane.fits(key, len, going + left) {
                None
            } else {
                state.victim(class, key, now)
            };
            let lane = &mut state.lanes[lane_of(class)];
            if let Some(id) = victim {
                let record = state.records.get_mut(&id).expect("a live answer");
                lane.give_up(record, now);
                lane.counts.pressed += 1;
                let cause = "dropped for a smaller holder";
                let began = lane.event(class, cause, &record.key, record.charged);
                return (Asked::Dropped(id, record.answer.clone()), began);
            }
            if let Some(id) = lane.next_to_close(key) {
                lane.close(id, now);
                let conn = &lane.conns[&id];
                let (closer, holder, charged) =
                    (conn.closer.clone(), conn.key.clone(), conn.charged);
                let cause = "connection closed for a smaller holder";
                let began = lane.event(class, cause, &holder, charged);
                return (Asked::Closed(closer), began);
            }
        }
        let lane = &mut state.lanes[lane_of(class)];
        lane.keep(key, len, now);
        lane.counts.refused += 1;
        if lane.used < POOL / 4 * 3 {
            lane.counts.refused_below_3q += 1;
        }
        (Asked::Refused, lane.event(class, "refused", key, len))
    }

    fn close(&self, class: Class, closer: &Closer) {
        if closer.close() {
            self.state.lock().lanes[lane_of(class)].counts.closed += 1;
        }
    }

    /// A piece of answer `id` went to h2.
    fn taken(&self, id: u64) {
        let mut state = self.state.lock();
        let now = state.clock.now();
        if let Some(record) = state.records.get_mut(&id) {
            record.progress(now);
        }
    }

    /// Whether answer `id`'s body waits for its handler.
    fn waits(&self, id: u64, waiting: bool) {
        let mut state = self.state.lock();
        let now = state.clock.now();
        if let Some(record) = state.records.get_mut(&id) {
            if !waiting {
                record.start(now);
            }
            record.waiting = waiting;
        }
    }

    fn body_gone(&self, id: u64) {
        let finished = {
            let mut state = self.state.lock();
            let now = state.clock.now();
            if let Some(record) = state.records.get_mut(&id) {
                record.body = false;
            }
            state.finish(id, now)
        };
        drop(finished);
    }

    fn released(&self, charge: &Charge) {
        let finished = {
            let mut state = self.state.lock();
            let state = &mut *state;
            let now = state.clock.now();
            let Some(record) = state.records.get_mut(&charge.id) else {
                return;
            };
            record.outstanding -= charge.len;
            if record.dropped.is_none() {
                record.released += charge.len as u64;
                record.progress(now);
            } else {
                // Its caller still reads; a floor on offer stays so.
                record.moved = now;
            }
            if charge.charged {
                record.charged -= charge.len;
                state.lanes[lane_of(record.class)].sub(record, charge.len);
            }
            state.finish(charge.id, now)
        };
        drop(finished);
    }

    /// The timer's look at every answer; false once there is none.
    fn look(&self) -> bool {
        let mut stalled = Vec::new();
        let mut closing = Vec::new();
        let mut events = Vec::new();
        {
            let mut state = self.state.lock();
            let state = &mut *state;
            let now = state.clock.look();
            if state.records.is_empty() {
                state.timed = false;
                // No look would end them.
                for lane in &mut state.lanes {
                    lane.expire(Duration::MAX);
                }
                return false;
            }
            for lane in &mut state.lanes {
                lane.behind.clear();
                lane.expire(now);
                let Lane { closing, conns, .. } = lane;
                closing.retain(|id| conns.contains_key(id));
                for conn in conns.values_mut() {
                    conn.delivers = false;
                }
            }
            if !self.enforce {
                return true;
            }
            for (&id, record) in &mut state.records {
                let lane = &mut state.lanes[lane_of(record.class)];
                if let Some(at) = record.dropped {
                    let silent = now.saturating_sub(at.max(record.moved)) >= STALLED;
                    if !record.closing && (silent || now.saturating_sub(at) >= LEFT_MOST) {
                        record.closing = true;
                        lane.close(record.conn(), now);
                        closing.push((record.class, record.closer.clone()));
                    }
                } else if record.runs() && now.saturating_sub(record.moved) >= STALLED {
                    lane.give_up(record, now);
                    stalled.push(record.answer.clone());
                    lane.counts.stalled += 1;
                    let bytes = record.outstanding;
                    events.push(lane.event(record.class, "no progress", &record.key, bytes));
                } else if record.behind(now) {
                    let behind = lane.behind.entry(record.key.clone()).or_default();
                    behind.insert((record.rate(now), id));
                } else if record.delivers(now) {
                    if let Some(conn) = lane.conns.get_mut(&record.conn()) {
                        conn.delivers = true;
                    }
                }
                let still = record.runs() && now.saturating_sub(record.moved) >= UNREAD;
                if let Some(floor) = record.floor.as_ref().filter(|_| still && !record.unread) {
                    floor.offer(Some(record.closer.clone()));
                    record.unread = true;
                }
            }
            for lane in &mut state.lanes {
                lane.leftovers.clear();
                for (&id, conn) in &lane.conns {
                    if conn.left > 0 && conn.closed.is_none() {
                        let held = lane.held.get(&conn.key).copied().unwrap_or(0);
                        lane.leftovers.insert((conn.delivers, Reverse(held), id));
                    }
                }
            }
        }
        for began in events {
            began.log();
        }
        for answer in stalled {
            answer.drop_rest();
        }
        for (class, closer) in closing {
            self.close(class, &closer);
        }
        true
    }

    /// Once a minute: the summary line, every ten minutes and every minute
    /// something happened, and the end of an episode.
    pub(crate) fn minute(&self, unix_secs: u64) -> Option<String> {
        let window = unix_secs / 600;
        let mut ended = Vec::new();
        let line = {
            let mut state = self.state.lock();
            let began = *state.window.get_or_insert(window);
            let mut event = false;
            for class in CLASSES {
                let lane = &mut state.lanes[lane_of(class)];
                if lane.counts != Counts::default() {
                    event = true;
                    lane.episode.get_or_insert_default().add(&lane.counts);
                } else if let Some(total) = lane.episode.take() {
                    ended.push((class, total));
                }
            }
            (window != began || event).then(|| {
                let parts = CLASSES.map(|class| state.part(class, self.enforced(class)));
                state.window = Some(window);
                for lane in &mut state.lanes {
                    lane.peak = lane.used;
                    lane.holders_peak = lane.held.len();
                    lane.top = lane.by_held.last().cloned();
                    lane.counts = Counts::default();
                    lane.slowest = None;
                }
                (window_start(began * 600), parts)
            })
        };
        for (class, total) in ended {
            info!(
                class = class.name(),
                refused = total.refused,
                refused_below_3q = total.refused_below_3q,
                would_refuse = total.would_refuse,
                dropped_no_progress = total.stalled,
                dropped_for_smaller = total.pressed,
                connections_closed = total.closed,
                "peer listener answer bytes: callers of this class read their answers again: \
                 none refused or dropped for a minute"
            );
        }
        let (window, [other, prover]) = line?;
        let arriving = self.arriving.load(Ordering::Relaxed);
        info!(
            window = %window,
            arriving,
            other = %other,
            prover = %prover,
            "peer listener answer bytes"
        );
        Some(format!(
            "window={window} arriving={arriving} other[{other}] prover[{prover}]"
        ))
    }
}

/// The timer's hold on the answers: a runtime that ends with it lets the
/// next answer start another.
struct Timed {
    answers: Weak<Answers>,
    /// [`Answers::look`] said so under its lock; another may run already.
    over: bool,
}

impl Drop for Timed {
    fn drop(&mut self) {
        if let Some(answers) = self.answers.upgrade().filter(|_| !self.over) {
            answers.state.lock().timed = false;
        }
    }
}

async fn time(mut timed: Timed) {
    let mut every = tokio::time::interval(TICK);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first is at once.
    every.tick().await;
    loop {
        every.tick().await;
        let Some(answers) = timed.answers.upgrade() else {
            return;
        };
        if !answers.look() {
            timed.over = true;
            return;
        }
    }
}

/// Part of an answer, charged until h2 drops it.
struct Piece {
    data: Box<[u8]>,
    _charge: Charge,
}

impl AsRef<[u8]> for Piece {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

struct Charge {
    answers: Arc<Answers>,
    id: u64,
    len: usize,
    /// Charged to its class's pool, not covered by the request's floor.
    charged: bool,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.answers.released(self);
    }
}

/// What is left to send of an answer, where the timer can drop it.
struct Answer {
    parts: Mutex<Parts>,
    waker: AtomicWaker,
}

struct Parts {
    /// The handler's body, until it ends.
    inner: Option<BoxBody>,
    pieces: VecDeque<Bytes>,
    last: Option<http::HeaderMap>,
    dropped: bool,
}

impl Parts {
    fn clear(&mut self) -> (Option<BoxBody>, VecDeque<Bytes>) {
        self.last = None;
        (self.inner.take(), std::mem::take(&mut self.pieces))
    }
}

impl Answer {
    /// Drops what the body holds: polled again, it ends as `Cancelled`.
    fn drop_rest(&self) {
        let rest = {
            let mut parts = self.parts.lock();
            parts.dropped = true;
            parts.clear()
        };
        drop(rest);
        self.waker.wake();
    }
}

/// `status` as an answer's last frame.
fn trailers(status: &Status) -> http::HeaderMap {
    let mut trailers = http::HeaderMap::new();
    if status.add_header(&mut trailers).is_err() {
        trailers.insert(Status::GRPC_STATUS, (status.code() as i32).into());
    }
    trailers
}

/// An answer's body, its messages in charged pieces.
struct AnswerBody {
    answers: Arc<Answers>,
    id: u64,
    answer: Arc<Answer>,
    /// The record says that it waits for its handler.
    waiting: bool,
    finished: bool,
}

impl AnswerBody {
    /// The next of the handler's body, put where [`Body::poll_frame`] and
    /// the timer find it; or the refusal, put there as the last frame.
    fn pull(&mut self, cx: &mut Context<'_>) -> Poll<Option<Status>> {
        self.answer.waker.register(cx.waker());
        // Out of the lock while it runs, as it is the handler's code.
        let Some(mut inner) = self.answer.parts.lock().inner.take() else {
            return Poll::Ready(None);
        };
        let polled = Pin::new(&mut inner).poll_frame(cx);
        if polled.is_pending() != self.waiting {
            self.waiting = polled.is_pending();
            self.answers.waits(self.id, self.waiting);
        }
        let mut pieces = Vec::new();
        let mut last = None;
        let mut refused = None;
        let ended = match polled {
            Poll::Pending => false,
            Poll::Ready(None) => true,
            Poll::Ready(Some(Err(status))) => {
                last = Some(trailers(&status));
                true
            }
            Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                Ok(data) => match self.answers.take(self.id, &data) {
                    Ok(taken) => {
                        pieces = taken;
                        false
                    }
                    Err(Refused) => {
                        let status = Status::resource_exhausted(REFUSED);
                        last = Some(trailers(&status));
                        refused = Some(status);
                        true
                    }
                },
                Err(frame) => {
                    last = frame.into_trailers().ok();
                    true
                }
            },
        };
        let mut inner = Some(inner);
        {
            let mut parts = self.answer.parts.lock();
            if !parts.dropped {
                parts.pieces.extend(pieces.drain(..));
                parts.last = last;
                if !ended {
                    parts.inner = inner.take();
                }
            }
        }
        // Dropped meanwhile, or ended: out of the lock.
        drop((inner, pieces));
        if self.waiting && !self.answer.parts.lock().dropped {
            return Poll::Pending;
        }
        Poll::Ready(refused)
    }
}

enum Next {
    Piece(Bytes),
    Last(Option<http::HeaderMap>),
    Pull,
}

impl Body for AnswerBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        let this = self.get_mut();
        loop {
            if this.finished {
                return Poll::Ready(None);
            }
            let next = {
                let mut parts = this.answer.parts.lock();
                if parts.dropped {
                    Next::Last(Some(trailers(&Status::cancelled(DROPPED))))
                } else if let Some(piece) = parts.pieces.pop_front() {
                    Next::Piece(piece)
                } else if parts.inner.is_some() {
                    Next::Pull
                } else {
                    Next::Last(parts.last.take())
                }
            };
            match next {
                Next::Piece(piece) => {
                    this.answers.taken(this.id);
                    return Poll::Ready(Some(Ok(Frame::data(piece))));
                }
                Next::Last(last) => {
                    this.finished = true;
                    return Poll::Ready(last.map(Frame::trailers).map(Ok));
                }
                Next::Pull => {
                    ready!(this.pull(cx));
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished
    }
}

impl Drop for AnswerBody {
    fn drop(&mut self) {
        let rest = self.answer.parts.lock().clear();
        drop(rest);
        self.answers.body_gone(self.id);
    }
}

/// Charges every answer of the listener's services (see the module docs).
/// The node's own identity is exempt.
#[derive(Debug, Clone, Copy, Default)]
pub struct AnswerLayer;

impl<S> tower::Layer<S> for AnswerLayer {
    type Service = AnswerService<S>;

    fn layer(&self, inner: S) -> AnswerService<S> {
        AnswerService { inner }
    }
}

#[derive(Debug, Clone)]
pub struct AnswerService<S> {
    inner: S,
}

impl<S, B, R> tower::Service<http::Request<B>> for AnswerService<S>
where
    S: tower::Service<http::Request<B>, Response = http::Response<R>>,
    R: Body<Data = Bytes> + Send + 'static,
    R::Error: Into<StdError>,
{
    type Response = http::Response<BoxBody>;
    type Error = S::Error;
    type Future = AnswerFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        let caller = request.extensions().get::<PqConnectInfo>();
        let caller = caller.filter(|caller| !caller.own).cloned().map(|caller| {
            let budget = caller.budget.clone();
            let budget = budget.unwrap_or_else(PeerBudget::process_default);
            budget.answers.arriving.fetch_add(1, Ordering::Relaxed);
            Caller { caller, budget }
        });
        AnswerFuture {
            inner: Box::pin(self.inner.call(request)),
            caller,
        }
    }
}

/// Who an answer goes to; counted as arriving while it exists.
struct Caller {
    caller: PqConnectInfo,
    budget: Arc<PeerBudget>,
}

impl Drop for Caller {
    fn drop(&mut self) {
        self.budget.answers.arriving.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct AnswerFuture<F> {
    inner: Pin<Box<F>>,
    caller: Option<Caller>,
}

impl<F, R, E> Future for AnswerFuture<F>
where
    F: Future<Output = Result<http::Response<R>, E>>,
    R: Body<Data = Bytes> + Send + 'static,
    R::Error: Into<StdError>,
{
    type Output = Result<http::Response<BoxBody>, E>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let response = ready!(self.inner.as_mut().poll(cx))?;
        // A layer inside may have wrapped the body; a plain one stays as is.
        let response = response.map(tonic::body::boxed);
        let (mut head, inner) = response.into_parts();
        let floor = head.extensions.remove::<Arc<Floor>>();
        let caller = self.caller.take();
        let Some(Caller { caller, budget }) = caller.as_ref().filter(|_| !inner.is_end_stream())
        else {
            return Poll::Ready(Ok(http::Response::from_parts(head, inner)));
        };
        let holder = budget.answer_holder(caller);
        let mut body = budget
            .answers
            .open(holder, caller.closer.clone(), floor, inner);
        // The message, copied and its buffer dropped, and what follows it: a
        // unary answer is then whole. A stream's may come later, and its
        // headers do not wait for it.
        if let Poll::Ready(first) = body.pull(cx) {
            if let Some(refused) = first {
                return Poll::Ready(Ok(refused.into_http()));
            }
            // A refusal of the second message is the body's last frame.
            let _ = body.pull(cx);
        }
        Poll::Ready(Ok(http::Response::from_parts(
            head,
            tonic::body::boxed(body),
        )))
    }
}

#[cfg(test)]
mod tests;
