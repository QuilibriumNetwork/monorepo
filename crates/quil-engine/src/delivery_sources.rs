//! The operations a shard's pending deliveries read their bytes from, taken
//! from source frames fetched off the engine's select loop.
//!
//! A split application's outputs are delivered by the shard owning their
//! block, which is rarely the shard that executed them, so a member fetches
//! the executing shard's frame from an archive before it can propose those
//! deliveries. Finding the pending deliveries reads the shard's state from
//! the store, which can take tens of seconds (after a payload eviction, a
//! read seeks across deleted records that a snapshot still pins); a fetch
//! dials an archive and can take tens of seconds too; and a frame no archive
//! returns stays missing. Run on the engine's select loop every ten seconds,
//! such reads and fetches held off votes and finalized frames for as long as
//! they took. Here the loop only starts a sweep and takes in what earlier
//! sweeps read: at most one sweep runs at a time, in its own task; its store
//! reads run on a blocking thread; each fetch has a deadline; and a frame
//! that could not be obtained is asked for again only after a backoff that
//! doubles up to [`MAX_RETRY`]. A source frame this node holds without the
//! operation a delivery needs is asked for again too.
//!
//! GLOBAL executes an application's transfer too, when a GLOBAL frame carries
//! one, and records its outputs under the application's bare address
//! ([`may_be_global`]). Such a source is read from the GLOBAL frame of its
//! number: this node's own while it holds the frame's requests, else an
//! archive's.
//!
//! Nothing vouches for a fetched frame, and an honest one may carry no
//! certificate, so it is never stored: the shard's frame store is its
//! finalized history. Only the operations it was fetched for are kept, in
//! memory ([`FetchedOperations`]), since an operation's id is the hash of its
//! bytes. They are dropped once delivered; beyond [`MAX_HELD_BYTES`] the
//! earliest deliveries' are kept and the others wait.
//!
//! A delivery that keeps waiting, a read that keeps being slow or failing and
//! a full holder are each reported as an [`Outage`], and the backlog itself is
//! logged when its shape changes.

use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use quil_execution::manager::DeliveryCensus;
use quil_types::{
    proto::global::{GlobalFrame, MessageBundle},
    store::ClockStore,
};
use tokio::{sync::mpsc, time::Instant};
use tracing::{info, warn};

use crate::{
    app_engine::{DeliveryFrameSource, GlobalDeliverySource},
    outage::{Outage, OutageEvent},
};

/// How long one fetch may take before it counts as failed. What it has by
/// then is lost, so a source that asks several archives ends before it.
pub const FETCH_DEADLINE: Duration = Duration::from_secs(30);
/// The wait before a source frame that could not be obtained is asked for
/// again; it doubles with each further failure.
const FIRST_RETRY: Duration = Duration::from_secs(20);
/// The longest wait between two requests for one source frame.
const MAX_RETRY: Duration = Duration::from_secs(300);
/// Consecutive engine ticks (ten seconds apart) at which the latest read
/// shows a delivery waiting on a source frame that could not be obtained
/// before the wait is reported: about a minute.
const REPORT_AFTER_SWEEPS: u64 = 6;
/// A read of the pending deliveries that takes this long or longer is slow:
/// it outlasts the engine tick that starts the sweeps.
const SLOW_READ: Duration = Duration::from_secs(10);
/// A slow-read outage ends only when a read takes less than this: reads
/// hovering at [`SLOW_READ`] would otherwise end and restart it each time.
const FAST_AGAIN: Duration = Duration::from_secs(5);
/// The backlog line is logged at most this often while what waits changes.
const BACKLOG_CHANGE_EVERY: Duration = Duration::from_secs(60);
/// ... and this often while something is pending and only its count moves.
const BACKLOG_REPEAT_EVERY: Duration = Duration::from_secs(600);
/// The most operation bytes held for one shard's deliveries; the last one
/// held may pass it.
const MAX_HELD_BYTES: usize = 64 * 1024 * 1024;
/// How much of a filter an archive chose is logged.
const LOGGED_FILTER_BYTES: usize = 64;

/// A source frame: the executing shard's filter and its frame number.
pub(crate) type Source = (Vec<u8>, u64);
/// How the log names a GLOBAL source frame, and an answer that is one.
const GLOBAL: &str = "GLOBAL";

/// Whether outputs recorded under `filter` may come from a GLOBAL frame: it
/// is an application's bare address, under which GLOBAL records what it
/// executes. A shard covering its whole application records its own there
/// too, so a frame of either kind may hold the operation; its id says.
fn may_be_global(filter: &[u8]) -> bool {
    filter.len() == 32
}

/// A source filter as the log names it. No shard of a split application has
/// the bare address, so it is GLOBAL's; `own` is the shard that waits, which
/// has that address only while it covers the whole application.
fn source_name(own: &[u8], filter: &[u8]) -> String {
    if !may_be_global(filter) {
        hex::encode(filter)
    } else if own == filter {
        format!("{GLOBAL} or this shard")
    } else {
        GLOBAL.into()
    }
}

/// The GLOBAL frame `number`, if this node holds its requests: a regular
/// node keeps those of its newest frames only.
fn held_global(globals: &dyn ClockStore, filter: &[u8], number: u64) -> Option<GlobalFrame> {
    if !may_be_global(filter) {
        return None;
    }
    let frame = globals.get_global_clock_frame(number).ok()?;
    (!quil_store::lacks_its_requests(&frame)).then_some(frame)
}

/// The ids of the operations this node holds of the source frame `(filter,
/// number)`, in the shard frames of `shards` and the GLOBAL ones of
/// `globals`; none when it holds no such frame.
pub(crate) fn held_operation_ids(
    shards: &dyn ClockStore,
    globals: &dyn ClockStore,
    filter: &[u8],
    number: u64,
) -> Option<HashSet<[u8; 32]>> {
    let shard = shards
        .get_shard_clock_frame(filter, number, false)
        .ok()
        .map(|frame| operation_ids(&frame.requests));
    let global = held_global(globals, filter, number).map(|frame| operation_ids(&frame.requests));
    match (shard, global) {
        (Some(mut shard), Some(global)) => {
            shard.extend(global);
            Some(shard)
        }
        (shard, global) => shard.or(global),
    }
}

/// Where a sweep asks for the source frames this node lacks.
#[derive(Clone)]
pub(crate) struct SourceFetch {
    pub(crate) shard: DeliveryFrameSource,
    /// Whole GLOBAL frames; without it, a GLOBAL source this node does not
    /// hold waits.
    pub(crate) global: Option<GlobalDeliverySource>,
}

impl From<DeliveryFrameSource> for SourceFetch {
    fn from(shard: DeliveryFrameSource) -> Self {
        Self {
            shard,
            global: None,
        }
    }
}

/// A place a source frame may be asked for.
enum Whence {
    Shard(DeliveryFrameSource),
    Global(GlobalDeliverySource),
}

/// What an archive answered with: the filter it names, none for a GLOBAL
/// frame, its number and its requests.
struct Answer {
    filter: Option<Vec<u8>>,
    number: u64,
    requests: Vec<MessageBundle>,
}

impl Answer {
    /// The answer's filter as the log names it, bounded: an archive chose it.
    fn name(&self) -> String {
        self.filter.as_ref().map_or_else(
            || GLOBAL.into(),
            |filter| hex::encode(&filter[..filter.len().min(LOGGED_FILTER_BYTES)]),
        )
    }
}

impl Whence {
    /// The place's answer to `source`, of which the operations `wanted` are
    /// still lacking after `failures` failed attempts.
    async fn ask(
        self,
        (filter, number): Source,
        wanted: Vec<[u8; 32]>,
        failures: u32,
    ) -> Option<Answer> {
        let (filter, number, requests) = match self {
            Self::Shard(fetch) => {
                let frame = fetch(filter, number).await?;
                let (filter, number) = frame.header.map_or((Vec::new(), 0), |header| {
                    (header.address, header.frame_number)
                });
                (Some(filter), number, frame.requests)
            }
            Self::Global(fetch) => {
                let frame = fetch(number, wanted, failures).await?;
                let number = frame.header.map_or(0, |header| header.frame_number);
                (None, number, frame.requests)
            }
        };
        Some(Answer {
            filter,
            number,
            requests,
        })
    }
}

impl SourceFetch {
    /// The places `source` may be in, in the order they are asked. A shard's
    /// frame comes first: an archive without one says so at little cost.
    fn places(&self, source: &Source) -> Vec<Whence> {
        let global = self
            .global
            .clone()
            .filter(|_| may_be_global(&source.0))
            .map(Whence::Global);
        std::iter::once(Whence::Shard(self.shard.clone()))
            .chain(global)
            .collect()
    }
}

/// One operation a pending delivery needs: its source frame and its id.
type Needed = (Source, [u8; 32]);
/// An operation's type prefix and bytes.
type Operation = (u32, Vec<u8>);
/// A pending delivery: whether it is an escrow, its block and its sequence
/// number.
type Delivery = (bool, u64, u64);
/// What a delivery places: whether it is an escrow, and its address.
pub(crate) type Placed = (bool, [u8; 32]);
/// Everything the operation of this type and these bytes, executed in this
/// source frame, can place.
pub(crate) type Delivers = Arc<dyn Fn(&Source, u32, &[u8]) -> Vec<Placed> + Send + Sync>;
/// A place in delivery order: the listed deliveries as listed, then the
/// pending ones a listing left out, by their distance in their block's queue.
type Place = (bool, u64, u64);

/// Where a leader reads the operations of one proposal's deliveries: those
/// fetched, and the source frames this node holds. A frame can take megabytes
/// and be the source of all of a proposal's deliveries, so it is loaded,
/// decoded and hashed once for them.
pub(crate) struct ProposalOperations {
    fetched: FetchedOperations,
    frames: RefCell<ReadFrames>,
    /// The most operation bytes of read frames kept, beside the latest one's.
    cap: usize,
}

/// The operations of the frames a proposal read, the earliest read first.
#[derive(Default)]
struct ReadFrames {
    frames: VecDeque<ReadFrame>,
    bytes: usize,
}

struct ReadFrame {
    /// Whether it is GLOBAL's, and the source it was read for.
    key: (bool, Source),
    operations: HashMap<[u8; 32], Vec<u8>>,
    bytes: usize,
}

impl ProposalOperations {
    /// The operation `tx_id` of the source frame `(filter, frame_number)`:
    /// fetched, or from the frame this node finalized there, a shard's in
    /// `shards` or GLOBAL's in `globals`.
    pub(crate) fn operation(
        &self,
        shards: &dyn ClockStore,
        globals: &dyn ClockStore,
        filter: &[u8],
        frame_number: u64,
        tx_id: &[u8; 32],
    ) -> Option<Operation> {
        let source = (filter.to_vec(), frame_number);
        let needed = (source.clone(), *tx_id);
        let held = self
            .fetched
            .lock()
            .operations
            .get(&needed)
            .map(|held| held.operation.clone());
        held.or_else(|| {
            self.read((false, source.clone()), tx_id, || {
                let frame = shards.get_shard_clock_frame(filter, frame_number, false);
                Some(frame.ok()?.requests)
            })
        })
        .or_else(|| {
            self.read((true, source), tx_id, || {
                Some(held_global(globals, filter, frame_number)?.requests)
            })
        })
    }

    /// The operation `tx_id` of the frame `key`, whose requests `load` reads
    /// from the store unless this proposal has them.
    fn read(
        &self,
        key: (bool, Source),
        tx_id: &[u8; 32],
        load: impl FnOnce() -> Option<Vec<MessageBundle>>,
    ) -> Option<Operation> {
        let mut read = self.frames.borrow_mut();
        if !read.frames.iter().any(|frame| frame.key == key) {
            let requests = load().unwrap_or_default();
            let operations: HashMap<_, _> = token_operations(&requests)
                .into_iter()
                .map(|(tx_id, bytes)| (tx_id, bytes.to_vec()))
                .collect();
            let bytes = operations.values().map(Vec::len).sum();
            // One absent or without operations takes no room.
            while bytes > 0 && read.bytes + bytes > self.cap {
                let Some(earliest) = read.frames.pop_front() else {
                    break;
                };
                read.bytes -= earliest.bytes;
            }
            read.bytes += bytes;
            read.frames.push_back(ReadFrame {
                key: key.clone(),
                operations,
                bytes,
            });
        }
        let frame = read.frames.iter().find(|frame| frame.key == key)?;
        let bytes = frame.operations.get(tx_id)?;
        Some((u32::from_be_bytes(*bytes.first_chunk()?), bytes.clone()))
    }
}

/// The delivery order one read of the pending deliveries found.
struct Order {
    /// Each operation's listed deliveries, in order: the place, the delivery
    /// and what it places.
    listed: HashMap<Needed, Vec<(Place, Delivery, Placed)>>,
    /// The next sequence number and the turn of each block with something
    /// pending, coins and escrows apart.
    next: HashMap<(bool, u64), (u64, u64)>,
}

impl Order {
    fn of(census: &DeliveryCensus) -> Self {
        let mut listed: HashMap<Needed, Vec<_>> = HashMap::new();
        for (index, item) in (0u64..).zip(&census.items) {
            listed
                .entry((item.source.clone(), item.tx_id))
                .or_default()
                .push((
                    (false, index, 0),
                    (item.escrow, item.block, item.seq),
                    (item.escrow, item.address),
                ));
        }
        let next = (0u64..)
            .zip(&census.next)
            .map(|(turn, (escrow, block, seq))| ((*escrow, *block), (*seq, turn)))
            .collect();
        Self { listed, next }
    }

    fn listed(&self, needed: &Needed) -> &[(Place, Delivery, Placed)] {
        self.listed.get(needed).map_or(&[], Vec::as_slice)
    }

    /// The place of a delivery this read did not list, unless it was taken.
    fn unlisted(&self, (escrow, block, seq): &Delivery) -> Option<Place> {
        let (next, turn) = self.next.get(&(*escrow, *block))?;
        Some((true, seq.checked_sub(*next)?, *turn))
    }

    /// The place of the first delivery that needs one of `operations`.
    fn first(&self, source: &Source, operations: &[[u8; 32]]) -> Place {
        operations
            .iter()
            .filter_map(|tx_id| self.listed(&(source.clone(), *tx_id)).first())
            .map(|(place, ..)| *place)
            .min()
            .unwrap_or_default()
    }
}

/// An operation held for the pending deliveries it serves.
struct Held {
    operation: Operation,
    places: Vec<Placed>,
    serves: Vec<Delivery>,
    /// The place of the first delivery it serves.
    place: Place,
}

struct Fetched {
    operations: HashMap<Needed, Held>,
    bytes: usize,
    cap: usize,
    /// Listed operations the latest sweep left unfetched for want of room.
    withheld: usize,
}

impl Fetched {
    /// Whether an operation first needed at `place` can be held: there is
    /// room once every later one is dropped. One that overshot the cap leaves
    /// none to those after it, however many later ones could go.
    fn has_room(&self, place: Place) -> bool {
        let later: usize = self
            .operations
            .values()
            .filter(|held| held.place > place)
            .map(|held| held.operation.1.len())
            .sum();
        self.bytes - later < self.cap
    }
}

/// The operations taken from fetched source frames, shared with the shard's
/// leader. An operation's id is the hash of its bytes, so it is kept; nothing
/// vouches for the rest of its frame, so that is not.
#[derive(Clone)]
pub(crate) struct FetchedOperations(Arc<Mutex<Fetched>>);

impl Default for FetchedOperations {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Fetched {
            operations: HashMap::new(),
            bytes: 0,
            cap: MAX_HELD_BYTES,
            withheld: 0,
        })))
    }
}

impl FetchedOperations {
    fn lock(&self) -> MutexGuard<'_, Fetched> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The reader of one proposal's operations.
    pub(crate) fn for_proposal(&self) -> ProposalOperations {
        ProposalOperations {
            fetched: self.clone(),
            frames: RefCell::default(),
            cap: MAX_HELD_BYTES,
        }
    }

    /// [`ProposalOperations::operation`] of a proposal that reads one.
    #[cfg(test)]
    pub(crate) fn operation(
        &self,
        shards: &dyn ClockStore,
        globals: &dyn ClockStore,
        filter: &[u8],
        frame_number: u64,
        tx_id: &[u8; 32],
    ) -> Option<Operation> {
        self.for_proposal()
            .operation(shards, globals, filter, frame_number, tx_id)
    }

    /// Whether an operation is held that places `placed`.
    fn serves(&self, needed: &Needed, placed: &Placed) -> bool {
        self.lock()
            .operations
            .get(needed)
            .is_some_and(|held| held.places.contains(placed))
    }

    /// Take over the order of a new read: drop the operations whose
    /// deliveries were all taken. One that is still pending stays, though
    /// this read did not list it, or it would be fetched again.
    fn settle(&self, order: &Order) {
        let mut fetched = self.lock();
        let mut bytes = 0;
        fetched.operations.retain(|needed, held| {
            held.serves
                .retain(|delivery| order.unlisted(delivery).is_some());
            let mut first = None;
            for (place, delivery, placed) in order.listed(needed) {
                if held.places.contains(placed) {
                    first = first.or(Some(*place));
                    if !held.serves.contains(delivery) {
                        held.serves.push(*delivery);
                    }
                }
            }
            let place = first.or_else(|| {
                held.serves
                    .iter()
                    .filter_map(|delivery| order.unlisted(delivery))
                    .min()
            });
            let Some(place) = place else {
                return false;
            };
            held.place = place;
            bytes += held.operation.1.len();
            true
        });
        fetched.bytes = bytes;
    }

    /// [`Fetched::has_room`].
    fn has_room(&self, place: Place) -> bool {
        self.lock().has_room(place)
    }

    /// Hold an operation, dropping later ones, latest first, to make room;
    /// not held, and none dropped, when that makes none.
    fn insert(&self, needed: Needed, held: Held) {
        let mut fetched = self.lock();
        // The same id is the same bytes.
        if let Some(same) = fetched.operations.get_mut(&needed) {
            *same = held;
            return;
        }
        if !fetched.has_room(held.place) {
            return;
        }
        while fetched.bytes >= fetched.cap {
            let latest = fetched
                .operations
                .iter()
                .filter(|(_, other)| other.place > held.place)
                .max_by_key(|(_, other)| other.place)
                .map(|(needed, _)| needed.clone());
            let Some(evicted) = latest.and_then(|needed| fetched.operations.remove(&needed)) else {
                return;
            };
            fetched.bytes -= evicted.operation.1.len();
        }
        fetched.bytes += held.operation.1.len();
        fetched.operations.insert(needed, held);
    }

    /// Hold what `taken` from `source` places for the listed deliveries, and
    /// nothing else of it: an operation that serves none would fill the
    /// holder for good.
    fn hold(&self, order: &Order, source: &Source, taken: Vec<Taken>) -> Result<(), Refused> {
        let mut outcome = Ok(());
        for (tx_id, operation, places) in taken {
            let needed = (source.clone(), tx_id);
            let listed = order.listed(&needed);
            let served: Vec<_> = listed
                .iter()
                .filter(|(.., placed)| places.contains(placed))
                .collect();
            if served.len() < listed.len() {
                outcome = Err(Refused::PlacesNothing);
            }
            let Some((place, ..)) = served.first() else {
                continue;
            };
            let place = *place;
            let serves = served.iter().map(|(_, delivery, _)| *delivery).collect();
            self.insert(
                needed,
                Held {
                    operation,
                    places,
                    serves,
                    place,
                },
            );
        }
        outcome
    }

    /// Record how many operations of `wanted` have no room.
    fn withhold(&self, order: &Order, wanted: &[Wanted]) {
        let withheld = wanted
            .iter()
            .flat_map(|wanted| {
                wanted
                    .operations
                    .iter()
                    .map(move |tx_id| (wanted.source.clone(), *tx_id))
            })
            .filter(|needed| !self.lock().operations.contains_key(needed))
            .filter(|(source, tx_id)| !self.has_room(order.first(source, &[*tx_id])))
            .count();
        self.lock().withheld = withheld;
    }

    /// Hold `bytes` as an operation of the source frame `(filter,
    /// frame_number)`.
    #[cfg(test)]
    pub(crate) fn hold_for_test(&self, filter: &[u8], frame_number: u64, bytes: &[u8]) {
        let tx_id = quil_execution::token_intrinsic::global_commit_tx_id(bytes);
        self.insert(
            ((filter.to_vec(), frame_number), tx_id),
            Held {
                operation: (
                    u32::from_be_bytes(bytes[..4].try_into().unwrap()),
                    bytes.to_vec(),
                ),
                places: Vec::new(),
                serves: Vec::new(),
                place: Place::default(),
            },
        );
    }
}

/// A source frame to fetch, and the operations a copy must hold to be of use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Wanted {
    pub(crate) source: Source,
    pub(crate) operations: Vec<[u8; 32]>,
}

/// Why a block's next delivery cannot be proposed yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wait {
    /// This node does not hold the source frame.
    NotHeld,
    /// This node holds a frame at the source's height without the operation.
    HeldWithoutOperation,
    /// This node's GLOBAL view lacks the committed delivery record.
    MissingRecord,
}

impl Wait {
    fn reason(self) -> &'static str {
        match self {
            Wait::NotHeld => "source frame not held",
            Wait::HeldWithoutOperation => "held source frame lacks the operation",
            Wait::MissingRecord => "delivery record missing from this node's GLOBAL view",
        }
    }

    fn ends_when(self) -> &'static str {
        match self {
            Wait::NotHeld => "an archive serves the source frame to this node",
            Wait::HeldWithoutOperation => {
                "an archive serves a copy of the source frame that holds the operation"
            }
            Wait::MissingRecord => "this node's GLOBAL sync brings the record",
        }
    }
}

/// The first block in delivery order whose next delivery waits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Head {
    pub(crate) block: u64,
    pub(crate) seq: u64,
    pub(crate) source: Option<Source>,
    pub(crate) wait: Wait,
}

/// What a [`Collect`] read: the shard's undelivered backlog, and the source
/// frames to fetch for it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Backlog {
    /// The source frames to fetch, in delivery order.
    pub(crate) wanted: Vec<Wanted>,
    /// What it was read from.
    census: Arc<DeliveryCensus>,
    /// Committed outputs and escrows not taken yet.
    pub(crate) pending: u64,
    /// Owned blocks read.
    pub(crate) blocks: usize,
    /// Blocks with something pending.
    pub(crate) blocks_pending: usize,
    /// Items listed this read.
    pub(crate) listed: usize,
    /// Whether the per-frame cap left items unlisted.
    pub(crate) capped: bool,
    /// Blocks whose next delivery waits.
    pub(crate) waiting: usize,
    /// Committed items whose delivery record this GLOBAL view lacks.
    pub(crate) missing_records: usize,
    pub(crate) head: Option<Head>,
}

/// A backlog line's shape: anything pending, waiting count, capped,
/// missing records and the head's (block, seq, wait).
type BacklogShape = (bool, usize, bool, usize, Option<(u64, u64, Wait)>);

impl Backlog {
    /// The backlog `census` shows, given what this node holds: the operations
    /// `fetched` earlier, and `held(filter, frame number)`, the ids of those
    /// in the canonical frame this node stores there
    /// ([`held_operation_ids`]).
    pub(crate) fn of(
        census: DeliveryCensus,
        fetched: &FetchedOperations,
        held: impl Fn(&[u8], u64) -> Option<HashSet<[u8; 32]>>,
    ) -> Self {
        let mut backlog = Backlog {
            pending: census.pending,
            blocks: census.blocks,
            blocks_pending: census.blocks_pending,
            listed: census.items.len(),
            capped: census.capped,
            missing_records: census.missing_records.len(),
            ..Backlog::default()
        };
        // The operation ids of each source frame this node holds.
        let mut frames: HashMap<Source, Option<HashSet<[u8; 32]>>> = HashMap::new();
        let mut waiting = BTreeSet::new();
        for item in &census.items {
            let needed = (item.source.clone(), item.tx_id);
            if fetched.serves(&needed, &(item.escrow, item.address)) {
                continue;
            }
            let operations = frames
                .entry(item.source.clone())
                .or_insert_with(|| held(&item.source.0, item.source.1));
            let wait = match operations {
                None => Wait::NotHeld,
                Some(ids) if !ids.contains(&item.tx_id) => Wait::HeldWithoutOperation,
                Some(_) => continue,
            };
            if waiting.insert((item.escrow, item.block)) && backlog.head.is_none() {
                backlog.head = Some(Head {
                    block: item.block,
                    seq: item.seq,
                    source: Some(item.source.clone()),
                    wait,
                });
            }
            match backlog
                .wanted
                .iter_mut()
                .find(|wanted| wanted.source == item.source)
            {
                Some(wanted) => wanted.operations.push(item.tx_id),
                None => backlog.wanted.push(Wanted {
                    source: item.source.clone(),
                    operations: vec![item.tx_id],
                }),
            }
        }
        if backlog.head.is_none() {
            if let Some((block, seq)) = census.missing_records.first() {
                backlog.head = Some(Head {
                    block: *block,
                    seq: *seq,
                    source: None,
                    wait: Wait::MissingRecord,
                });
            }
        }
        backlog.waiting = waiting.len() + census.missing_records.len();
        backlog.census = Arc::new(census);
        backlog
    }

    fn sources(&self) -> Vec<Source> {
        self.wanted
            .iter()
            .map(|wanted| wanted.source.clone())
            .collect()
    }

    /// What the backlog line reports, without the counts that move with
    /// every delivery.
    fn shape(&self) -> BacklogShape {
        (
            self.pending > 0,
            self.waiting,
            self.capped,
            self.missing_records,
            self.head
                .as_ref()
                .map(|head| (head.block, head.seq, head.wait)),
        )
    }
}

/// The ids of the token operations a frame's `requests` hold.
fn operation_ids(requests: &[MessageBundle]) -> HashSet<[u8; 32]> {
    token_operations(requests).into_keys().collect()
}

/// The token operations a frame's `requests` hold, by their ids.
fn token_operations(requests: &[MessageBundle]) -> HashMap<[u8; 32], &[u8]> {
    requests
        .iter()
        .flat_map(|bundle| bundle.requests.iter())
        .filter_map(|request| match request.request.as_ref()? {
            quil_types::proto::global::message_request::Request::TokenOperation(op)
                if op.canonical_bytes.len() >= 4 =>
            {
                Some((
                    quil_execution::token_intrinsic::global_commit_tx_id(&op.canonical_bytes),
                    op.canonical_bytes.as_slice(),
                ))
            }
            _ => None,
        })
        .collect()
}

/// How many of the operations `wanted` `frame` holds, unless it is another
/// than the GLOBAL frame `number`. Hashes every operation, so it blocks.
pub fn wanted_in_global_frame(
    frame: &GlobalFrame,
    number: u64,
    wanted: &[[u8; 32]],
) -> Option<usize> {
    let header = frame.header.as_ref()?;
    if header.frame_number != number {
        return None;
    }
    let operations = token_operations(&frame.requests);
    let held = wanted
        .iter()
        .filter(|tx_id| operations.contains_key(*tx_id));
    Some(held.count())
}

/// Reads, from the store, the shard's pending deliveries and the source
/// frames they need that this node does not hold. It blocks, so a sweep runs
/// it on a blocking thread; it does not log, since a worker's log lines are
/// routed by the thread that writes them.
pub(crate) type Collect = Box<dyn FnOnce() -> Result<Backlog, String> + Send>;

/// What one sweep's read found, sent back to the select loop.
struct Collected {
    /// The backlog, or why it could not be read.
    backlog: Result<Backlog, String>,
    read: Read,
}

/// How long one read took, and what for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Read {
    /// From the sweep's start to the end of the read.
    total: Duration,
    /// Waiting for a blocking thread to run it.
    queued: Duration,
    /// Waiting for a store commit lock (the worker's or the GLOBAL view's
    /// the read also reads) while another local task
    /// (a commit, a sync, retention pruning) held it.
    lock_wait: Duration,
    pending: usize,
    blocks: usize,
}

impl Read {
    /// Whether the read mostly waited for the store's commit lock.
    fn lock_bound(&self) -> bool {
        self.lock_wait * 2 >= self.total
    }
}

/// A source frame whose fetch failed.
struct Waiting {
    since: Instant,
    failures: u32,
    retry_at: Instant,
    /// Why the latest fetch failed.
    failure: &'static str,
}

type Unobtained = Arc<Mutex<HashMap<Source, Waiting>>>;

/// Why a fetched frame is of no use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refused {
    /// The frame is another than the one asked for.
    NotRequested,
    /// The frame lacks an operation it was fetched for.
    LacksOperation,
    /// An operation it was fetched for does not place what is delivered.
    PlacesNothing,
}

impl Refused {
    fn reason(self) -> &'static str {
        match self {
            Refused::NotRequested => "an archive returned another frame",
            Refused::LacksOperation => "an archive returned the frame without the operation",
            Refused::PlacesNothing => "the operation does not create the output to deliver",
        }
    }
}

/// An operation taken from a fetched frame: its id, itself and what it can
/// place.
type Taken = ([u8; 32], Operation, Vec<Placed>);

/// One engine's delivery source fetches; see the module docs.
pub(crate) struct DeliverySources {
    unobtained: Unobtained,
    operations: FetchedOperations,
    sweep: Option<tokio::task::JoinHandle<()>>,
    /// The sweeps' reads, on their way to the select loop.
    collected_tx: mpsc::UnboundedSender<Collected>,
    collected_rx: mpsc::UnboundedReceiver<Collected>,
    /// What the latest read found missing; none before the first read.
    missing: Option<Vec<Source>>,
    outage: Outage,
    slow_reads: Outage,
    failed_reads: Outage,
    full: Outage,
    /// The latest backlog line's shape and time.
    logged: Option<(BacklogShape, Instant)>,
}

impl Default for DeliverySources {
    fn default() -> Self {
        let (collected_tx, collected_rx) = mpsc::unbounded_channel();
        Self {
            unobtained: Unobtained::default(),
            operations: FetchedOperations::default(),
            sweep: None,
            collected_tx,
            collected_rx,
            missing: None,
            outage: Outage::begin_after(REPORT_AFTER_SWEEPS),
            slow_reads: Outage::default(),
            failed_reads: Outage::begin_after(REPORT_AFTER_SWEEPS),
            full: Outage::default(),
            logged: None,
        }
    }
}

impl Drop for DeliverySources {
    fn drop(&mut self) {
        if let Some(sweep) = self.sweep.take() {
            sweep.abort();
        }
    }
}

impl DeliverySources {
    /// Report what earlier sweeps read for the shard `filter`, then start a
    /// sweep: `collect` reads the shard's pending deliveries and the source
    /// frames this node lacks, and the operations of the due ones that place
    /// what is delivered (`delivers`) are fetched into
    /// [`Self::operations`]. Waits for neither the store nor the network;
    /// nothing starts while an earlier sweep still runs.
    pub(crate) fn sweep(
        &mut self,
        filter: &[u8],
        collect: Collect,
        fetch: impl Into<SourceFetch>,
        delivers: Delivers,
    ) {
        let now = Instant::now();
        while let Ok(collected) = self.collected_rx.try_recv() {
            observe_read(&mut self.slow_reads, filter, &collected.read, now);
            observe_failed_read(
                &mut self.failed_reads,
                filter,
                collected.backlog.as_ref().err(),
                now,
            );
            if let Ok(backlog) = collected.backlog {
                self.log_backlog(filter, &backlog, now);
                self.missing = Some(backlog.sources());
            }
        }
        if let Some(missing) = self.missing.as_ref() {
            let unobtained = self
                .unobtained
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            report(&mut self.outage, filter, missing, &unobtained, now);
        }
        observe_full(&mut self.full, filter, &self.operations, now);
        if self
            .sweep
            .as_ref()
            .is_some_and(|sweep| !sweep.is_finished())
        {
            return;
        }
        self.sweep = Some(tokio::spawn(quil_types::thread_probe::probed(
            quil_types::thread_probe::Section::DeliverySweep,
            run_sweep(
                filter.to_vec(),
                collect,
                fetch.into(),
                delivers,
                self.operations.clone(),
                self.unobtained.clone(),
                self.collected_tx.clone(),
            ),
        )));
    }

    /// The operations the sweeps fetched.
    pub(crate) fn operations(&self) -> FetchedOperations {
        self.operations.clone()
    }

    /// Log the shard's delivery backlog: when what waits changes (at most
    /// every [`BACKLOG_CHANGE_EVERY`]), every [`BACKLOG_REPEAT_EVERY`] while
    /// anything is pending, and once when nothing is.
    fn log_backlog(&mut self, filter: &[u8], backlog: &Backlog, now: Instant) {
        let shape = backlog.shape();
        let due = match &self.logged {
            None => backlog.pending > 0,
            Some((logged, at)) => {
                let since = now.duration_since(*at);
                if backlog.pending == 0 {
                    logged.0
                } else if *logged != shape {
                    since >= BACKLOG_CHANGE_EVERY
                } else {
                    since >= BACKLOG_REPEAT_EVERY
                }
            }
        };
        if !due {
            return;
        }
        self.logged = Some((shape, now));
        let own = filter;
        let filter = hex::encode(filter);
        if backlog.pending == 0 {
            info!(filter = %filter, "this shard has no committed outputs left to deliver");
            return;
        }
        let (head_block, head_seq, head_source_filter, head_source_frame, wait, ends_when) =
            match &backlog.head {
                Some(head) => (
                    head.block,
                    head.seq,
                    head.source
                        .as_ref()
                        .map(|source| source_name(own, &source.0))
                        .unwrap_or_default(),
                    head.source.as_ref().map_or(0, |source| source.1),
                    head.wait.reason(),
                    head.wait.ends_when(),
                ),
                None => (
                    0,
                    0,
                    String::new(),
                    0,
                    "none",
                    "the shard's leaders propose them in the next frames",
                ),
            };
        info!(
            filter = %filter, pending = backlog.pending, blocks_pending = backlog.blocks_pending,
            listed = backlog.listed, capped = backlog.capped, waiting_blocks = backlog.waiting,
            missing_records = backlog.missing_records, fetching = backlog.wanted.len(), head_block,
            head_seq, head_source_filter = %head_source_filter, head_source_frame, wait, ends_when,
            "this shard has committed outputs to deliver"
        );
    }
}

/// Log the start, bounded repeats and end of a wait for a source frame that
/// could not be obtained. The first such frame in delivery order holds up
/// the later deliveries of its block, so the line names it.
fn report(
    outage: &mut Outage,
    filter: &[u8],
    missing: &[Source],
    unobtained: &HashMap<Source, Waiting>,
    now: Instant,
) {
    let first = missing
        .iter()
        .find_map(|source| unobtained.get(source).map(|waiting| (source, waiting)));
    let event = outage.observe(now.into_std(), first.is_none());
    let own = filter;
    let filter = hex::encode(filter);
    match (event, first) {
        (Some(OutageEvent::Began), Some(((source_filter, source_frame), waiting))) => warn!(
            filter = %filter, source_filter = %source_name(own, source_filter), source_frame,
            waiting_sources = unobtained.len(), failures = waiting.failures, last_failure = waiting.failure,
            waited_secs = now.duration_since(waiting.since).as_secs(), scope = "network", action = "report",
            "this shard's deliveries wait for the source frame that no archive returned; the outputs \
             executed in it, and the later deliveries of their blocks, are not proposed until an archive \
             serves it; report this line if it persists"),
        (
            Some(OutageEvent::Continues { secs, .. }),
            Some(((source_filter, source_frame), waiting)),
        ) => warn!(
            filter = %filter, source_filter = %source_name(own, source_filter), source_frame,
            waiting_sources = unobtained.len(), failures = waiting.failures,
            last_failure = waiting.failure, secs, scope = "network", action = "report",
            "this shard's deliveries still wait for the source frame that no archive returned"),
        (Some(OutageEvent::Ended { secs, .. }), _) => info!(filter = %filter, secs,
            "this shard's deliveries no longer wait for a source frame"),
        _ => {}
    }
}

/// Log the start, bounded repeats and end of slow reads of the shard
/// `filter`'s pending deliveries; `read` is the latest one. A read that
/// mostly waited for a store commit lock names that, since
/// another local task held it; one that did not is the store's.
fn observe_read(slow_reads: &mut Outage, filter: &[u8], read: &Read, now: Instant) {
    let read_secs = read.total.as_secs();
    let lock_wait_ms = read.lock_wait.as_millis() as u64;
    let queued_ms = read.queued.as_millis() as u64;
    let (pending, blocks_scanned) = (read.pending, read.blocks);
    let (waited_on, action) = if read.lock_bound() {
        ("commit_lock", "check")
    } else {
        ("store", "report")
    };
    // Hysteresis: a read under SLOW_READ is fast again only once the outage
    // has ended below FAST_AGAIN; between the two it stays slow.
    let fast = read.total
        < if slow_reads.is_active() {
            FAST_AGAIN
        } else {
            SLOW_READ
        };
    match (slow_reads.observe(now.into_std(), fast), read.lock_bound()) {
        (Some(OutageEvent::Began), true) => warn!(
            filter = %hex::encode(filter), read_secs, lock_wait_ms, queued_ms, pending, blocks_scanned,
            waited_on, scope = "local", action,
            "reading this shard's pending deliveries is slow: it waited for a store commit lock (this worker's \
             or the GLOBAL view's), which another local task held (a commit, a sync or retention pruning); the \
             engine goes on, but \
             fetching their source frames waits for the read; if it persists, check this node's logs for \
             a retained-version pruning lock-hold warning at the same time"),
        (Some(OutageEvent::Began), false) => warn!(
            filter = %hex::encode(filter), read_secs, lock_wait_ms, queued_ms, pending, blocks_scanned,
            waited_on, scope = "local", action,
            "reading this shard's pending deliveries from the store is slow; the engine goes on, but \
             fetching their source frames waits for the read; report this line if it persists"),
        (Some(OutageEvent::Continues { secs, failures }), _) => warn!(
            filter = %hex::encode(filter), read_secs, lock_wait_ms, queued_ms, pending, blocks_scanned, secs,
            slow_reads = failures, waited_on, scope = "local", action,
            "reading this shard's pending deliveries is still slow"),
        (Some(OutageEvent::Ended { secs, failures }), _) => info!(
            filter = %hex::encode(filter), read_ms = read.total.as_millis() as u64, lock_wait_ms, pending,
            blocks_scanned, secs, slow_reads = failures,
            "reading this shard's pending deliveries from the store is fast again"),
        (None, _) => {}
    }
}

/// Log the start, bounded repeats and end of failing reads of the shard
/// `filter`'s pending deliveries: while they fail, nothing is fetched for
/// them; `error` is the latest read's failure, if it failed.
fn observe_failed_read(failed: &mut Outage, filter: &[u8], error: Option<&String>, now: Instant) {
    match failed.observe(now.into_std(), error.is_none()) {
        Some(OutageEvent::Began) => warn!(
            filter = %hex::encode(filter), error = error.map(String::as_str).unwrap_or_default(),
            scope = "local", action = "report",
            "reading this shard's pending deliveries fails; their source frames are not fetched and \
             the outputs committed to this shard wait; report this line if it persists"),
        Some(OutageEvent::Continues { secs, failures }) => warn!(
            filter = %hex::encode(filter), error = error.map(String::as_str).unwrap_or_default(),
            secs, failed_reads = failures, scope = "local", action = "report",
            "reading this shard's pending deliveries still fails"),
        Some(OutageEvent::Ended { secs, failures }) => info!(
            filter = %hex::encode(filter), secs, failed_reads = failures,
            "reading this shard's pending deliveries works again"),
        None => {}
    }
}

/// Log the start, bounded repeats and end of a full holder: while the
/// earliest deliveries' operations fill it, the later ones are not fetched.
fn observe_full(full: &mut Outage, filter: &[u8], operations: &FetchedOperations, now: Instant) {
    let (held_bytes, cap, withheld) = {
        let fetched = operations.lock();
        (fetched.bytes, fetched.cap, fetched.withheld)
    };
    match full.observe(now.into_std(), withheld == 0) {
        Some(OutageEvent::Began) => warn!(
            filter = %hex::encode(filter), held_bytes, cap, operations_wanted = withheld,
            scope = "local", action = "wait",
            "no more operations fit in memory for this shard's deliveries; the deliveries that need \
             another one wait until earlier deliveries land and make room"),
        Some(OutageEvent::Continues { secs, .. }) => warn!(
            filter = %hex::encode(filter), held_bytes, cap, operations_wanted = withheld, secs,
            scope = "local", action = "wait",
            "deliveries of this shard still wait for earlier ones to land and make room in memory"),
        Some(OutageEvent::Ended { secs, .. }) => info!(
            filter = %hex::encode(filter), held_bytes, cap, secs,
            "the operations this shard's deliveries need fit in memory again"),
        None => {}
    }
}

/// One sweep: `collect` on a blocking thread, its outcome to the select loop
/// over `collected`, then the fetch of the due frames' operations.
async fn run_sweep(
    filter: Vec<u8>,
    collect: Collect,
    fetch: SourceFetch,
    delivers: Delivers,
    fetched: FetchedOperations,
    unobtained: Unobtained,
    collected: mpsc::UnboundedSender<Collected>,
) {
    let started = Instant::now();
    let (backlog, began, lock_wait) = tokio::task::spawn_blocking(move || {
        let began = std::time::Instant::now();
        let waited = quil_hypergraph::commit_lock_wait_on_this_thread();
        let backlog = collect();
        let lock_wait = quil_hypergraph::commit_lock_wait_on_this_thread().saturating_sub(waited);
        (backlog, Some(began), lock_wait)
    })
    .await
    .unwrap_or_else(|error| {
        (
            Err(format!("the read did not finish: {error}")),
            None,
            Duration::ZERO,
        )
    });
    let (pending, blocks) = backlog
        .as_ref()
        .map_or((0, 0), |backlog| (backlog.listed, backlog.blocks));
    let read = Read {
        total: started.elapsed(),
        queued: began.map_or(Duration::ZERO, |began| {
            began.saturating_duration_since(started.into_std())
        }),
        lock_wait,
        pending,
        blocks,
    };
    // A failed read says nothing of what is pending: what is held stays.
    let Ok(read_backlog) = &backlog else {
        let _ = collected.send(Collected { backlog, read });
        return;
    };
    let order = Order::of(&read_backlog.census);
    fetched.settle(&order);
    let wanted = read_backlog.wanted.clone();
    let _ = collected.send(Collected { backlog, read });
    let due: Vec<Wanted> = {
        let now = Instant::now();
        let mut unobtained = unobtained
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // A source no longer missing was delivered or obtained.
        unobtained.retain(|source, _| wanted.iter().any(|wanted| wanted.source == *source));
        wanted
            .iter()
            .filter(|wanted| {
                unobtained
                    .get(&wanted.source)
                    .is_none_or(|waiting| waiting.retry_at <= now)
            })
            .cloned()
            .collect()
    };
    fetch_due(&filter, due, fetch, delivers, &order, &fetched, unobtained).await;
    fetched.withhold(&order, &wanted);
}

/// Fetch the `operations` of `source` from the places it may be in, each
/// asked within [`FETCH_DEADLINE`], for those the places before it lacked,
/// and hold what each has; `failures` attempts failed before. Else why the
/// last place asked was of no use, and the filter and number of what it
/// answered with, if it answered.
async fn obtain(
    source: &Source,
    operations: Vec<[u8; 32]>,
    failures: u32,
    fetch: &SourceFetch,
    delivers: &Delivers,
    order: &Order,
    fetched: &FetchedOperations,
) -> Result<(), (&'static str, Option<(String, u64)>)> {
    let mut wanted = operations;
    let mut failure = ("no archive returned it in time", None);
    for place in fetch.places(source) {
        let answer = place.ask(source.clone(), wanted.clone(), failures);
        let asked = tokio::time::timeout(FETCH_DEADLINE, answer);
        let Some(answer) = asked.await.ok().flatten() else {
            failure = ("no archive returned it in time", None);
            continue;
        };
        let answered = Some((answer.name(), answer.number));
        let (delivers, asked, missing) = (delivers.clone(), source.clone(), wanted.clone());
        let taken = tokio::task::spawn_blocking(move || {
            operations_of(&asked, &missing, &answer, &delivers)
        })
        .await;
        let taken = match taken {
            Ok(Ok(taken)) => taken,
            Ok(Err(refused)) => {
                failure = (refused.reason(), answered);
                continue;
            }
            Err(_) => {
                failure = ("reading it failed", None);
                continue;
            }
        };
        wanted.retain(|tx_id| !taken.iter().any(|(taken, ..)| taken == tx_id));
        // The id fixes the operation, so no other place has one that would.
        if let Err(refused) = fetched.hold(order, source, taken) {
            return Err((refused.reason(), answered));
        }
        if wanted.is_empty() {
            return Ok(());
        }
        failure = (Refused::LacksOperation.reason(), answered);
    }
    Err(failure)
}

/// Fetch `due` in order for the shard `own`, holding the operations each was
/// fetched for (read on a blocking thread) and scheduling the retry of what
/// arrives without them. Ends at the first that has no room.
async fn fetch_due(
    own: &[u8],
    due: Vec<Wanted>,
    fetch: SourceFetch,
    delivers: Delivers,
    order: &Order,
    fetched: &FetchedOperations,
    unobtained: Unobtained,
) {
    for Wanted { source, operations } in due {
        // The sources after it are later in delivery order too.
        if !fetched.has_room(order.first(&source, &operations)) {
            break;
        }
        let failures = unobtained
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&source)
            .map_or(0, |waiting| waiting.failures);
        let outcome = obtain(
            &source, operations, failures, &fetch, &delivers, order, fetched,
        )
        .await;
        let now = Instant::now();
        let mut unobtained = unobtained
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (source_filter, source_frame) = (source_name(own, &source.0), source.1);
        match outcome {
            Ok(()) => {
                let earlier = unobtained.remove(&source);
                info!(
                    filter = source_filter,
                    frame = source_frame,
                    failures = earlier.as_ref().map_or(0, |waiting| waiting.failures),
                    waited_secs =
                        earlier.map_or(0, |waiting| now.duration_since(waiting.since).as_secs()),
                    "fetched a delivery's source frame"
                );
            }
            Err((failure, refusal)) => {
                let waiting = unobtained.entry(source).or_insert(Waiting {
                    since: now,
                    failures: 0,
                    retry_at: now,
                    failure,
                });
                waiting.failures += 1;
                waiting.failure = failure;
                let failures = waiting.failures;
                let retry = retry_after(failures);
                waiting.retry_at = now + retry;
                drop(unobtained);
                // One line per doubling of the failures.
                if let (Some((answered_filter, answered_frame)), true) =
                    (refusal, failures.is_power_of_two())
                {
                    warn!(
                        source_filter = %source_filter, source_frame, reason = failure,
                        answered_filter = %answered_filter, answered_frame, failures,
                        retry_secs = retry.as_secs(), scope = "network", action = "none",
                        "refused an archive's copy of a delivery's source frame; asking again");
                }
            }
        }
    }
}

/// The wait after the `failures`-th failed fetch of one source frame.
fn retry_after(failures: u32) -> Duration {
    FIRST_RETRY
        .saturating_mul(1 << failures.saturating_sub(1).min(16))
        .min(MAX_RETRY)
}

/// Those of the operations `wanted` that `answer` has, fetched as the source
/// frame `source`, with what each can place, unless it is another frame.
/// Blocks; does not log.
fn operations_of(
    source: &Source,
    wanted: &[[u8; 32]],
    answer: &Answer,
    delivers: &Delivers,
) -> Result<Vec<Taken>, Refused> {
    let elsewhere = answer
        .filter
        .as_ref()
        .is_some_and(|filter| *filter != source.0);
    if elsewhere || answer.number != source.1 {
        return Err(Refused::NotRequested);
    }
    let operations = token_operations(&answer.requests);
    let taken = wanted.iter().filter_map(|tx_id| {
        let bytes = *operations.get(tx_id)?;
        let tp = u32::from_be_bytes(*bytes.first_chunk()?);
        Some((*tx_id, (tp, bytes.to_vec()), delivers(source, tp, bytes)))
    });
    Ok(taken.collect())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use quil_types::proto::global::{AppShardFrame, FrameHeader};

    use super::*;
    use crate::outage::test_logs::CapturedLogs;

    const FILTER: [u8; 35] = [0x11; 35];
    const SOURCE: [u8; 35] = [0x22; 35];
    const TICK: Duration = Duration::from_secs(10);

    struct Directory(std::path::PathBuf);

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn clock() -> (Directory, quil_store::RocksDb, Arc<dyn ClockStore>) {
        let path = std::env::temp_dir().join(format!(
            "quil-delivery-sources-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&path).unwrap();
        let directory = Directory(path);
        let db = quil_store::RocksDb::open(&directory.0).unwrap();
        let clock: Arc<dyn ClockStore> = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        (directory, db, clock)
    }

    fn frame(filter: &[u8], frame_number: u64) -> AppShardFrame {
        AppShardFrame {
            header: Some(FrameHeader {
                address: filter.to_vec(),
                frame_number,
                output: vec![5; 64],
                ..Default::default()
            }),
            requests: Vec::new(),
            storage_attestation: None,
        }
    }

    /// A backlog wanting `missing`, for frames holding any operations.
    fn wanting(missing: Vec<Source>) -> Backlog {
        Backlog {
            wanted: missing
                .into_iter()
                .map(|source| Wanted {
                    source,
                    operations: Vec::new(),
                })
                .collect(),
            ..Backlog::default()
        }
    }

    /// `frame(filter, frame_number)` holding the token operations `operations`.
    fn frame_with(filter: &[u8], frame_number: u64, operations: &[&[u8]]) -> AppShardFrame {
        use quil_types::proto::global::{message_request::Request, MessageBundle, MessageRequest};
        AppShardFrame {
            requests: operations
                .iter()
                .map(|bytes| MessageBundle {
                    requests: vec![MessageRequest {
                        timestamp: 0,
                        request: Some(Request::TokenOperation(
                            quil_types::proto::token::TokenOperation {
                                canonical_bytes: bytes.to_vec(),
                            },
                        )),
                    }],
                    timestamp: 0,
                })
                .collect(),
            ..frame(filter, frame_number)
        }
    }

    const OPERATION: &[u8] = &[0, 0, 5, 18, 1, 2, 3];
    const OTHER_OPERATION: &[u8] = &[0, 0, 5, 18, 9, 9, 9];

    fn item(source: Source, block: u64, seq: u64, operation: &[u8]) -> DeliveryItem {
        DeliveryItem {
            source,
            tx_id: quil_execution::token_intrinsic::global_commit_tx_id(operation),
            block,
            seq,
            escrow: false,
            address: address(operation),
        }
    }

    /// What `operation` places in these tests.
    fn address(operation: &[u8]) -> [u8; 32] {
        quil_execution::token_intrinsic::global_commit_tx_id(operation)
    }

    /// Every operation places its [`address`].
    fn delivering() -> Delivers {
        Arc::new(|_, _, operation| vec![(false, address(operation))])
    }

    /// A read listing `items`, of blocks whose next items are `next`.
    fn listing(items: &[DeliveryItem], next: &[(u64, u64)]) -> DeliveryCensus {
        DeliveryCensus {
            items: items.to_vec(),
            pending: items.len() as u64,
            next: next
                .iter()
                .map(|(block, seq)| (false, *block, *seq))
                .collect(),
            ..DeliveryCensus::default()
        }
    }

    /// One engine tick whose read finds `census`, given what `sources` and
    /// `clock` hold, then the wait for the next tick.
    async fn read(
        sources: &mut DeliverySources,
        census: &DeliveryCensus,
        fetch: &(impl Into<SourceFetch> + Clone),
        delivers: Delivers,
        clock: &Arc<dyn ClockStore>,
    ) {
        let (census, fetched, clock) = (census.clone(), sources.operations(), clock.clone());
        let collect: Collect = Box::new(move || {
            Ok(Backlog::of(census, &fetched, |filter, number| {
                held_operation_ids(clock.as_ref(), clock.as_ref(), filter, number)
            }))
        });
        sources.sweep(&FILTER, collect, fetch.clone(), delivers);
        tokio::time::sleep(TICK).await;
    }

    /// The numbers of the frames asked for, in order.
    type Asked = Arc<Mutex<Vec<u64>>>;

    /// A source serving `SOURCE`'s `frames`, noting what it is asked for.
    fn serving(asked: &Asked, frames: Vec<AppShardFrame>) -> DeliveryFrameSource {
        let asked = asked.clone();
        Arc::new(move |_, number| {
            asked.lock().unwrap().push(number);
            let frame = frames
                .iter()
                .find(|frame| frame.header.as_ref().unwrap().frame_number == number)
                .cloned();
            Box::pin(async move { frame })
        })
    }

    /// Whether the leader can read `operation` of `SOURCE`'s frame `number`
    /// with nothing but the fetched operations.
    fn fetched(sources: &DeliverySources, number: u64, operation: &[u8]) -> bool {
        let needed = ((SOURCE.to_vec(), number), address(operation));
        sources
            .operations
            .serves(&needed, &(false, address(operation)))
    }

    /// `frame_with(filter, number, [OPERATION])` with a history of the
    /// archive's own making.
    fn forged(filter: &[u8], number: u64) -> AppShardFrame {
        let mut frame = frame_with(filter, number, &[OPERATION]);
        let header = frame.header.as_mut().unwrap();
        header.output = vec![9; 64];
        header.global_frame_number = 999_999;
        header.fee_multiplier_vote = 12_345;
        frame
    }

    /// A fetched frame of `filter` leaves the frame store as it was, and its
    /// operation reaches the leader.
    async fn a_fetch_stores_no_frame(filter: [u8; 35]) {
        let (_directory, _db, clock) = clock();
        let census = listing(
            &[item((filter.to_vec(), 7), 300, 4, OPERATION)],
            &[(300, 4)],
        );
        let fetch = source(Arc::new(AtomicUsize::new(0)), Some(forged(&filter, 7)));
        let mut sources = DeliverySources::default();
        read(&mut sources, &census, &fetch, delivering(), &clock).await;
        assert!(
            clock.get_shard_clock_frame(&filter, 7, false).is_err(),
            "an archive's frame became the shard's stored frame"
        );
        assert_eq!(
            sources.operations().operation(
                clock.as_ref(),
                clock.as_ref(),
                &filter,
                7,
                &address(OPERATION)
            ),
            Some((0x0512, OPERATION.to_vec())),
            "the fetched operation does not reach the leader"
        );
    }

    use quil_execution::manager::DeliveryItem;

    /// A source frame this node holds without the operation a delivery needs
    /// (before this fix its block's outputs waited for good, and nothing was
    /// fetched or logged) is asked for again, and names the block's wait; a
    /// held frame with it needs nothing; one of the shard's own chain is asked
    /// for like another's, since nothing fetched replaces it.
    #[test]
    fn a_held_frame_without_the_operation_is_fetched_again() {
        let census = DeliveryCensus {
            items: vec![
                item((SOURCE.to_vec(), 7), 300, 4, OPERATION),
                item((SOURCE.to_vec(), 8), 301, 0, OPERATION),
                item((FILTER.to_vec(), 9), 302, 0, OPERATION),
            ],
            pending: 3,
            blocks_pending: 3,
            ..DeliveryCensus::default()
        };
        let held = |filter: &[u8], number: u64| {
            let operations: &[&[u8]] = match number {
                7 => &[OTHER_OPERATION],
                8 => &[OPERATION],
                9 => &[],
                _ => return None,
            };
            Some(operation_ids(
                &frame_with(filter, number, operations).requests,
            ))
        };
        let nothing = FetchedOperations::default();
        let backlog = Backlog::of(census.clone(), &nothing, held);
        let wanted = |filter: [u8; 35], number| Wanted {
            source: (filter.to_vec(), number),
            operations: vec![address(OPERATION)],
        };
        assert_eq!(
            backlog.wanted,
            vec![wanted(SOURCE, 7), wanted(FILTER, 9)],
            "the held copy without the operation is not fetched again: block 300's outputs stay \
             stranded"
        );
        assert_eq!(backlog.waiting, 2, "{backlog:?}");
        assert_eq!(
            backlog.head,
            Some(Head {
                block: 300,
                seq: 4,
                source: Some((SOURCE.to_vec(), 7)),
                wait: Wait::HeldWithoutOperation,
            })
        );
        // A frame not held is wanted, as before.
        let backlog = Backlog::of(census, &nothing, |_: &[u8], _| None);
        assert_eq!(backlog.wanted.len(), 3, "{backlog:?}");
        assert_eq!(backlog.head.map(|head| head.wait), Some(Wait::NotHeld));
    }

    /// A fetched copy that is another frame, or lacks the operation, or holds
    /// it altered, leaves nothing held, is reported with the reason, and is
    /// asked for again after the backoff.
    #[tokio::test(start_paused = true)]
    async fn a_useless_copy_of_a_source_frame_is_refused() {
        let mut altered = OPERATION.to_vec();
        altered[6] ^= 1;
        let another = "an archive returned another frame";
        let lacking = "an archive returned the frame without the operation";
        for (case, answer, reason) in [
            (
                "wrong shard",
                frame_with(&[0x33; 35], 7, &[OPERATION]),
                another,
            ),
            (
                "wrong number",
                frame_with(&SOURCE, 8, &[OPERATION]),
                another,
            ),
            ("operation absent", frame(&SOURCE, 7), lacking),
            (
                "operation altered",
                frame_with(&SOURCE, 7, &[&altered]),
                lacking,
            ),
        ] {
            let logs = CapturedLogs::default();
            let _logging = logs.install();
            let (_directory, _db, clock) = clock();
            let needed = item((SOURCE.to_vec(), 7), 300, 4, OPERATION);
            let census = listing(&[needed], &[(300, 4)]);
            let calls = Arc::new(AtomicUsize::new(0));
            let fetch = source(calls.clone(), Some(answer));
            // Whatever is taken is what the delivery places, so only the
            // frame's own checks can refuse it.
            let delivers: Delivers = Arc::new(|_, _, _| vec![(false, address(OPERATION))]);
            let mut sources = DeliverySources::default();
            // Asked at 0, 20 and 60 s.
            for _ in 0..7 {
                read(&mut sources, &census, &fetch, delivers.clone(), &clock).await;
            }
            assert!(
                sources.operations.lock().operations.is_empty(),
                "{case}: an operation of a useless copy is held"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 3, "{case}: retries");
            // The first and the second failure, not the third.
            let lines = logs.lines_with("refused an archive's copy");
            assert_eq!(lines.len(), 2, "{case}: {lines:?}");
            for field in [
                format!("reason=\"{reason}\"").as_str(),
                format!("source_filter={}", hex::encode(SOURCE)).as_str(),
                "source_frame=7",
                "failures=1",
                "retry_secs=20",
            ] {
                assert!(lines[0].contains(field), "{case}: {field}: {}", lines[0]);
            }
        }
    }

    /// A frame fetched for this shard's own deliveries is not the shard's
    /// history: nothing vouches for its header.
    #[tokio::test(start_paused = true)]
    async fn a_fetched_own_frame_does_not_become_shard_history() {
        a_fetch_stores_no_frame(FILTER).await;
    }

    /// Nor is a frame of another shard.
    #[tokio::test(start_paused = true)]
    async fn a_fetched_frame_of_another_shard_does_not_become_history() {
        a_fetch_stores_no_frame(SOURCE).await;
    }

    /// The shard finalizes the source frame while an archive's copy of it is
    /// on its way: the finalized one stays.
    #[tokio::test(start_paused = true)]
    async fn a_frame_finalized_during_the_fetch_is_kept() {
        let (_directory, _db, clock) = clock();
        let finalized = frame_with(&FILTER, 7, &[OPERATION]);
        let census = listing(
            &[item((FILTER.to_vec(), 7), 300, 4, OPERATION)],
            &[(300, 4)],
        );
        let fetch: DeliveryFrameSource = {
            let (clock, finalized) = (clock.clone(), finalized.clone());
            Arc::new(move |filter, number| {
                finalize(clock.as_ref(), &finalized);
                Box::pin(async move { Some(forged(&filter, number)) })
            })
        };
        let mut sources = DeliverySources::default();
        read(&mut sources, &census, &fetch, delivering(), &clock).await;
        assert_eq!(
            clock
                .get_shard_clock_frame(&FILTER, 7, false)
                .unwrap()
                .header,
            finalized.header,
            "an archive's frame replaced the finalized one"
        );
    }

    /// Store `frame` as its shard's finalized frame.
    fn finalize(clock: &dyn ClockStore, frame: &AppShardFrame) {
        let header = frame.header.as_ref().unwrap();
        let selector = [header.output[0]; 32];
        let txn = clock.new_transaction(false).unwrap();
        clock
            .stage_shard_clock_frame(&selector, frame, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        let txn = clock.new_transaction(false).unwrap();
        clock
            .commit_shard_clock_frame(
                &header.address,
                header.frame_number,
                &selector,
                txn.as_ref(),
                false,
            )
            .unwrap();
        txn.commit().unwrap();
    }

    /// A held operation is what its delivery needs: nothing waits for it, and
    /// its source is not asked for again.
    #[tokio::test(start_paused = true)]
    async fn a_fetched_operation_is_not_fetched_again() {
        let (_directory, _db, clock) = clock();
        let asked = Asked::default();
        let fetch = serving(&asked, vec![frame_with(&SOURCE, 7, &[OPERATION])]);
        let census = listing(
            &[item((SOURCE.to_vec(), 7), 300, 4, OPERATION)],
            &[(300, 4)],
        );
        let mut sources = DeliverySources::default();
        for _ in 0..4 {
            read(&mut sources, &census, &fetch, delivering(), &clock).await;
        }
        assert_eq!(
            *asked.lock().unwrap(),
            vec![7],
            "the source of a held operation is asked for again"
        );
        let backlog = Backlog::of(census, &sources.operations(), |_: &[u8], _| None);
        assert!(backlog.wanted.is_empty(), "{backlog:?}");
        assert_eq!((backlog.waiting, backlog.head), (0, None));
        assert_eq!(
            sources.operations().operation(
                clock.as_ref(),
                clock.as_ref(),
                &SOURCE,
                7,
                &address(OPERATION)
            ),
            Some((0x0512, OPERATION.to_vec()))
        );
    }

    /// An operation is dropped once its delivery is taken, not when a read
    /// fails.
    #[tokio::test(start_paused = true)]
    async fn a_delivered_operation_is_dropped() {
        let (_directory, _db, clock) = clock();
        let asked = Asked::default();
        let fetch = serving(&asked, vec![frame_with(&SOURCE, 7, &[OPERATION])]);
        let census = listing(
            &[item((SOURCE.to_vec(), 7), 300, 4, OPERATION)],
            &[(300, 4)],
        );
        let mut sources = DeliverySources::default();
        read(&mut sources, &census, &fetch, delivering(), &clock).await;
        let unread: Collect = Box::new(|| Err("coin root: invalid history record".into()));
        sources.sweep(&FILTER, unread, fetch.clone(), delivering());
        tokio::time::sleep(TICK).await;
        assert!(
            fetched(&sources, 7, OPERATION),
            "a failed read dropped a pending delivery's operation"
        );
        // Taken: the block's next item is another.
        let taken = listing(&[], &[(300, 5)]);
        read(&mut sources, &taken, &fetch, delivering(), &clock).await;
        assert!(
            !fetched(&sources, 7, OPERATION),
            "a delivered operation is still held"
        );
        assert_eq!(sources.operations.lock().bytes, 0);
    }

    /// A read that leaves out a delivery still pending (its list is capped)
    /// does not drop its operation, so listed again it is not fetched again.
    #[tokio::test(start_paused = true)]
    async fn a_pending_operation_left_out_of_a_listing_is_kept() {
        let (_directory, _db, clock) = clock();
        let asked = Asked::default();
        let fetch = serving(&asked, vec![frame_with(&SOURCE, 7, &[OPERATION])]);
        let listed = listing(
            &[item((SOURCE.to_vec(), 7), 300, 4, OPERATION)],
            &[(300, 2)],
        );
        let unlisted = listing(&[], &[(300, 2)]);
        let mut sources = DeliverySources::default();
        for census in [&listed, &unlisted, &listed] {
            read(&mut sources, census, &fetch, delivering(), &clock).await;
        }
        assert_eq!(
            *asked.lock().unwrap(),
            vec![7],
            "a pending operation left out of one listing is fetched again"
        );
    }

    /// Operations of eight bytes each, so a cap counts them.
    fn eight_bytes(n: u8) -> [u8; 8] {
        [0, 0, 5, 18, n, n, n, n]
    }

    /// A full holder keeps the earliest deliveries' operations: an earlier
    /// one takes the place of the latest once it is here, not before; a later
    /// one is not even fetched; and one a listing left out goes first.
    #[tokio::test(start_paused = true)]
    async fn a_full_holder_keeps_the_earliest_deliveries() {
        let (_directory, _db, clock) = clock();
        let ops: Vec<[u8; 8]> = (0..10).map(eight_bytes).collect();
        let needs = |n: u8| {
            let number = u64::from(n);
            item((SOURCE.to_vec(), number), 300 + number, 0, &ops[n as usize])
        };
        let next: Vec<(u64, u64)> = (300..310).map(|block| (block, 0)).collect();
        let asked = Asked::default();
        let frames = |numbers: &[u8]| {
            let served = numbers
                .iter()
                .map(|n| frame_with(&SOURCE, (*n).into(), &[&ops[*n as usize]]))
                .collect();
            serving(&asked, served)
        };
        let held = |sources: &DeliverySources| -> Vec<u8> {
            (0..10)
                .filter(|n| fetched(sources, (*n).into(), &ops[*n as usize]))
                .collect()
        };
        let mut sources = DeliverySources::default();
        // Room for two.
        sources.operations.lock().cap = 16;
        let later = listing(&[needs(7), needs(8)], &next);
        read(&mut sources, &later, &frames(&[7, 8]), delivering(), &clock).await;
        assert_eq!(held(&sources), [7, 8]);
        // No archive serves the earlier one yet: nothing makes room for it.
        let earlier = listing(&[needs(6), needs(7), needs(8)], &next);
        read(&mut sources, &earlier, &frames(&[]), delivering(), &clock).await;
        assert_eq!(
            held(&sources),
            [7, 8],
            "a failed fetch dropped an operation"
        );
        tokio::time::sleep(FIRST_RETRY).await;
        let all = frames(&[5, 6, 7, 8, 9]);
        read(&mut sources, &earlier, &all, delivering(), &clock).await;
        assert_eq!(
            held(&sources),
            [6, 7],
            "a full holder does not keep the earliest deliveries"
        );
        // The later one is wanted again, and not asked for while it is full.
        for _ in 0..6 {
            read(&mut sources, &earlier, &all, delivering(), &clock).await;
        }
        assert_eq!(
            *asked.lock().unwrap(),
            [7, 8, 6, 6],
            "a source without room is fetched"
        );
        // 6 is pending but left out: it goes for a listed one, though later.
        let without = listing(&[needs(7), needs(9)], &next);
        read(&mut sources, &without, &all, delivering(), &clock).await;
        assert_eq!(
            held(&sources),
            [7, 9],
            "a listed delivery waits for one left out of the listing"
        );
        assert_eq!(sources.operations.lock().bytes, 16);
    }

    /// The earliest operation overshot the cap: the next one of its frame has
    /// no room even in place of the latest, so the latest stays, and the
    /// frame is not fetched for it again.
    #[tokio::test(start_paused = true)]
    async fn an_operation_without_room_displaces_none() {
        let (_directory, _db, clock) = clock();
        let large = [eight_bytes(5), [5; 8], [5; 8]].concat();
        let (next_one, latest) = (eight_bytes(6), eight_bytes(8));
        let needs = |number: u64, block, op: &[u8]| item((SOURCE.to_vec(), number), block, 0, op);
        let next = [(305, 0), (306, 0), (308, 0)];
        let asked = Asked::default();
        let frames = serving(
            &asked,
            vec![
                frame_with(&SOURCE, 5, &[&large, &next_one]),
                frame_with(&SOURCE, 8, &[&latest]),
            ],
        );
        let mut sources = DeliverySources::default();
        sources.operations.lock().cap = 16;
        let later = listing(&[needs(8, 308, &latest)], &next);
        read(&mut sources, &later, &frames, delivering(), &clock).await;
        let all = listing(
            &[
                needs(5, 305, &large),
                needs(5, 306, &next_one),
                needs(8, 308, &latest),
            ],
            &next,
        );
        read(&mut sources, &all, &frames, delivering(), &clock).await;
        assert!(fetched(&sources, 5, &large), "setup: the large one is held");
        assert!(
            !fetched(&sources, 5, &next_one),
            "setup: the next one has no room"
        );
        assert!(
            fetched(&sources, 8, &latest),
            "an operation was dropped for one that is not held"
        );
        assert_eq!(sources.operations.lock().bytes, 32);
        for _ in 0..6 {
            read(&mut sources, &all, &frames, delivering(), &clock).await;
        }
        assert_eq!(
            *asked.lock().unwrap(),
            [8, 5],
            "a source is fetched again for an operation without room"
        );
    }

    /// A full holder says so once, with its size and what waits, and once
    /// when all that is wanted fits.
    #[tokio::test(start_paused = true)]
    async fn a_full_holder_is_reported_at_its_start_and_end() {
        let logs = CapturedLogs::default();
        let _logging = logs.install();
        let (_directory, _db, clock) = clock();
        let (first, second) = (eight_bytes(7), eight_bytes(8));
        let items = [
            item((SOURCE.to_vec(), 7), 300, 0, &first),
            item((SOURCE.to_vec(), 8), 301, 0, &second),
        ];
        let served = vec![
            frame_with(&SOURCE, 7, &[&first]),
            frame_with(&SOURCE, 8, &[&second]),
        ];
        let fetch = serving(&Asked::default(), served);
        let mut sources = DeliverySources::default();
        sources.operations.lock().cap = 8;
        let both = listing(&items, &[(300, 0), (301, 0)]);
        for _ in 0..12 {
            read(&mut sources, &both, &fetch, delivering(), &clock).await;
        }
        let lines = logs.lines_with("no more operations fit");
        assert_eq!(lines.len(), 1, "a full holder's lines: {lines:?}");
        for field in ["held_bytes=8", "cap=8", "operations_wanted=1"] {
            assert!(lines[0].contains(field), "{field}: {}", lines[0]);
        }
        assert!(logs.lines_with("fit in memory again").is_empty());
        // The first lands: the second is fetched into its room.
        let second = listing(&items[1..], &[(300, 1), (301, 0)]);
        for _ in 0..4 {
            read(&mut sources, &second, &fetch, delivering(), &clock).await;
        }
        assert_eq!(logs.lines_with("no more operations fit").len(), 1);
        assert_eq!(logs.lines_with("fit in memory again").len(), 1);
    }

    /// An operation that does not create the output committed for it is
    /// never held: it neither fills the holder nor keeps a later block's
    /// operation out, and is asked for with the backoff only.
    #[tokio::test(start_paused = true)]
    async fn an_operation_that_delivers_nothing_is_never_held() {
        let logs = CapturedLogs::default();
        let _logging = logs.install();
        let (_directory, _db, clock) = clock();
        let (barren, useful) = (eight_bytes(7), eight_bytes(8));
        let items = [
            item((SOURCE.to_vec(), 7), 300, 0, &barren),
            item((SOURCE.to_vec(), 8), 301, 0, &useful),
        ];
        let served = vec![
            frame_with(&SOURCE, 7, &[&barren]),
            frame_with(&SOURCE, 8, &[&useful]),
        ];
        let asked = Asked::default();
        let fetch = serving(&asked, served);
        let delivers: Delivers = Arc::new(move |_, _, operation| {
            if operation == barren {
                return Vec::new();
            }
            vec![(false, address(operation))]
        });
        let mut sources = DeliverySources::default();
        sources.operations.lock().cap = 8;
        let census = listing(&items, &[(300, 0), (301, 0)]);
        // Frame 7 at 0, 20 and 60 s.
        for _ in 0..7 {
            read(&mut sources, &census, &fetch, delivers.clone(), &clock).await;
        }
        assert!(
            fetched(&sources, 8, &useful),
            "an operation that delivers nothing keeps a later block's out"
        );
        assert_eq!(sources.operations.lock().operations.len(), 1);
        assert_eq!(*asked.lock().unwrap(), [7, 8, 7, 7]);
        let lines = logs.lines_with("refused an archive's copy");
        assert_eq!(lines.len(), 2, "{lines:?}");
        let reason = "the operation does not create the output to deliver";
        assert!(lines[0].contains(reason), "{}", lines[0]);
    }

    /// Nothing is fetched for a source frame this node finalized: its
    /// delivery reads the operation from the stored frame.
    #[tokio::test(start_paused = true)]
    async fn an_own_stored_frame_still_serves_its_delivery() {
        let (_directory, _db, clock) = clock();
        finalize(clock.as_ref(), &frame_with(&FILTER, 7, &[OPERATION]));
        let asked = Asked::default();
        let census = listing(
            &[item((FILTER.to_vec(), 7), 300, 4, OPERATION)],
            &[(300, 4)],
        );
        let mut sources = DeliverySources::default();
        let fetch = serving(&asked, vec![]);
        read(&mut sources, &census, &fetch, delivering(), &clock).await;
        assert!(asked.lock().unwrap().is_empty());
        assert_eq!(
            sources.operations().operation(
                clock.as_ref(),
                clock.as_ref(),
                &FILTER,
                7,
                &address(OPERATION)
            ),
            Some((0x0512, OPERATION.to_vec())),
            "the shard's stored frame does not serve its delivery"
        );
    }

    /// The backlog is logged at info when it appears, not again while only
    /// its count moves, when what waits changes (at most once a minute), every
    /// ten minutes while it persists, and once when it clears.
    #[test]
    fn the_backlog_is_logged_on_changes_and_bounded() {
        let logs = CapturedLogs::default();
        let _logging = logs.install();
        let mut sources = DeliverySources::default();
        let start = Instant::now();
        let waiting_on = |block: u64, pending: u64| Backlog {
            pending,
            blocks_pending: 2,
            listed: 2,
            waiting: 1,
            head: Some(Head {
                block,
                seq: 4,
                source: Some((SOURCE.to_vec(), 7)),
                wait: Wait::NotHeld,
            }),
            ..Backlog::default()
        };
        sources.log_backlog(&FILTER, &Backlog::default(), start);
        assert!(logs.lines_with("committed outputs").is_empty());
        sources.log_backlog(&FILTER, &waiting_on(300, 5), start + TICK);
        let lines = logs.lines_with("committed outputs to deliver");
        assert_eq!(lines.len(), 1, "{lines:?}");
        for field in [
            "pending=5",
            "head_block=300",
            "head_seq=4",
            "head_source_frame=7",
            &format!("head_source_filter={}", hex::encode(SOURCE)),
            "wait=\"source frame not held\"",
            "ends_when=",
        ] {
            assert!(lines[0].contains(field), "{field}: {}", lines[0]);
        }
        // Each tick for ten minutes, the count moving, then another block.
        for tick in 2..62 {
            sources.log_backlog(
                &FILTER,
                &waiting_on(300, u64::from(tick % 4 + 1)),
                start + TICK * tick,
            );
        }
        assert_eq!(logs.lines_with("committed outputs to deliver").len(), 2);
        // Logged at 610 s; another block waits 10 s later: held back for a
        // minute, then logged; a third change 10 s after that is held back.
        sources.log_backlog(&FILTER, &waiting_on(301, 3), start + TICK * 62);
        assert_eq!(logs.lines_with("committed outputs to deliver").len(), 2);
        sources.log_backlog(
            &FILTER,
            &waiting_on(301, 3),
            start + TICK * 61 + BACKLOG_CHANGE_EVERY,
        );
        sources.log_backlog(
            &FILTER,
            &waiting_on(302, 3),
            start + TICK * 62 + BACKLOG_CHANGE_EVERY,
        );
        let lines = logs.lines_with("committed outputs to deliver");
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[2].contains("head_block=301"), "{}", lines[2]);
        sources.log_backlog(&FILTER, &Backlog::default(), start + TICK * 80);
        sources.log_backlog(&FILTER, &Backlog::default(), start + TICK * 81);
        assert_eq!(logs.lines_with("no committed outputs left").len(), 1);
    }

    /// Failing reads of the pending deliveries, which stop every fetch for
    /// the shard, are reported after about a minute, with the error, and their
    /// end is logged.
    #[test]
    fn failing_reads_are_reported() {
        let logs = CapturedLogs::default();
        let _logging = logs.install();
        let mut failed = Outage::begin_after(REPORT_AFTER_SWEEPS);
        let start = Instant::now();
        let error = "coin root: invalid history record".to_string();
        for tick in 0..7 {
            observe_failed_read(&mut failed, &FILTER, Some(&error), start + TICK * tick);
        }
        let lines = logs.lines_with("pending deliveries fails");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("invalid history record"), "{}", lines[0]);
        observe_failed_read(&mut failed, &FILTER, None, start + TICK * 8);
        assert_eq!(logs.lines_with("works again").len(), 1);
    }

    /// A source answering `answer`, counting requests.
    fn source(calls: Arc<AtomicUsize>, answer: Option<AppShardFrame>) -> DeliveryFrameSource {
        Arc::new(move |_, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            let answer = answer.clone();
            Box::pin(async move { answer })
        })
    }

    /// A source that never answers, counting requests.
    fn hung(calls: Arc<AtomicUsize>) -> DeliveryFrameSource {
        Arc::new(move |_, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending::<Option<AppShardFrame>>())
        })
    }

    /// One engine tick: a sweep whose read finds `missing`, then the wait
    /// for the next tick.
    async fn tick(sources: &mut DeliverySources, missing: &[Source], fetch: &DeliveryFrameSource) {
        let missing = missing.to_vec();
        sources.sweep(
            &FILTER,
            Box::new(move || Ok(wanting(missing))),
            fetch.clone(),
            delivering(),
        );
        tokio::time::sleep(TICK).await;
    }

    /// A slow store read in a sweep must not hold the engine's select loop:
    /// the loop goes on handling its other messages while the read runs.
    #[tokio::test]
    async fn the_loop_handles_messages_while_a_sweep_reads_the_store() {
        let fetch = source(Arc::new(AtomicUsize::new(0)), None);
        let mut sources = DeliverySources::default();
        // The read blocks its thread until the loop has handled a message,
        // or at the latest for five seconds, so a loop held by the read
        // fails the test instead of hanging it.
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let reading = Arc::new(AtomicBool::new(false));
        let collect: Collect = {
            let reading = reading.clone();
            Box::new(move || {
                reading.store(true, Ordering::SeqCst);
                let _ = gate.recv_timeout(Duration::from_secs(5));
                reading.store(false, Ordering::SeqCst);
                Ok(wanting(vec![(SOURCE.to_vec(), 7)]))
            })
        };
        // Another message for the loop, sent once the read has begun.
        let (messages_tx, mut messages) = tokio::sync::mpsc::unbounded_channel::<()>();
        let sender = {
            let reading = reading.clone();
            std::thread::spawn(move || {
                let started = std::time::Instant::now();
                while !reading.load(Ordering::SeqCst) && started.elapsed() < Duration::from_secs(5)
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let _ = messages_tx.send(());
            })
        };
        let mut collect = Some(collect);
        let mut timer = tokio::time::interval(TICK);
        let handled_while_reading = loop {
            tokio::select! {
                _ = timer.tick() => {
                    if let Some(collect) = collect.take() {
                        sources.sweep(&FILTER, collect, fetch.clone(), delivering());
                    }
                }
                Some(()) = messages.recv() => break reading.load(Ordering::SeqCst),
            }
        };
        let _ = release.send(());
        sender.join().unwrap();
        assert!(
            handled_while_reading,
            "the select loop waited for the sweep's store read"
        );
    }

    /// A sweep still running is not started again: one fetch at a time.
    #[tokio::test(start_paused = true)]
    async fn a_running_sweep_is_not_started_again() {
        let calls = Arc::new(AtomicUsize::new(0));
        let fetch = hung(calls.clone());
        let missing = vec![(SOURCE.to_vec(), 7)];
        let mut sources = DeliverySources::default();
        tick(&mut sources, &missing, &fetch).await;
        tick(&mut sources, &missing, &fetch).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "a second fetch started beside the running one"
        );
    }

    /// A fetch that never answers is abandoned at its deadline, and the frame
    /// is asked for again after the first backoff.
    #[tokio::test(start_paused = true)]
    async fn a_hung_fetch_is_abandoned_at_its_deadline() {
        let calls = Arc::new(AtomicUsize::new(0));
        let fetch = hung(calls.clone());
        let missing = vec![(SOURCE.to_vec(), 7)];
        let mut sources = DeliverySources::default();
        // Ticks at 0..=60 s: the fetch from 0 s fails at 30 s, so the next
        // is due at 50 s.
        for _ in 0..7 {
            tick(&mut sources, &missing, &fetch).await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// A frame no archive returns is asked for again with a doubling
    /// backoff, not on every tick.
    #[tokio::test(start_paused = true)]
    async fn an_unavailable_source_is_asked_for_with_backoff() {
        let calls = Arc::new(AtomicUsize::new(0));
        let fetch = source(calls.clone(), None);
        let missing = vec![(SOURCE.to_vec(), 7)];
        let mut sources = DeliverySources::default();
        // Ten minutes of ticks: asked at 0, 20, 60, 140 and 300 s.
        for _ in 0..60 {
            tick(&mut sources, &missing, &fetch).await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 5);
    }

    /// A delivery that keeps waiting for a frame no archive returns is
    /// reported once, naming the frame, and its end is logged.
    #[tokio::test(start_paused = true)]
    async fn a_delivery_waiting_on_an_unobtainable_frame_is_reported() {
        let logs = CapturedLogs::default();
        let _logging = logs.install();
        let fetch = source(Arc::new(AtomicUsize::new(0)), None);
        let missing = vec![(SOURCE.to_vec(), 7)];
        let mut sources = DeliverySources::default();
        for _ in 0..8 {
            tick(&mut sources, &missing, &fetch).await;
        }
        let reported = logs.lines_with("no archive returned");
        assert_eq!(reported.len(), 1, "{reported:?}");
        assert!(
            reported[0].contains(&format!("source_filter={}", hex::encode(SOURCE))),
            "{}",
            reported[0]
        );
        assert!(reported[0].contains("source_frame=7"), "{}", reported[0]);
        assert!(
            reported[0].contains(&format!("filter={}", hex::encode(FILTER))),
            "{}",
            reported[0]
        );
        // The delivery no longer needs it: the next read finds that, and the
        // tick after it logs the end.
        tick(&mut sources, &[], &fetch).await;
        tick(&mut sources, &[], &fetch).await;
        assert_eq!(logs.lines_with("no longer wait").len(), 1);
    }

    fn took(total: Duration) -> Read {
        Read {
            total,
            ..Read::default()
        }
    }

    /// A slow read of the pending deliveries is reported once, with its
    /// duration, and the end of the slow reads is logged.
    #[test]
    fn slow_reads_are_reported() {
        let logs = CapturedLogs::default();
        let _logging = logs.install();
        let mut slow_reads = Outage::default();
        let start = Instant::now();
        observe_read(
            &mut slow_reads,
            &FILTER,
            &took(Duration::from_millis(30)),
            start,
        );
        observe_read(
            &mut slow_reads,
            &FILTER,
            &took(Duration::from_secs(41)),
            start + TICK,
        );
        observe_read(
            &mut slow_reads,
            &FILTER,
            &took(Duration::from_secs(38)),
            start + 2 * TICK,
        );
        let slow = logs.lines_with("is slow");
        assert_eq!(slow.len(), 1, "{slow:?}");
        assert!(slow[0].contains("read_secs=41"), "{}", slow[0]);
        assert!(slow[0].contains("waited_on=\"store\""), "{}", slow[0]);
        assert!(slow[0].contains("report this line"), "{}", slow[0]);
        assert!(
            slow[0].contains(&format!("filter={}", hex::encode(FILTER))),
            "{}",
            slow[0]
        );
        assert!(logs.lines_with("still slow").is_empty());
        observe_read(
            &mut slow_reads,
            &FILTER,
            &took(Duration::from_millis(40)),
            start + 3 * TICK,
        );
        assert_eq!(logs.lines_with("fast again").len(), 1);
    }

    /// Reads hovering at the threshold (9.6 s and 10.4 s alternately) are one
    /// outage: it starts once, and ends only on a read under half the
    /// threshold.
    #[test]
    fn reads_hovering_at_the_threshold_log_one_start() {
        let logs = CapturedLogs::default();
        let _logging = logs.install();
        let mut slow_reads = Outage::default();
        let start = Instant::now();
        for i in 0..10u32 {
            let ms = if i % 2 == 0 { 10_400 } else { 9_600 };
            observe_read(
                &mut slow_reads,
                &FILTER,
                &took(Duration::from_millis(ms)),
                start + i * TICK,
            );
        }
        assert_eq!(logs.lines_with("is slow").len(), 1);
        assert!(logs.lines_with("fast again").is_empty());
        observe_read(
            &mut slow_reads,
            &FILTER,
            &took(Duration::from_millis(4_900)),
            start + 10 * TICK,
        );
        assert_eq!(logs.lines_with("fast again").len(), 1);
        observe_read(
            &mut slow_reads,
            &FILTER,
            &took(Duration::from_millis(10_400)),
            start + 11 * TICK,
        );
        assert_eq!(logs.lines_with("is slow").len(), 2);
    }

    /// A slow read that mostly waited for the store's commit lock says so,
    /// with the wait and the read's scale, and asks for no report: another
    /// local task held the lock.
    #[test]
    fn a_slow_read_waiting_on_the_commit_lock_names_the_lock() {
        let logs = CapturedLogs::default();
        let _logging = logs.install();
        let mut slow_reads = Outage::default();
        let start = Instant::now();
        let read = Read {
            total: Duration::from_secs(12),
            queued: Duration::from_millis(3),
            lock_wait: Duration::from_millis(11_400),
            pending: 17,
            blocks: 64,
        };
        observe_read(&mut slow_reads, &FILTER, &read, start);
        let slow = logs.lines_with("is slow");
        assert_eq!(slow.len(), 1, "{slow:?}");
        for field in [
            "lock_wait_ms=11400",
            "queued_ms=3",
            "pending=17",
            "blocks_scanned=64",
            "waited_on=\"commit_lock\"",
            "commit lock",
        ] {
            assert!(slow[0].contains(field), "{field}: {}", slow[0]);
        }
        assert!(!slow[0].contains("report this line"), "{}", slow[0]);
        assert!(slow[0].contains("action=\"check\""), "{}", slow[0]);
        observe_read(&mut slow_reads, &FILTER, &read, start + 61 * TICK);
        let still = logs.lines_with("still slow");
        assert_eq!(still.len(), 1, "{still:?}");
        assert!(still[0].contains("action=\"check\""), "{}", still[0]);
    }

    /// An application, by the bare address GLOBAL records its outputs under.
    const APPLICATION: [u8; 32] = [0x44; 32];

    /// GLOBAL frame `number` carrying `operations`.
    fn global_frame(number: u64, operations: &[&[u8]]) -> GlobalFrame {
        GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: number,
                output: vec![number as u8; 516],
                requests_root: vec![7; 32],
                ..Default::default()
            }),
            requests: frame_with(&APPLICATION, number, operations).requests,
        }
    }

    /// Archives that answer for a GLOBAL frame with `answer`, or never when
    /// it is none, counting requests, and for a shard's as `shard` does.
    fn globally(
        shard: DeliveryFrameSource,
        calls: &Arc<AtomicUsize>,
        answer: Option<GlobalFrame>,
    ) -> SourceFetch {
        let calls = calls.clone();
        let global: GlobalDeliverySource = Arc::new(move |_, _, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            let answer = answer.clone();
            Box::pin(async move {
                match answer {
                    Some(frame) => Some(frame),
                    None => std::future::pending().await,
                }
            })
        });
        SourceFetch {
            shard,
            global: Some(global),
        }
    }

    /// The operation of `APPLICATION`'s source frame 7 as the leader reads
    /// it, from what `sources` fetched and `clock` holds.
    fn led(sources: &DeliverySources, clock: &Arc<dyn ClockStore>) -> Option<Operation> {
        let (clock, id) = (clock.as_ref(), address(OPERATION));
        sources
            .operations()
            .operation(clock, clock, &APPLICATION, 7, &id)
    }

    /// A read whose one delivery waits for `APPLICATION`'s source frame 7.
    fn waiting_for_global() -> DeliveryCensus {
        let needed = item((APPLICATION.to_vec(), 7), 300, 4, OPERATION);
        listing(&[needed], &[(300, 4)])
    }

    fn store_global(clock: &Arc<dyn ClockStore>, frame: &GlobalFrame) {
        let txn = clock.new_transaction(false).unwrap();
        clock.put_global_clock_frame(frame, txn.as_ref()).unwrap();
        txn.commit().unwrap();
    }

    /// GLOBAL's own frame, once this node keeps its header only, is asked of
    /// the archives; its operation reaches the leader, and the store keeps
    /// the header.
    #[tokio::test(start_paused = true)]
    async fn a_global_source_is_fetched_as_a_global_frame() {
        let logs = CapturedLogs::default();
        let _logging = logs.install();
        let (_directory, _db, clock) = clock();
        let header = global_frame(7, &[]).header.unwrap();
        clock.put_global_clock_frame_header(&header).unwrap();
        let (shard, global) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let answer = global_frame(7, &[OTHER_OPERATION, OPERATION]);
        let fetch = globally(source(shard, None), &global, Some(answer));
        let mut sources = DeliverySources::default();
        assert_eq!(led(&sources, &clock), None, "setup");
        for _ in 0..3 {
            read(
                &mut sources,
                &waiting_for_global(),
                &fetch,
                delivering(),
                &clock,
            )
            .await;
        }
        assert_eq!(
            led(&sources, &clock),
            Some((0x0512, OPERATION.to_vec())),
            "GLOBAL-FETCH: the operation did not reach the leader"
        );
        assert_eq!(global.load(Ordering::SeqCst), 1, "GLOBAL-FETCH: requests");
        let stored = held_global(clock.as_ref(), &APPLICATION, 7);
        assert!(stored.is_none(), "GLOBAL-FETCH: it was stored");
        let lines = logs.lines_with("fetched a delivery's source frame");
        assert_eq!(lines.len(), 1, "{lines:?}");
        for field in ["filter=\"GLOBAL\"", "frame=7"] {
            assert!(lines[0].contains(field), "{field}: {}", lines[0]);
        }
    }

    /// A GLOBAL frame this node holds whole is asked of no archive.
    #[tokio::test(start_paused = true)]
    async fn a_held_global_source_is_read_from_the_store() {
        let (_directory, _db, clock) = clock();
        store_global(&clock, &global_frame(7, &[OPERATION]));
        let (shard, global) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let fetch = globally(source(shard.clone(), None), &global, None);
        let mut sources = DeliverySources::default();
        read(
            &mut sources,
            &waiting_for_global(),
            &fetch,
            delivering(),
            &clock,
        )
        .await;
        assert_eq!(led(&sources, &clock), Some((0x0512, OPERATION.to_vec())));
        let asked = [&shard, &global].map(|calls| calls.load(Ordering::SeqCst));
        assert_eq!(asked, [0, 0], "GLOBAL-HELD: a held frame was asked for");
    }

    /// The operations of one source may be split: a shard that covers its
    /// whole application executed one in its frame, and GLOBAL another in its
    /// frame of the same number. The leader gets both from one attempt, which
    /// asks GLOBAL's archives only for what the shard's frame lacked.
    #[tokio::test(start_paused = true)]
    async fn a_source_split_between_a_shard_and_global_gives_both() {
        let (_directory, _db, clock) = clock();
        let source_frame = (APPLICATION.to_vec(), 7);
        let census = listing(
            &[
                item(source_frame.clone(), 300, 4, OPERATION),
                item(source_frame, 300, 5, OTHER_OPERATION),
            ],
            &[(300, 4)],
        );
        let shard_calls = Arc::new(AtomicUsize::new(0));
        let of_shard = frame_with(&APPLICATION, 7, &[OPERATION]);
        let asked = Arc::new(Mutex::new(Vec::new()));
        let global: GlobalDeliverySource = {
            let asked = asked.clone();
            Arc::new(move |number, wanted, _| {
                asked.lock().unwrap().push((number, wanted));
                Box::pin(async { Some(global_frame(7, &[OTHER_OPERATION])) })
            })
        };
        let fetch = SourceFetch {
            shard: source(shard_calls.clone(), Some(of_shard)),
            global: Some(global),
        };
        let mut sources = DeliverySources::default();
        for _ in 0..3 {
            read(&mut sources, &census, &fetch, delivering(), &clock).await;
        }
        for operation in [OPERATION, OTHER_OPERATION] {
            let (store, id) = (clock.as_ref(), address(operation));
            assert_eq!(
                sources
                    .operations()
                    .operation(store, store, &APPLICATION, 7, &id),
                Some((0x0512, operation.to_vec())),
                "SPLIT-SOURCE: an operation did not reach the leader"
            );
        }
        assert_eq!(shard_calls.load(Ordering::SeqCst), 1, "SPLIT-SOURCE: asked");
        assert_eq!(
            *asked.lock().unwrap(),
            [(7, vec![address(OTHER_OPERATION)])],
            "SPLIT-SOURCE: asked of GLOBAL"
        );
    }

    /// One proposal reads a source frame from the store once, however many of
    /// its deliveries the frame serves; the next proposal reads it again.
    #[test]
    fn a_proposal_reads_a_held_source_frame_once() {
        let ((_kept, _db, held), (_empty, _other, empty)) = (clock(), clock());
        store_global(&held, &global_frame(7, &[OPERATION, OTHER_OPERATION]));
        let fetched = FetchedOperations::default();
        let proposal = fetched.for_proposal();
        let read = |proposal: &ProposalOperations, clock: &Arc<dyn ClockStore>, operation| {
            let clock = clock.as_ref();
            proposal.operation(clock, clock, &APPLICATION, 7, &address(operation))
        };
        assert_eq!(
            read(&proposal, &held, OPERATION),
            Some((0x0512, OPERATION.to_vec())),
            "setup"
        );
        assert_eq!(
            read(&proposal, &empty, OTHER_OPERATION),
            Some((0x0512, OTHER_OPERATION.to_vec())),
            "READ-ONCE: the second delivery read the store again"
        );
        assert_eq!(
            read(&fetched.for_proposal(), &empty, OPERATION),
            None,
            "the frame outlived its proposal"
        );
    }

    /// The frames a proposal keeps are bounded: past the cap the earliest go,
    /// and the latest stays, whatever its size.
    #[test]
    fn a_proposal_keeps_source_frames_within_its_cap() {
        let ((_kept, _db, held), (_empty, _other, empty)) = (clock(), clock());
        for number in [7, 8, 9] {
            store_global(&held, &global_frame(number, &[OPERATION]));
        }
        let mut proposal = FetchedOperations::default().for_proposal();
        let read = |proposal: &ProposalOperations, clock: &Arc<dyn ClockStore>, number| {
            let clock = clock.as_ref();
            let id = address(OPERATION);
            proposal
                .operation(clock, clock, &APPLICATION, number, &id)
                .is_some()
        };
        for (cap, kept) in [
            (2 * OPERATION.len(), [false, true, true]),
            (0, [false, false, true]),
        ] {
            proposal.cap = cap;
            proposal.frames.take();
            assert!([7, 8, 9].map(|n| read(&proposal, &held, n)) == [true; 3]);
            let bytes = proposal.frames.borrow().bytes;
            assert_eq!(
                [7, 8, 9].map(|n| read(&proposal, &empty, n)),
                kept,
                "READ-CAP: frames kept with a cap of {cap}"
            );
            let expected = kept.iter().filter(|kept| **kept).count() * OPERATION.len();
            assert_eq!(bytes, expected, "READ-CAP: bytes with a cap of {cap}");
        }
    }

    /// A GLOBAL frame no archive returns is waited for within the deadline
    /// and asked for with backoff, another block's source is fetched
    /// meanwhile, and the lines name GLOBAL and the frame.
    #[tokio::test(start_paused = true)]
    async fn an_unobtainable_global_source_holds_up_no_other_block() {
        let logs = CapturedLogs::default();
        let _logging = logs.install();
        let (_directory, _db, clock) = clock();
        let mut census = waiting_for_global();
        census
            .items
            .push(item((SOURCE.to_vec(), 8), 301, 0, OPERATION));
        census.next.push((false, 301, 0));
        census.pending = 2;
        census.blocks_pending = 2;
        let asked = Asked::default();
        let shard = serving(&asked, vec![frame_with(&SOURCE, 8, &[OPERATION])]);
        let global = Arc::new(AtomicUsize::new(0));
        let fetch = globally(shard, &global, None);
        let mut sources = DeliverySources::default();
        // Ticks at 0..=100 s: asked at 0 s, given up at 30 s, asked at 50 s.
        for _ in 0..11 {
            read(&mut sources, &census, &fetch, delivering(), &clock).await;
        }
        assert!(
            fetched(&sources, 8, OPERATION),
            "GLOBAL-ABSENT: the other block waits for it"
        );
        assert_eq!(global.load(Ordering::SeqCst), 2, "GLOBAL-ABSENT: requests");
        let reported = logs.lines_with("the source frame that no archive returned");
        assert_eq!(reported.len(), 1, "{reported:?}");
        for field in ["source_filter=GLOBAL ", "source_frame=7 "] {
            assert!(reported[0].contains(field), "{field}: {}", reported[0]);
        }
        let backlog = logs.lines_with("has committed outputs to deliver");
        for field in ["head_source_filter=GLOBAL ", "head_source_frame=7 "] {
            assert!(backlog[0].contains(field), "{field}: {}", backlog[0]);
        }
    }

    /// Each source is asked for with the count of its own failed attempts,
    /// whatever else is retried with it, and from none again once settled.
    #[tokio::test(start_paused = true)]
    async fn a_global_source_is_asked_with_its_own_attempts() {
        let (_directory, _db, clock) = clock();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let global: GlobalDeliverySource = {
            let asked = asked.clone();
            Arc::new(move |number, _, attempt| {
                asked.lock().unwrap().push((number, attempt));
                Box::pin(async { None })
            })
        };
        let fetch = SourceFetch {
            shard: source(Arc::new(AtomicUsize::new(0)), None),
            global: Some(global),
        };
        let eighth = item((APPLICATION.to_vec(), 8), 301, 0, OPERATION);
        let settled = listing(std::slice::from_ref(&eighth), &[(301, 0)]);
        let mut both = waiting_for_global();
        both.items.push(eighth);
        both.next.push((false, 301, 0));
        let mut sources = DeliverySources::default();
        // Asked at 0, 20 and 60 s; at 70 s only frame 8 is wanted, before its
        // next turn; at 80 s both are again.
        for census in [&both; 7].into_iter().chain([&settled, &both]) {
            read(&mut sources, census, &fetch, delivering(), &clock).await;
        }
        assert_eq!(
            *asked.lock().unwrap(),
            [(7, 0), (8, 0), (7, 1), (8, 1), (7, 2), (8, 2), (7, 0)],
            "OWN-ATTEMPTS: frames asked for, with their attempts"
        );
    }

    /// A GLOBAL frame whose operation was altered, or another GLOBAL frame,
    /// gives the leader nothing and is reported.
    #[tokio::test(start_paused = true)]
    async fn a_useless_copy_of_a_global_source_is_refused() {
        let mut altered = OPERATION.to_vec();
        altered[6] ^= 1;
        for (case, answer, answered, reason) in [
            (
                "altered",
                global_frame(7, &[&altered]),
                "answered_frame=7",
                "an archive returned the frame without the operation",
            ),
            (
                "another",
                global_frame(8, &[OPERATION]),
                "answered_frame=8",
                "an archive returned another frame",
            ),
        ] {
            let logs = CapturedLogs::default();
            let _logging = logs.install();
            let (_directory, _db, clock) = clock();
            let calls = Arc::new(AtomicUsize::new(0));
            let shard = source(Arc::new(AtomicUsize::new(0)), None);
            let fetch = globally(shard, &calls, Some(answer));
            // Whatever is taken is what the delivery places, so only the
            // frame's own checks can refuse it.
            let delivers: Delivers = Arc::new(|_, _, _| vec![(false, address(OPERATION))]);
            let mut sources = DeliverySources::default();
            // Asked at 0, 20 and 60 s.
            for _ in 0..7 {
                read(
                    &mut sources,
                    &waiting_for_global(),
                    &fetch,
                    delivers.clone(),
                    &clock,
                )
                .await;
            }
            assert!(
                sources.operations.lock().operations.is_empty(),
                "GLOBAL-REFUSED: {case}: an operation of a useless copy is held"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 3, "{case}: retries");
            let lines = logs.lines_with("refused an archive's copy");
            assert_eq!(lines.len(), 2, "{case}: {lines:?}");
            for field in [
                format!("reason=\"{reason}\"").as_str(),
                "source_filter=GLOBAL ",
                "source_frame=7 ",
                "answered_filter=GLOBAL ",
                answered,
            ] {
                assert!(lines[0].contains(field), "{case}: {field}: {}", lines[0]);
            }
        }
    }

    /// A shard that covers its whole application has the address GLOBAL
    /// records under, so its lines name both.
    #[test]
    fn a_source_is_named_by_the_places_it_may_be_in() {
        assert_eq!(source_name(&FILTER, &SOURCE), hex::encode(SOURCE));
        assert_eq!(source_name(&FILTER, &APPLICATION), "GLOBAL");
        assert_eq!(
            source_name(&APPLICATION, &APPLICATION),
            "GLOBAL or this shard"
        );
    }
}
