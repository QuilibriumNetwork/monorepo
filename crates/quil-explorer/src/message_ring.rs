//! Bounded ring of recently-observed pubsub messages, backing the
//! `GET /messages` endpoint.
//!
//! The Go explorer keeps the last 256 gossip messages in memory (newest
//! first), stamping each with the wall-clock time it was observed. We
//! mirror that exactly. The ring is only fed (from the master node's
//! inbound pubsub path) when the explorer is enabled, so it costs nothing
//! when the service is off.
//!
//! Recording is on the node's message hot path, so a record holds its
//! fields as shared [`Bytes`] (a snapshot clones reference counts, not
//! the ~126 KB average payloads) and the observation time as a
//! [`SystemTime`]; the RFC3339 text is formatted only when serialized.
//!
//! Every inbound message is recorded before it is validated, so any gossip
//! peer chooses what the ring holds: besides its count, the ring caps the
//! bytes it retains ([`MAX_RECORDED_BYTES`]), and the `/messages` bodies
//! built from it hold their share of the explorer's response body budget
//! ([`BODY_BUDGET`]).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use axum::body::Bytes;
use parking_lot::{Mutex, RwLock};
use quil_types::p2p::PubSubMessage;
use tokio::sync::OwnedSemaphorePermit;

use crate::budget::{HeldResponse, OverShare, ResponseBudget};
use crate::sources::{ClientSource, SourceHold, SourceShare};

/// Default capacity, matching the Go explorer's `newMessageStore(256)`.
pub const DEFAULT_CAPACITY: usize = 256;

/// Bytes of recorded fields the ring retains: beyond it the oldest records
/// go first (the newest is always kept). A gossip message may carry up to
/// 16 MiB, so the count alone would let one peer pin 4 GiB.
pub const MAX_RECORDED_BYTES: usize = 64 << 20;

/// JSON bytes a `/messages` body adds per record beyond its hex fields:
/// field names, quotes, the timestamp and the separator take 115 with a
/// 30-byte RFC3339 timestamp; the rest is slack.
pub const BODY_RECORD_OVERHEAD: usize = 140;

/// Bytes of response bodies alive at once, of every endpoint (the cached
/// `/messages` body and those still held by responses being written), for
/// a ring of `capacity`: two bodies of a full ring, so a full-ring body
/// fits beside one an unread response holds. Other endpoints' bodies
/// share it (`crate::budget`). A new body beyond it is refused.
pub const fn body_budget(capacity: usize) -> usize {
    let full = (2 * MAX_RECORDED_BYTES)
        .saturating_add(capacity.saturating_mul(BODY_RECORD_OVERHEAD))
        .saturating_add(3);
    full.saturating_mul(2)
}

/// [`body_budget`] of a [`DEFAULT_CAPACITY`] ring.
pub const BODY_BUDGET: usize = body_budget(DEFAULT_CAPACITY);

// A record is one gossip message, so it never exceeds the ring's ceiling
// alone: the ring's bytes, and a full-ring body, stay within the bounds
// above.
const _: () = assert!(quil_p2p::protocol::MAX_MESSAGE_SIZE <= MAX_RECORDED_BYTES);
// A body is reserved in one acquire, which takes a u32.
const _: () = assert!(BODY_BUDGET <= u32::MAX as usize);

/// A single observed message plus the time we saw it.
#[derive(Debug, Clone)]
pub struct RecentMessage {
    /// Observation time (UTC wall clock).
    pub time: SystemTime,
    pub from: Bytes,
    pub bitmask: Bytes,
    pub seqno: Bytes,
    pub signature: Bytes,
    pub key: Bytes,
    pub data: Bytes,
}

impl RecentMessage {
    /// Observation time, RFC3339 (matches Go's `time.Now().UTC()` JSON).
    pub fn timestamp(&self) -> String {
        chrono::DateTime::<chrono::Utc>::from(self.time)
            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
    }

    /// Bytes of its recorded fields.
    fn recorded_bytes(&self) -> usize {
        self.from.len()
            + self.bitmask.len()
            + self.seqno.len()
            + self.signature.len()
            + self.key.len()
            + self.data.len()
    }
}

/// The records, newest first, and the bytes they hold.
#[derive(Debug)]
struct Records {
    queue: VecDeque<RecentMessage>,
    bytes: usize,
}

/// A body's buffer and its part of the ring's body budget, returned when the
/// cache and the last response over it let it go.
#[derive(Debug)]
struct BudgetedBody {
    body: Vec<u8>,
    /// What the budget calls it, and the bytes it holds there.
    item: u64,
    bound: usize,
    _held: OwnedSemaphorePermit,
}

/// One response's hold on a shared body, charged to its source.
struct SharedBody {
    body: Arc<BudgetedBody>,
    _source: Option<SourceHold>,
}

impl AsRef<[u8]> for SharedBody {
    fn as_ref(&self) -> &[u8] {
        &self.body.body
    }
}

impl SharedBody {
    fn response(body: Arc<BudgetedBody>, source: Option<SourceHold>) -> Bytes {
        Bytes::from_owner(Self {
            body,
            _source: source,
        })
    }
}

/// The last serialized `/messages` body and what it was built from.
#[derive(Debug)]
struct CachedBody {
    version: u64,
    /// Records in the body, and in the ring when it was built: a limit
    /// `l` is served this body when `min(l, ring_len) == count`.
    count: usize,
    ring_len: usize,
    built: Instant,
    body: Arc<BudgetedBody>,
}

/// The cached body and the refusals not yet logged, under one lock.
#[derive(Debug, Default)]
struct BodyCache {
    body: Option<CachedBody>,
    refusals: crate::RefusalLog,
}

/// Records a body for `limit` holds out of `len`: all for `limit` 0.
fn wanted(limit: usize, len: usize) -> usize {
    if limit == 0 {
        len
    } else {
        limit.min(len)
    }
}

/// Bytes a `/messages` body over `records` takes at most: each recorded
/// byte as two hex digits plus [`BODY_RECORD_OVERHEAD`] per record, and
/// the brackets and newline.
pub fn body_bound(records: &[RecentMessage]) -> usize {
    records
        .iter()
        .map(|r| 2 * r.recorded_bytes() + BODY_RECORD_OVERHEAD)
        .sum::<usize>()
        + 3
}

/// Newest-first bounded ring of recent messages.
#[derive(Debug)]
pub struct RecentMessageRing {
    capacity: usize,
    inner: RwLock<Records>,
    /// Count of records ever recorded; bumped under the `inner` write lock.
    version: AtomicU64,
    /// One serialized body (see [`Self::cached_body`]).
    cache: Mutex<BodyCache>,
    /// [`body_budget`] of `capacity`: the explorer's one budget for the
    /// response bodies of every endpoint (`crate::budget`).
    budget: Arc<ResponseBudget>,
}

impl RecentMessageRing {
    pub fn new(capacity: usize) -> Self {
        let budget = Arc::new(ResponseBudget::new(
            body_budget(capacity.max(1)),
            SourceShare::DEFAULT,
        ));
        Self {
            capacity: capacity.max(1),
            inner: RwLock::new(Records {
                queue: VecDeque::with_capacity(capacity.max(1)),
                bytes: 0,
            }),
            version: AtomicU64::new(0),
            cache: Mutex::new(BodyCache::default()),
            budget,
        }
    }

    /// Let one client source hold `share` of the response body budget.
    pub fn with_source_share(self, share: SourceShare) -> Self {
        let bytes = self.budget.bytes();
        self.with_budget(ResponseBudget::new(bytes, share))
    }

    pub(crate) fn with_budget(mut self, budget: ResponseBudget) -> Self {
        self.budget = Arc::new(budget);
        self
    }

    /// Hold `n` bytes for a response to `source` until it is written out or
    /// dropped; `None`, logged, when the source's share or the budget cannot
    /// cover them. A cached `/messages` body no response holds makes room.
    pub(crate) fn hold_response(
        &self,
        source: Option<ClientSource>,
        n: usize,
        now: Instant,
    ) -> Option<HeldResponse> {
        let budget = &self.budget;
        let source = self.charge(source, budget.new_item(), n, now)?;
        let mut permit = budget.reserve(n);
        if permit.is_none() && self.drop_idle_body() {
            permit = budget.reserve(n);
        }
        let Some(permit) = permit else {
            budget.log_refusal(now, n);
            return None;
        };
        budget.log_served(now);
        Some(HeldResponse::new(permit, source))
    }

    /// Drop the cached body if no response holds it, returning its bytes to
    /// the budget; whether it was dropped. Not while a body is being built.
    fn drop_idle_body(&self) -> bool {
        let Some(mut cache) = self.cache.try_lock() else {
            return false;
        };
        let idle = matches!(&cache.body, Some(c) if Arc::strong_count(&c.body) == 1);
        if idle {
            cache.body = None;
        }
        idle
    }

    /// The explorer's response body budget, which this ring's bodies
    /// share with every other endpoint's.
    #[cfg(test)]
    pub(crate) fn response_budget(&self) -> Arc<ResponseBudget> {
        self.budget.clone()
    }

    /// Record a message at the front (newest), dropping the oldest if full.
    /// Mirrors Go `messageStore.Add`: insert at index 0, drop the tail;
    /// the tail also goes while the ring would exceed [`MAX_RECORDED_BYTES`].
    pub fn push(&self, msg: &PubSubMessage) {
        self.record(RecentMessage {
            time: SystemTime::now(),
            from: Bytes::copy_from_slice(&msg.from),
            bitmask: Bytes::copy_from_slice(&msg.bitmask),
            seqno: Bytes::copy_from_slice(&msg.seqno),
            signature: Bytes::copy_from_slice(&msg.signature),
            key: Bytes::copy_from_slice(&msg.key),
            data: Bytes::copy_from_slice(&msg.data),
        });
    }

    /// Record a message from only the fields the node's inbound pubsub
    /// path carries (`ReceivedMessage` has `from`/`bitmask`/`data` but not
    /// `seqno`/`signature`/`key` — those aren't plumbed to this layer, so
    /// they are recorded empty). Copies each field once; no formatting.
    pub fn push_received(&self, from: &[u8], bitmask: &[u8], data: &[u8]) {
        self.record(RecentMessage {
            time: SystemTime::now(),
            from: Bytes::copy_from_slice(from),
            bitmask: Bytes::copy_from_slice(bitmask),
            seqno: Bytes::new(),
            signature: Bytes::new(),
            key: Bytes::new(),
            data: Bytes::copy_from_slice(data),
        });
    }

    pub(crate) fn record(&self, record: RecentMessage) {
        let mut q = self.inner.write();
        let bytes = record.recorded_bytes();
        while q.queue.len() == self.capacity || q.bytes + bytes > MAX_RECORDED_BYTES {
            let Some(old) = q.queue.pop_back() else { break };
            q.bytes -= old.recorded_bytes();
        }
        q.bytes += bytes;
        q.queue.push_front(record);
        self.version.fetch_add(1, Ordering::Release);
    }

    /// Snapshot up to `limit` newest records (Go `messageStore.Snapshot`).
    /// `limit <= 0` or `limit > len` returns all. Clones reference counts,
    /// not payloads.
    pub fn snapshot(&self, limit: usize) -> Vec<RecentMessage> {
        self.snapshot_versioned(limit).2
    }

    /// [`Self::snapshot`] with the version it was taken at and the ring's
    /// length then.
    fn snapshot_versioned(&self, limit: usize) -> (u64, usize, Vec<RecentMessage>) {
        let q = self.inner.read();
        let version = self.version.load(Ordering::Acquire);
        let len = q.queue.len();
        let n = wanted(limit, len);
        (version, len, q.queue.iter().take(n).cloned().collect())
    }

    /// The serialized body for `limit`, from `render` over the newest
    /// records. The last body is reused while the ring has not changed
    /// since it was built (same version) and it holds the records `limit`
    /// asks for (any limit beyond the ring's length then asks for all).
    /// Under steady gossip the version moves constantly, so a body younger
    /// than `max_age` is reused as well: a response may trail the ring by
    /// up to `max_age` (bounded staleness). One body is held; a request
    /// for other records replaces it. Concurrent requests wait on the one
    /// build instead of repeating it.
    ///
    /// A body holds its [`body_bound`] of the ring's [`body_budget`],
    /// reserved before it is rendered, until its last copy drops, so
    /// clients that never read their responses cannot make the explorer
    /// hold more: `None`, without rendering, when the budget cannot cover
    /// it. Each response over it also counts for its `source`: `None` when
    /// that takes the source past its share, the cached body kept.
    pub(crate) fn cached_body(
        &self,
        source: Option<ClientSource>,
        limit: usize,
        now: Instant,
        max_age: Duration,
        render: impl FnOnce(&[RecentMessage]) -> Vec<u8>,
    ) -> Option<Bytes> {
        let mut cache = self.cache.lock();
        if let Some(c) = cache.body.as_ref() {
            let fresh = now.saturating_duration_since(c.built) < max_age;
            if c.count == wanted(limit, c.ring_len)
                && (fresh || c.version == self.version.load(Ordering::Acquire))
            {
                let body = c.body.clone();
                let source = self.charge(source, body.item, body.bound, now)?;
                end_spell(&mut cache.refusals, now);
                return Some(SharedBody::response(body, source));
            }
        }
        let (version, ring_len, records) = self.snapshot_versioned(limit);
        let bound = body_bound(&records);
        let item = self.budget.new_item();
        let source = self.charge(source, item, bound, now)?;
        // The replaced body returns its bytes unless a response holds it.
        cache.body = None;
        let Some(held) = self.budget.reserve(bound) else {
            self.log_refusal(&mut cache.refusals, now, bound);
            return None;
        };
        end_spell(&mut cache.refusals, now);
        let body = render(&records);
        debug_assert!(body.len() <= bound, "a /messages body beyond its bound");
        let body = Arc::new(BudgetedBody {
            body,
            item,
            bound,
            _held: held,
        });
        cache.body = Some(CachedBody {
            version,
            count: records.len(),
            ring_len,
            built: now,
            body: body.clone(),
        });
        Some(SharedBody::response(body, source))
    }

    /// [`ResponseBudget::charge`], a refusal logged.
    fn charge(
        &self,
        source: Option<ClientSource>,
        item: u64,
        bound: usize,
        now: Instant,
    ) -> Option<Option<SourceHold>> {
        match self.budget.charge(source, item, bound) {
            Ok(held) => {
                self.budget.log_share_served(now);
                Some(held)
            }
            Err(OverShare) => {
                self.budget.log_over_share(now, bound);
                None
            }
        }
    }

    /// Log a refused body: at once when a spell of refusals begins, then
    /// as a count at most once per [`crate::REFUSAL_LOG_INTERVAL`].
    fn log_refusal(&self, refusals: &mut crate::RefusalLog, now: Instant, wanted_bytes: usize) {
        let refused = refusals.refused(now);
        if matches!(refused, crate::Refused::Counted) {
            return;
        }
        let held_bytes = self.budget.held();
        let usage = self.budget.usage();
        match refused {
            crate::Refused::Began => tracing::warn!(
                wanted_bytes,
                held_bytes,
                budget_bytes = self.budget.bytes(),
                sources = usage.sources,
                top_source_bytes = usage.top,
                "explorer answers /messages 503: the response bodies its clients still hold use \
                 up its body budget; they free as clients read them or at the write deadline \
                 (refusals that persist mean clients keeping responses unread)",
            ),
            crate::Refused::Continues {
                refused,
                total,
                secs,
            } => tracing::warn!(
                refused,
                total,
                over_secs = secs,
                wanted_bytes,
                held_bytes,
                budget_bytes = self.budget.bytes(),
                sources = usage.sources,
                top_source_bytes = usage.top,
                "explorer still answers /messages 503: the response bodies its clients hold use \
                 up its body budget",
            ),
            crate::Refused::Counted => {}
        }
    }
}

/// Log the end of a spell of refused bodies, if one was on.
fn end_spell(refusals: &mut crate::RefusalLog, now: Instant) {
    if let Some(spell) = refusals.served(now) {
        tracing::info!(
            refused = spell.total,
            over_secs = spell.secs,
            "explorer serves /messages bodies again after refusing those its body budget could \
             not cover",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(tag: u8) -> PubSubMessage {
        PubSubMessage {
            from: vec![tag],
            data: vec![tag, tag],
            bitmask: vec![0xBB],
            seqno: vec![tag, 0, 0],
            signature: vec![0x51, 0x47],
            key: vec![0x4B],
        }
    }

    #[test]
    fn newest_first_and_bounded() {
        let ring = RecentMessageRing::new(3);
        for i in 0..5u8 {
            ring.push(&msg(i));
        }
        let snap = ring.snapshot(0);
        assert_eq!(snap.len(), 3); // bounded to capacity
                                   // Newest first: last pushed (4) is at front.
        assert_eq!(snap[0].from.as_ref(), [4]);
        assert_eq!(snap[1].from.as_ref(), [3]);
        assert_eq!(snap[2].from.as_ref(), [2]);
    }

    #[test]
    fn snapshot_respects_limit() {
        let ring = RecentMessageRing::new(10);
        for i in 0..5u8 {
            ring.push(&msg(i));
        }
        assert_eq!(ring.snapshot(2).len(), 2);
        assert_eq!(ring.snapshot(0).len(), 5);
        assert_eq!(ring.snapshot(100).len(), 5);
        // RFC3339 with Z suffix.
        assert!(ring.snapshot(1)[0].timestamp().ends_with('Z'));
    }

    #[test]
    fn snapshots_share_payload_memory() {
        let ring = RecentMessageRing::new(4);
        ring.push_received(&[1], &[2], &[7u8; 4096]);
        let (a, b) = (ring.snapshot(1), ring.snapshot(1));
        assert_eq!(a[0].data.as_ptr(), b[0].data.as_ptr());
        assert_eq!(a[0].data.len(), 4096);
        assert!(a[0].seqno.is_empty() && a[0].signature.is_empty() && a[0].key.is_empty());
    }

    #[test]
    fn timestamp_format_is_nanosecond_rfc3339_utc() {
        let mut r = ring_record();
        r.time = SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789);
        assert_eq!(r.timestamp(), "2023-11-14T22:13:20.123456789Z");
        // A whole second keeps all nine digits, as `now_rfc3339` did.
        r.time = SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 0);
        assert_eq!(r.timestamp(), "2023-11-14T22:13:20.000000000Z");
    }

    fn ring_record() -> RecentMessage {
        let ring = RecentMessageRing::new(1);
        ring.push(&msg(1));
        ring.snapshot(1).remove(0)
    }

    #[test]
    fn cached_body_reused_until_version_and_age_allow_rebuild() {
        let ring = RecentMessageRing::new(8);
        ring.push(&msg(1));
        ring.push(&msg(3));
        let t0 = Instant::now();
        let age = Duration::from_secs(1);
        let builds = std::cell::Cell::new(0);
        let get = |limit: usize, at: Instant| {
            ring.cached_body(None, limit, at, age, |recs| {
                builds.set(builds.get() + 1);
                recs.len().to_string().into_bytes()
            })
            .unwrap()
        };
        let first = get(5, t0);
        // Unchanged ring: reused even long after the window.
        let again = get(5, t0 + Duration::from_secs(60));
        assert_eq!(first.as_ptr(), again.as_ptr());
        assert_eq!(builds.get(), 1);
        // Another limit beyond the ring's length asks for the same records.
        get(6, t0);
        assert_eq!(builds.get(), 1);
        // One asking for other records rebuilds.
        assert_eq!(get(1, t0).as_ref(), b"1");
        get(5, t0);
        assert_eq!(builds.get(), 3);
        // A push inside the window serves the stale body; after it, a new one.
        ring.push(&msg(2));
        assert_eq!(get(5, t0 + Duration::from_millis(500)).as_ref(), b"2");
        assert_eq!(builds.get(), 3);
        assert_eq!(get(5, t0 + Duration::from_millis(1500)).as_ref(), b"3");
        assert_eq!(builds.get(), 4);
    }

    /// Every inbound gossip message is recorded before it is validated, so
    /// any gossip peer can send the ring messages of the largest size the
    /// transport accepts. The ring must keep within its byte ceiling; by
    /// its count alone, 256 such messages hold 4 GiB on an archive.
    #[test]
    fn max_size_gossip_stays_within_the_ring_byte_ceiling() {
        // The ring's ceiling, written out so the base builds this test.
        const CEILING: usize = 64 << 20;
        let max = quil_p2p::protocol::MAX_MESSAGE_SIZE;
        let ring = RecentMessageRing::new(DEFAULT_CAPACITY);
        let payload = vec![0xA5; max];
        let sent = 8u8;
        for i in 0..sent {
            ring.push_received(&[i], &[0xBB], &payload);
        }
        let held = ring.snapshot(0);
        let bytes: usize = held
            .iter()
            .map(|r| r.from.len() + r.bitmask.len() + r.data.len())
            .sum();
        println!(
            "REACH messages-bound ring held={bytes} records={}",
            held.len()
        );
        assert!(
            bytes <= CEILING,
            "VULNERABLE: {sent} max-size gossip messages left the ring holding {} MiB \
             in {} records (ceiling {} MiB); {DEFAULT_CAPACITY} of them would hold {} MiB",
            bytes >> 20,
            held.len(),
            CEILING >> 20,
            (DEFAULT_CAPACITY * max) >> 20,
        );
        // The newest message is kept whole.
        assert_eq!(held[0].from.as_ref(), &[sent - 1]);
        assert_eq!(held[0].data.len(), max);
    }
}
