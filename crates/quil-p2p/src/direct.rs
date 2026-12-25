//! Point-to-point delivery of one bitmask's message to one connected peer.
//!
//! App-shard consensus addresses its resolver traffic (requests for missing
//! certificates and their responses) to a single committee member, but the
//! only transport was the shard's gossip topic, so every subscriber received
//! every response. On one regular node that was 163–171 Mbit/s of resolver
//! responses, 98% repeating content it had already seen (2026-10-04 report).
//!
//! A direct message is delivered to the application exactly as a gossip
//! message on its bitmask would be ([`crate::ReceivedMessage`]), with `from`
//! the authenticated connection's peer. The receiver accepts it only for a
//! bitmask it has allowed ([`crate::P2PHandle::allow_direct`]); otherwise it
//! answers "refused" and the sender falls back to gossip. A peer without the
//! protocol (an older build) fails negotiation and is remembered for a while
//! so senders go straight to gossip. Only already-connected peers are used:
//! no dial, so delivery never waits on NAT traversal.
//!
//! An accepted message is answered once the application takes it
//! ([`DirectAck`]), or as refused when it does not within
//! [`DIRECT_TAKE_WAIT`]: a sender told "delivered" sends no gossip copy, so
//! a message queued here and then dropped would be lost to its member.
//! Receivers since [`direct_taken_protocol`] answer that way; an earlier
//! one answered on queueing, which its sender reads as
//! [`DirectOutcome::Queued`]. A node that hands a message on to a standalone
//! worker answers what that worker answers ([`ANSWERS_TAKEN`]).

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::swarm::ConnectionId;
use libp2p::{PeerId, StreamProtocol};

/// Largest bitmask a direct message may name.
pub const MAX_DIRECT_BITMASK: usize = 256;
/// Largest payload a direct message may carry.
pub const MAX_DIRECT_DATA: usize = 8 * 1024 * 1024;
/// How long a direct send may take before it is reported failed.
pub const DIRECT_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// How long an accepted message may wait for the application to take it
/// before its sender is answered "refused". Well under a committee send's
/// own timeout, so the sender still has time for its gossip copy.
pub const DIRECT_TAKE_WAIT: std::time::Duration = std::time::Duration::from_millis(750);
/// How long a peer that lacks the protocol, or answers only "queued" to a
/// send that needs a take ([`DirectAnswers`]), is not asked again.
pub const UNSUPPORTED_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(600);
/// How long a peer that refused [`REFUSALS_TO_SKIP`] sends in a row that
/// needed a take on a bitmask is not asked again there, and how close
/// together those refusals must come. Short: a refusal can be transient
/// (the receiver's application did not take the message within
/// [`DIRECT_TAKE_WAIT`], or its queue was low), unlike a missing protocol.
pub const REFUSED_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(30);
/// Refusals in a row, each within [`REFUSED_RETRY_AFTER`] of the last, after
/// which a peer is skipped: one refusal can be a single stalled take. A
/// refusal of a send started before the previous refusal was noted does not
/// count: one stall refuses every send already in flight.
pub const REFUSALS_TO_SKIP: u32 = 2;

/// How long one member's direct send of a small committee message (a vote,
/// certificate or block) may take before that member is served by the topic
/// copy instead. Consensus waits on votes, so this is well under
/// [`DIRECT_REQUEST_TIMEOUT`]; a send that lands later is a duplicate
/// consensus ignores.
pub const COMMITTEE_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1500);

/// The upload rate, in bytes per second, a committee send is given time for
/// on top of [`COMMITTEE_SEND_TIMEOUT`].
const ASSUMED_UPLOAD_BYTES_PER_SEC: u64 = 4 * 1024 * 1024;

/// How long each of `copies` direct sends of `bytes`, all sent at once, may
/// take: [`COMMITTEE_SEND_TIMEOUT`] plus the time to upload every copy at
/// [`ASSUMED_UPLOAD_BYTES_PER_SEC`], within [`DIRECT_REQUEST_TIMEOUT`]. A
/// standalone worker waits this long, plus a margin, for its master to relay
/// a message.
pub fn committee_send_timeout(copies: usize, bytes: usize) -> std::time::Duration {
    let upload = (copies as u64).saturating_mul(bytes as u64);
    let upload = std::time::Duration::from_millis(
        upload.saturating_mul(1000) / ASSUMED_UPLOAD_BYTES_PER_SEC,
    );
    (COMMITTEE_SEND_TIMEOUT + upload).min(DIRECT_REQUEST_TIMEOUT)
}

/// Direct messages one peer may deliver per second, sustained.
pub const DIRECT_PEER_RATE: f64 = 500.0;
/// Direct messages one peer may deliver in a burst.
pub const DIRECT_PEER_BURST: f64 = 1000.0;
/// Free slots of the receive queue that direct messages leave to gossip and
/// the node's own messages.
pub const DIRECT_QUEUE_RESERVE: usize = 1024;
/// The most peers whose budgets [`DirectAdmission`] tracks at once.
const MAX_TRACKED_PEERS: usize = 1024;

/// Admission of inbound direct messages to the receive queue they share with
/// gossip. Direct messages bypass gossip's duplicate check and scoring, so
/// without a bound one peer could fill that queue and gossip would be dropped:
/// each peer gets a token bucket ([`DIRECT_PEER_RATE`], [`DIRECT_PEER_BURST`]),
/// and a direct message is refused while the queue has
/// [`DIRECT_QUEUE_RESERVE`] free slots or fewer. A refused message is answered
/// as refused, and its sender falls back to gossip.
#[derive(Debug, Default)]
pub struct DirectAdmission {
    /// Each peer's tokens and when they were last counted.
    peers: HashMap<PeerId, (f64, Instant)>,
}

impl DirectAdmission {
    /// Whether to admit a direct message from `peer` while the receive queue
    /// has `free_slots` free, at `now`; an admitted message spends a token.
    pub fn admit(&mut self, peer: PeerId, free_slots: usize, now: Instant) -> bool {
        if free_slots <= DIRECT_QUEUE_RESERVE {
            return false;
        }
        let refill = |tokens: f64, at: Instant| {
            let elapsed = now.saturating_duration_since(at).as_secs_f64();
            (tokens + elapsed * DIRECT_PEER_RATE).min(DIRECT_PEER_BURST)
        };
        if self.peers.len() >= MAX_TRACKED_PEERS && !self.peers.contains_key(&peer) {
            // A peer whose bucket refilled is no different from a new one.
            self.peers
                .retain(|_, (tokens, at)| refill(*tokens, *at) < DIRECT_PEER_BURST);
            if self.peers.len() >= MAX_TRACKED_PEERS {
                return false;
            }
        }
        let (tokens, at) = self.peers.entry(peer).or_insert((DIRECT_PEER_BURST, now));
        *tokens = refill(*tokens, *at);
        *at = now;
        if *tokens < 1.0 {
            return false;
        }
        *tokens -= 1.0;
        true
    }
}

/// Streams, inbound and outbound together, one connection's direct-protocol
/// handler runs at once. A stream beyond it is dropped by libp2p unanswered:
/// an inbound one with only a warning that names no peer, an outbound one
/// as a failed send.
pub const MAX_CONCURRENT_STREAMS: usize = 256;

/// Inbound messages one connection may hold untaken before further ones are
/// answered "refused" at once: three quarters of [`MAX_CONCURRENT_STREAMS`].
/// A held message keeps its stream for up to [`DIRECT_TAKE_WAIT`]; the
/// quarter left covers requests still being read (a message of up to
/// [`MAX_DIRECT_DATA`] holds its stream through the read), refusals being
/// written, this node's own sends on that connection, and a sender reusing a
/// stream before this side has closed it. A connection that holds this many
/// is one whose messages the application is not keeping up with: answering
/// at once sends that sender to gossip now, not after the take wait, and
/// frees the stream for the next message.
pub const DIRECT_HELD_PER_CONNECTION: usize = MAX_CONCURRENT_STREAMS * 3 / 4;

/// The most peers one interval of [`DirectHeld`] counts refusals for by
/// peer; refusals of further peers count only in the total.
const MAX_REFUSING_PEERS: usize = 1024;

/// Inbound streams any request-response handler of this process dropped at
/// its stream cap ([`note_inbound_stream_dropped`]).
static INBOUND_STREAMS_DROPPED: AtomicU64 = AtomicU64::new(0);

/// Count one inbound stream a request-response handler dropped at its
/// stream cap. libp2p reports such a drop only by a warning, so the node's
/// logging counts it here from that warning.
pub fn note_inbound_stream_dropped() {
    INBOUND_STREAMS_DROPPED.fetch_add(1, Ordering::Relaxed);
}

/// Inbound streams dropped at a stream cap since this process started.
pub fn inbound_streams_dropped() -> u64 {
    INBOUND_STREAMS_DROPPED.load(Ordering::Relaxed)
}

/// Inbound direct messages each connection holds until the application takes
/// them, and what an interval refused at [`DIRECT_HELD_PER_CONNECTION`].
#[derive(Debug, Default)]
pub struct DirectHeld {
    /// Messages held per connection.
    held: HashMap<ConnectionId, usize>,
    /// Most messages one connection held this interval.
    peak: usize,
    /// Messages refused at the cap this interval.
    refused: u64,
    /// Of them, by peer.
    refused_by_peer: HashMap<PeerId, u64>,
}

impl DirectHeld {
    /// Whether `connection`, to `peer`, may hold one more message; a refusal
    /// is counted.
    pub fn admit(&mut self, peer: PeerId, connection: ConnectionId) -> bool {
        if self.held.get(&connection).copied().unwrap_or(0) < DIRECT_HELD_PER_CONNECTION {
            return true;
        }
        self.refused += 1;
        if self.refused_by_peer.len() < MAX_REFUSING_PEERS
            || self.refused_by_peer.contains_key(&peer)
        {
            *self.refused_by_peer.entry(peer).or_default() += 1;
        }
        false
    }

    /// `connection` holds one more message.
    pub fn hold(&mut self, connection: ConnectionId) {
        let held = self.held.entry(connection).or_default();
        *held += 1;
        self.peak = self.peak.max(*held);
    }

    /// One of `connection`'s held messages was answered.
    pub fn release(&mut self, connection: ConnectionId) {
        if let Some(held) = self.held.get_mut(&connection) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                self.held.remove(&connection);
            }
        }
    }

    /// The interval's summary, given the inbound streams `dropped` in it:
    /// none when nothing was refused or dropped. Starts the next interval.
    pub fn take_summary(&mut self, dropped: u64) -> Option<HeldSummary> {
        let mut top_refused: Vec<(PeerId, u64)> = self.refused_by_peer.drain().collect();
        top_refused.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top_refused.truncate(3);
        let held = self.held.values().sum();
        let summary = HeldSummary {
            held,
            peak: self.peak,
            refused: std::mem::take(&mut self.refused),
            dropped,
            top_refused,
        };
        self.peak = self.held.values().copied().max().unwrap_or(0);
        (summary.refused > 0 || summary.dropped > 0).then_some(summary)
    }
}

/// One interval of inbound direct messages refused or dropped at a stream
/// cap ([`DirectHeld::take_summary`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldSummary {
    /// Messages held untaken at the interval's end, over all connections.
    pub held: usize,
    /// Most messages one connection held in the interval.
    pub peak: usize,
    /// Messages answered "refused" at once at [`DIRECT_HELD_PER_CONNECTION`].
    pub refused: u64,
    /// Inbound streams libp2p dropped unanswered at a stream cap.
    pub dropped: u64,
    /// The three peers refused most, with their counts.
    pub top_refused: Vec<(PeerId, u64)>,
}

impl HeldSummary {
    /// Whether the interval is a warning: a dropped stream means a stream
    /// cap was reached despite the refusals, where this node's own sends on
    /// that connection fail too. Refusals alone are the cap working: each
    /// sender sends a gossip copy at once.
    pub fn warns(&self) -> bool {
        self.dropped > 0
    }

    /// The top refused peers as `peer=count`, comma-separated.
    pub fn top_refused_text(&self) -> String {
        self.top_refused
            .iter()
            .map(|(peer, count)| format!("{peer}={count}"))
            .collect::<Vec<_>>()
            .join(",")
    }

    /// The operator line for an interval of `interval`.
    pub fn log(&self, interval: std::time::Duration) {
        macro_rules! line {
            ($level:ident) => {
                tracing::$level!(
                    interval_secs = interval.as_secs(),
                    held = self.held,
                    held_peak = self.peak,
                    held_cap = DIRECT_HELD_PER_CONNECTION,
                    refused_at_cap = self.refused,
                    dropped = self.dropped,
                    top_refused = %self.top_refused_text(),
                    "inbound direct messages refused or dropped at a connection's stream cap: \
                     refused_at_cap were answered refused at once because their connection held \
                     held_cap messages this node had not yet taken (top_refused: by peer); \
                     dropped were streams libp2p closed unanswered at its cap (direct or AutoNAT, \
                     peer unknown), where this node's own sends on that connection fail too; \
                     senders send a gossip copy instead, so this costs latency, not delivery; \
                     if it persists, check this node's CPU and message processing"
                )
            };
        }
        if self.warns() {
            line!(warn);
        } else {
            line!(info);
        }
    }
}

/// The direct-delivery protocol on `network` whose "accepted" meant queued
/// at the receiver (earlier builds).
pub fn direct_protocol(network: u8) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/quilibrium/direct/1.0.0/{network}"))
        .expect("valid protocol name")
}

/// Names of [`direct_taken_protocol`], before the network.
const TAKEN_PROTOCOL_PREFIX: &str = "/quilibrium/direct/1.1.0/";

/// The same exchange, whose "accepted" means the receiver's application took
/// the message. Offered first; a peer without it answers on
/// [`direct_protocol`].
pub fn direct_taken_protocol(network: u8) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("{TAKEN_PROTOCOL_PREFIX}{network}"))
        .expect("valid protocol name")
}

/// Whether this build's answer on each hop of a direct delivery means its
/// message was taken: the peer-to-peer answer ([`direct_taken_protocol`]),
/// a standalone worker's answer to its master (`DeliverShardConsensus`,
/// `taken`) and a master's answer to its worker's relay request
/// (`SendShardConsensusDirect`, `relays_consensus`). Absent from an earlier
/// build, whose acceptance meant at most queued; [`DirectAnswer::of`] reads
/// every hop's answer by it.
pub const ANSWERS_TAKEN: bool = true;

/// A receiver's answer to one direct message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectAnswer {
    /// Refused, or not taken by the receiver's application in time.
    Refused,
    /// Accepted by an earlier build ([`direct_protocol`], or a standalone
    /// worker behind this receiver); whether its application took it is
    /// unknown.
    Queued,
    /// Taken by the receiver's application ([`direct_taken_protocol`]).
    Taken,
}

impl DirectAnswer {
    /// The answer of a hop that `accepted` a message or not, by whether that
    /// side `answers_taken` ([`ANSWERS_TAKEN`] on this build, absent on an
    /// earlier one).
    pub fn of(accepted: bool, answers_taken: bool) -> Self {
        match (accepted, answers_taken) {
            (false, _) => Self::Refused,
            (true, true) => Self::Taken,
            (true, false) => Self::Queued,
        }
    }
}

/// What a direct message's receiver owes its sender: whether the application
/// took it. Dropped unanswered (every copy of it), it answers "refused".
#[derive(Clone)]
pub struct DirectAck(Arc<Mutex<Option<tokio::sync::oneshot::Sender<DirectAnswer>>>>);

impl DirectAck {
    /// An ack and the receiver of its answer.
    pub fn new() -> (Self, tokio::sync::oneshot::Receiver<DirectAnswer>) {
        let (answer, answered) = tokio::sync::oneshot::channel();
        (Self(Arc::new(Mutex::new(Some(answer)))), answered)
    }

    /// The application took the message.
    pub fn taken(&self) {
        self.answer(DirectAnswer::Taken);
    }

    /// Answer the sender; only the first answer counts.
    pub fn answer(&self, answer: DirectAnswer) {
        let sender = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(sender) = sender {
            let _ = sender.send(answer);
        }
    }
}

impl std::fmt::Debug for DirectAck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DirectAck")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectRequest {
    pub bitmask: Vec<u8>,
    pub data: Vec<u8>,
    /// When an inbound request's last byte was read. Not on the wire.
    pub received: Option<Instant>,
}

/// What became of one direct send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectOutcome {
    /// The peer's application took it.
    Delivered,
    /// An earlier build accepted it to its receive queue; whether its
    /// application took it is unknown.
    Queued,
    /// The peer does not take direct messages on that bitmask.
    Refused,
    /// No connection to the peer; nothing was sent.
    NotConnected,
    /// The peer lacks the protocol (an older build), or answers only
    /// "queued" and the send needs its message taken ([`DirectAnswers`]);
    /// nothing was sent.
    Unsupported,
    /// Timed out, the connection closed, or an I/O error.
    Failed,
}

impl DirectOutcome {
    /// What a send whose receiver gave `answer` became.
    pub fn answered(answer: DirectAnswer) -> Self {
        match answer {
            DirectAnswer::Taken => Self::Delivered,
            DirectAnswer::Queued => Self::Queued,
            DirectAnswer::Refused => Self::Refused,
        }
    }
}

/// Counters for direct delivery and gossip admission to the receive queue.
#[derive(Default)]
pub struct DirectStats {
    pub delivered: AtomicU64,
    pub queued: AtomicU64,
    pub refused: AtomicU64,
    pub not_connected: AtomicU64,
    pub unsupported: AtomicU64,
    pub failed: AtomicU64,
    /// Sends the caller then made over gossip instead.
    pub fallbacks: AtomicU64,
    pub received: AtomicU64,
    pub received_refused: AtomicU64,
    /// Received messages the application did not take in time. Their
    /// senders were answered "refused" and send a gossip copy; a message
    /// still taken later makes that copy a duplicate.
    pub received_untaken: AtomicU64,
    /// Gossip messages admitted to the local application queue, not processed.
    pub gossip_received: AtomicU64,
    /// Gossip messages dropped because the application queue was full.
    pub gossip_received_queue_full: AtomicU64,
    /// Gossip messages dropped because the application receiver was closed.
    pub gossip_received_queue_closed: AtomicU64,
}

/// A point-in-time copy of [`DirectStats`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DirectStatsSnapshot {
    pub delivered: u64,
    pub queued: u64,
    pub refused: u64,
    pub not_connected: u64,
    pub unsupported: u64,
    pub failed: u64,
    pub fallbacks: u64,
    pub received: u64,
    pub received_refused: u64,
    pub received_untaken: u64,
    pub gossip_received: u64,
    pub gossip_received_queue_full: u64,
    pub gossip_received_queue_closed: u64,
}

impl DirectStats {
    pub(crate) fn note_gossip_receive<T>(
        &self,
        result: &Result<(), tokio::sync::mpsc::error::TrySendError<T>>,
    ) {
        let counter = match result {
            Ok(()) => &self.gossip_received,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                &self.gossip_received_queue_full
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                &self.gossip_received_queue_closed
            }
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note(&self, outcome: DirectOutcome) {
        let counter = match outcome {
            DirectOutcome::Delivered => &self.delivered,
            DirectOutcome::Queued => &self.queued,
            DirectOutcome::Refused => &self.refused,
            DirectOutcome::NotConnected => &self.not_connected,
            DirectOutcome::Unsupported => &self.unsupported,
            DirectOutcome::Failed => &self.failed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> DirectStatsSnapshot {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        DirectStatsSnapshot {
            delivered: get(&self.delivered),
            queued: get(&self.queued),
            refused: get(&self.refused),
            not_connected: get(&self.not_connected),
            unsupported: get(&self.unsupported),
            failed: get(&self.failed),
            fallbacks: get(&self.fallbacks),
            received: get(&self.received),
            received_refused: get(&self.received_refused),
            received_untaken: get(&self.received_untaken),
            gossip_received: get(&self.gossip_received),
            gossip_received_queue_full: get(&self.gossip_received_queue_full),
            gossip_received_queue_closed: get(&self.gossip_received_queue_closed),
        }
    }
}

/// Peers a direct send skips, the one record of them (the network task
/// keeps it; a sender asks it before sending, [`crate::P2PHandle::direct_skip`]):
/// for [`UNSUPPORTED_RETRY_AFTER`], those that lack the protocol, and, for a
/// send that needs its message taken, those that answered "queued" on its
/// bitmask (an earlier build, or a node whose standalone worker for that
/// shard is one); for [`REFUSED_RETRY_AFTER`], for a send that needs a take,
/// those that refused [`REFUSALS_TO_SKIP`] such sends on its bitmask in a
/// row, each sent after the previous refusal. Such a send would cost a copy that serves nothing, and its sender
/// sends the gossip copy anyway. A send that needs no take (a resolver
/// message) neither counts a refusal nor is skipped for one. An answer
/// "taken" on a bitmask forgets that bitmask's "queued" and refusals: a
/// node's workers for other shards may be later builds.
#[derive(Debug, Default)]
pub struct DirectAnswers {
    /// Peers without the protocol, since when.
    unsupported: HashMap<PeerId, Instant>,
    /// Peers that answered "queued" on a bitmask, since when.
    queued: HashMap<(PeerId, Vec<u8>), Instant>,
    /// Peers that refused sends needing a take on a bitmask: how many in a
    /// row, and when the last was.
    refused: HashMap<(PeerId, Vec<u8>), (u32, Instant)>,
}

impl DirectAnswers {
    /// Remember what `peer` answered at `now` to a send on `bitmask`, started
    /// at `sent`, that `needs_taken` or not.
    pub fn note(
        &mut self,
        peer: PeerId,
        bitmask: &[u8],
        outcome: DirectOutcome,
        needs_taken: bool,
        sent: Instant,
        now: Instant,
    ) {
        match outcome {
            DirectOutcome::Unsupported => {
                self.unsupported.insert(peer, now);
            }
            DirectOutcome::Queued => {
                self.queued.insert((peer, bitmask.to_vec()), now);
            }
            DirectOutcome::Delivered => {
                let entry = (peer, bitmask.to_vec());
                self.queued.remove(&entry);
                self.refused.remove(&entry);
            }
            DirectOutcome::Refused if needs_taken => {
                let (count, last) = self
                    .refused
                    .entry((peer, bitmask.to_vec()))
                    .or_insert((0, sent));
                if sent < *last {
                    // In flight when the previous refusal was noted: the
                    // same stall, not a refusal in a row.
                    return;
                }
                if now.saturating_duration_since(*last) >= REFUSED_RETRY_AFTER {
                    *count = 0;
                }
                *count += 1;
                *last = now;
            }
            _ => {}
        }
    }

    /// The outcome a send to `peer` on `bitmask` at `now` gets without being
    /// sent, if any: [`DirectOutcome::Unsupported`] for a peer without the
    /// protocol, and for one that answers only "queued" on `bitmask` when
    /// the send `needs_taken`; [`DirectOutcome::Refused`] for one that
    /// refused [`REFUSALS_TO_SKIP`] sends in a row there, when the send
    /// `needs_taken`.
    pub fn skip(
        &mut self,
        peer: &PeerId,
        bitmask: &[u8],
        needs_taken: bool,
        now: Instant,
    ) -> Option<DirectOutcome> {
        let within = |since: Instant, window| now.saturating_duration_since(since) < window;
        self.unsupported
            .retain(|_, since| within(*since, UNSUPPORTED_RETRY_AFTER));
        self.queued
            .retain(|_, since| within(*since, UNSUPPORTED_RETRY_AFTER));
        self.refused
            .retain(|_, (_, last)| within(*last, REFUSED_RETRY_AFTER));
        if self.unsupported.contains_key(peer) {
            return Some(DirectOutcome::Unsupported);
        }
        if !needs_taken {
            return None;
        }
        let entry = (*peer, bitmask.to_vec());
        if self.queued.contains_key(&entry) {
            return Some(DirectOutcome::Unsupported);
        }
        self.refused
            .get(&entry)
            .is_some_and(|(count, _)| *count >= REFUSALS_TO_SKIP)
            .then_some(DirectOutcome::Refused)
    }
}

/// Request: `u32 len ‖ bitmask ‖ u32 len ‖ data`. Response: one byte, 0 when
/// refused, else 1; on [`direct_taken_protocol`], 1 is taken and 2 queued
/// (the receiver's standalone worker is an earlier build).
#[derive(Debug, Clone, Default)]
pub struct DirectCodec;

async fn read_prefixed<T: AsyncRead + Unpin + Send>(io: &mut T, max: usize) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    io.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "direct message field too large",
        ));
    }
    let mut buf = vec![0u8; len];
    io.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn write_prefixed<T: AsyncWrite + Unpin + Send>(io: &mut T, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "direct message field too large",
        )
    })?;
    io.write_all(&len.to_be_bytes()).await?;
    io.write_all(bytes).await
}

#[async_trait::async_trait]
impl libp2p::request_response::Codec for DirectCodec {
    type Protocol = StreamProtocol;
    type Request = DirectRequest;
    type Response = DirectAnswer;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<DirectRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bitmask = read_prefixed(io, MAX_DIRECT_BITMASK).await?;
        let data = read_prefixed(io, MAX_DIRECT_DATA).await?;
        Ok(DirectRequest {
            bitmask,
            data,
            received: Some(Instant::now()),
        })
    }

    async fn read_response<T>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<DirectAnswer>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut answer = [0u8; 1];
        io.read_exact(&mut answer).await?;
        let taken_protocol = protocol.as_ref().starts_with(TAKEN_PROTOCOL_PREFIX);
        Ok(DirectAnswer::of(
            answer[0] != 0,
            taken_protocol && answer[0] == 1,
        ))
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        req: DirectRequest,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        if req.bitmask.len() > MAX_DIRECT_BITMASK || req.data.len() > MAX_DIRECT_DATA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "direct message too large",
            ));
        }
        write_prefixed(io, &req.bitmask).await?;
        write_prefixed(io, &req.data).await?;
        io.flush().await
    }

    async fn write_response<T>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
        answer: DirectAnswer,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let byte = match answer {
            DirectAnswer::Refused => 0,
            DirectAnswer::Queued if protocol.as_ref().starts_with(TAKEN_PROTOCOL_PREFIX) => 2,
            DirectAnswer::Queued | DirectAnswer::Taken => 1,
        };
        io.write_all(&[byte]).await?;
        io.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::request_response::Codec as _;

    #[test]
    fn requests_and_responses_round_trip_and_oversized_fields_are_refused() {
        futures::executor::block_on(async {
            let protocol = direct_protocol(0);
            let request = DirectRequest {
                bitmask: vec![1, 2, 3],
                data: vec![9; 1000],
                received: None,
            };
            let mut wire = futures::io::Cursor::new(Vec::new());
            DirectCodec
                .write_request(&protocol, &mut wire, request.clone())
                .await
                .unwrap();
            let mut read = futures::io::Cursor::new(wire.into_inner());
            let before = Instant::now();
            let mut arrived = DirectCodec
                .read_request(&protocol, &mut read)
                .await
                .unwrap();
            assert!(
                arrived.received.take().is_some_and(|at| at >= before),
                "an inbound request says when it was read"
            );
            assert_eq!(arrived, request);

            // "Taken" only on the newer protocol, where "queued" has its own
            // byte; on the earlier one every acceptance reads as "queued".
            let taken = direct_taken_protocol(0);
            for (on, sent, byte, read) in [
                (&protocol, DirectAnswer::Refused, 0, DirectAnswer::Refused),
                (&protocol, DirectAnswer::Queued, 1, DirectAnswer::Queued),
                (&protocol, DirectAnswer::Taken, 1, DirectAnswer::Queued),
                (&taken, DirectAnswer::Refused, 0, DirectAnswer::Refused),
                (&taken, DirectAnswer::Queued, 2, DirectAnswer::Queued),
                (&taken, DirectAnswer::Taken, 1, DirectAnswer::Taken),
            ] {
                let mut wire = futures::io::Cursor::new(Vec::new());
                DirectCodec
                    .write_response(on, &mut wire, sent)
                    .await
                    .unwrap();
                let wire = wire.into_inner();
                assert_eq!(wire, [byte], "{on} {sent:?}");
                let mut wire = futures::io::Cursor::new(wire);
                assert_eq!(
                    DirectCodec.read_response(on, &mut wire).await.unwrap(),
                    read,
                    "{on}"
                );
            }

            let mut forged = (u32::MAX).to_be_bytes().to_vec();
            forged.extend_from_slice(&[0; 8]);
            let mut read = futures::io::Cursor::new(forged);
            assert!(
                DirectCodec
                    .read_request(&protocol, &mut read)
                    .await
                    .is_err(),
                "a huge length is refused before allocating"
            );
            let oversized = DirectRequest {
                bitmask: vec![0; MAX_DIRECT_BITMASK + 1],
                data: Vec::new(),
                received: None,
            };
            let mut wire = futures::io::Cursor::new(Vec::new());
            assert!(DirectCodec
                .write_request(&protocol, &mut wire, oversized)
                .await
                .is_err());
        });
    }

    /// A peer that answered "queued" is not sent what needs a take for
    /// [`UNSUPPORTED_RETRY_AFTER`], but still what a queue serves; a peer
    /// without the protocol is sent nothing; "taken" forgets the peer.
    #[test]
    fn a_peer_that_answers_queued_is_skipped_only_by_sends_that_need_a_take() {
        let mut peers = DirectAnswers::default();
        let start = Instant::now();
        let shard = b"shard".as_slice();
        let (earlier, without, upgraded) = (PeerId::random(), PeerId::random(), PeerId::random());
        for (peer, answer) in [
            (earlier, DirectOutcome::Queued),
            (without, DirectOutcome::Unsupported),
            (upgraded, DirectOutcome::Queued),
            (upgraded, DirectOutcome::Delivered),
        ] {
            peers.note(peer, shard, answer, true, start, start);
        }
        for (row, peer, needs_taken, skipped) in [
            (
                "a queued peer, a vote",
                earlier,
                true,
                Some(DirectOutcome::Unsupported),
            ),
            ("a queued peer, a resolver reply", earlier, false, None),
            (
                "no protocol, a vote",
                without,
                true,
                Some(DirectOutcome::Unsupported),
            ),
            (
                "no protocol, a resolver reply",
                without,
                false,
                Some(DirectOutcome::Unsupported),
            ),
            ("an upgraded peer, a vote", upgraded, true, None),
        ] {
            assert_eq!(
                peers.skip(&peer, shard, needs_taken, start),
                skipped,
                "{row}"
            );
        }
        let later = start + UNSUPPORTED_RETRY_AFTER;
        assert_eq!(
            peers.skip(&earlier, shard, true, later),
            None,
            "asked again"
        );
        assert_eq!(
            peers.skip(&without, shard, false, later),
            None,
            "asked again"
        );
        assert!(peers.unsupported.is_empty() && peers.queued.is_empty());
    }

    /// "Queued" is kept per shard: a node whose standalone worker for one
    /// shard is an earlier build still gets votes directly for its other
    /// shards, and a "taken" on another shard does not forget it.
    #[test]
    fn a_queued_answer_skips_only_the_shard_it_was_given_on() {
        let mut peers = DirectAnswers::default();
        let now = Instant::now();
        let (earlier_worker, later_worker) = (b"shard a".as_slice(), b"shard b".as_slice());
        let node = PeerId::random();
        peers.note(node, earlier_worker, DirectOutcome::Queued, true, now, now);
        peers.note(node, later_worker, DirectOutcome::Delivered, true, now, now);
        assert_eq!(
            peers.skip(&node, earlier_worker, true, now),
            Some(DirectOutcome::Unsupported),
            "a vote for the earlier worker's shard is skipped though another shard took one"
        );
        assert_eq!(
            peers.skip(&node, later_worker, true, now),
            None,
            "a vote for the later worker's shard is still sent"
        );
    }

    /// Refusals are in a row only when the second comes within
    /// [`REFUSED_RETRY_AFTER`] of the first: a peer that refused once and
    /// again a window or more later stalled twice, and is still asked; one
    /// that refused again just within the window is skipped.
    #[test]
    fn refusals_a_window_or_more_apart_are_not_in_a_row() {
        let shard = b"shard".as_slice();
        let window = REFUSED_RETRY_AFTER;
        let second = std::time::Duration::from_secs(1);
        for (row, apart, skipped) in [
            ("a window apart", window, None),
            ("more than a window apart", window + second, None),
            (
                "just within the window",
                window - std::time::Duration::from_millis(1),
                Some(DirectOutcome::Refused),
            ),
        ] {
            let mut peers = DirectAnswers::default();
            let peer = PeerId::random();
            let start = Instant::now();
            peers.note(peer, shard, DirectOutcome::Refused, true, start, start);
            // Sent after the first refusal was noted, answered `apart` after it.
            let again = start + apart;
            let sent = again - DIRECT_TAKE_WAIT;
            peers.note(peer, shard, DirectOutcome::Refused, true, sent, again);
            assert_eq!(
                peers.skip(&peer, shard, true, again),
                skipped,
                "refusals_apart_skipped: {row}"
            );
        }
    }

    #[test]
    fn outcomes_are_counted() {
        let stats = DirectStats::default();
        stats.note(DirectOutcome::Delivered);
        stats.note(DirectOutcome::Delivered);
        stats.note(DirectOutcome::Unsupported);
        let snapshot = stats.snapshot();
        assert_eq!(
            (snapshot.delivered, snapshot.unsupported, snapshot.failed),
            (2, 1, 0)
        );
    }

    #[test]
    fn gossip_queue_counts_admission_full_recovery_and_closed_without_changing_messages() {
        let stats = DirectStats::default();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let message = |payload| crate::ReceivedMessage {
            bitmask: vec![1, 2],
            data: vec![payload],
            from: vec![3, 4],
            via: vec![3, 4],
            direct: false,
            ack: None,
            received: None,
        };
        stats.note_gossip_receive(&tx.try_send(message(10)));
        let full = tx.try_send(message(20));
        stats.note_gossip_receive(&full);
        assert!(matches!(
            full,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_))
        ));
        let admitted = rx.try_recv().unwrap();
        assert_eq!(admitted.bitmask, vec![1, 2]);
        assert_eq!(admitted.data, vec![10]);
        assert_eq!(admitted.from, vec![3, 4]);
        assert!(!admitted.direct);
        stats.note_gossip_receive(&tx.try_send(message(30)));
        assert_eq!(rx.try_recv().unwrap().data, vec![30]);
        drop(rx);
        let closed = tx.try_send(message(40));
        stats.note_gossip_receive(&closed);
        assert!(matches!(
            closed,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_))
        ));
        assert_eq!(
            stats.snapshot(),
            DirectStatsSnapshot {
                gossip_received: 2,
                gossip_received_queue_full: 1,
                gossip_received_queue_closed: 1,
                ..Default::default()
            }
        );
    }

    /// A peer's direct messages are admitted up to its burst, then at its
    /// rate; other peers keep their own budgets; nothing is admitted into
    /// the share of the receive queue kept for gossip.
    #[test]
    fn direct_admission_is_bounded_per_peer_and_keeps_a_gossip_reserve() {
        let mut admission = DirectAdmission::default();
        let start = Instant::now();
        let (one, two) = (PeerId::random(), PeerId::random());
        let free = DIRECT_QUEUE_RESERVE + 1;
        let burst = DIRECT_PEER_BURST as usize;
        let admitted = (0..burst + 10)
            .filter(|_| admission.admit(one, free, start))
            .count();
        assert_eq!(admitted, burst);
        assert!(admission.admit(two, free, start));
        let later = start + std::time::Duration::from_secs(1);
        let refilled = DIRECT_PEER_RATE as usize;
        let admitted = (0..refilled + 10)
            .filter(|_| admission.admit(one, free, later))
            .count();
        assert_eq!(admitted, refilled);
        assert!(!admission.admit(two, DIRECT_QUEUE_RESERVE, later));
    }

    /// Tracking is bounded: past the limit, peers with full buckets are
    /// forgotten, and a new peer is refused while every tracked one is busy.
    #[test]
    fn direct_admission_tracks_a_bounded_number_of_peers() {
        let mut admission = DirectAdmission::default();
        let start = Instant::now();
        let free = DIRECT_QUEUE_RESERVE + 1;
        for _ in 0..MAX_TRACKED_PEERS {
            assert!(admission.admit(PeerId::random(), free, start));
        }
        assert!(!admission.admit(PeerId::random(), free, start));
        let later = start + std::time::Duration::from_secs(1);
        assert!(admission.admit(PeerId::random(), free, later));
        assert_eq!(admission.peers.len(), 1);
    }

    #[test]
    fn direct_outcomes_do_not_increment_gossip_queue_counters() {
        let stats = DirectStats::default();
        stats.note(DirectOutcome::Delivered);
        stats.note(DirectOutcome::Refused);
        stats.received.fetch_add(1, Ordering::Relaxed);
        stats.received_refused.fetch_add(1, Ordering::Relaxed);
        assert_eq!(
            stats.snapshot(),
            DirectStatsSnapshot {
                delivered: 1,
                refused: 1,
                received: 1,
                received_refused: 1,
                ..Default::default()
            }
        );
    }

    /// A connection holding [`DIRECT_HELD_PER_CONNECTION`] untaken messages
    /// has its next one refused, counted for its peer; one holding fewer, or
    /// another connection, is admitted, and an answered message frees room.
    #[test]
    fn a_connection_is_refused_at_its_held_cap_and_admitted_below_it() {
        let mut held = DirectHeld::default();
        let peer = PeerId::random();
        let (full, other) = (
            ConnectionId::new_unchecked(1),
            ConnectionId::new_unchecked(2),
        );
        for _ in 0..DIRECT_HELD_PER_CONNECTION {
            assert!(held.admit(peer, full), "refused below the cap");
            held.hold(full);
        }
        assert!(!held.admit(peer, full), "admitted at the cap");
        assert!(held.admit(peer, other), "another connection was refused");
        held.release(full);
        assert!(
            held.admit(peer, full),
            "refused once a held message was answered"
        );
        println!("REACH held cap {DIRECT_HELD_PER_CONNECTION} refused and freed");
        assert_eq!(
            held.take_summary(0),
            Some(HeldSummary {
                held: DIRECT_HELD_PER_CONNECTION - 1,
                peak: DIRECT_HELD_PER_CONNECTION,
                refused: 1,
                dropped: 0,
                top_refused: vec![(peer, 1)],
            })
        );
    }

    /// The text of one held summary's log line.
    fn held_summary_line(summary: &HeldSummary) -> String {
        #[derive(Clone, Default)]
        struct Lines(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            summary.log(std::time::Duration::from_secs(60))
        });
        let bytes = lines.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    /// An interval's summary carries what was held, refused at the cap and
    /// dropped, and the three peers refused most; it is a warning only when
    /// streams were dropped, and an interval without either is not logged.
    #[test]
    fn a_held_summary_names_its_counts_and_the_peers_refused_most() {
        let mut held = DirectHeld::default();
        let connection = ConnectionId::new_unchecked(1);
        for _ in 0..DIRECT_HELD_PER_CONNECTION {
            held.hold(connection);
        }
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        for (peer, refusals) in peers.iter().zip([5, 1, 4, 3]) {
            for _ in 0..refusals {
                assert!(!held.admit(*peer, connection));
            }
        }
        let summary = held.take_summary(7).expect("refusals and drops are logged");
        assert_eq!(
            summary.top_refused,
            vec![(peers[0], 5), (peers[2], 4), (peers[3], 3)]
        );
        let line = held_summary_line(&summary);
        assert_eq!(line.lines().count(), 1, "{line}");
        assert!(
            line.contains("WARN"),
            "dropped streams are a warning: {line}"
        );
        for field in [
            format!("held={DIRECT_HELD_PER_CONNECTION}"),
            format!("held_peak={DIRECT_HELD_PER_CONNECTION}"),
            format!("held_cap={DIRECT_HELD_PER_CONNECTION}"),
            "refused_at_cap=13".to_string(),
            "dropped=7".to_string(),
            format!(
                "top_refused={}={},{}={},{}={}",
                peers[0], 5, peers[2], 4, peers[3], 3
            ),
        ] {
            assert!(line.contains(&field), "{field} missing: {line}");
        }

        for _ in 0..DIRECT_HELD_PER_CONNECTION {
            held.release(connection);
        }
        assert_eq!(held.take_summary(0), None, "a quiet interval was logged");
        let refused_only = HeldSummary {
            held: 1,
            peak: 1,
            refused: 2,
            dropped: 0,
            top_refused: vec![(peers[1], 2)],
        };
        let line = held_summary_line(&refused_only);
        println!("REACH held summary logged");
        assert!(
            line.contains("INFO"),
            "refusals alone are not a warning: {line}"
        );
    }
}
