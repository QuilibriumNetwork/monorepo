//! Point-to-point delivery of app-shard consensus messages to the committee
//! members they are addressed to, over this node's peer connections
//! (`quil_p2p::direct`), instead of to the shard's whole gossip topic. Used
//! for engines this node runs in-process and, through `SendShardConsensusDirect`,
//! for its standalone workers.
//!
//! Votes, certificates and blocks went to the topic, whose mesh carried each
//! to every subscriber several times over: an estimated 27 Mbit/s of an
//! active node's shard consensus out, about 3 with a copy per member
//! (2026-11 estimate). Members not served directly share one topic copy,
//! and a message whose topic copy is certain goes only to the topic.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use quil_engine::cw_app_seams::CW_APP_RESOLVER_CHANNEL;
use quil_p2p::direct::committee_send_timeout;
use tracing::info;

/// Most recipients a message is delivered to one by one; more go to the
/// topic. A committee is far smaller; this bounds a malformed request.
pub(crate) const MAX_DIRECT_RECIPIENTS: usize = 64;

/// Largest message delivered to members one by one; a larger one (a big
/// block) goes to the topic. Sent directly, the leader would upload a copy
/// per member (14 in a committee of 15) where the mesh has it upload about
/// six and members relay the rest, and the slowest copy would hold back the
/// topic copy of every member not served.
pub(crate) const MAX_DIRECT_BYTES: usize = 256 * 1024;

/// The direct side of a committee send.
#[async_trait::async_trait]
pub(crate) trait DirectSend: Send + Sync {
    /// One copy to `peer`; one that `needs_taken` skips a peer that answers
    /// only "queued" (`quil_p2p::direct::DirectAnswers`).
    async fn send_direct(
        &self,
        peer: quil_p2p::PeerId,
        topic: Vec<u8>,
        data: Vec<u8>,
        needs_taken: bool,
    ) -> quil_p2p::DirectOutcome;

    /// What a send to `peer` on `topic` would get now without being sent, if
    /// anything: the network task's one record of peers it skips
    /// (`quil_p2p::direct::DirectAnswers`).
    fn direct_skip(
        &self,
        peer: &quil_p2p::PeerId,
        topic: &[u8],
        needs_taken: bool,
    ) -> Option<quil_p2p::DirectOutcome>;

    /// Where its sends are counted.
    fn committee_sends(&self) -> &CommitteeSends {
        &COMMITTEE_SENDS
    }
}

#[async_trait::async_trait]
impl DirectSend for quil_p2p::node::P2PHandle {
    async fn send_direct(
        &self,
        peer: quil_p2p::PeerId,
        topic: Vec<u8>,
        data: Vec<u8>,
        needs_taken: bool,
    ) -> quil_p2p::DirectOutcome {
        if needs_taken {
            quil_p2p::node::P2PHandle::send_direct_taken(self, peer, topic, data).await
        } else {
            quil_p2p::node::P2PHandle::send_direct(self, peer, topic, data).await
        }
    }

    fn direct_skip(
        &self,
        peer: &quil_p2p::PeerId,
        topic: &[u8],
        needs_taken: bool,
    ) -> Option<quil_p2p::DirectOutcome> {
        quil_p2p::node::P2PHandle::direct_skip(self, peer, topic, needs_taken)
    }
}

/// Both sides of a committee send.
pub(crate) trait CommitteeTransport: DirectSend + super::cw_publish::CwGossip {
    /// Record that a message's members not served directly got a topic copy.
    fn note_direct_fallback(&self);
}

impl CommitteeTransport for quil_p2p::node::P2PHandle {
    fn note_direct_fallback(&self) {
        quil_p2p::node::P2PHandle::note_direct_fallback(self);
    }
}

/// This node's committee sends since start.
pub(crate) static COMMITTEE_SENDS: CommitteeSends = CommitteeSends::new();

/// Upper bounds of the delay buckets of [`ChannelSends::delays`], in
/// milliseconds; the last bucket holds the rest. A direct send waits at most
/// [`committee_send_timeout`], 1.5 to 5 s.
const DELAY_BOUNDS_MS: [u64; 6] = [10, 50, 250, 1000, 2000, 5000];
/// Buckets of [`ChannelSends::delays`].
const DELAY_BUCKETS: usize = DELAY_BOUNDS_MS.len() + 1;

/// Committee sends of one CW channel: how many members direct delivery
/// served, which is what the bandwidth saving rests on, what the direct
/// copies cost, and how long the topic copies waited.
pub(crate) struct ChannelSends {
    /// Messages with recipients.
    messages: AtomicU64,
    /// Their recipients, summed.
    members: AtomicU64,
    /// Recipients whose application took their copy.
    served: AtomicU64,
    /// Recipients sent no direct copy because the topic copy was certain.
    skipped: AtomicU64,
    /// Recipients with no known peer.
    unmapped: AtomicU64,
    /// Recipients on an earlier build: answered on queueing, or lack the
    /// protocol.
    earlier: AtomicU64,
    /// Recipients this node had no connection to.
    not_connected: AtomicU64,
    /// Recipients that do not take direct messages on the shard.
    refused: AtomicU64,
    /// Recipients slower than the send's timeout.
    timed_out: AtomicU64,
    /// Recipients whose send failed: the connection closed or an I/O error.
    failed: AtomicU64,
    /// Recipients of messages too large or too widely addressed to send
    /// one by one.
    kept: AtomicU64,
    /// Topic copies sent for recipients not served.
    copies: AtomicU64,
    /// Topic copies by their wait from the send's start ([`DELAY_BOUNDS_MS`]).
    delays: [AtomicU64; DELAY_BUCKETS],
    /// Direct copy bytes sent, by outcome ([`ByOutcome`]).
    bytes: [AtomicU64; BYTE_OUTCOMES],
}

/// Outcomes of a direct copy that was sent, for [`ChannelSends::bytes`]:
/// served, earlier build, refused, timed out, failed. A send to a peer not
/// connected or without the protocol sends nothing.
#[derive(Clone, Copy)]
enum ByOutcome {
    Served,
    Earlier,
    Refused,
    TimedOut,
    Failed,
}

/// Outcomes of [`ByOutcome`].
const BYTE_OUTCOMES: usize = 5;

impl ChannelSends {
    const fn new() -> Self {
        Self {
            messages: AtomicU64::new(0),
            members: AtomicU64::new(0),
            served: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
            unmapped: AtomicU64::new(0),
            earlier: AtomicU64::new(0),
            not_connected: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            timed_out: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            kept: AtomicU64::new(0),
            copies: AtomicU64::new(0),
            delays: [const { AtomicU64::new(0) }; DELAY_BUCKETS],
            bytes: [const { AtomicU64::new(0) }; BYTE_OUTCOMES],
        }
    }
}

/// A [`ChannelSends`] reading.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChannelSendCounts {
    pub(crate) messages: u64,
    pub(crate) members: u64,
    pub(crate) served: u64,
    pub(crate) skipped: u64,
    pub(crate) unmapped: u64,
    pub(crate) earlier: u64,
    pub(crate) not_connected: u64,
    pub(crate) refused: u64,
    pub(crate) timed_out: u64,
    pub(crate) failed: u64,
    pub(crate) kept: u64,
    pub(crate) copies: u64,
    pub(crate) delays: [u64; DELAY_BUCKETS],
    pub(crate) bytes: [u64; BYTE_OUTCOMES],
}

impl ChannelSendCounts {
    fn since(self, earlier: Self) -> Self {
        Self {
            messages: self.messages - earlier.messages,
            members: self.members - earlier.members,
            served: self.served - earlier.served,
            skipped: self.skipped - earlier.skipped,
            unmapped: self.unmapped - earlier.unmapped,
            earlier: self.earlier - earlier.earlier,
            not_connected: self.not_connected - earlier.not_connected,
            refused: self.refused - earlier.refused,
            timed_out: self.timed_out - earlier.timed_out,
            failed: self.failed - earlier.failed,
            kept: self.kept - earlier.kept,
            copies: self.copies - earlier.copies,
            delays: std::array::from_fn(|b| self.delays[b] - earlier.delays[b]),
            bytes: std::array::from_fn(|o| self.bytes[o] - earlier.bytes[o]),
        }
    }
}

/// Slash-joined values.
fn joined(values: &[u64]) -> String {
    values
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join("/")
}

impl std::fmt::Display for ChannelSendCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{};{};{}",
            joined(&[
                self.messages,
                self.members,
                self.served,
                self.skipped,
                self.unmapped,
                self.earlier,
                self.not_connected,
                self.refused,
                self.timed_out,
                self.failed,
                self.kept,
                self.copies,
            ]),
            joined(&self.delays),
            joined(&self.bytes)
        )
    }
}

/// CW channels: votes, certificates, the resolver and blocks.
const CHANNELS: usize = 4;

/// Committee sends by CW channel ([`ChannelSends`]); a channel beyond these
/// counts with blocks.
pub(crate) struct CommitteeSends {
    channels: [ChannelSends; CHANNELS],
}

impl Default for CommitteeSends {
    fn default() -> Self {
        Self::new()
    }
}

/// How one recipient of a committee send was served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Served {
    Yes,
    /// Sent no direct copy: the topic copy, certain to be sent, serves it.
    Skipped,
    Unmapped,
    Earlier,
    NotConnected,
    Refused,
    TimedOut,
    Failed,
}

impl Served {
    /// What a send that got `sent` (`None`: slower than its timeout) did
    /// for its member; `queued_serves` when an answer on queueing serves.
    fn from_answer(sent: Option<quil_p2p::DirectOutcome>, queued_serves: bool) -> Self {
        use quil_p2p::DirectOutcome;
        match sent {
            Some(DirectOutcome::Delivered) => Self::Yes,
            Some(DirectOutcome::Queued) if queued_serves => Self::Yes,
            // An earlier build: its key maps to the right peer.
            Some(DirectOutcome::Queued | DirectOutcome::Unsupported) => Self::Earlier,
            Some(DirectOutcome::NotConnected) => Self::NotConnected,
            Some(DirectOutcome::Refused) => Self::Refused,
            Some(DirectOutcome::Failed) => Self::Failed,
            None => Self::TimedOut,
        }
    }
}

impl CommitteeSends {
    pub(crate) const fn new() -> Self {
        Self {
            channels: [
                ChannelSends::new(),
                ChannelSends::new(),
                ChannelSends::new(),
                ChannelSends::new(),
            ],
        }
    }

    fn channel(&self, channel: u64) -> &ChannelSends {
        &self.channels[usize::try_from(channel).map_or(CHANNELS - 1, |c| c.min(CHANNELS - 1))]
    }

    fn note_message(&self, channel: u64, members: usize) {
        let sends = self.channel(channel);
        sends.messages.fetch_add(1, Ordering::Relaxed);
        sends.members.fetch_add(members as u64, Ordering::Relaxed);
    }

    fn note_kept(&self, channel: u64, members: usize) {
        self.channel(channel)
            .kept
            .fetch_add(members as u64, Ordering::Relaxed);
    }

    fn note_member(&self, channel: u64, served: Served) {
        let sends = self.channel(channel);
        let counter = match served {
            Served::Yes => &sends.served,
            Served::Skipped => &sends.skipped,
            Served::Unmapped => &sends.unmapped,
            Served::Earlier => &sends.earlier,
            Served::NotConnected => &sends.not_connected,
            Served::Refused => &sends.refused,
            Served::TimedOut => &sends.timed_out,
            Served::Failed => &sends.failed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// A direct copy of `bytes` that `sent` answered (`None`: timed out).
    fn note_bytes(
        &self,
        channel: u64,
        sent: Option<quil_p2p::DirectOutcome>,
        served: Served,
        bytes: usize,
    ) {
        use quil_p2p::DirectOutcome;
        let outcome = match (sent, served) {
            (Some(DirectOutcome::NotConnected | DirectOutcome::Unsupported), _) => return,
            (_, Served::Yes) => ByOutcome::Served,
            (_, Served::Refused) => ByOutcome::Refused,
            (_, Served::TimedOut) => ByOutcome::TimedOut,
            (_, Served::Failed) => ByOutcome::Failed,
            _ => ByOutcome::Earlier,
        };
        self.channel(channel).bytes[outcome as usize].fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// A topic copy, sent `waited` after its send started.
    fn note_copy(&self, channel: u64, waited: Duration) {
        let sends = self.channel(channel);
        sends.copies.fetch_add(1, Ordering::Relaxed);
        let ms = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX);
        let bucket = DELAY_BOUNDS_MS
            .iter()
            .position(|bound| ms <= *bound)
            .unwrap_or(DELAY_BUCKETS - 1);
        sends.delays[bucket].fetch_add(1, Ordering::Relaxed);
    }

    /// Each channel's counts since start.
    pub(crate) fn counts(&self) -> [ChannelSendCounts; CHANNELS] {
        std::array::from_fn(|channel| {
            let sends = &self.channels[channel];
            let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
            ChannelSendCounts {
                messages: get(&sends.messages),
                members: get(&sends.members),
                served: get(&sends.served),
                skipped: get(&sends.skipped),
                unmapped: get(&sends.unmapped),
                earlier: get(&sends.earlier),
                not_connected: get(&sends.not_connected),
                refused: get(&sends.refused),
                timed_out: get(&sends.timed_out),
                failed: get(&sends.failed),
                kept: get(&sends.kept),
                copies: get(&sends.copies),
                delays: std::array::from_fn(|b| get(&sends.delays[b])),
                bytes: std::array::from_fn(|o| get(&sends.bytes[o])),
            }
        })
    }
}

/// How often [`log_committee_sends`] writes its line.
pub(crate) const COMMITTEE_SENDS_EVERY: Duration = Duration::from_secs(300);

/// One line of this node's committee sends by channel since `since`, the
/// counts read then: what share of members direct delivery served, why the
/// rest were not, how long topic copies waited and what direct copies cost.
/// Returns the counts now.
pub(crate) fn log_committee_sends(
    since: [ChannelSendCounts; CHANNELS],
    secs: u64,
) -> [ChannelSendCounts; CHANNELS] {
    let now = COMMITTEE_SENDS.counts();
    let [votes, certificates, resolver, blocks] =
        std::array::from_fn(|channel| now[channel].since(since[channel]));
    if [votes, certificates, resolver, blocks]
        .iter()
        .any(|counts| counts.messages > 0)
    {
        info!(secs, %votes, %certificates, %resolver, %blocks,
            fields = "messages/members/served/skipped for a certain topic copy/unmapped/earlier build/not connected/refused/timed out/failed/kept on topic/topic copies;topic copies sent within 10ms/50ms/250ms/1s/2s/5s/later of the send's start;direct bytes served/earlier build/refused/timed out/failed",
            "committee sends by channel: members not served directly get a topic copy, at once when one is certain; if not connected or unmapped is high, check this node's connections to its committees; if timed out is high, its upload");
    }
    now
}

/// Committee key → network peer, from PeerInfo (`public_key` is the prover
/// key, the committee member's key): the mapping inbound shard consensus
/// messages are attributed by. Kept per key, since otherwise each lookup
/// scans every peer's PeerInfo.
#[derive(Clone)]
pub(crate) struct CommitteePeers {
    peer_info: Arc<parking_lot::RwLock<HashMap<Vec<u8>, quil_p2p::CanonicalPeerInfo>>>,
    known: Arc<parking_lot::Mutex<HashMap<Vec<u8>, quil_p2p::PeerId>>>,
}

impl CommitteePeers {
    pub(crate) fn new(
        peer_info: Arc<parking_lot::RwLock<HashMap<Vec<u8>, quil_p2p::CanonicalPeerInfo>>>,
    ) -> Self {
        Self {
            peer_info,
            known: Default::default(),
        }
    }

    pub(crate) fn peer(&self, key: &[u8]) -> Option<quil_p2p::PeerId> {
        if let Some(peer) = self.known.lock().get(key) {
            return Some(*peer);
        }
        let peer = self
            .peer_info
            .read()
            .iter()
            .find(|(_, info)| info.public_key == key)
            .and_then(|(id, _)| quil_p2p::PeerId::from_bytes(id).ok())?;
        let mut known = self.known.lock();
        if known.len() >= 4096 {
            known.clear();
        }
        known.insert(key.to_vec(), peer);
        Some(peer)
    }

    pub(crate) fn forget(&self, key: &[u8]) {
        self.known.lock().remove(key);
    }
}

/// Deliver a shard CW message to its recipients, each over its existing
/// connection with a copy naming its member, and hand `publish` one topic
/// copy for the members not served. Returns the recipients not served
/// directly, in request order.
///
/// A vote's, certificate's or block's topic copy is one every member reads
/// (unless it is for one member), and this node publishes it to every
/// connected subscriber of the topic (flood publish), so a direct copy adds
/// only bytes beside it. When the topic copy is certain before any send (a
/// recipient has no known peer, or one the network task would not send to:
/// an earlier build, or one refusing consensus sends on this topic in a row,
/// [`DirectSend::direct_skip`]), it is published at once and no member is
/// sent a direct copy.
/// Otherwise every member is sent its copy at once, and the topic copy
/// leaves when the first member is not served, not after the slowest send
/// ([`committee_send_timeout`]).
///
/// A resolver message, meant for its recipients alone, is sent to each
/// that has a known peer, and its topic copy, for the members left, waits
/// for every send; an earlier build's answer on queueing serves it.
///
/// Everything goes to the topic when there are more than
/// [`MAX_DIRECT_RECIPIENTS`] or the message is larger than
/// [`MAX_DIRECT_BYTES`].
pub(crate) async fn deliver_direct<S, P, F>(
    sender: &S,
    peers: &CommitteePeers,
    channel: u64,
    bytes: &[u8],
    recipients: &[Vec<u8>],
    topic: &[u8],
    publish: P,
) -> Vec<Vec<u8>>
where
    S: DirectSend + ?Sized,
    P: FnOnce(Vec<u8>) -> F,
    F: std::future::Future<Output = ()>,
{
    use futures::StreamExt;

    let started = tokio::time::Instant::now();
    let counted = sender.committee_sends();
    counted.note_message(channel, recipients.len());
    let topic_copy = |left: &[Vec<u8>]| {
        let payload = fallback_payload(channel, bytes, left)?;
        counted.note_copy(channel, started.elapsed());
        Some(payload)
    };
    if recipients.len() > MAX_DIRECT_RECIPIENTS || bytes.len() > MAX_DIRECT_BYTES {
        counted.note_kept(channel, recipients.len());
        if let Some(payload) = topic_copy(recipients) {
            publish(payload).await;
        }
        return recipients.to_vec();
    }
    // An earlier build answers once the message is queued, where it can
    // still be dropped: enough for a resolver reply, which is asked again,
    // not for consensus.
    let queued_serves = channel == CW_APP_RESOLVER_CHANNEL;
    let consensus = !queued_serves;
    let needs_taken = consensus;
    // Each recipient's peer, or why only the topic copy can serve it.
    let routes: Vec<Result<quil_p2p::PeerId, Served>> = recipients
        .iter()
        .map(|key| {
            let peer = peers.peer(key).ok_or(Served::Unmapped)?;
            match consensus
                .then(|| sender.direct_skip(&peer, topic, needs_taken))
                .flatten()
            {
                Some(skipped) => Err(Served::from_answer(Some(skipped), queued_serves)),
                None => Ok(peer),
            }
        })
        .collect();
    if consensus && routes.iter().any(Result::is_err) {
        for route in &routes {
            counted.note_member(channel, route.err().unwrap_or(Served::Skipped));
        }
        if let Some(payload) = topic_copy(recipients) {
            publish(payload).await;
        }
        return recipients.to_vec();
    }
    let timeout = committee_send_timeout(recipients.len(), bytes.len());
    let mut sends: futures::stream::FuturesUnordered<_> = routes
        .iter()
        .zip(recipients)
        .enumerate()
        .filter_map(|(index, (route, key))| Some((index, route.ok()?, key)))
        .map(|(index, peer, key)| async move {
            let payload = quil_engine::bitmasks::shard_cw_frame_for(
                channel,
                bytes,
                std::slice::from_ref(key),
            );
            let len = payload.len();
            let sent = tokio::time::timeout(
                timeout,
                sender.send_direct(peer, topic.to_vec(), payload, needs_taken),
            )
            .await
            .ok();
            (index, sent, len)
        })
        .collect();
    let mut served: Vec<Option<Served>> = routes.iter().map(|route| route.err()).collect();
    let answered =
        |served: &mut [Option<Served>],
         (index, sent, len): (usize, Option<quil_p2p::DirectOutcome>, usize)| {
            let key = &recipients[index];
            let outcome = Served::from_answer(sent, queued_serves);
            counted.note_bytes(channel, sent, outcome, len);
            if !matches!(outcome, Served::Yes | Served::Earlier) {
                peers.forget(key);
            }
            served[index] = Some(outcome);
            outcome
        };
    // The members not served yet: those answered otherwise and those whose
    // send is still out.
    let left = |served: &[Option<Served>]| -> Vec<Vec<u8>> {
        served
            .iter()
            .zip(recipients)
            .filter(|(served, _)| **served != Some(Served::Yes))
            .map(|(_, key)| key.clone())
            .collect()
    };
    let mut early = None;
    while let Some(done) = sends.next().await {
        if answered(&mut served, done) != Served::Yes && consensus {
            early = topic_copy(&left(&served));
            break;
        }
    }
    match early {
        Some(payload) => {
            let rest = async {
                while let Some(done) = sends.next().await {
                    answered(&mut served, done);
                }
            };
            futures::future::join(publish(payload), rest).await;
        }
        None => {
            if let Some(payload) = topic_copy(&left(&served)) {
                publish(payload).await;
            }
        }
    }
    let undelivered = left(&served);
    for served in served {
        counted.note_member(channel, served.unwrap_or(Served::Failed));
    }
    undelivered
}

/// The topic copy for the recipients [`deliver_direct`] did not serve, if
/// any: one naming its member when one is left, else one every member reads.
pub(crate) fn fallback_payload(
    channel: u64,
    bytes: &[u8],
    undelivered: &[Vec<u8>],
) -> Option<Vec<u8>> {
    (!undelivered.is_empty())
        .then(|| quil_engine::bitmasks::shard_cw_frame_for(channel, bytes, undelivered))
}

/// Send a shard CW message to its recipients, directly where possible and
/// through the topic for the rest ([`deliver_direct`]); with no recipients,
/// to the topic.
pub(crate) async fn send_committee<T: CommitteeTransport>(
    transport: &T,
    peers: &CommitteePeers,
    core_id: u32,
    filter: &[u8],
    channel: u64,
    bytes: &[u8],
    recipients: &[Vec<u8>],
) {
    let topic = quil_engine::bitmasks::shard_cw_bitmask(filter);
    if recipients.is_empty() {
        let payload = quil_engine::bitmasks::shard_cw_frame_payload(channel, bytes);
        super::cw_publish::publish_shard_cw(transport, core_id, filter, topic, payload).await;
        return;
    }
    deliver_direct(
        transport,
        peers,
        channel,
        bytes,
        recipients,
        &topic,
        |payload| {
            transport.note_direct_fallback();
            super::cw_publish::publish_shard_cw(transport, core_id, filter, topic.clone(), payload)
        },
    )
    .await;
}

/// Topic copies this node is sending for its standalone workers' messages.
pub(crate) static WORKER_TOPIC_COPIES: quil_engine::spawn_gate::SpawnGate =
    quil_engine::spawn_gate::SpawnGate::new("worker-topic-copy", 256);

/// A standalone worker's shard CW message, relayed by this node as
/// [`deliver_direct`] delivers its own; the worker is answered once every
/// direct send is, and the topic copy, if any, is sent from here without
/// waiting for the answer. False, with nothing sent, when `copies` are all in
/// flight: the worker then sends to the topic itself.
pub(crate) async fn relay_for_worker<T: CommitteeTransport + Clone + 'static>(
    transport: &T,
    peers: &CommitteePeers,
    copies: &'static quil_engine::spawn_gate::SpawnGate,
    filter: Vec<u8>,
    channel: u64,
    data: Vec<u8>,
    recipients: Vec<Vec<u8>>,
) -> bool {
    let Some(place) = copies.try_enter() else {
        return false;
    };
    let topic = quil_engine::bitmasks::shard_cw_bitmask(&filter);
    deliver_direct(
        transport,
        peers,
        channel,
        &data,
        &recipients,
        &topic,
        |payload| {
            transport.note_direct_fallback();
            let (transport, topic) = (transport.clone(), topic.clone());
            tokio::spawn(async move {
                let _place = place;
                // The worker's request does not name its core.
                super::cw_publish::publish_shard_cw(&transport, 0, &filter, topic, payload).await;
            });
            std::future::ready(())
        },
    )
    .await;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use quil_p2p::direct::COMMITTEE_SEND_TIMEOUT;
    use quil_p2p::DirectOutcome;
    use std::time::Duration;

    fn mapped(keys: &[(quil_p2p::PeerId, Vec<u8>)]) -> CommitteePeers {
        let cache: Arc<parking_lot::RwLock<HashMap<Vec<u8>, quil_p2p::CanonicalPeerInfo>>> =
            Default::default();
        for (peer, key) in keys {
            cache.write().insert(
                peer.to_bytes(),
                quil_p2p::CanonicalPeerInfo {
                    public_key: key.clone(),
                    ..Default::default()
                },
            );
        }
        CommitteePeers::new(cache)
    }

    /// A direct send: to whom, what.
    type Sent = (quil_p2p::PeerId, Vec<u8>);
    /// A topic copy: topic, payload.
    type Published = (Vec<u8>, Vec<u8>);

    /// Answers each peer after its delay with its outcome; records each send
    /// and topic copy, and counts its own committee sends. It keeps and asks
    /// the network task's record of peers to skip
    /// ([`quil_p2p::direct::DirectAnswers`]) as that task does, on a clock
    /// that follows tokio's paused time.
    #[derive(Default, Clone)]
    struct Peers {
        answers: HashMap<quil_p2p::PeerId, (Duration, DirectOutcome)>,
        skipping: Arc<parking_lot::Mutex<quil_p2p::direct::DirectAnswers>>,
        /// The wall clock and tokio's at the first reading.
        clock: Arc<parking_lot::Mutex<Option<(std::time::Instant, tokio::time::Instant)>>>,
        sent: Arc<parking_lot::Mutex<Vec<Sent>>>,
        published: Arc<parking_lot::Mutex<Vec<Published>>>,
        /// When each topic copy was published.
        published_at: Arc<parking_lot::Mutex<Vec<tokio::time::Instant>>>,
        fallbacks: Arc<AtomicU64>,
        sends: Arc<CommitteeSends>,
    }

    impl Peers {
        fn answering(
            members: &[(quil_p2p::PeerId, Vec<u8>)],
            after: Duration,
            outcome: DirectOutcome,
        ) -> Self {
            let mut peers = Self::default();
            for (peer, _) in members {
                peers.answers.insert(*peer, (after, outcome));
            }
            peers
        }

        /// The network task's clock, advanced with tokio's.
        fn now(&self) -> std::time::Instant {
            let mut clock = self.clock.lock();
            let (wall, paused) = *clock
                .get_or_insert_with(|| (std::time::Instant::now(), tokio::time::Instant::now()));
            wall + paused.elapsed()
        }
    }

    #[async_trait::async_trait]
    impl DirectSend for Peers {
        async fn send_direct(
            &self,
            peer: quil_p2p::PeerId,
            topic: Vec<u8>,
            data: Vec<u8>,
            needs_taken: bool,
        ) -> DirectOutcome {
            if let Some(skipped) = self.direct_skip(&peer, &topic, needs_taken) {
                return skipped;
            }
            self.sent.lock().push((peer, data));
            let sent = self.now();
            let (delay, outcome) = self.answers[&peer];
            tokio::time::sleep(delay).await;
            let now = self.now();
            self.skipping
                .lock()
                .note(peer, &topic, outcome, needs_taken, sent, now);
            outcome
        }

        fn direct_skip(
            &self,
            peer: &quil_p2p::PeerId,
            topic: &[u8],
            needs_taken: bool,
        ) -> Option<DirectOutcome> {
            let now = self.now();
            self.skipping.lock().skip(peer, topic, needs_taken, now)
        }

        fn committee_sends(&self) -> &CommitteeSends {
            &self.sends
        }
    }

    #[async_trait::async_trait]
    impl super::super::cw_publish::CwGossip for Peers {
        async fn publish(&self, topic: Vec<u8>, payload: Vec<u8>) -> quil_types::error::Result<()> {
            self.published.lock().push((topic, payload));
            self.published_at.lock().push(tokio::time::Instant::now());
            Ok(())
        }

        fn peer_count(&self) -> usize {
            1
        }
    }

    impl CommitteeTransport for Peers {
        fn note_direct_fallback(&self) {
            self.fallbacks.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// [`deliver_direct`], its topic copy recorded as published.
    async fn deliver(
        sender: &Peers,
        peers: &CommitteePeers,
        channel: u64,
        bytes: &[u8],
        recipients: &[Vec<u8>],
        topic: &[u8],
    ) -> Vec<Vec<u8>> {
        deliver_direct(
            sender,
            peers,
            channel,
            bytes,
            recipients,
            topic,
            |payload| async move {
                super::super::cw_publish::CwGossip::publish(sender, topic.to_vec(), payload)
                    .await
                    .expect("recorded");
            },
        )
        .await
    }

    fn members(from: u8, count: u8) -> Vec<(quil_p2p::PeerId, Vec<u8>)> {
        (from..from + count)
            .map(|n| (quil_p2p::PeerId::random(), vec![n; 897]))
            .collect()
    }

    fn keys(members: &[(quil_p2p::PeerId, Vec<u8>)]) -> Vec<Vec<u8>> {
        members.iter().map(|(_, key)| key.clone()).collect()
    }

    /// A committee key resolves to the peer whose PeerInfo names it, and is
    /// kept until a send to it fails.
    #[test]
    fn a_member_key_resolves_to_its_peer_until_forgotten() {
        let member = quil_p2p::PeerId::random();
        let key = vec![7u8; 897];
        let peers = mapped(&[(member, key.clone())]);
        assert_eq!(peers.peer(&key), Some(member));
        peers.peer_info.write().clear();
        assert_eq!(peers.peer(&key), Some(member), "kept once found");
        peers.forget(&key);
        assert_eq!(peers.peer(&key), None);
    }

    /// Every member of a committee larger than four that has a known peer
    /// gets its own copy of a resolver message, naming it, all sent at once;
    /// the members not served (unmapped, not connected, too slow) are
    /// returned in order, those sent to forgotten, and share one topic copy
    /// sent after the slowest send.
    #[tokio::test(start_paused = true)]
    async fn each_member_gets_its_own_copy_at_once_and_the_rest_are_returned() {
        let delivered: Vec<_> = (1..=4u8)
            .map(|n| (quil_p2p::PeerId::random(), vec![n; 897]))
            .collect();
        let offline = (quil_p2p::PeerId::random(), vec![5u8; 897]);
        let slow = (quil_p2p::PeerId::random(), vec![6u8; 897]);
        let unmapped = vec![7u8; 897];
        let mut known = delivered.clone();
        known.extend([offline.clone(), slow.clone()]);
        let peers = mapped(&known);
        let mut sender = Peers::default();
        for (peer, _) in &delivered {
            sender
                .answers
                .insert(*peer, (Duration::from_secs(1), DirectOutcome::Delivered));
        }
        sender
            .answers
            .insert(offline.0, (Duration::ZERO, DirectOutcome::NotConnected));
        sender
            .answers
            .insert(slow.0, (Duration::from_secs(60), DirectOutcome::Delivered));
        let mut recipients: Vec<Vec<u8>> = delivered.iter().map(|(_, key)| key.clone()).collect();
        recipients.splice(2..2, [offline.1.clone(), unmapped.clone(), slow.1.clone()]);
        let topic = quil_engine::bitmasks::shard_cw_bitmask(&[1; 32]);

        let started = tokio::time::Instant::now();
        let undelivered = deliver(
            &sender,
            &peers,
            CW_APP_RESOLVER_CHANNEL,
            b"vote",
            &recipients,
            &topic,
        )
        .await;
        let took = started.elapsed();

        assert_eq!(
            undelivered,
            vec![offline.1.clone(), unmapped, slow.1.clone()]
        );
        assert!(
            took <= COMMITTEE_SEND_TIMEOUT,
            "sends run at once, the slowest bounded: {took:?}"
        );
        let sent = sender.sent.lock().clone();
        assert_eq!(sent.len(), 6, "every mapped member was sent to");
        for (peer, key) in known {
            let (_, payload) = sent.iter().find(|(to, _)| *to == peer).unwrap();
            assert_eq!(
                quil_engine::bitmasks::shard_cw_addressee(payload),
                Some(quil_engine::bitmasks::shard_cw_addressee_tag(&key)),
                "each copy names its member"
            );
            assert_eq!(
                quil_engine::bitmasks::shard_cw_split_payload(payload),
                Some((CW_APP_RESOLVER_CHANNEL, b"vote".as_slice()))
            );
        }
        assert!(
            peers.known.lock().get(&offline.1).is_none(),
            "looked up again"
        );
        assert!(peers.known.lock().get(&slow.1).is_none(), "looked up again");
        assert!(peers.known.lock().get(&delivered[0].1).is_some());
        // A copy: channel, nonce, message.
        let copy = 1 + 8 + 4;
        assert_eq!(
            sender.sends.counts()[CW_APP_RESOLVER_CHANNEL as usize],
            ChannelSendCounts {
                messages: 1,
                members: 7,
                served: 4,
                unmapped: 1,
                not_connected: 1,
                timed_out: 1,
                copies: 1,
                delays: [0, 0, 0, 0, 1, 0, 0],
                bytes: [4 * copy, 0, 0, copy, 0],
                ..Default::default()
            },
            "each member counted by how it was served, the topic copy by its \
             wait, the direct bytes by outcome"
        );
    }

    /// A message larger than a vote or a certificate (a block) is not sent
    /// one by one: the leader would upload a copy per member, where the mesh
    /// shares the upload.
    #[tokio::test]
    async fn a_large_message_goes_to_the_topic_not_to_each_member() {
        let committee = members(1, 14);
        let sender = Peers::answering(&committee, Duration::ZERO, DirectOutcome::Delivered);
        let peers = mapped(&committee);
        let topic = quil_engine::bitmasks::shard_cw_bitmask(&[1; 32]);
        let block = vec![9u8; 1024 * 1024];
        let recipients = keys(&committee);
        assert_eq!(
            deliver(&sender, &peers, 3, &block, &recipients, &topic).await,
            recipients
        );
        assert!(sender.sent.lock().is_empty(), "no copy was sent directly");
        assert_eq!(sender.sends.counts()[3].kept, 14);
    }

    /// The size limit's edge: a message of exactly [`MAX_DIRECT_BYTES`] goes
    /// to each member, one byte more to the topic.
    #[tokio::test]
    async fn a_message_at_the_size_limit_goes_direct_and_one_byte_more_does_not() {
        let committee = members(1, 14);
        let sender = Peers::answering(&committee, Duration::ZERO, DirectOutcome::Delivered);
        let peers = mapped(&committee);
        let topic = quil_engine::bitmasks::shard_cw_bitmask(&[1; 32]);
        let recipients = keys(&committee);
        let at_limit = vec![9u8; MAX_DIRECT_BYTES];
        assert_eq!(
            deliver(&sender, &peers, 3, &at_limit, &recipients, &topic).await,
            Vec::<Vec<u8>>::new(),
            "a message of exactly the limit goes direct"
        );
        assert_eq!(sender.sent.lock().len(), 14);
        let over = vec![9u8; MAX_DIRECT_BYTES + 1];
        assert_eq!(
            deliver(&sender, &peers, 3, &over, &recipients, &topic).await,
            recipients
        );
        assert_eq!(sender.sent.lock().len(), 14, "nothing more sent directly");
        assert_eq!(sender.sends.counts()[3].kept, 14);
    }

    /// A message up to the direct size limit, sent to every other member of
    /// a committee of 15 at once, is given time to upload every copy.
    #[tokio::test(start_paused = true)]
    async fn a_mid_sized_message_gets_time_to_upload_every_copy() {
        let committee = members(1, 14);
        let sender = Peers::answering(&committee, Duration::from_secs(2), DirectOutcome::Delivered);
        let peers = mapped(&committee);
        let topic = quil_engine::bitmasks::shard_cw_bitmask(&[1; 32]);
        let block = vec![9u8; 200 * 1024];
        assert_eq!(
            deliver(&sender, &peers, 3, &block, &keys(&committee), &topic).await,
            Vec::<Vec<u8>>::new(),
            "every member answering in 2 s is served"
        );
        assert_eq!(sender.sends.counts()[3].served, 14);
    }

    /// The send timeout grows with the bytes uploaded, up to the direct
    /// protocol's own.
    #[test]
    fn the_send_timeout_scales_with_the_upload_up_to_the_protocols() {
        assert_eq!(committee_send_timeout(14, 0), COMMITTEE_SEND_TIMEOUT);
        assert!(
            committee_send_timeout(14, 1000) < COMMITTEE_SEND_TIMEOUT + Duration::from_millis(10)
        );
        assert_eq!(
            committee_send_timeout(4, 1024 * 1024),
            COMMITTEE_SEND_TIMEOUT + Duration::from_secs(1)
        );
        assert_eq!(
            committee_send_timeout(64, MAX_DIRECT_BYTES),
            quil_p2p::direct::DIRECT_REQUEST_TIMEOUT
        );
    }

    /// An earlier build answers once a message is queued, where it can
    /// still be dropped: that serves a resolver reply, asked again if lost,
    /// but a vote, certificate or block still gets its topic copy, and the
    /// member is sent no more of those directly, which would serve nothing.
    /// The peer stays known.
    #[tokio::test]
    async fn a_queued_answer_serves_only_a_resolver_reply() {
        let committee = members(1, 2);
        let sender = Peers::answering(&committee, Duration::ZERO, DirectOutcome::Queued);
        let peers = mapped(&committee);
        let topic = quil_engine::bitmasks::shard_cw_bitmask(&[1; 32]);
        let recipients = keys(&committee);
        for channel in [0, 1, 3] {
            assert_eq!(
                deliver(&sender, &peers, channel, b"m", &recipients, &topic).await,
                recipients,
                "channel {channel}"
            );
            assert_eq!(sender.sends.counts()[channel as usize].earlier, 2);
            assert_eq!(
                sender.sent.lock().len(),
                2,
                "channel {channel}: a member that answered queued is sent no more consensus"
            );
        }
        assert_eq!(
            deliver(
                &sender,
                &peers,
                CW_APP_RESOLVER_CHANNEL,
                b"m",
                &recipients,
                &topic
            )
            .await,
            Vec::<Vec<u8>>::new()
        );
        assert_eq!(sender.sent.lock().len(), 4, "a resolver reply still goes");
        assert!(peers.known.lock().get(&recipients[0]).is_some(), "kept");
    }

    /// A committee send publishes to the topic only for the members not
    /// served: nothing when all were, one copy naming the member when the
    /// last to answer was not, and an unaddressed copy when the message
    /// names no one.
    #[tokio::test(start_paused = true)]
    async fn a_committee_send_publishes_only_for_the_members_left() {
        let committee = members(1, 3);
        let mut sender = Peers::answering(&committee, Duration::ZERO, DirectOutcome::Delivered);
        let peers = mapped(&committee);
        let filter = [1u8; 32];
        let topic = quil_engine::bitmasks::shard_cw_bitmask(&filter);
        let recipients = keys(&committee);

        send_committee(&sender, &peers, 0, &filter, 0, b"vote", &recipients).await;
        assert!(sender.published.lock().is_empty(), "all served");

        sender.answers.insert(
            committee[1].0,
            (Duration::from_secs(1), DirectOutcome::Refused),
        );
        send_committee(&sender, &peers, 0, &filter, 0, b"vote", &recipients).await;
        let published = std::mem::take(&mut *sender.published.lock());
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, topic);
        assert_eq!(
            quil_engine::bitmasks::shard_cw_addressee(&published[0].1),
            Some(quil_engine::bitmasks::shard_cw_addressee_tag(
                &recipients[1]
            ))
        );
        assert_eq!(sender.fallbacks.load(Ordering::Relaxed), 1);
        assert_eq!(sender.sends.counts()[0].copies, 1);

        send_committee(&sender, &peers, 0, &filter, 2, b"ask", &[]).await;
        let published = std::mem::take(&mut *sender.published.lock());
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, topic);
        assert_eq!(
            quil_engine::bitmasks::shard_cw_addressee(&published[0].1),
            None
        );
        assert_eq!(
            quil_engine::bitmasks::shard_cw_split_payload(&published[0].1),
            Some((2, b"ask".as_slice()))
        );
        assert_eq!(sender.fallbacks.load(Ordering::Relaxed), 1);
    }

    /// A standalone worker's message is relayed: the worker is answered,
    /// and the members not served get a topic copy from this node. With
    /// every copy place taken, nothing is sent and the worker is told to
    /// send to the topic itself.
    #[tokio::test(start_paused = true)]
    async fn a_relayed_message_is_answered_then_copied_unless_copies_are_full() {
        static COPIES: quil_engine::spawn_gate::SpawnGate =
            quil_engine::spawn_gate::SpawnGate::new("test-worker-topic-copy", 1);
        let committee = members(1, 2);
        let mut sender = Peers::answering(&committee, Duration::ZERO, DirectOutcome::Delivered);
        sender.answers.insert(
            committee[0].0,
            (Duration::from_secs(1), DirectOutcome::NotConnected),
        );
        let peers = mapped(&committee);
        let filter = vec![1u8; 32];
        let recipients = keys(&committee);

        assert!(
            relay_for_worker(
                &sender,
                &peers,
                &COPIES,
                filter.clone(),
                1,
                b"cert".to_vec(),
                recipients.clone()
            )
            .await
        );
        let copied = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let copy = sender.published.lock().first().cloned();
                if let Some(copy) = copy.filter(|_| COPIES.in_flight() == 0) {
                    return copy;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the topic copy is sent after the answer");
        assert_eq!(
            quil_engine::bitmasks::shard_cw_addressee(&copied.1),
            Some(quil_engine::bitmasks::shard_cw_addressee_tag(
                &recipients[0]
            ))
        );
        assert_eq!(sender.sent.lock().len(), 2);

        let _held = COPIES.try_enter().expect("the copy freed its place");
        assert!(
            !relay_for_worker(
                &sender,
                &peers,
                &COPIES,
                filter,
                1,
                b"cert".to_vec(),
                recipients
            )
            .await,
            "refused with every place taken"
        );
        assert_eq!(sender.sent.lock().len(), 2, "nothing more was sent");
    }

    /// A vote whose topic copy is certain before any send (a member without
    /// a known peer, or one that answered as an earlier build) goes to the
    /// topic at once, as one copy every member reads, and to no member
    /// directly: this node publishes that copy to every connected
    /// subscriber, so a direct copy would only add bytes. The answer is
    /// trusted for the whole retry window, and only for it.
    #[tokio::test(start_paused = true)]
    async fn a_certain_topic_copy_sends_no_direct_copy() {
        let filter = [1u8; 32];
        let committee = members(1, 4);
        let sender = Peers::answering(&committee, Duration::from_secs(1), DirectOutcome::Delivered);
        let peers = mapped(&committee);
        let mut recipients = keys(&committee);
        recipients.push(vec![9u8; 897]);
        let started = tokio::time::Instant::now();
        send_committee(&sender, &peers, 0, &filter, 0, b"vote", &recipients).await;
        println!("REACH committee send");
        let direct = sender.sent.lock().len();
        assert_eq!(
            direct, 0,
            "certain_copy_sent_direct: {direct} direct copies beside a member without a peer"
        );
        let published = sender.published.lock().clone();
        assert_eq!(published.len(), 1, "one topic copy");
        assert_eq!(
            quil_engine::bitmasks::shard_cw_addressee(&published[0].1),
            None,
            "every member reads it"
        );
        let waited = sender.published_at.lock()[0] - started;
        assert_eq!(waited, Duration::ZERO, "certain_copy_waited {waited:?}");

        let mut sender = Peers::answering(&committee, Duration::ZERO, DirectOutcome::Delivered);
        sender
            .answers
            .insert(committee[0].0, (Duration::ZERO, DirectOutcome::Queued));
        let peers = mapped(&committee);
        let recipients = keys(&committee);
        send_committee(&sender, &peers, 0, &filter, 0, b"vote", &recipients).await;
        assert_eq!(
            sender.sent.lock().len(),
            4,
            "the first vote goes to each member"
        );
        let window = quil_p2p::direct::UNSUPPORTED_RETRY_AFTER;
        for (at, message) in [
            (Duration::ZERO, b"cert".as_slice()),
            (window - Duration::from_millis(1), b"cert 2".as_slice()),
        ] {
            let sent = sender.sent.lock().len();
            tokio::time::advance(at.saturating_sub(started.elapsed())).await;
            send_committee(&sender, &peers, 0, &filter, 1, message, &recipients).await;
            println!("REACH committee send");
            let direct = sender.sent.lock().len() - sent;
            assert_eq!(
                direct, 0,
                "certain_copy_sent_direct: {direct} direct copies {at:?} after a member answered as an earlier build"
            );
        }
        assert_eq!(
            sender.published.lock().len(),
            3,
            "each message has its topic copy"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        let sent = sender.sent.lock().len();
        send_committee(&sender, &peers, 0, &filter, 1, b"cert 3", &recipients).await;
        assert_eq!(
            sender.sent.lock().len() - sent,
            4,
            "retry_window_overran: each member is sent its copy again once the window has passed"
        );
    }

    /// A committee whose member refused one vote, as a member whose
    /// application stalls once does, still gets the next vote directly:
    /// only that member's send fell back to the topic. A take in between
    /// forgets the refusal.
    #[tokio::test(start_paused = true)]
    async fn one_refusal_does_not_send_the_committee_to_the_topic() {
        let filter = [1u8; 32];
        let committee = members(1, 4);
        let mut sender = Peers::answering(&committee, Duration::ZERO, DirectOutcome::Delivered);
        let peers = mapped(&committee);
        let recipients = keys(&committee);
        for (round, answer) in [
            DirectOutcome::Refused,
            DirectOutcome::Delivered,
            DirectOutcome::Refused,
            DirectOutcome::Delivered,
        ]
        .into_iter()
        .enumerate()
        {
            sender
                .answers
                .insert(committee[0].0, (Duration::ZERO, answer));
            let sent = sender.sent.lock().len();
            send_committee(&sender, &peers, 0, &filter, 0, &[round as u8], &recipients).await;
            println!("REACH committee send");
            let direct = sender.sent.lock().len() - sent;
            assert_eq!(
                direct, 4,
                "one_refusal_skipped: vote {round} went to {direct} of 4 members directly"
            );
        }
    }

    /// One stall of a member's application refuses every send already in
    /// flight to it, as two messages a member sends together (a
    /// notarization and its finalize vote): both refused are one refusal,
    /// not two in a row, so the next vote still goes to each member
    /// directly.
    #[tokio::test(start_paused = true)]
    async fn refusals_of_sends_in_flight_together_are_one_refusal() {
        let filter = [1u8; 32];
        let committee = members(1, 4);
        let mut sender = Peers::answering(&committee, Duration::ZERO, DirectOutcome::Delivered);
        let stall = quil_p2p::direct::DIRECT_TAKE_WAIT;
        sender
            .answers
            .insert(committee[0].0, (stall, DirectOutcome::Refused));
        let peers = mapped(&committee);
        let recipients = keys(&committee);
        tokio::join!(
            send_committee(&sender, &peers, 0, &filter, 1, b"notarization", &recipients),
            send_committee(&sender, &peers, 0, &filter, 0, b"finalize", &recipients),
        );
        assert_eq!(
            sender.sent.lock().len(),
            8,
            "both messages went to each member"
        );
        send_committee(&sender, &peers, 0, &filter, 0, b"next vote", &recipients).await;
        println!("REACH committee send");
        let direct = sender.sent.lock().len() - 8;
        assert_eq!(
            direct, 4,
            "stall_counted_twice: the next vote went to {direct} of 4 members directly"
        );
    }

    /// A member that refuses consensus sends on a topic in a row is not
    /// stalled once but not taking them: the committee's votes go to the
    /// topic at once, for the short refusal window only, then each member
    /// is sent its copy again.
    #[tokio::test(start_paused = true)]
    async fn refusals_in_a_row_send_the_committee_to_the_topic_for_a_short_window() {
        let filter = [1u8; 32];
        let committee = members(1, 4);
        let mut sender = Peers::answering(&committee, Duration::ZERO, DirectOutcome::Delivered);
        sender
            .answers
            .insert(committee[0].0, (Duration::ZERO, DirectOutcome::Refused));
        let peers = mapped(&committee);
        let recipients = keys(&committee);
        let window = quil_p2p::direct::REFUSED_RETRY_AFTER;
        send_committee(&sender, &peers, 0, &filter, 0, b"vote 1", &recipients).await;
        tokio::time::advance(window - Duration::from_millis(1)).await;
        send_committee(&sender, &peers, 0, &filter, 0, b"vote 2", &recipients).await;
        assert_eq!(
            sender.sent.lock().len(),
            8,
            "both refused votes went to each member"
        );
        let started = tokio::time::Instant::now();
        for (at, message) in [
            (Duration::ZERO, b"vote 3".as_slice()),
            (window - Duration::from_millis(1), b"vote 4".as_slice()),
        ] {
            tokio::time::advance(at.saturating_sub(started.elapsed())).await;
            send_committee(&sender, &peers, 0, &filter, 0, message, &recipients).await;
            println!("REACH committee send");
            let direct = sender.sent.lock().len() - 8;
            assert_eq!(
                direct, 0,
                "refused_window_short: {direct} direct copies {at:?} after the second refusal in a row"
            );
        }
        let published = sender.published.lock().clone();
        assert_eq!(
            quil_engine::bitmasks::shard_cw_addressee(&published[published.len() - 1].1),
            None,
            "every member reads the skipped vote's topic copy"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        send_committee(&sender, &peers, 0, &filter, 0, b"vote 5", &recipients).await;
        let direct = sender.sent.lock().len() - 8;
        assert_eq!(
            direct, 4,
            "refused_window_overran: {direct} of 4 members sent their copy once the window passed"
        );
    }

    /// A member refusing resolver messages, which this node sends without
    /// needing a take, may still take consensus sends on the same topic:
    /// its refusals there never send the committee's votes to the topic.
    #[tokio::test(start_paused = true)]
    async fn a_resolver_refusal_does_not_skip_consensus_sends() {
        let filter = [1u8; 32];
        let committee = members(1, 4);
        let mut sender = Peers::answering(&committee, Duration::ZERO, DirectOutcome::Delivered);
        sender
            .answers
            .insert(committee[0].0, (Duration::ZERO, DirectOutcome::Refused));
        let peers = mapped(&committee);
        let recipients = keys(&committee);
        for request in [
            b"request 1".as_slice(),
            b"request 2".as_slice(),
            b"request 3".as_slice(),
        ] {
            send_committee(
                &sender,
                &peers,
                0,
                &filter,
                CW_APP_RESOLVER_CHANNEL,
                request,
                &recipients,
            )
            .await;
        }
        assert_eq!(
            sender.sent.lock().len(),
            12,
            "each request went to each member"
        );
        sender
            .answers
            .insert(committee[0].0, (Duration::ZERO, DirectOutcome::Delivered));
        send_committee(&sender, &peers, 0, &filter, 0, b"vote", &recipients).await;
        println!("REACH committee send");
        let direct = sender.sent.lock().len() - 12;
        assert_eq!(
            direct, 4,
            "resolver_refusal_skipped: the vote went to {direct} of 4 members directly"
        );
    }

    /// A vote whose topic copy is not certain still goes to each member
    /// directly, and with every member served, to no topic. A resolver
    /// message goes to each member with a known peer whatever the others,
    /// and its topic copy, naming the member left, waits for the sends.
    #[tokio::test(start_paused = true)]
    async fn an_uncertain_topic_copy_still_sends_direct_copies() {
        let filter = [1u8; 32];
        let committee = members(1, 4);
        let sender = Peers::answering(&committee, Duration::from_secs(1), DirectOutcome::Delivered);
        let peers = mapped(&committee);
        let recipients = keys(&committee);
        send_committee(&sender, &peers, 0, &filter, 0, b"vote", &recipients).await;
        println!("REACH committee send");
        let direct = sender.sent.lock().len();
        assert_eq!(
            direct, 4,
            "uncertain_copy_not_sent_direct: {direct} of 4 members sent a copy"
        );
        assert!(
            sender.published.lock().is_empty(),
            "uncertain_copy_published: every member was served"
        );

        let mut with_unmapped = recipients.clone();
        with_unmapped.push(vec![9u8; 897]);
        let started = tokio::time::Instant::now();
        send_committee(
            &sender,
            &peers,
            0,
            &filter,
            CW_APP_RESOLVER_CHANNEL,
            b"ask",
            &with_unmapped,
        )
        .await;
        println!("REACH committee send");
        let direct = sender.sent.lock().len() - 4;
        assert_eq!(
            direct, 4,
            "uncertain_copy_not_sent_direct: a resolver message reached {direct} of 4 members with a peer"
        );
        let published = sender.published.lock().clone();
        assert_eq!(published.len(), 1);
        assert_eq!(
            quil_engine::bitmasks::shard_cw_addressee(&published[0].1),
            Some(quil_engine::bitmasks::shard_cw_addressee_tag(
                &with_unmapped[4]
            )),
            "only the member left reads it"
        );
        assert_eq!(
            sender.published_at.lock()[0] - started,
            Duration::from_secs(1),
            "after the sends"
        );
    }

    /// A vote's topic copy leaves when the first member is not served, not
    /// after the slowest direct send; so does a standalone worker's, whose
    /// answer still waits for every send.
    #[tokio::test(start_paused = true)]
    async fn the_topic_copy_does_not_wait_for_a_slow_direct_send() {
        static COPIES: quil_engine::spawn_gate::SpawnGate =
            quil_engine::spawn_gate::SpawnGate::new("test-slow-send-copy", 4);
        let filter = [1u8; 32];
        let committee = members(1, 4);
        let answering = || {
            let mut sender = Peers::answering(&committee, Duration::ZERO, DirectOutcome::Delivered);
            sender.answers.insert(
                committee[0].0,
                (Duration::from_millis(5), DirectOutcome::NotConnected),
            );
            sender.answers.insert(
                committee[1].0,
                (Duration::from_secs(60), DirectOutcome::Delivered),
            );
            sender
        };
        let recipients = keys(&committee);

        let sender = answering();
        let started = tokio::time::Instant::now();
        send_committee(
            &sender,
            &mapped(&committee),
            0,
            &filter,
            0,
            b"vote",
            &recipients,
        )
        .await;
        println!("REACH committee send");
        let took = started.elapsed();
        assert!(
            took >= COMMITTEE_SEND_TIMEOUT,
            "the slow send ran: {took:?}"
        );
        let waited = sender.published_at.lock()[0] - started;
        assert!(
            waited <= Duration::from_millis(5),
            "topic_copy_waited {waited:?} for the slowest direct send"
        );
        assert_eq!(
            quil_engine::bitmasks::shard_cw_addressee(&sender.published.lock()[0].1),
            None,
            "every member reads a copy sent while sends are out"
        );

        let sender = answering();
        let started = tokio::time::Instant::now();
        assert!(
            relay_for_worker(
                &sender,
                &mapped(&committee),
                &COPIES,
                filter.to_vec(),
                1,
                b"cert".to_vec(),
                recipients.clone(),
            )
            .await
        );
        println!("REACH committee send");
        assert!(
            started.elapsed() >= COMMITTEE_SEND_TIMEOUT,
            "the worker is answered after every send"
        );
        let mut copied = None;
        for _ in 0..1000 {
            copied = sender.published_at.lock().first().copied();
            if copied.is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
        let waited = copied.expect("the worker's message has a topic copy") - started;
        assert!(
            waited <= Duration::from_millis(5),
            "topic_copy_waited {waited:?} for the slowest direct send of a worker's message"
        );
    }

    /// The send line counts each member by why it was not served, the
    /// direct bytes by outcome (a send to a peer not connected sends none),
    /// and each topic copy by its wait; a message whose topic copy was
    /// certain counts the members it sent nothing as skipped, a member that
    /// refused once among them.
    #[tokio::test(start_paused = true)]
    async fn the_send_line_splits_unserved_members_by_cause_and_bytes_by_outcome() {
        let filter = [1u8; 32];
        let committee = members(1, 6);
        let mut sender = Peers::answering(&committee, Duration::ZERO, DirectOutcome::Delivered);
        let answers = [
            DirectOutcome::Queued,
            DirectOutcome::NotConnected,
            DirectOutcome::Refused,
            DirectOutcome::Failed,
        ];
        for ((peer, _), answer) in committee.iter().skip(1).zip(answers) {
            sender
                .answers
                .insert(*peer, (Duration::from_millis(20), answer));
        }
        sender.answers.insert(
            committee[5].0,
            (Duration::from_secs(60), DirectOutcome::Delivered),
        );
        let peers = mapped(&committee);
        let recipients = keys(&committee);
        send_committee(&sender, &peers, 0, &filter, 0, b"vote", &recipients).await;
        send_committee(&sender, &peers, 0, &filter, 1, b"cert", &recipients).await;
        println!("REACH committee send");
        // A copy: channel, nonce, message.
        let copy = 1 + 8 + 4;
        let [votes, certificates, ..] = sender.sends.counts();
        assert_eq!(
            votes,
            ChannelSendCounts {
                messages: 1,
                members: 6,
                served: 1,
                earlier: 1,
                not_connected: 1,
                refused: 1,
                timed_out: 1,
                failed: 1,
                copies: 1,
                delays: [0, 1, 0, 0, 0, 0, 0],
                bytes: [copy; 5],
                ..Default::default()
            },
            "send_line_miscounted the vote"
        );
        assert_eq!(
            votes.to_string(),
            "1/6/1/0/0/1/1/1/1/1/0/1;0/1/0/0/0/0/0;13/13/13/13/13",
            "send_line_miscounted the vote's fields"
        );
        assert_eq!(
            certificates,
            ChannelSendCounts {
                messages: 1,
                members: 6,
                skipped: 5,
                earlier: 1,
                copies: 1,
                delays: [1, 0, 0, 0, 0, 0, 0],
                ..Default::default()
            },
            "send_line_miscounted the certificate"
        );
    }

    /// Past the bound, nothing is sent directly: every recipient is left to
    /// the topic.
    #[tokio::test]
    async fn too_many_recipients_all_go_to_the_topic() {
        let sender = Peers::default();
        let peers = mapped(&[]);
        let many: Vec<Vec<u8>> = (0..=MAX_DIRECT_RECIPIENTS as u8)
            .map(|n| vec![n; 897])
            .collect();
        let topic = quil_engine::bitmasks::shard_cw_bitmask(&[1; 32]);
        assert_eq!(deliver(&sender, &peers, 1, b"x", &many, &topic).await, many);
        assert!(sender.sent.lock().is_empty());
    }

    /// The recipient bound's edge: [`MAX_DIRECT_RECIPIENTS`] members each get
    /// their copy, and one member more sends none.
    #[tokio::test]
    async fn the_most_recipients_each_get_a_copy_and_one_more_get_none() {
        let topic = quil_engine::bitmasks::shard_cw_bitmask(&[1; 32]);
        let most = members(0, MAX_DIRECT_RECIPIENTS as u8);
        let sender = Peers::answering(&most, Duration::ZERO, DirectOutcome::Delivered);
        let left = deliver(&sender, &mapped(&most), 1, b"x", &keys(&most), &topic).await;
        assert!(left.is_empty(), "{} of the most members left", left.len());
        assert_eq!(sender.sent.lock().len(), MAX_DIRECT_RECIPIENTS);

        let one_more = members(0, MAX_DIRECT_RECIPIENTS as u8 + 1);
        let sender = Peers::answering(&one_more, Duration::ZERO, DirectOutcome::Delivered);
        let left = deliver(
            &sender,
            &mapped(&one_more),
            1,
            b"x",
            &keys(&one_more),
            &topic,
        )
        .await;
        assert_eq!(
            left,
            keys(&one_more),
            "one member more: all left to the topic"
        );
        assert!(sender.sent.lock().is_empty());
    }

    /// The topic copy: none when every member was served, one naming the
    /// member when one is left, one every member reads when more are.
    #[test]
    fn the_members_left_share_one_topic_copy() {
        let (a, b) = (vec![1u8; 897], vec![2u8; 897]);
        assert_eq!(fallback_payload(1, b"cert", &[]), None);
        let one = fallback_payload(1, b"cert", std::slice::from_ref(&a)).unwrap();
        assert_eq!(
            quil_engine::bitmasks::shard_cw_addressee(&one),
            Some(quil_engine::bitmasks::shard_cw_addressee_tag(&a))
        );
        let both = fallback_payload(1, b"cert", &[a, b]).unwrap();
        assert_eq!(quil_engine::bitmasks::shard_cw_addressee(&both), None);
        assert_eq!(
            quil_engine::bitmasks::shard_cw_split_payload(&both),
            Some((1, b"cert".as_slice()))
        );
    }

    // Pairings of builds on the three hops of a direct send: sender to the
    // member's node (peer to peer), that node to its standalone worker, and
    // a standalone worker to its master's relay. In each, a vote reaches a
    // member taken, or the member gets its topic copy, and no hop spends a
    // direct copy that serves nothing. Earlier builds are stubs giving their
    // answers: a worker without `taken`, a master without
    // `relays_consensus`, a receiver on the earlier protocol ("queued").

    /// A node of this build relaying to its standalone worker.
    struct WorkerAnswering(quil_types::proto::node::DeliverShardConsensusResponse);

    #[async_trait::async_trait]
    impl super::super::shard_cw_lane::ShardWorkers for WorkerAnswering {
        async fn deliver_shard_consensus(
            &self,
            _: &[u8],
            _: u64,
            _: Vec<u8>,
            _: Vec<u8>,
            _: Option<std::time::Instant>,
        ) -> quil_engine::remote_worker::RemoteDelivery {
            quil_engine::remote_worker::RemoteDelivery::answered(&self.0)
        }
    }

    /// What a member's node of this build answers a vote's sender, its
    /// standalone worker having answered `worker`.
    async fn node_answers(
        worker: quil_types::proto::node::DeliverShardConsensusResponse,
    ) -> DirectOutcome {
        let (ack, answered) = quil_p2p::direct::DirectAck::new();
        super::super::shard_cw_lane::forward_to_worker(
            &WorkerAnswering(worker),
            &[1; 32],
            0,
            b"vote".to_vec(),
            vec![5; 897],
            None,
            Some(ack),
        )
        .await;
        DirectOutcome::answered(
            answered
                .await
                .unwrap_or(quil_p2p::direct::DirectAnswer::Refused),
        )
    }

    /// Two votes and a resolver reply to members whose nodes answer
    /// `outcome`: the members served by the first vote, its topic copies,
    /// and the direct copies the second vote and the reply cost.
    async fn votes_to(outcome: DirectOutcome) -> (u64, usize, usize, usize) {
        let committee = members(1, 2);
        let sender = Peers::answering(&committee, Duration::ZERO, outcome);
        let peers = mapped(&committee);
        let filter = [1u8; 32];
        let recipients = keys(&committee);
        send_committee(&sender, &peers, 0, &filter, 0, b"vote", &recipients).await;
        let served = sender.sends.counts()[0].served;
        let copies = sender.published.lock().len();
        let sent = sender.sent.lock().len();
        send_committee(&sender, &peers, 0, &filter, 0, b"vote 2", &recipients).await;
        let second = sender.sent.lock().len() - sent;
        send_committee(
            &sender,
            &peers,
            0,
            &filter,
            CW_APP_RESOLVER_CHANNEL,
            b"reply",
            &recipients,
        )
        .await;
        let reply = sender.sent.lock().len() - sent - second;
        (served, copies, second, reply)
    }

    /// This build everywhere: the worker relays votes through its master,
    /// the member's worker takes them, its node says so, and the vote costs
    /// one direct copy per member and no topic copy.
    #[tokio::test]
    async fn pairing_this_master_with_this_worker() {
        let master = quil_rpc::global_service::shard_direct_relay_answer(true);
        assert!(
            quil_engine::worker_node::relays_through_master(0, || {
                quil_engine::worker_node::master_relays_consensus(&master)
            }),
            "a vote is relayed through the master"
        );
        let answer = node_answers(quil_engine::worker_node::shard_consensus_answer(true)).await;
        assert_eq!(
            answer,
            DirectOutcome::Delivered,
            "the worker's take reaches the sender"
        );
        assert_eq!(
            node_answers(quil_engine::worker_node::shard_consensus_answer(false)).await,
            DirectOutcome::Refused,
            "an engine queue that dropped it"
        );
        assert_eq!(
            votes_to(answer).await,
            (2, 0, 2, 2),
            "served, topic copies, direct votes after a queued answer, direct replies"
        );
    }

    /// This build's node, its standalone worker an earlier build: the
    /// worker's "accepted" does not say its engine took the vote, so the
    /// sender is told "queued", sends the topic copy (which the worker reads
    /// itself) and sends that member no more votes directly.
    #[tokio::test]
    async fn pairing_this_master_with_an_earlier_worker() {
        let earlier_worker = quil_types::proto::node::DeliverShardConsensusResponse {
            accepted: true,
            ..Default::default()
        };
        let answer = node_answers(earlier_worker).await;
        assert_eq!(
            answer,
            DirectOutcome::Queued,
            "an earlier worker's acceptance reads as queued"
        );
        assert_eq!(
            votes_to(answer).await,
            (0, 1, 0, 2),
            "served, topic copies, direct votes after a queued answer, direct replies"
        );
    }

    /// An earlier master, this build's worker: the master's answer lacks
    /// `relays_consensus`, so the worker sends votes, certificates and
    /// blocks to the topic itself and relays only resolver messages.
    #[tokio::test]
    async fn pairing_an_earlier_master_with_this_worker() {
        let earlier_master = quil_types::proto::global::SendShardConsensusDirectResponse {
            delivered: true,
            ..Default::default()
        };
        for channel in [
            0,
            1,
            quil_engine::cw_app_seams::CW_APP_BLOCK_CHANNEL,
            CW_APP_RESOLVER_CHANNEL,
        ] {
            let relayed = quil_engine::worker_node::relays_through_master(channel, || {
                quil_engine::worker_node::master_relays_consensus(&earlier_master)
            });
            assert_eq!(
                relayed,
                channel == CW_APP_RESOLVER_CHANNEL,
                "channel {channel}"
            );
        }
    }

    /// A member's node on the earlier protocol answers "queued": its first
    /// vote also gets the topic copy, later votes go only there, and
    /// resolver replies (which "queued" serves) still go directly.
    #[tokio::test]
    async fn pairing_this_sender_with_an_earlier_receiver() {
        assert_eq!(
            votes_to(DirectOutcome::Queued).await,
            (0, 1, 0, 2),
            "served, topic copies, direct votes after a queued answer, direct replies"
        );
    }
}
