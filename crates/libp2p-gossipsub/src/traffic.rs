//! QUILIBRIUM: an always-on hook that reports every message copy this
//! behaviour receives, forwards or publishes, so the node can count its
//! gossip traffic by topic class without the per-topic metric families.

use libp2p_identity::PeerId;

use crate::{RawMessage, TopicHash};

/// The point at which a message copy is observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrafficKind {
    /// A copy received from a peer, before the duplicate check.
    Received,
    /// The first copy of a message: it passed the duplicate check.
    FirstReceived,
    /// A copy queued for a peer: our own publish or a forward.
    Sent,
    /// A message this node published, counted once however many peers it
    /// was sent to.
    Published,
}

/// What became of one copy of a followed message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyEvent {
    /// Queued for a peer as this node published the message.
    Published,
    /// Queued for a peer that asked for the message (IWANT).
    Answered,
    /// Dropped after waiting `publish_queue_duration` in a peer's queue.
    PublishTimedOut,
    /// An answer dropped after waiting `forward_queue_duration` in a peer's queue.
    ForwardTimedOut,
    /// The stream to a peer took the last byte of a published copy.
    Written,
}

/// What tells a message from every other: its author's id and number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MessageOrigin {
    /// See [`RawMessage::source`].
    pub source: Option<PeerId>,
    /// See [`RawMessage::sequence_number`].
    pub sequence_number: Option<u64>,
}

impl From<&RawMessage> for MessageOrigin {
    fn from(message: &RawMessage) -> Self {
        Self {
            source: message.source,
            sequence_number: message.sequence_number,
        }
    }
}

/// Receives every observed message copy with its encoded size (the message
/// as framed in the RPC, without the RPC and transport overhead).
///
/// It runs on the behaviour's poll path, once per copy, so an implementation
/// must be cheap, must not block and must not allocate. Nothing it is told or
/// answers changes what is sent, or when.
pub trait TrafficObserver: Send + Sync {
    /// One copy of a message with payload `data` on `topic`, `bytes` long
    /// encoded, observed as `kind`.
    fn observe(&self, kind: TrafficKind, topic: &TopicHash, data: &[u8], bytes: usize);

    /// This node is about to queue the first copy of its own `message`.
    fn publishing(&self, _message: &RawMessage) {}

    /// Whether [`copy`](Self::copy) is to be told of `message`'s copies.
    /// Connections ask on their own tasks.
    fn follows(&self, _message: &RawMessage) -> bool {
        false
    }

    /// `event` befell a copy of a followed `message`.
    /// [`CopyEvent::Written`] is told on the connection's task.
    fn copy(&self, _message: MessageOrigin, _event: CopyEvent) {}
}
