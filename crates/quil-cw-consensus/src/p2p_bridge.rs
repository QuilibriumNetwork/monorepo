//! Channel-backed commonware-p2p `Sender`/`Receiver` bridging simplex's three
//! consensus channels onto the node's existing `:8340` mTLS transport.
//!
//! simplex's `engine.start(vote, certificate, resolver)` wants a
//! `(Sender, Receiver)` pair per channel. Rather than adopt commonware's own
//! authenticated networking, we implement the two traits over plain channels:
//!
//! - **Outbound**: `Sender::send` pushes an [`Outbound`] `{channel, recipients,
//!   bytes}` onto a shared queue the node drains and fans out over `:8340`
//!   `SubmitGlobalConsensus` (tagging the channel id so the peer demuxes).
//! - **Inbound**: the node feeds each demuxed `:8340` message into the matching
//!   channel's `inbound_tx`; [`ChannelReceiver`] yields it to the engine.
//!
//! So the mTLS transport, committee endpoint map, and connection reuse stay in
//! the node (DirectGlobalConsensusPublisher); this is just the trait shim.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Buf as _;
use commonware_actor::{Feedback, Unreliable};
use commonware_cryptography::PublicKey;
pub use commonware_p2p::Message;
use commonware_p2p::{CheckedSender, LimitedSender, Receiver, Recipients};
use commonware_runtime::{IoBuf, IoBufs};
use tokio::sync::mpsc;

/// An outbound consensus message the node must deliver over `:8340`.
pub struct Outbound<P> {
    /// simplex channel id: 0=vote, 1=certificate, 2=resolver.
    pub channel: u64,
    /// Committee members to deliver to (already expanded from `Recipients`).
    pub recipients: Vec<P>,
    /// The encoded simplex message.
    pub bytes: Vec<u8>,
    /// simplex priority hint.
    pub priority: bool,
}

/// Error yielded when the inbound channel closes.
#[derive(Debug)]
pub struct Closed;
impl std::fmt::Display for Closed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "p2p bridge inbound channel closed")
    }
}
impl std::error::Error for Closed {}

/// commonware-p2p `Sender` that enqueues outbound messages for the node.
pub struct ChannelSender<P> {
    channel: u64,
    peers: Arc<[P]>,
    out: mpsc::UnboundedSender<Outbound<P>>,
    /// Own key and inbound queue: broadcasts are also delivered locally.
    echo: Option<(P, mpsc::UnboundedSender<Message<P>>)>,
}

impl<P: Clone> Clone for ChannelSender<P> {
    fn clone(&self) -> Self {
        Self {
            channel: self.channel,
            peers: self.peers.clone(),
            out: self.out.clone(),
            echo: self.echo.clone(),
        }
    }
}

impl<P: PublicKey> LimitedSender for ChannelSender<P> {
    type PublicKey = P;
    type Checked<'a>
        = ChannelCheckedSender<P>
    where
        Self: 'a;

    fn check(&mut self, recipients: Recipients<P>) -> Result<Self::Checked<'_>, SystemTime> {
        // No rate limiting on the consensus committee (small, authenticated set).
        let recipients = match recipients {
            Recipients::All => self.peers.iter().cloned().collect(),
            Recipients::Some(r) => r,
            Recipients::One(r) => vec![r],
        };
        Ok(ChannelCheckedSender {
            channel: self.channel,
            recipients,
            out: self.out.clone(),
            echo: self.echo.clone(),
        })
    }
}

// `Sender` is auto-implemented for any `LimitedSender` via a blanket impl.

/// Checked sender returned by [`ChannelSender`].
pub struct ChannelCheckedSender<P> {
    channel: u64,
    recipients: Vec<P>,
    out: mpsc::UnboundedSender<Outbound<P>>,
    echo: Option<(P, mpsc::UnboundedSender<Message<P>>)>,
}

impl<P: PublicKey> CheckedSender for ChannelCheckedSender<P> {
    type PublicKey = P;

    fn recipients(&self) -> Vec<P> {
        self.recipients.clone()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let mut bufs: IoBufs = message.into();
        let bytes = bufs.copy_to_bytes(bufs.remaining()).to_vec();
        if let Some((me, inbound)) = self.echo {
            let _ = inbound.send(inbound_message(me, bytes.clone()));
        }
        let _ = self.out.send(Outbound {
            channel: self.channel,
            recipients: self.recipients,
            bytes,
            priority,
        });
        Unreliable::new(Feedback::Ok)
    }
}

/// commonware-p2p `Receiver` that yields messages the node fed in.
#[derive(Debug)]
pub struct ChannelReceiver<P> {
    rx: mpsc::UnboundedReceiver<Message<P>>,
    channel: u64,
    watch: Option<Arc<InputsWatch>>,
}

impl<P> ChannelReceiver<P> {
    /// Report this channel's close through `watch` ([`InputsWatch`]).
    pub(crate) fn watched(mut self, watch: Arc<InputsWatch>) -> Self {
        self.watch = Some(watch);
        self
    }
}

impl<P: PublicKey> Receiver for ChannelReceiver<P> {
    type Error = Closed;
    type PublicKey = P;

    async fn recv(&mut self) -> Result<Message<P>, Self::Error> {
        let message = self.rx.recv().await;
        if message.is_none() {
            if let Some(watch) = &self.watch {
                watch.closed(self.channel);
            }
        }
        message.ok_or(Closed)
    }
}

/// How a consensus host's input channels tell a requested stop from an
/// unexpected close. Their owner closes them only after setting the host's
/// stop flag, so a close then is routine and logged nowhere (the engine's
/// resolver logs its own `receiver closed`, which the node's log outputs
/// drop). A close without that request is the owner's defect: the engine
/// stops on it, so it is warned once per host, naming the engine.
#[derive(Debug)]
pub(crate) struct InputsWatch {
    stop: Arc<AtomicBool>,
    partition: String,
    reported: AtomicBool,
}

impl InputsWatch {
    pub(crate) fn new(stop: Arc<AtomicBool>, partition: String) -> Arc<Self> {
        Arc::new(Self {
            stop,
            partition,
            reported: AtomicBool::new(false),
        })
    }

    fn closed(&self, channel: u64) {
        if self.stop.load(Ordering::Acquire) || self.reported.swap(true, Ordering::AcqRel) {
            return;
        }
        tracing::warn!(
            partition = %self.partition,
            channel,
            scope = "local",
            action = "report",
            "consensus engine's inputs closed without a stop request, so the engine stops; \
             its owner must stop it before dropping its inputs: report this line"
        );
    }
}

/// A wired-up channel: the `(sender, receiver)` pair for `engine.start`, plus
/// the `inbound_tx` the node uses to deliver demuxed `:8340` messages.
pub struct P2pChannel<P> {
    pub sender: ChannelSender<P>,
    pub receiver: ChannelReceiver<P>,
    /// Node feeds `(from_pubkey, IoBuf)` here for messages received on this channel.
    pub inbound_tx: mpsc::UnboundedSender<Message<P>>,
}

/// Build one simplex channel bound to the shared outbound queue.
pub fn build_channel<P: PublicKey>(
    channel: u64,
    peers: Arc<[P]>,
    out: mpsc::UnboundedSender<Outbound<P>>,
) -> P2pChannel<P> {
    let (inbound_tx, rx) = mpsc::unbounded_channel();
    P2pChannel {
        sender: ChannelSender {
            channel,
            peers,
            out,
            echo: None,
        },
        receiver: ChannelReceiver {
            rx,
            channel,
            watch: None,
        },
        inbound_tx,
    }
}

/// The vote channel, with this member's own broadcasts also delivered to its
/// own receiver.
///
/// Simplex hands a vote to the local batcher only when it is first constructed.
/// A vote replayed from the journal is rebroadcast as a retry and never reaches
/// the batcher again, so after a restart of every member a committee whose
/// quorum equals its size (three members or fewer) could never assemble the
/// certificate that leaves the view. The batcher ignores an identical duplicate.
pub fn build_vote_channel<P: PublicKey>(
    channel: u64,
    peers: Arc<[P]>,
    out: mpsc::UnboundedSender<Outbound<P>>,
    me: Option<P>,
) -> P2pChannel<P> {
    let mut built = build_channel(channel, peers, out);
    built.sender.echo = me.map(|me| (me, built.inbound_tx.clone()));
    built
}

/// Helper for the node's inbound path: wrap raw bytes + sender into a `Message`.
pub fn inbound_message<P: PublicKey>(from: P, bytes: Vec<u8>) -> Message<P> {
    (from, IoBuf::from(bytes))
}

/// No-op `Blocker`: the global committee is a small, mTLS-authenticated set, so
/// there is no adversarial peer to disconnect (blocking is handled at the mTLS
/// layer, not by consensus).
pub struct NoopBlocker<P>(std::marker::PhantomData<P>);

impl<P> Default for NoopBlocker<P> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}
impl<P> Clone for NoopBlocker<P> {
    fn clone(&self) -> Self {
        Self(std::marker::PhantomData)
    }
}
impl<P: PublicKey> commonware_p2p::Blocker for NoopBlocker<P> {
    type PublicKey = P;
    fn block(&mut self, _peer: P) -> Feedback {
        Feedback::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::falcon_base::{FalconPrivateKey, FalconPublicKey};
    // Only the tests call `ChannelSender::send` through the trait; the module
    // itself implements it, so the import belongs here rather than at the top.
    use commonware_cryptography::Signer as _;
    use commonware_math::algebra::Random;
    use commonware_p2p::Sender as _;

    fn pk() -> FalconPublicKey {
        FalconPrivateKey::random(commonware_utils::test_rng()).public_key()
    }

    #[test]
    fn outbound_enqueues_bytes_and_recipients() {
        let a = pk();
        let b = pk();
        let peers: Arc<[FalconPublicKey]> = Arc::from(vec![a.clone(), b.clone()]);
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Outbound<FalconPublicKey>>();
        let mut ch = build_channel(0, peers.clone(), out_tx);

        // Sender::send (default) → check → CheckedSender::send.
        let sent = ch.sender.send(Recipients::All, b"vote-msg".to_vec(), true);
        assert_eq!(sent.len(), 2, "All expands to the committee");

        let msg = out_rx.try_recv().expect("enqueued");
        assert_eq!(msg.channel, 0);
        assert_eq!(msg.bytes, b"vote-msg");
        assert_eq!(msg.recipients.len(), 2);
        assert!(msg.priority);
    }

    #[test]
    fn inbound_delivers_to_receiver() {
        let a = pk();
        let peers: Arc<[FalconPublicKey]> = Arc::from(vec![a.clone()]);
        let (out_tx, _out_rx) = mpsc::unbounded_channel();
        let mut ch = build_channel(1, peers, out_tx);

        ch.inbound_tx
            .send(inbound_message(a.clone(), b"cert-msg".to_vec()))
            .unwrap();

        let (from, buf) = futures::executor::block_on(ch.receiver.recv()).expect("recv");
        assert_eq!(from, a);
        assert_eq!(buf.as_ref(), b"cert-msg");
    }

    #[test]
    fn vote_channel_delivers_own_broadcasts_locally() {
        let me = pk();
        let peer = pk();
        let peers: Arc<[FalconPublicKey]> = Arc::from(vec![peer]);
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Outbound<FalconPublicKey>>();
        let mut ch = build_vote_channel(0, peers, out_tx, Some(me.clone()));

        let _ = ch.sender.send(Recipients::All, b"nullify".to_vec(), true);

        assert_eq!(
            out_rx.try_recv().expect("still sent to peers").bytes,
            b"nullify"
        );
        let (from, buf) = futures::executor::block_on(ch.receiver.recv()).expect("recv");
        assert_eq!(from, me);
        assert_eq!(buf.as_ref(), b"nullify");
    }

    /// Warnings and errors logged on this thread while `f` runs.
    fn alarms(f: impl FnOnce()) -> String {
        use tracing_subscriber::layer::SubscriberExt as _;
        #[derive(Clone, Default)]
        struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lines = Lines::default();
        let writer = lines.clone();
        let output = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(move || writer.clone());
        let subscriber = tracing_subscriber::registry()
            .with(tracing_subscriber::filter::LevelFilter::WARN)
            .with(output);
        tracing::subscriber::with_default(subscriber, f);
        let text = lines.0.lock().unwrap().clone();
        String::from_utf8(text).unwrap()
    }

    /// A host's three input channels, watched as a host watches them,
    /// closed by their owner with the stop flag at `stop`: what each
    /// receiver then logs.
    fn close_inputs(stop: bool) -> String {
        let watch = InputsWatch::new(Arc::new(AtomicBool::new(stop)), "app-00".to_string());
        let peers: Arc<[FalconPublicKey]> = Arc::from(vec![pk()]);
        let (out_tx, _out_rx) = mpsc::unbounded_channel();
        let mut receivers: Vec<_> = (0..3)
            .map(|channel| {
                let P2pChannel {
                    receiver,
                    inbound_tx,
                    ..
                } = build_channel(channel, peers.clone(), out_tx.clone());
                drop(inbound_tx);
                receiver.watched(watch.clone())
            })
            .collect();
        alarms(|| {
            for receiver in &mut receivers {
                assert!(futures::executor::block_on(receiver.recv()).is_err());
            }
        })
    }

    /// The owner closes a host's inputs once it has asked the host to
    /// stop: that close is routine and logs no warning or error.
    #[test]
    fn inputs_closed_on_a_requested_stop_log_no_alarm() {
        let text = close_inputs(true);
        assert!(text.is_empty(), "a requested stop logged an alarm: {text}");
    }

    /// Inputs closed without a stop request stop the engine: one warning,
    /// whichever channel sees it first, naming the engine and the action.
    #[test]
    fn inputs_closed_without_a_stop_warn_once_with_scope_and_action() {
        let text = close_inputs(false);
        assert_eq!(text.lines().count(), 1, "one warning per host: {text}");
        for wanted in [
            "WARN",
            "without a stop request",
            "app-00",
            "scope",
            "local",
            "action",
            "report",
        ] {
            assert!(text.contains(wanted), "no {wanted:?} in {text}");
        }
    }
}
