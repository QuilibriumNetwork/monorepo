// QUILIBRIUM: what a gossip stream's buffers hold once a message has passed. Each test drives a
// framed stream pair with the calls the handler makes, over an in-memory pipe.

use std::{
    collections::{HashMap, VecDeque},
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use asynchronous_codec::{Framed, FramedParts};
use bytes::BytesMut;
use futures::{prelude::*, task::noop_waker_ref};

use crate::{
    config::ValidationMode,
    handler::HandlerEvent,
    protocol::{poll_flush_outbound, GossipsubCodec},
    topic::TopicHash,
    types::{RawMessage, Rpc},
};

/// Most bytes one read or write of a [`Pipe`] moves, so that a frame spans many of them and a
/// read can end in the frame after it.
const PIPE_STEP: usize = 5_000;
const LARGE: usize = 4 * 1024 * 1024;
const SMALL: usize = 700;
/// An idle stream's buffer stays under this.
const IDLE_MAX: usize = 128 * 1024;

/// One direction of a stream, holding at most `limit` unread bytes.
#[derive(Clone)]
pub(crate) struct Pipe {
    bytes: Arc<Mutex<VecDeque<u8>>>,
    limit: usize,
}

impl Pipe {
    pub(crate) fn new(limit: usize) -> Self {
        Pipe {
            bytes: Arc::default(),
            limit,
        }
    }
}

impl AsyncRead for Pipe {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut bytes = self.bytes.lock().unwrap();
        let n = buf.len().min(PIPE_STEP).min(bytes.len());
        if n == 0 {
            return Poll::Pending;
        }
        for (to, from) in buf.iter_mut().zip(bytes.drain(..n)) {
            *to = from;
        }
        Poll::Ready(Ok(n))
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut bytes = self.bytes.lock().unwrap();
        let n = buf.len().min(PIPE_STEP).min(self.limit - bytes.len());
        if n == 0 {
            return Poll::Pending;
        }
        bytes.extend(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub(crate) type TestStream = Framed<Pipe, GossipsubCodec>;

pub(crate) fn codec() -> GossipsubCodec {
    GossipsubCodec::new(16 * 1024 * 1024, ValidationMode::None, HashMap::new())
}

fn stream_pair() -> (TestStream, TestStream) {
    let pipe = Pipe::new(usize::MAX);
    (
        Framed::new(pipe.clone(), codec()),
        Framed::new(pipe, codec()),
    )
}

pub(crate) fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i % 251) as u8 ^ (i >> 12) as u8 ^ seed)
        .collect()
}

/// Sends one RPC as the handler does, and flushes as far as the pipe takes it.
pub(crate) fn send(mut stream: TestStream, data: Vec<u8>) -> (TestStream, bool) {
    let rpc = Rpc {
        messages: vec![RawMessage {
            source: None,
            data,
            sequence_number: None,
            topic: TopicHash::from_raw("test"),
            signature: None,
            key: None,
            validated: false,
        }],
        subscriptions: vec![],
        control_msgs: vec![],
    };
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(matches!(
        Pin::new(&mut stream).poll_ready(&mut cx),
        Poll::Ready(Ok(()))
    ));
    Pin::new(&mut stream)
        .start_send(rpc.into_protobuf())
        .unwrap();
    let (stream, flushed) = poll_flush_outbound(stream, &mut cx);
    match flushed {
        Poll::Ready(result) => {
            result.unwrap();
            (stream, true)
        }
        Poll::Pending => (stream, false),
    }
}

/// The data of the next message, if its frame has arrived.
pub(crate) fn receive(stream: &mut TestStream) -> Option<Vec<u8>> {
    let mut cx = Context::from_waker(noop_waker_ref());
    match stream.poll_next_unpin(&mut cx) {
        Poll::Ready(Some(Ok(HandlerEvent::Message { mut rpc, .. }))) => {
            assert_eq!(rpc.messages.len(), 1);
            Some(rpc.messages.remove(0).data)
        }
        Poll::Pending => None,
        other => panic!("unexpected {other:?}"),
    }
}

/// Whether the allocation behind an empty `buffer` has at least `len` bytes. Its capacity does
/// not tell: it shrinks as bytes are taken from the front, and the allocation stays.
fn holds(buffer: &mut BytesMut, len: usize) -> bool {
    assert!(buffer.is_empty());
    buffer.try_reclaim(len)
}

/// Passes one large message, then small ones, and returns both ends' parts.
fn after_a_large_message() -> (
    FramedParts<Pipe, GossipsubCodec>,
    FramedParts<Pipe, GossipsubCodec>,
) {
    let (mut outbound, mut inbound) = stream_pair();
    for (len, seed) in [(LARGE, 1), (SMALL, 2), (SMALL, 3), (SMALL, 4)] {
        let sent = data(len, seed);
        let (stream, flushed) = send(outbound, sent.clone());
        outbound = stream;
        assert!(flushed);
        assert!(
            receive(&mut inbound) == Some(sent),
            "message {seed} differs"
        );
        assert!(receive(&mut inbound).is_none());
    }
    (outbound.into_parts(), inbound.into_parts())
}

#[test]
fn reproduces_write_buffer_kept_after_a_large_rpc() {
    let (mut outbound, _) = after_a_large_message();
    assert!(
        !holds(&mut outbound.write_buffer, IDLE_MAX),
        "the idle outbound stream still holds the large message's buffer"
    );
}

#[test]
fn reproduces_read_buffer_kept_after_a_large_rpc() {
    let (_, mut inbound) = after_a_large_message();
    assert!(
        !holds(&mut inbound.read_buffer, IDLE_MAX),
        "the idle inbound stream still holds the large message's buffer"
    );
}

#[test]
fn small_rpcs_keep_their_buffers() {
    const LEN: usize = 24 * 1024;
    let (mut outbound, mut inbound) = stream_pair();
    for seed in 0..4 {
        outbound = send(outbound, data(LEN, seed)).0;
        assert!(receive(&mut inbound) == Some(data(LEN, seed)));
    }
    assert!(
        holds(&mut outbound.into_parts().write_buffer, LEN),
        "the outbound buffer was given up between small messages"
    );
    assert!(
        holds(&mut inbound.into_parts().read_buffer, LEN),
        "the inbound buffer was given up between small messages"
    );
}

#[test]
fn large_rpcs_back_to_back_arrive_whole() {
    let (mut outbound, mut inbound) = stream_pair();
    let lens = [LARGE, LARGE + 777, SMALL, LARGE / 2, SMALL];
    for (seed, len) in lens.into_iter().enumerate() {
        outbound = send(outbound, data(len, seed as u8)).0;
    }
    for (seed, len) in lens.into_iter().enumerate() {
        assert!(
            receive(&mut inbound) == Some(data(len, seed as u8)),
            "message {seed} did not arrive whole"
        );
    }
    assert!(receive(&mut inbound).is_none());
}
