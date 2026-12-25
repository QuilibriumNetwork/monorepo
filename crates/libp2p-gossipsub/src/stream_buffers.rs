// QUILIBRIUM: this file is not part of upstream gossipsub.

//! The buffers of the gossip streams. A stream lives as long as its connection, and
//! `asynchronous_codec::Framed` keeps one buffer per direction that only grows, so every peer
//! held up to twice the largest message it ever carried, in each direction. A large buffer is
//! kept while large messages follow each other, since a fresh one for each costs more than the
//! copy into it, and given up at the first much smaller message or after [`QUIET`]. Beyond that a
//! stream holds a message in flight: one received in part, or one the peer has not taken yet,
//! which the send queue's own limits bound.

use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use bytes::BytesMut;
use web_time::Instant;

/// The largest buffer an idle stream keeps. Votes, control messages and the other small RPCs
/// that make up most of the traffic fit, so they reuse one buffer.
const MAX_IDLE_BUFFER: usize = 64 * 1024;

/// The size of the buffer that replaces a larger one: what one read of the stream returns at
/// most, and the size `Framed` starts with.
pub(crate) const STREAM_READ_SIZE: usize = 8 * 1024;

/// How long a stream without messages keeps a large buffer.
pub(crate) const QUIET: Duration = Duration::from_secs(10);

/// Bytes the gossip streams of one behaviour hold in their buffers, both directions together.
/// A buffer counts from its first use.
#[derive(Debug, Default)]
pub struct StreamBufferBytes(AtomicUsize);

impl StreamBufferBytes {
    /// The bytes held now.
    pub fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// The size of the allocation behind one buffer of a stream, counted in a [`StreamBufferBytes`]
/// until the stream is dropped.
#[derive(Debug, Default)]
pub(crate) struct HeldBuffer {
    total: Arc<StreamBufferBytes>,
    bytes: usize,
    /// When a message last made use of a large buffer.
    last_filled: Option<Instant>,
}

impl HeldBuffer {
    pub(crate) fn new(total: Arc<StreamBufferBytes>) -> Self {
        HeldBuffer {
            total,
            bytes: 0,
            last_filled: None,
        }
    }

    /// Notes the allocation of `buffer` after bytes were added to it. `capacity()` omits the
    /// prefix already taken from the buffer's front, while the allocation keeps it. So only a
    /// rise counts, and a buffer that regrows behind such a prefix counts for less than its
    /// allocation until its capacity next rises or it is released.
    pub(crate) fn grown(&mut self, buffer: &BytesMut) {
        let capacity = buffer.capacity();
        if capacity > self.bytes {
            self.total
                .0
                .fetch_add(capacity - self.bytes, Ordering::Relaxed);
            self.bytes = capacity;
        }
    }

    /// Whether the buffer is larger than an idle stream keeps.
    fn is_large(&self) -> bool {
        self.bytes > MAX_IDLE_BUFFER
    }

    /// Notes that a message of `len` bytes has passed, and says whether the buffer is to be
    /// released: it is large, and the message took less than a quarter of it.
    pub(crate) fn outgrown_by(&mut self, len: usize) -> bool {
        if !self.is_large() {
            return false;
        }
        let outgrown = len < self.bytes / 4;
        if !outgrown {
            self.last_filled = Some(Instant::now());
        }
        outgrown
    }

    /// Whether a large buffer has been of no use for `quiet`.
    pub(crate) fn unused_for(&self, quiet: Duration) -> bool {
        self.is_large() && self.last_filled.is_some_and(|at| at.elapsed() >= quiet)
    }

    /// Sets when a message last made use of the buffer, for tests of the quiet period.
    #[cfg(test)]
    pub(crate) fn set_last_filled(&mut self, at: Instant) {
        self.last_filled = Some(at);
    }

    /// Replaces a large `buffer` whose message has passed with a small one, which takes over
    /// what is left in it: at most the start of the next message.
    pub(crate) fn release(&mut self, buffer: &mut BytesMut) {
        let mut small = BytesMut::with_capacity(STREAM_READ_SIZE.max(buffer.len()));
        small.extend_from_slice(buffer);
        *buffer = small;
        self.forget();
        self.grown(buffer);
    }

    fn forget(&mut self) {
        self.total.0.fetch_sub(self.bytes, Ordering::Relaxed);
        self.bytes = 0;
        self.last_filled = None;
    }
}

impl Drop for HeldBuffer {
    fn drop(&mut self) {
        self.forget();
    }
}

#[cfg(test)]
mod tests {
    use asynchronous_codec::Framed;

    use super::*;
    use crate::{
        protocol::release_unused,
        stream_buffer_tests::{codec, data, receive, send, Pipe, TestStream},
    };

    const LARGE: usize = 2 * 1024 * 1024;

    /// A stream pair whose pipe takes `limit` unread bytes, counted in one total.
    fn counted_pair(limit: usize) -> (TestStream, TestStream, Arc<StreamBufferBytes>) {
        let total = Arc::new(StreamBufferBytes::default());
        let pipe = Pipe::new(limit);
        let end = || Framed::new(pipe.clone(), codec().with_stream_buffers(total.clone()));
        (end(), end(), total)
    }

    #[test]
    fn counter_follows_the_buffers_and_returns_to_zero_on_close() {
        let (outbound, mut inbound, total) = counted_pair(usize::MAX);
        assert_eq!(total.get(), 0);
        let (outbound, _) = send(outbound, data(LARGE, 1));
        assert!(receive(&mut inbound).is_some());
        assert!(total.get() >= 2 * LARGE, "{} bytes counted", total.get());
        let (outbound, _) = send(outbound, data(100, 2));
        assert!(receive(&mut inbound).is_some());
        assert!(
            (1..=2 * MAX_IDLE_BUFFER).contains(&total.get()),
            "{} bytes counted after a small message",
            total.get()
        );
        drop(outbound);
        drop(inbound);
        assert_eq!(total.get(), 0, "bytes still counted for closed streams");
    }

    #[test]
    fn large_messages_in_a_row_keep_the_buffers_until_the_stream_is_quiet() {
        let (mut outbound, mut inbound, total) = counted_pair(usize::MAX);
        for seed in 0..3 {
            outbound = send(outbound, data(LARGE, seed)).0;
            assert!(receive(&mut inbound).is_some());
            assert!(
                total.get() >= 2 * LARGE,
                "a buffer was given up between large messages"
            );
        }
        let held = total.get();
        outbound = release_unused(outbound, Duration::MAX);
        inbound = release_unused(inbound, Duration::MAX);
        assert_eq!(total.get(), held);
        outbound = release_unused(outbound, Duration::ZERO);
        inbound = release_unused(inbound, Duration::ZERO);
        assert!(
            total.get() <= 2 * MAX_IDLE_BUFFER,
            "quiet streams still hold {} bytes",
            total.get()
        );
        // Both streams carry on.
        drop(send(outbound, data(LARGE, 4)));
        assert!(receive(&mut inbound) == Some(data(LARGE, 4)));
    }

    #[test]
    fn counter_returns_to_zero_when_a_stream_closes_mid_message() {
        // The peer takes half of the message, so the sender holds it whole.
        let (outbound, mut inbound, total) = counted_pair(LARGE / 2);
        let (outbound, flushed) = send(outbound, data(LARGE, 1));
        assert!(!flushed);
        let sending = total.get();
        assert!(sending >= LARGE, "{sending} bytes counted while sending");
        assert!(receive(&mut inbound).is_none());
        let both = total.get();
        assert!(
            both >= sending + LARGE / 2,
            "{both} bytes counted with half of the message received"
        );
        drop(outbound);
        assert_eq!(total.get(), both - sending);
        drop(inbound);
        assert_eq!(total.get(), 0, "bytes still counted for closed streams");
    }
}
