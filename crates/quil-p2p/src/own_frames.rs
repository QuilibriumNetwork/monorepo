//! What the large GLOBAL frames this node publishes cost it to send: the
//! copies queued, the copies its queue timeouts dropped, and how long half,
//! nine tenths and the last of them took to leave. The last copy alone shows
//! only the slowest peer.
//!
//! The pubsub behaviour and its connections report each copy (see
//! [`libp2p::gossipsub::TrafficObserver`]); only frames this node published
//! are followed, each until it is [`SETTLED`].

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use libp2p::gossipsub::{CopyEvent, MessageOrigin, RawMessage};

/// Larger frames are followed: those relayed by announcement.
const LARGE: usize = crate::params::LAZY_FORWARD_THRESHOLD;

/// The `GLOBAL_FRAME` bitmask, in hex.
const GLOBAL_FRAME: &str = "0000";

/// The age at which a frame is reported. Peers ask for a frame for less
/// than 30 seconds, and a copy waits 5 seconds at most to be written.
const SETTLED: Duration = Duration::from_secs(60);

/// Frames followed at once; one published past them is not followed.
const MAX_FRAMES: usize = 512;

/// One frame's copies.
struct Frame {
    published: Instant,
    first_copies: u64,
    answers: u64,
    publish_timeouts: u64,
    forward_timeouts: u64,
    written: u64,
    /// From the publish to the last byte of the last first copy written.
    last_byte: Duration,
    /// From the publish until half of the first copies were written.
    half: Option<Duration>,
    /// From the publish until nine tenths of the first copies were written.
    nine_tenths: Option<Duration>,
}

impl Frame {
    /// The shares are of all first copies, dropped ones too, so a copy queued
    /// after others were written clears the marks and judges them again: a
    /// connection may report its write before the queue event of any copy.
    fn first_copy_queued(&mut self) {
        self.first_copies += 1;
        self.half = None;
        self.nine_tenths = None;
        self.judge_shares();
    }

    fn first_copy_written(&mut self, taken: Duration) {
        self.written += 1;
        self.last_byte = self.last_byte.max(taken);
        self.judge_shares();
    }

    /// Marks each share the written copies reach at the latest write: the one
    /// that reached it, or, judged after a queued copy, at most that late.
    fn judge_shares(&mut self) {
        if self.written * 2 >= self.first_copies {
            self.half.get_or_insert(self.last_byte);
        }
        if self.written * 10 >= self.first_copies * 9 {
            self.nine_tenths.get_or_insert(self.last_byte);
        }
    }
}

/// The large GLOBAL frames this node published and has not yet reported.
#[derive(Default)]
pub(crate) struct OwnFrames {
    frames: Mutex<HashMap<MessageOrigin, Frame>>,
}

/// The settled frames of one interval.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OwnFramesReport {
    pub frames: u64,
    /// Copies queued for peers as each frame was published.
    pub first_copies: u64,
    /// Copies queued for peers that asked for a frame.
    pub answers: u64,
    pub publish_timeouts: u64,
    pub forward_timeouts: u64,
    /// First copies neither written nor dropped by the timeout when their
    /// frame settled: the peer left, or takes them very slowly.
    pub unfinished: u64,
    /// The median and the largest of the frames' times from the publish to
    /// the last byte of their first copies; `None` when none was written.
    pub last_byte: Option<(Duration, Duration)>,
    /// The median of the frames' times from the publish until half of their
    /// first copies were written, over the frames that got there.
    pub half: Option<Duration>,
    /// The same for nine tenths.
    pub nine_tenths: Option<Duration>,
    /// Frames left out of `nine_tenths`: too few of their copies were written.
    pub below_nine_tenths: u64,
}

/// The lower median of `times`, sorted here; `None` without any.
fn median(times: &mut [Duration]) -> Option<Duration> {
    times.sort_unstable();
    times.get(times.len().saturating_sub(1) / 2).copied()
}

impl OwnFrames {
    /// Runs on each message copy, so the size decides first, without a lock.
    fn is_large_frame(message: &RawMessage) -> bool {
        message.data.len() > LARGE && message.topic.as_str() == GLOBAL_FRAME
    }

    fn frames(&self) -> MutexGuard<'_, HashMap<MessageOrigin, Frame>> {
        self.frames.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// This node publishes `message` at `now`.
    pub(crate) fn publishing(&self, message: &RawMessage, now: Instant) {
        if !Self::is_large_frame(message) {
            return;
        }
        let mut frames = self.frames();
        if frames.len() < MAX_FRAMES {
            let frame = Frame {
                published: now,
                first_copies: 0,
                answers: 0,
                publish_timeouts: 0,
                forward_timeouts: 0,
                written: 0,
                last_byte: Duration::ZERO,
                half: None,
                nine_tenths: None,
            };
            frames.insert(message.into(), frame);
        }
    }

    pub(crate) fn follows(&self, message: &RawMessage) -> bool {
        Self::is_large_frame(message) && self.frames().contains_key(&MessageOrigin::from(message))
    }

    pub(crate) fn copy(&self, message: MessageOrigin, event: CopyEvent, now: Instant) {
        let mut frames = self.frames();
        let Some(frame) = frames.get_mut(&message) else {
            return;
        };
        match event {
            CopyEvent::Published => frame.first_copy_queued(),
            CopyEvent::Answered => frame.answers += 1,
            CopyEvent::PublishTimedOut => frame.publish_timeouts += 1,
            CopyEvent::ForwardTimedOut => frame.forward_timeouts += 1,
            CopyEvent::Written => {
                let taken = now.saturating_duration_since(frame.published);
                frame.first_copy_written(taken);
            }
        }
    }

    /// The frames settled by `now`, each reported once; `None` without any.
    pub(crate) fn take(&self, now: Instant) -> Option<OwnFramesReport> {
        let mut report = OwnFramesReport::default();
        let mut last_bytes = Vec::new();
        let mut halves = Vec::new();
        let mut nine_tenths = Vec::new();
        self.frames().retain(|_, frame| {
            if now.saturating_duration_since(frame.published) < SETTLED {
                return true;
            }
            // One queued for no peer was not published.
            if frame.first_copies > 0 {
                report.frames += 1;
                report.first_copies += frame.first_copies;
                report.answers += frame.answers;
                report.publish_timeouts += frame.publish_timeouts;
                report.forward_timeouts += frame.forward_timeouts;
                report.unfinished += frame
                    .first_copies
                    .saturating_sub(frame.publish_timeouts + frame.written);
                if frame.written > 0 {
                    last_bytes.push(frame.last_byte);
                }
                halves.extend(frame.half);
                nine_tenths.extend(frame.nine_tenths);
                report.below_nine_tenths += u64::from(frame.nine_tenths.is_none());
            }
            false
        });
        report.last_byte = median(&mut last_bytes).zip(last_bytes.last().copied());
        report.half = median(&mut halves);
        report.nine_tenths = median(&mut nine_tenths);
        (report.frames > 0).then_some(report)
    }
}

impl OwnFramesReport {
    pub(crate) fn log(&self, interval: Duration) {
        let per_frame = |copies: u64| format!("{:.1}", copies as f64 / self.frames.max(1) as f64);
        let ms = |time: Duration| u64::try_from(time.as_millis()).unwrap_or(u64::MAX);
        tracing::info!(
            interval_secs = interval.as_secs(),
            frames = self.frames,
            first_copies_per_frame = %per_frame(self.first_copies),
            answers_per_frame = %per_frame(self.answers),
            copies_dropped_by_publish_timeout = self.publish_timeouts,
            answers_dropped_by_forward_timeout = self.forward_timeouts,
            first_copies_unfinished = self.unfinished,
            publish_to_last_byte_p50_ms = self.last_byte.map(|(p50, _)| ms(p50)),
            publish_to_last_byte_max_ms = self.last_byte.map(|(_, max)| ms(max)),
            publish_to_half_copies_p50_ms = self.half.map(ms),
            publish_to_nine_tenths_copies_p50_ms = self.nine_tenths.map(ms),
            frames_below_nine_tenths = self.below_nine_tenths,
            "GLOBAL frames above 256 KiB this node published: copies sent at once and to peers \
             that asked, and per frame the time until half, nine tenths and the last of its first \
             copies were handed to their connections (a late last copy alone is a slow peer); a \
             frame is counted once it is a minute old"
        );
    }
}

#[cfg(test)]
mod tests;
