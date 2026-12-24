//! Bounded logging of finalized GLOBAL frames published through the legacy
//! materializer.
//!
//! An archive that executes below a canonical clock written ahead by sync
//! publishes every such frame that way, and one warning per frame buried the
//! first. A run of them logs its start, one summary per interval and its end.

use std::time::{Duration, Instant};

/// Least time between two summaries of one run.
pub(crate) const SUMMARY_INTERVAL: Duration = Duration::from_secs(300);

/// Frames executed past the last legacy one that end a run. A catching-up
/// archive finds canonical records between the holes it fills, so a shorter
/// gap would log a start and an end for each hole.
pub(crate) const RUN_GAP: u64 = 32;

/// One frame published through the legacy materializer.
pub(crate) struct LegacyFrame<'a> {
    pub frame: u64,
    /// Failed atomic attempts at it, 0 when none was made.
    pub attempts: u32,
    pub waited_ms: u64,
    pub reason: &'a str,
}

/// Frames published through the legacy materializer, those that had failed
/// atomic attempts among them, and their range.
#[derive(Clone, Copy)]
struct Span {
    frames: u64,
    attempted: u64,
    first: u64,
    last: u64,
}

impl Span {
    fn of(legacy: &LegacyFrame<'_>) -> Self {
        Self {
            frames: 1,
            attempted: u64::from(legacy.attempts > 0),
            first: legacy.frame,
            last: legacy.frame,
        }
    }

    fn add(&mut self, next: Span) {
        self.frames += next.frames;
        self.attempted += next.attempted;
        self.last = next.last;
    }
}

struct Run {
    all: Span,
    /// Since the last line, which named every frame before.
    pending: Option<Span>,
    /// Of the latest frame.
    reason: String,
    started: Instant,
    latest: Instant,
    logged: Instant,
}

/// The current run, if any. The caller passes the time.
#[derive(Default)]
pub(crate) struct LegacyPublications(Option<Run>);

impl LegacyPublications {
    /// `legacy` was written for the legacy materializer at `now`.
    pub(crate) fn note(&mut self, legacy: LegacyFrame<'_>, now: Instant) {
        let span = Span::of(&legacy);
        let Some(run) = &mut self.0 else {
            tracing::warn!(
                frame = legacy.frame,
                attempts = legacy.attempts,
                waited_ms = legacy.waited_ms,
                reason = legacy.reason,
                "publishing finalized GLOBAL frame through the legacy materializer"
            );
            self.0 = Some(Run {
                all: span,
                pending: None,
                reason: legacy.reason.to_owned(),
                started: now,
                latest: now,
                logged: now,
            });
            return;
        };
        if legacy.frame == run.all.last {
            // The same frame written again: it did not execute yet.
            return;
        }
        run.all.add(span);
        match &mut run.pending {
            Some(pending) => pending.add(span),
            None => run.pending = Some(span),
        }
        run.latest = now;
        run.reason.clear();
        run.reason.push_str(legacy.reason);
        run.summarize(now);
    }

    /// Execution has passed `cursor` at `now`: log a summary that is due, or
    /// the end of a run it left behind.
    pub(crate) fn passed(&mut self, cursor: u64, now: Instant) {
        let ended = |run: &mut Run| cursor >= run.all.last.saturating_add(RUN_GAP);
        if let Some(run) = self.0.take_if(ended) {
            tracing::info!(
                frames = run.all.frames,
                attempted = run.all.attempted,
                first_frame = run.all.first,
                last_frame = run.all.last,
                duration_ms = run
                    .latest
                    .saturating_duration_since(run.started)
                    .as_millis() as u64,
                "GLOBAL frames no longer go through the legacy path"
            );
        } else if let Some(run) = &mut self.0 {
            run.summarize(now);
        }
    }
}

impl Run {
    fn summarize(&mut self, now: Instant) {
        if now.saturating_duration_since(self.logged) < SUMMARY_INTERVAL {
            return;
        }
        let Some(span) = self.pending.take() else {
            return;
        };
        self.logged = now;
        tracing::warn!(
            frames = span.frames,
            attempted = span.attempted,
            first_frame = span.first,
            last_frame = span.last,
            total = self.all.frames,
            reason = %self.reason,
            "GLOBAL frames still go through the legacy path (reason: the latest)"
        );
    }
}
