//! What became of each numbered shard frame a peer asked this archive for and
//! got no frame: one line per interval of the inclusion summary, whose state
//! holds the counts ([`crate::inclusion_summary`]).
//!
//! Nodes were told that archives hold no frame those archives had executed
//! minutes before, and no archive line said why.

use quil_execution::global_intrinsic::prover_ops::MAX_FILTER_LEN;
use quil_types::error::Result;
use tokio::sync::mpsc::{error::TrySendError, Sender};

use crate::archive_ingest::MISSING_FRAME_REPORTS_PER_PASS;
use crate::inclusion_summary::with_missing_frames;

/// Why a read was answered without a frame, or what its report came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Above the latest frame stored of the shard.
    AboveLatest,
    /// No frame of the shard is stored.
    NoneStored,
    /// The filter has no shard's length.
    OtherFilter,
    /// The ingest's report queue was full, or the ingest gone. One peer asking
    /// again and again fills it.
    ReportDropped,
    /// Stored by the time it was looked into.
    StoredMeanwhile,
    /// Its body was owed already.
    AlreadyOwed,
    /// The frame after it does not name it: it opens a session.
    NotOwed,
    /// Above the cursor, and no frame GLOBAL committed.
    AboveCursor,
    /// Above the cursor and committed by GLOBAL: asked for.
    AboveCursorAsked,
    /// Above a cursor that is 0 or was not cached: whether GLOBAL committed
    /// it was not looked up.
    NotChecked,
    /// GLOBAL's state is not available yet: no frame of it is materialized,
    /// or a state sync a restart interrupted has not ended.
    GlobalNotReady,
    /// At or below the cursor or the cursor unread, and the frame after it is
    /// not stored.
    NoNextFrame,
    /// As many bodies are owed as the ingest tracks.
    OwedFull,
    /// The frame, the store or GLOBAL's records could not be read.
    Unreadable,
    /// Its body is owed and asked for from now on.
    Owed,
}

/// Every [`Outcome`] in its order, by the name the line gives it.
const NAMES: [&str; 15] = [
    "above_latest",
    "none_stored",
    "other_filter",
    "report_dropped",
    "stored_meanwhile",
    "already_owed",
    "not_owed",
    "above_cursor",
    "above_cursor_asked",
    "not_checked",
    "global_not_ready",
    "no_next_frame",
    "owed_full",
    "unreadable",
    "owed",
];

/// The first read of an outcome in an interval.
#[derive(Debug)]
struct Example {
    /// At most [`MAX_FILTER_LEN`] bytes of the filter asked for.
    shard: Vec<u8>,
    frame: u64,
    /// The latest frame stored of the shard, if any; `None` until read.
    latest: Option<Option<u64>>,
    /// `None` until read.
    cursor: Option<u64>,
    /// Whether [`complete_examples`] read, or is reading, what it lacks.
    looked_up: bool,
}

impl Example {
    fn named(&self, outcome: &str) -> String {
        let shard = hex::encode(&self.shard);
        let latest = match self.latest {
            None => "unread".to_string(),
            Some(None) => "none".to_string(),
            Some(Some(latest)) => latest.to_string(),
        };
        let cursor = match self.cursor {
            None => "unread".to_string(),
            Some(cursor) => cursor.to_string(),
        };
        format!("{outcome}:{shard}:{}:{latest}:{cursor}", self.frame)
    }
}

/// One interval's reads answered without a frame: a count and one example per
/// [`Outcome`], whatever filters peers send.
#[derive(Debug, Default)]
pub(crate) struct MissingFrames {
    counts: [u64; NAMES.len()],
    examples: [Option<Example>; NAMES.len()],
}

impl MissingFrames {
    fn note(&mut self, outcome: Outcome, shard: &[u8], frame: u64, latest: Option<Option<u64>>) {
        self.counts[outcome as usize] += 1;
        self.examples[outcome as usize].get_or_insert_with(|| Example {
            shard: shard[..shard.len().min(MAX_FILTER_LEN)].to_vec(),
            frame,
            latest,
            cursor: None,
            looked_up: outcome == Outcome::OtherFilter,
        });
    }

    /// The shard of each example not looked up yet, by its outcome's index.
    fn take_incomplete(&mut self) -> Vec<(usize, Vec<u8>)> {
        self.examples
            .iter_mut()
            .enumerate()
            .filter_map(|(index, example)| {
                let example = example.as_mut().filter(|example| !example.looked_up)?;
                example.looked_up = true;
                Some((index, example.shard.clone()))
            })
            .collect()
    }

    fn complete(
        &mut self,
        index: usize,
        shard: &[u8],
        latest: Option<Option<u64>>,
        cursor: Option<u64>,
    ) {
        // Another interval's example since, unless it is the same shard's.
        if let Some(example) = self.examples[index].as_mut().filter(|e| e.shard == shard) {
            example.latest = example.latest.or(latest);
            example.cursor = cursor;
        }
    }

    /// Log the interval's line, if any read was answered without a frame.
    pub(crate) fn log(&self, interval_secs: u64) {
        let answers: u64 = self.counts.iter().sum();
        if answers == 0 {
            return;
        }
        let count = |outcome: Outcome| self.counts[outcome as usize];
        let mut examples = Vec::new();
        for (name, example) in NAMES.iter().zip(&self.examples) {
            if let Some(example) = example {
                examples.push(example.named(name));
            }
        }
        let examples = examples.join(",");
        macro_rules! summary {
            ($level:ident) => {
                tracing::$level!(
                    scope = "this archive",
                    interval_secs,
                    answers,
                    above_latest = count(Outcome::AboveLatest),
                    none_stored = count(Outcome::NoneStored),
                    other_filter = count(Outcome::OtherFilter),
                    report_dropped = count(Outcome::ReportDropped),
                    stored_meanwhile = count(Outcome::StoredMeanwhile),
                    already_owed = count(Outcome::AlreadyOwed),
                    not_owed = count(Outcome::NotOwed),
                    above_cursor = count(Outcome::AboveCursor),
                    above_cursor_asked = count(Outcome::AboveCursorAsked),
                    not_checked = count(Outcome::NotChecked),
                    global_not_ready = count(Outcome::GlobalNotReady),
                    no_next_frame = count(Outcome::NoNextFrame),
                    owed_full = count(Outcome::OwedFull),
                    unreadable = count(Outcome::Unreadable),
                    owed = count(Outcome::Owed),
                    reports_per_pass = MISSING_FRAME_REPORTS_PER_PASS,
                    examples = %examples,
                    "missing shard frame summary: peers' reads of numbered shard frames this archive answered \
                     without a frame, by what became of each. Its body is asked for: owed, already_owed, \
                     above_cursor_asked (GLOBAL committed it). Not asked for: above_latest or none_stored, by the \
                     frames stored of the shard; other_filter, no shard's filter; stored_meanwhile; above_cursor, \
                     not committed by GLOBAL; not_checked, above a cursor that was 0 or not read yet, so GLOBAL's \
                     commit was not looked up; global_not_ready, GLOBAL's state is not available yet (no frame of \
                     it materialized, or a state sync unfinished since a restart); not_owed, the frame after it \
                     opens a session; no_next_frame, the frame after it is not stored; owed_full, too many bodies \
                     owed; report_dropped, peers asked faster than the ingest looks into reports \
                     (reports_per_pass each retry pass) and its queue was full; unreadable, the frame, the store \
                     or GLOBAL's records. One example each, as outcome:shard:frame:latest stored frame:cursor. A \
                     warning when records were unreadable: check this archive's disk; a peer's next read is looked \
                     into again"
                )
            };
        }
        if count(Outcome::Unreadable) > 0 {
            summary!(warn);
        } else {
            summary!(info);
        }
    }
}

/// Count a read of frame `frame` of `shard`; `latest` as in [`Example`].
pub(crate) fn note(outcome: Outcome, shard: &[u8], frame: u64, latest: Option<Option<u64>>) {
    with_missing_frames(|missing| missing.note(outcome, shard, frame, latest));
}

/// Read what the interval's new examples lack, each once: at most one read of
/// each kind per [`Outcome`] and interval, with no lock on the counts held.
pub(crate) fn complete_examples(
    latest: impl Fn(&[u8]) -> Option<Option<u64>>,
    cursor: impl Fn(&[u8]) -> Option<u64>,
) {
    let mut incomplete = Vec::new();
    with_missing_frames(|missing| incomplete = missing.take_incomplete());
    for (index, shard) in incomplete {
        let (latest, cursor) = (latest(&shard), cursor(&shard));
        with_missing_frames(|missing| missing.complete(index, &shard, latest, cursor));
    }
}

/// A peer's read of frame `frame` of `filter` found none, or failed. `latest`
/// is the latest frame stored of the filter, `None` for a filter of no shard's
/// length, or the error of the read that failed. A frame below it is a hole,
/// reported on `reports` without waiting for the ingest to look into
/// ([`crate::archive_ingest::ArchiveAppShardIngest::with_missing_frame_reports`]);
/// frames above it are routine reads of frames not made yet. Returns what was
/// counted: nothing for a hole reported, which the ingest counts.
pub fn answered_without_frame(
    reports: &Sender<(Vec<u8>, u64)>,
    filter: Vec<u8>,
    frame: u64,
    latest: Option<Result<Option<u64>>>,
) -> Option<Outcome> {
    let (outcome, latest) = match latest {
        None => (Outcome::OtherFilter, None),
        Some(Err(_)) => (Outcome::Unreadable, None),
        Some(Ok(None)) => (Outcome::NoneStored, Some(None)),
        Some(Ok(Some(latest))) if latest < frame => (Outcome::AboveLatest, Some(Some(latest))),
        // Stored between the read of the frame and that of the latest.
        Some(Ok(Some(latest))) if latest == frame => (Outcome::StoredMeanwhile, Some(Some(latest))),
        Some(Ok(latest)) => {
            return match reports.try_send((filter, frame)) {
                Ok(()) => None,
                Err(TrySendError::Full((filter, _)) | TrySendError::Closed((filter, _))) => {
                    note(Outcome::ReportDropped, &filter, frame, Some(latest));
                    Some(Outcome::ReportDropped)
                }
            };
        }
    };
    note(outcome, &filter, frame, latest);
    Some(outcome)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::inclusion_summary::roll_now;
    use crate::outage::test_logs::CapturedLogs;

    const LINE: &str = "missing shard frame summary";

    /// The interval ends with one line counting `count` reads under `outcome`
    /// alone, whose example ends in `example`.
    pub(crate) fn expect_only(logs: &CapturedLogs, outcome: &str, count: u64, example: &str) {
        let before = logs.lines_with(LINE).len();
        roll_now();
        let lines = logs.lines_with(LINE).split_off(before);
        assert_eq!(lines.len(), 1, "{outcome} reads are counted: {lines:?}");
        let fields: Vec<&str> = lines[0].split_whitespace().collect();
        for name in NAMES {
            let expected = if name == outcome { count } else { 0 };
            let field = format!("{name}={expected}");
            assert!(
                fields.contains(&field.as_str()),
                "{outcome} reads are counted: {field}: {lines:?}"
            );
        }
        let warned = fields.contains(&"WARN");
        let warns = outcome == "unreadable";
        assert_eq!(warned, warns, "the level of {outcome}: {lines:?}");
        assert!(
            lines[0].contains("examples=") && lines[0].ends_with(example),
            "the example is {example}: {lines:?}"
        );
    }

    /// A read of frame 7 with the shard's `latest` is counted as `outcome`, its
    /// example ending in `example`, and not reported to the ingest.
    fn expect_answer(latest: Option<Result<Option<u64>>>, outcome: &str, example: &str) {
        let logs = CapturedLogs::default();
        let _logs = logs.install();
        let (reports, mut reported) = tokio::sync::mpsc::channel(1);
        answered_without_frame(&reports, vec![0x21; 32], 7, latest);
        expect_only(&logs, outcome, 1, example);
        assert!(reported.try_recv().is_err());
    }

    #[test]
    fn a_read_above_the_latest_stored_frame_is_counted() {
        let shard = "21".repeat(32);
        let example = format!("above_latest:{shard}:7:6:unread");
        expect_answer(Some(Ok(Some(6))), "above_latest", &example);
    }

    #[test]
    fn a_read_of_a_shard_without_stored_frames_is_counted() {
        expect_answer(Some(Ok(None)), "none_stored", ":7:none:unread");
    }

    #[test]
    fn a_read_of_no_shards_filter_is_counted() {
        expect_answer(None, "other_filter", ":7:unread:unread");
    }

    #[test]
    fn a_read_with_the_latest_frame_unreadable_is_counted() {
        let failed = Some(Err(quil_types::error::QuilError::Internal("disk".into())));
        expect_answer(failed, "unreadable", ":7:unread:unread");
    }

    #[test]
    fn a_frame_stored_while_it_was_read_is_counted() {
        expect_answer(Some(Ok(Some(7))), "stored_meanwhile", ":7:7:unread");
    }

    /// A hole is reported, and counted only once the ingest looks into it;
    /// a report the full queue refuses is counted here. One peer can fill the
    /// queue of an idle archive, so that is no warning, and the line names how
    /// many reports a pass takes.
    #[test]
    fn a_dropped_report_is_counted() {
        let logs = CapturedLogs::default();
        let _logs = logs.install();
        let (reports, mut reported) = tokio::sync::mpsc::channel(1);
        let shard = vec![0x21; 32];
        for frame in [5, 6, 7] {
            answered_without_frame(&reports, shard.clone(), frame, Some(Ok(Some(9))));
        }
        expect_only(&logs, "report_dropped", 2, ":6:9:unread");
        let cap = logs.lines_with(" reports_per_pass=64 ").len();
        assert_eq!(cap, 1, "the line names the report cap");
        assert_eq!(reported.try_recv().ok(), Some((shard, 5)));
        assert!(reported.try_recv().is_err());
    }

    #[test]
    fn a_quiet_interval_logs_no_missing_frame_line() {
        let logs = CapturedLogs::default();
        let _logs = logs.install();
        note(Outcome::Owed, &[0x21; 32], 7, None);
        roll_now();
        let lines = logs.lines_with(LINE).len();
        roll_now();
        let quiet = logs.lines_with(LINE).len() - lines;
        assert_eq!((lines, quiet), (1, 0), "a quiet interval is silent");
    }

    /// Filters are peers' input: however many and long, an interval keeps
    /// one of at most a shard filter's length per outcome.
    #[test]
    fn many_distinct_filters_keep_memory_bounded() {
        let mut missing = MissingFrames::default();
        for n in 0..10_000u32 {
            let mut filter = n.to_be_bytes().to_vec();
            filter.resize(4096, 0x21);
            missing.note(Outcome::OtherFilter, &filter, 7, None);
            missing.note(Outcome::NoneStored, &filter[..32], 7, Some(None));
        }
        assert_eq!(missing.counts.iter().sum::<u64>(), 20_000);
        let mut kept = 0;
        for example in missing.examples.iter().flatten() {
            kept += example.shard.capacity();
        }
        assert!(kept <= 2 * MAX_FILTER_LEN, "bounded: {kept} bytes kept");
    }

    /// An example's missing readings are looked up once, whether or not they
    /// can be read; the latest frame the request read is kept.
    #[test]
    fn an_example_is_completed_once() {
        let logs = CapturedLogs::default();
        let _logs = logs.install();
        note(Outcome::AboveLatest, &[0x21; 32], 7, Some(Some(6)));
        let reads = std::cell::Cell::new(0);
        let cursor = |_: &[u8]| {
            reads.set(reads.get() + 1);
            Some(3 + reads.get())
        };
        complete_examples(|_| Some(Some(8)), cursor);
        complete_examples(|_| Some(Some(8)), cursor);
        assert_eq!(reads.get(), 1, "an example is looked up once");
        expect_only(&logs, "above_latest", 1, ":7:6:4");
    }
}
