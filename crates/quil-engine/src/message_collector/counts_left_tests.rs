//! What the bounded refusal lines still count once refusals stop is logged
//! by the node's timer ([`MessageCollector::report_counts_left_at`]): no next
//! event comes to log it. The timer keeps each line's own interval and ends
//! a stretch of refusals none joined for a whole interval.

use super::*;
use crate::outage::test_logs::CapturedLogs;

/// The value of `name` in a log line.
fn field(line: &str, name: &str) -> u64 {
    line.split_whitespace()
        .find_map(|part| part.strip_prefix(&format!("{name}=")))
        .and_then(|value| value.trim_matches('"').parse().ok())
        .unwrap_or_else(|| panic!("no number {name} in {line}"))
}

/// `name` of each captured line that contains `text`.
fn counts(logs: &CapturedLogs, text: &str, name: &str) -> Vec<u64> {
    logs.lines_with(text)
        .iter()
        .map(|line| field(line, name))
        .collect()
}

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

#[test]
fn seal_drops_left_are_logged_without_a_next_drop() {
    const LINE: &str = "held storage epoch proofs dropped without riding a frame";
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = MessageCollector::new();
    let dropped = |n| SealDrops {
        aged: Seals {
            prover: (n, n * 10),
            ..Seals::default()
        },
        ..SealDrops::default()
    };
    let t0 = Instant::now();
    mc.note_seal_drops(t0, dropped(1));
    mc.note_seal_drops(t0 + secs(1), dropped(2));
    mc.report_counts_left_at(t0 + SEALS_AGED_OUT_LOG_EVERY / 2);
    assert_eq!(
        counts(&logs, LINE, "aged_out"),
        [1],
        "seal-drops drain: two lines within an interval"
    );
    mc.report_counts_left_at(t0 + SEALS_AGED_OUT_LOG_EVERY);
    mc.report_counts_left_at(t0 + SEALS_AGED_OUT_LOG_EVERY * 3);
    assert_eq!(
        counts(&logs, LINE, "aged_out"),
        [1, 2],
        "seal-drops drain: the drops left are not logged once"
    );
}

#[test]
fn oversize_seals_left_are_logged_without_a_next_one() {
    const LINE: &str = "a storage epoch proof over a frame's seal budget";
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = MessageCollector::new();
    let t0 = Instant::now();
    mc.note_oversize_seal(t0, true, Sender::Local, 5, 1, "first");
    mc.note_oversize_seal(t0 + secs(1), false, Sender::Peer(b"a"), 6, 2, "second");
    mc.note_oversize_seal(t0 + secs(2), false, Sender::Peer(b"b"), 7, 3, "third");
    mc.report_counts_left_at(t0 + OVERSIZE_SEAL_LOG_EVERY / 2);
    assert_eq!(
        counts(&logs, LINE, "held_since"),
        [1],
        "oversize drain: two lines within an interval"
    );
    mc.report_counts_left_at(t0 + OVERSIZE_SEAL_LOG_EVERY);
    mc.report_counts_left_at(t0 + OVERSIZE_SEAL_LOG_EVERY * 3);
    assert_eq!(
        counts(&logs, LINE, "deferred_since"),
        [0, 2],
        "oversize drain: the proofs left are not logged once"
    );
    // The line names the last proof it counts.
    let last = logs.lines_with(LINE).pop().unwrap();
    assert!(
        field(&last, "bytes") == 7 && field(&last, "rank") == 3 && last.contains("third"),
        "{last}"
    );
}

#[test]
fn carried_evictions_left_are_logged_without_a_next_one() {
    const LINE: &str = "carried bundles past their relay's carried share";
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = MessageCollector::new();
    let evicted = |messages| CarriedEvicted {
        messages,
        bytes: messages * 10,
        ..CarriedEvicted::default()
    };
    let t0 = Instant::now();
    mc.note_carried_evicted(t0, 4, evicted(1));
    mc.note_carried_evicted(t0 + secs(1), 5, evicted(2));
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY / 2);
    assert_eq!(
        counts(&logs, LINE, "evicted"),
        [1],
        "carried drain: two lines within an interval"
    );
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY);
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY * 3);
    assert_eq!(
        counts(&logs, LINE, "evicted"),
        [1, 2],
        "carried drain: the evictions left are not logged once"
    );
    assert_eq!(counts(&logs, LINE, "rank"), [4, 5]);
}

#[test]
fn rank_full_refusals_left_are_logged_and_an_idle_stretch_ends() {
    const LINE: &str = "refusing submits, rank buffer full";
    const END: &str = "refusals for a full rank buffer ended";
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = MessageCollector::new();
    let state = |rank| RankFullState {
        rank,
        pending: 9,
        pending_bytes: 90,
        ranks_held: 1,
    };
    let t0 = Instant::now();
    mc.note_rank_full(t0, state(1));
    mc.note_rank_full(t0 + secs(40), state(2));
    mc.report_counts_left_at(t0 + secs(50));
    assert_eq!(
        counts(&logs, LINE, "refused"),
        [1],
        "rank-full drain: two lines within an interval"
    );
    // Refused 20 s ago: the stretch goes on, its count is due.
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY);
    assert_eq!(
        counts(&logs, LINE, "refused"),
        [1, 1],
        "rank-full drain: the refusals left are not logged"
    );
    assert_eq!(counts(&logs, LINE, "rank"), [1, 2]);
    // Idle for a whole interval, but the last line is newer.
    mc.report_counts_left_at(t0 + secs(110));
    assert!(
        logs.lines_with(END).is_empty(),
        "rank-full drain: early end"
    );
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY * 2);
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY * 4);
    mc.note_rank_accepting(t0 + RANK_FULL_LOG_EVERY * 4, 3);
    assert_eq!(
        counts(&logs, END, "refused_total"),
        [2],
        "rank-full drain: an idle stretch does not end once"
    );
    assert!(logs.lines_with("accepting submits again").is_empty());
    // The next refusal begins another stretch, logged at once.
    mc.note_rank_full(t0 + RANK_FULL_LOG_EVERY * 5, state(4));
    assert_eq!(counts(&logs, LINE, "for_secs"), [0, 60, 0]);
}

#[test]
fn sender_full_refusals_left_are_logged_and_an_idle_stretch_ends() {
    const LINE: &str = "refusing a connected peer's bundles over its share";
    const END: &str = "accepting every peer's bundles within its share";
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = MessageCollector::new();
    let t0 = Instant::now();
    mc.note_sender_full(t0, 1, Sender::Peer(b"a"));
    mc.note_sender_full(t0 + secs(40), 2, Sender::Peer(b"b"));
    mc.report_counts_left_at(t0 + secs(50));
    assert_eq!(
        counts(&logs, LINE, "refused"),
        [1],
        "sender-full drain: two lines within an interval"
    );
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY);
    assert_eq!(
        counts(&logs, LINE, "refused"),
        [1, 1],
        "sender-full drain: the refusals left are not logged"
    );
    assert_eq!(counts(&logs, LINE, "rank"), [1, 2]);
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY * 2);
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY * 4);
    // Ended by the timer, so the next bundle accepted ends nothing.
    assert_eq!(
        counts(&logs, END, "refused_total"),
        [2],
        "sender-full drain: an idle stretch does not end once"
    );
    mc.note_sender_accepting(t0 + RANK_FULL_LOG_EVERY * 4, 3);
    assert_eq!(counts(&logs, END, "rank"), [2]);
}

#[test]
fn share_full_refusals_left_are_logged_and_an_idle_episode_ends() {
    const LINE: &str = "refusing submits over their class share";
    const END: &str = "refusals over class shares ended";
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = MessageCollector::new();
    let refuse = |now, rank| {
        let state = ShareFullState {
            rank,
            share: Share::Unreserved,
            unreserved: (0, 0),
            handoff: (0, 0),
            fill: Fill::default(),
            capacity: (0, 0),
            other_capacity: (0, 0),
            seals: Seals::default(),
            member: None,
            capacity_sender: None,
            sender: None,
            unverified: (0, 0),
            unverified_why: UnverifiedWhy::default(),
            unverified_sender: None,
        };
        mc.note_share_full(now, state, || ShareFullDetail {
            seat: String::new(),
            refused_held: (0, 0),
        });
    };
    let t0 = Instant::now();
    refuse(t0, 1);
    refuse(t0 + secs(40), 2);
    mc.report_counts_left_at(t0 + secs(50));
    assert_eq!(
        counts(&logs, LINE, "unreserved_refused"),
        [1],
        "share-full drain: two lines within an interval"
    );
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY);
    assert_eq!(
        counts(&logs, LINE, "unreserved_refused"),
        [1, 1],
        "share-full drain: the refusals left are not logged"
    );
    assert_eq!(counts(&logs, LINE, "rank"), [1, 2]);
    mc.report_counts_left_at(t0 + secs(110));
    assert!(
        logs.lines_with(END).is_empty(),
        "share-full drain: early end"
    );
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY * 2);
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY * 4);
    // Ended by the timer, so the next submit accepted ends nothing.
    assert_eq!(
        counts(&logs, END, "refused_total"),
        [2],
        "share-full drain: an idle episode does not end once"
    );
    mc.note_share_accepting(t0 + RANK_FULL_LOG_EVERY * 4, 3);
    assert_eq!(counts(&logs, END, "rank"), [2]);
}

#[test]
fn rejects_left_are_logged_and_an_idle_stretch_ends() {
    const LINE: &str = "shard-frame submits REJECTED";
    const END: &str = "no shard-frame submit was rejected for a whole interval";
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = MessageCollector::new();
    let reject = |frame_number| Reject {
        kind: RejectKind::UnknownShard,
        address: vec![0x33; 32],
        frame_number,
        valid_shard_count: 1,
        refresh: AdmissionRefresh::default(),
        reason: String::new(),
    };
    let t0 = Instant::now();
    mc.note_reject(t0, reject(1));
    mc.note_reject(t0 + secs(40), reject(2));
    mc.report_counts_left_at(t0 + secs(50));
    assert_eq!(
        counts(&logs, LINE, "unknown_shard"),
        [1],
        "reject drain: two lines within an interval"
    );
    mc.report_counts_left_at(t0 + REJECT_LOG_EVERY);
    assert_eq!(
        counts(&logs, LINE, "unknown_shard"),
        [1, 1],
        "reject drain: the rejections left are not logged"
    );
    assert_eq!(counts(&logs, LINE, "latest_frame"), [1, 2]);
    mc.report_counts_left_at(t0 + secs(110));
    assert!(logs.lines_with(END).is_empty(), "reject drain: early end");
    mc.report_counts_left_at(t0 + REJECT_LOG_EVERY * 2);
    mc.report_counts_left_at(t0 + REJECT_LOG_EVERY * 4);
    mc.note_shard_frame_admitted(t0 + REJECT_LOG_EVERY * 4);
    assert_eq!(
        counts(&logs, END, "rejected_total"),
        [2],
        "reject drain: an idle stretch does not end once"
    );
    assert!(logs.lines_with("no longer rejected").is_empty());
}

/// A stretch whose last refusals no line counted ends with their count.
#[test]
fn an_idle_stretchs_end_counts_the_refusals_left() {
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = MessageCollector::new();
    let state = || RankFullState {
        rank: 1,
        pending: 9,
        pending_bytes: 90,
        ranks_held: 1,
    };
    let t0 = Instant::now();
    for _ in 0..3 {
        mc.note_rank_full(t0, state());
    }
    mc.report_counts_left_at(t0 + RANK_FULL_LOG_EVERY);
    let end = "refusals for a full rank buffer ended";
    assert_eq!(
        counts(&logs, end, "refused_since_last_line"),
        [2],
        "idle end: the refusals left are not counted"
    );
    assert_eq!(
        logs.lines_with("refusing submits, rank buffer full").len(),
        1
    );
}
