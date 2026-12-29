//! A store that strips GLOBAL request bundles
//! ([`RocksClockStore::strip_global_requests`]).

use super::*;
use crate::{header_is_enough, StoreFrameError};

/// Committee sessions govern every frame, as on a network past its handoff.
fn handoff_from(activation_frame: u64) {
    use quil_types::consensus::{
        set_committee_handoff_policy, CommitteeHandoffPolicy, LegacyHistory,
    };
    set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
        activation_frame,
        chain_id: [7; 32],
        legacy_history: LegacyHistory::Discard,
        membership_boundary_frame: u64::MAX,
        first_session_boundary_frame: u64::MAX,
    }));
}

/// Frame `number` whole, of two 16 KiB bodies its header commits to.
fn whole(number: u64) -> global::GlobalFrame {
    let mut frame = frame_with_bodies(number, 2, BODY);
    frame.header.as_mut().unwrap().requests_root = vec![number as u8 | 1; 64];
    frame
}

/// Frame `number` as a store that strips its bodies reads it.
fn header_alone(number: u64) -> global::GlobalFrame {
    global::GlobalFrame {
        requests: Vec::new(),
        ..whole(number)
    }
}

/// How many request rows `s` holds of any frame.
fn request_rows(s: &RocksClockStore) -> usize {
    let prefix = [encoding::CLOCK_FRAME, encoding::CLOCK_GLOBAL_FRAME_REQUEST];
    s.db.iterator(rocksdb::IteratorMode::From(
        &prefix,
        rocksdb::Direction::Forward,
    ))
    .map(|row| row.unwrap().0)
    .take_while(|key| key.starts_with(&prefix))
    .count()
}

/// A final header that came alone is the whole record: the store reads it as
/// a frame it stripped, and starts again at it.
#[test]
fn a_store_starts_again_at_a_head_that_came_as_its_header_alone() {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    {
        let s = open(dir.path());
        s.strip_global_requests();
        s.put_global_frame(&whole(4), None).unwrap();
        let header = header_alone(5).header.unwrap();
        header_is_enough(s.put_final_global_header(&header)).unwrap();
        assert_eq!(s.latest_frame_number().unwrap(), Some(5), "HEADER-HEAD");
    }
    let s = open(dir.path());
    assert_eq!(s.latest_frame_number().unwrap(), Some(5), "HEADER-HEAD");
    assert_eq!(s.get_global_frame(5).unwrap(), header_alone(5));
    assert_eq!(s.get_latest_global_frame().unwrap(), header_alone(5));
}

/// Where a store keeps the bundles, a header alone never moves its head.
#[test]
fn a_store_that_keeps_bodies_takes_no_header_for_a_head() {
    handoff_from(7);
    let header = header_alone(5).header.unwrap();
    for strips in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        if strips {
            s.strip_global_requests();
        }
        s.put_global_frame(&whole(4), None).unwrap();
        let stored = s.put_final_global_header(&header);
        assert!(matches!(stored, Err(StoreFrameError::HeaderOnly)));
        assert_eq!(s.latest_frame_number().unwrap(), Some(4), "{strips}");
    }
}

/// The lengths of the write-ahead log of the store at `dir` at which one of
/// its writes ends. One log below 32 KiB, so each write is a whole record.
fn log_ends(dir: &std::path::Path) -> (std::path::PathBuf, Vec<u64>) {
    let logs: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "log"))
        .collect();
    let [log] = &logs[..] else {
        panic!("one log: {logs:?}")
    };
    let bytes = std::fs::read(log).unwrap();
    let mut ends = vec![0];
    let mut at = 0;
    while at + 7 <= bytes.len() {
        let len = u16::from_le_bytes([bytes[at + 4], bytes[at + 5]]) as usize;
        if len == 0 {
            break;
        }
        assert_eq!(bytes[at + 6], 1, "a whole record at {at}");
        at += 7 + len;
        ends.push(at as u64);
    }
    assert!(at < 32 << 10, "{at} bytes of log");
    (log.file_name().unwrap().into(), ends)
}

/// `write` stores frames in and out of order, over one stored whole before
/// the store began to strip. Each leaves its header and no body, and moves
/// the boundary in the same write: a store stopped after any write of its
/// log never shows a frame above the boundary without its bodies.
fn assert_writer_strips(write: impl Fn(&RocksClockStore, &global::GlobalFrame)) {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path());
    s.put_global_frame(&whole(3), None).unwrap();
    assert_eq!(request_rows(&s), 2, "the control: a body is stored");
    s.db.flush().unwrap();
    s.strip_global_requests();
    let order = [3, 4, 1, 6, 5];
    let mut next = 0;
    for n in order {
        write(&s, &whole(n));
        next = next.max(n + 1);
        assert_eq!(request_rows(&s), 0, "BODY-STORED: of frame {n}");
        assert_eq!(
            s.global_requests_retained_from(),
            Some(next),
            "BOUNDARY-BEHIND: after frame {n}"
        );
    }
    // Closed, so that no compaction deletes a table during the copies.
    drop(s);
    let (log, ends) = log_ends(dir.path());
    assert!(ends.len() > order.len(), "a write for each frame: {ends:?}");
    for end in ends {
        let stopped = tempfile::tempdir().unwrap();
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), stopped.path().join(entry.file_name())).unwrap();
        }
        let copy = std::fs::OpenOptions::new()
            .write(true)
            .open(stopped.path().join(&log))
            .unwrap();
        copy.set_len(end).unwrap();
        drop(copy);
        let s = open(stopped.path());
        let from = s.global_requests_retained_from().unwrap_or(0);
        for n in order {
            let row = s.db.get(encoding::clock_global_frame_key(n)).unwrap();
            // A record a test damaged is no header.
            if row.is_none_or(|row| row.len() < 100) {
                continue;
            }
            let read = s.get_global_frame(n);
            let expected = if n < from { header_alone(n) } else { whole(n) };
            assert!(
                read.as_ref().is_ok_and(|frame| *frame == expected),
                "BOUNDARY-APART: frame {n}, boundary {from}, the log cut at {end}"
            );
        }
    }
    let s = open(dir.path());
    s.strip_global_requests();
    for n in order {
        assert_eq!(s.get_global_frame(n).unwrap(), header_alone(n));
    }
    assert_eq!(s.get_latest_frame_number(), Some(6));
    assert_eq!(s.get_earliest_frame_number(), Some(1));
}

#[test]
fn a_frame_written_alone_leaves_its_header() {
    assert_writer_strips(|s, frame| s.put_global_frame(frame, None).unwrap());
}

#[test]
fn a_frame_in_a_clock_transaction_leaves_its_header() {
    assert_writer_strips(|s, frame| {
        let t = s.new_transaction(false).unwrap();
        s.put_global_clock_frame(frame, t.as_ref()).unwrap();
        t.commit().unwrap();
    });
}

#[test]
fn a_frame_in_a_shared_transaction_leaves_its_header() {
    use quil_types::store::HypergraphStore as _;
    assert_writer_strips(|s, frame| {
        let shared = crate::RocksHypergraphStore::new(s.db.clone());
        let t = shared.new_transaction(false).unwrap();
        // Not by `put_global_clock_frame`: it stores the frame outside `t`.
        s.put_global_frame(frame, Some(t.as_ref())).unwrap();
        t.commit().unwrap();
    });
}

#[test]
fn a_frame_that_replaces_a_damaged_record_leaves_its_header() {
    assert_writer_strips(|s, frame| {
        let height = frame.header.as_ref().unwrap().frame_number;
        s.db.put(encoding::clock_global_frame_key(height), b"\xff\xff")
            .unwrap();
        s.global_memory.write_cache().invalidate_height(height);
        s.fill_global_frame(frame).unwrap();
    });
}

/// After a restart a frame that comes again is held by its header, and a
/// fill of it writes nothing. A fill of a missing one writes once.
#[test]
fn a_frame_held_by_its_header_is_not_written_again() {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path());
    s.strip_global_requests();
    for n in [2, 3, 5] {
        s.put_global_frame(&whole(n), None).unwrap();
    }
    drop(s);
    let s = open(dir.path());
    s.strip_global_requests();
    for n in [2, 3, 5] {
        assert!(
            s.holds_global_block(&whole(n), |_| true),
            "HELD-UNSEEN: frame {n}"
        );
        let mut other = whole(n);
        other.header.as_mut().unwrap().requests_root[0] ^= 2;
        assert!(
            !s.holds_global_block(&other, |_| true),
            "frame {n} with other requests"
        );
        let sequence = s.db.latest_sequence_number();
        s.fill_global_frame(&whole(n)).unwrap();
        s.put_global_frame(&whole(n), None).unwrap();
        assert_eq!(
            s.db.latest_sequence_number(),
            sequence,
            "HELD-REWRITTEN: frame {n}"
        );
    }
    let sequence = s.db.latest_sequence_number();
    s.fill_global_frame(&whole(4)).unwrap();
    assert_eq!(
        s.db.latest_sequence_number() - sequence,
        1,
        "FILLED-TWICE: the header, once"
    );
    assert!(!s.holds_global_block(&whole(9), |_| true), "never stored");
}

/// A frame staged in a transaction before a higher one is stored alone does
/// not take the boundary back down when it commits.
#[test]
fn a_transaction_committed_late_does_not_lower_the_boundary() {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path());
    s.strip_global_requests();
    let t = s.new_transaction(false).unwrap();
    s.put_global_clock_frame(&whole(5), t.as_ref()).unwrap();
    s.put_global_frame(&whole(10), None).unwrap();
    t.commit().unwrap();
    assert_eq!(
        s.global_requests_retained_from(),
        Some(11),
        "BOUNDARY-LOWERED"
    );
}

/// Frames stored by three writers at once, prune passes between them: no
/// body is left, and every frame is below the boundary.
#[test]
fn writers_and_passes_at_once_leave_no_body() {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    let s = master_store(dir.path(), 8);
    s.strip_global_requests();
    let writing = std::sync::atomic::AtomicUsize::new(3);
    std::thread::scope(|scope| {
        for writer in 0..3u64 {
            let (s, writing) = (&s, &writing);
            scope.spawn(move || {
                for n in (9 + writer..=128).step_by(3) {
                    if writer == 0 {
                        s.put_global_frame(&whole(n), None).unwrap();
                    } else {
                        let t = s.new_transaction(false).unwrap();
                        s.put_global_clock_frame(&whole(n), t.as_ref()).unwrap();
                        t.commit().unwrap();
                    }
                    let from = s.global_requests_retained_from().unwrap();
                    assert!(from > n, "BOUNDARY-LOWERED: {from} after frame {n}");
                }
                writing.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            });
        }
        while writing.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            s.prune_global_frame_requests(3).unwrap();
        }
    });
    let pass = s.prune_global_frame_requests(3).unwrap();
    assert_eq!(pass.retained_from, Some(129), "{pass:?}");
    assert_eq!(request_rows(&s), 0);
    for n in 9..=128 {
        assert_eq!(
            s.get_global_frame_header(n).unwrap(),
            whole(n).header.unwrap()
        );
    }
}

/// The writers move the boundary past every body an earlier build stored
/// before the first pass runs. That pass still deletes them and frees their
/// blob files; the next writes nothing.
#[test]
fn bodies_from_before_go_though_the_boundary_is_past_them() {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    let s = master_store(dir.path(), 40);
    let bodies = 40 * 2 * BODY as u64;
    assert!(blob_bytes_on_disk(dir.path()) > bodies, "the control");
    s.strip_global_requests();
    s.put_global_frame(&whole(41), None).unwrap();
    assert_eq!(s.global_requests_retained_from(), Some(42), "the control");
    assert!(s.stripped_request_backlog().unwrap() >= bodies);

    let pass = s.prune_global_frame_requests(7).unwrap();

    assert_eq!(request_rows(&s), 0, "BACKLOG-KEPT: {pass:?}");
    assert!(pass.compacted && pass.dead_bytes >= bodies, "{pass:?}");
    assert_eq!(pass.backlog_left, Some(0), "{pass:?}");
    let left = blob_bytes_falling_to(dir.path(), bodies / 20);
    assert!(left <= bodies / 20, "BACKLOG-KEPT: {left} blob bytes left");
    settle(&s);
    let sequence = s.db.latest_sequence_number();
    let files = s.db.live_files().unwrap().len();
    let pass = s.prune_global_frame_requests(7).unwrap();
    assert_eq!(s.db.latest_sequence_number(), sequence, "{pass:?}");
    assert_eq!(s.db.live_files().unwrap().len(), files);
    assert!(!pass.compacted && pass.frames == 0, "{pass:?}");
    assert_eq!(pass.backlog_left, Some(0));
    for n in 1..=40 {
        assert_eq!(
            s.get_global_frame_header(n).unwrap(),
            frame_with_bodies(n, 0, 0).header.unwrap()
        );
    }
}

/// A node stopped between the deletion of the bodies and their compaction
/// has no body left to find and all their bytes: the first pass after its
/// restart frees them.
#[test]
fn a_pass_stopped_before_its_compaction_ends_after_a_restart() {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    let s = master_store(dir.path(), 40);
    let bodies = 40 * 2 * BODY as u64;
    let mut batch = rocksdb::WriteBatch::default();
    batch.delete_range(
        encoding::clock_global_frame_request_key(0, 0),
        encoding::clock_global_frame_request_key(41, 0),
    );
    batch.put(
        encoding::clock_global_requests_retained_index(),
        41u64.to_be_bytes(),
    );
    s.db.write(batch).unwrap();
    s.db.flush().unwrap();
    drop(s);
    let s = master_store(dir.path(), 0);
    s.strip_global_requests();
    settle(&s);
    assert_eq!(request_rows(&s), 0, "the control: no body reads");
    let held = blob_bytes_on_disk(dir.path());
    assert!(held > bodies / 2, "the control: {held} blob bytes held");

    let pass = s.prune_global_frame_requests(7).unwrap();

    let left = blob_bytes_falling_to(dir.path(), bodies / 20);
    assert!(
        left <= bodies / 20,
        "STOPPED-PASS-LOST: {left} blob bytes left, {pass:?}"
    );
    assert_eq!(pass.backlog_left, Some(0), "{pass:?}");
}

/// Frames in memory keep their bodies through the pass that clears the
/// stored ones, and through a header that comes again without them: nothing
/// else on this node has them.
#[test]
fn frames_in_memory_stay_whole_through_the_first_pass() {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    let s = master_store(dir.path(), 8);
    s.strip_global_requests();
    s.warm_global_frame_cache().unwrap();
    for n in 9..=11 {
        s.put_global_frame(&whole(n), None).unwrap();
    }
    let pass = s.prune_global_frame_requests(3).unwrap();
    assert!(pass.compacted, "the control: {pass:?}");
    for n in 9..=11 {
        assert_eq!(
            s.get_global_frame(n).unwrap(),
            whole(n),
            "MEMORY-DROPPED: frame {n}"
        );
    }
    s.put_global_frame(&header_alone(10), None).unwrap();
    assert_eq!(
        s.get_global_frame(10).unwrap(),
        whole(10),
        "MEMORY-BARED: by its header"
    );
    drop(s);
    let s = master_store(dir.path(), 0);
    assert_eq!(s.get_global_frame(10).unwrap(), header_alone(10));
}

/// A store of a node with live values in the blob files of its bodies: shard
/// frames, the other large values a regular master holds.
fn mixed_store(dir: &std::path::Path) -> RocksClockStore {
    let s = master_store(dir, 0);
    // Small values between the two kinds of keys, so that no table file
    // holds both, as in a store of a real size.
    s.db.set_options(&[("target_file_size_base", "65536")])
        .unwrap();
    for n in 0..64u8 {
        s.db.put([0x00, 0x05, n], noise(n as u64, 7 << 10)).unwrap();
        s.db.put([0x30, n], noise(n as u64, 7 << 10)).unwrap();
    }
    let mut head = 0;
    while head < 40 {
        s.db.put(shard_frame_key(head), noise(head, REAL_BODY))
            .unwrap();
        head = write_four(&s, head);
    }
    s
}

fn shard_frame_key(n: u64) -> Vec<u8> {
    let key = encoding::clock_shard_frame_key(&[9; 32], n);
    assert_eq!(key[..2], [0x00, 0x01]);
    key
}

fn cutoff(dir: &std::path::Path) -> f64 {
    crate::test_damage::blob_age_cutoff(dir, rocksdb::DEFAULT_COLUMN_FAMILY_NAME)
}

/// Passes that clear bodies stored beside live values free the space of the
/// bodies, keep the values, and each puts back the cutoff that has RocksDB
/// move them: no later pass has bodies to delete and would.
#[test]
fn clearing_bodies_beside_shard_frames_puts_the_cutoff_back() {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    let s = mixed_store(dir.path());
    s.strip_global_requests();
    s.put_global_frame(&whole(41), None).unwrap();
    let moved = moved_blob_bytes();
    let before = blob_bytes_on_disk(dir.path());
    for pass in 0..3 {
        let pruned = s.prune_global_frame_requests(3).unwrap();
        assert_eq!(pruned.compaction_failed, None);
        assert_eq!(
            cutoff(dir.path()),
            0.0,
            "CUTOFF-LEFT: after pass {pass}: {pruned:?}"
        );
        settle(&s);
    }
    let cutoffs = crate::test_damage::blob_age_cutoffs(dir.path(), "default");
    assert!(
        moved_blob_bytes() > moved,
        "the control: the values beside the bodies moved: {cutoffs:?}"
    );
    let live = 10 * REAL_BODY as u64;
    let left = blob_bytes_falling_to(dir.path(), live * 3 / 2);
    assert!(
        left <= live * 3 / 2,
        "MIXED-KEPT: {left} blob bytes of {before}, {live} of them live"
    );
    for n in (0..40).step_by(4) {
        let value = s.db.get(shard_frame_key(n)).unwrap();
        assert_eq!(value, Some(noise(n, REAL_BODY)), "value {n}");
    }
}

/// So does a pass whose collection meets a damaged value.
#[test]
fn a_collection_that_meets_a_damaged_value_puts_the_cutoff_back() {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    let s = mixed_store(dir.path());
    s.strip_global_requests();
    s.put_global_frame(&whole(41), None).unwrap();
    crate::test_damage::flip_in_blob_file(dir.path(), &noise(0, REAL_BODY));
    for pass in 0..2 {
        let pruned = s.prune_global_frame_requests(3).unwrap();
        assert_eq!(request_rows(&s), 0, "{pruned:?}");
        assert_eq!(
            cutoff(dir.path()),
            0.0,
            "CUTOFF-LEFT: after pass {pass}: {pruned:?}"
        );
    }
    assert!(
        s.db.get(shard_frame_key(0)).is_err(),
        "the control: the value is damaged"
    );
}

/// A build or a start that strips nothing opens the store and keeps bodies
/// again, from the boundary up.
#[test]
fn a_start_without_it_keeps_bodies_from_the_boundary_up() {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path());
    s.strip_global_requests();
    for n in 1..=3 {
        s.put_global_frame(&whole(n), None).unwrap();
    }
    s.prune_global_frame_requests(1).unwrap();
    drop(s);
    let s = open(dir.path());
    for n in 4..=6 {
        s.put_global_frame(&whole(n), None).unwrap();
    }
    drop(s);
    let s = open(dir.path());
    assert_eq!(s.global_requests_retained_from(), Some(4), "BOUNDARY-FIXED");
    for n in 1..=6 {
        let expected = if n < 4 { header_alone(n) } else { whole(n) };
        assert_eq!(s.get_global_frame(n).unwrap(), expected, "frame {n}");
    }
    let pass = s.prune_global_frame_requests(1).unwrap();
    assert_eq!((pass.retained_from, pass.backlog_left), (Some(5), None));
}

/// A store that held frames 1 to 9 by their headers and keeps bodies again,
/// its boundary at 10.
fn kept_from_ten(dir: &std::path::Path) -> RocksClockStore {
    let s = open(dir);
    s.strip_global_requests();
    for n in 1..=9 {
        s.put_global_frame(&whole(n), None).unwrap();
    }
    drop(s);
    let s = open(dir);
    assert_eq!(s.global_requests_retained_from(), Some(10), "the control");
    s
}

/// Frames stored whole again below the boundary take it down to the lowest of
/// them, in steps, and no further than the first one held by its header.
#[test]
fn the_boundary_follows_the_frames_held_whole_again() {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    let s = kept_from_ten(dir.path());
    assert_eq!(
        s.lower_requests_boundary(100).unwrap(),
        None,
        "HEADER-ALONE-OFFERED: no frame is held whole"
    );
    for n in [3, 6, 7, 9] {
        s.put_global_frame(&whole(n), None).unwrap();
    }
    assert_eq!(
        s.lower_requests_boundary(100).unwrap(),
        Some(9),
        "HEADER-ALONE-OFFERED: frame 8 is not held whole"
    );
    s.put_global_frame(&whole(8), None).unwrap();
    assert_eq!(s.lower_requests_boundary(2).unwrap(), Some(7), "a step");
    assert_eq!(
        s.lower_requests_boundary(100).unwrap(),
        Some(6),
        "HEADER-ALONE-OFFERED: frame 5 is not held whole"
    );
    assert_eq!(s.lower_requests_boundary(100).unwrap(), None);
    drop(s);
    let s = open(dir.path());
    assert_eq!(s.global_requests_retained_from(), Some(6));
    let held: Vec<u64> = (1..=9)
        .filter(|n| s.holds_global_frame_whole(*n).unwrap())
        .collect();
    assert_eq!(held, [3, 6, 7, 8, 9]);
    assert!(!s.holds_global_frame_whole(10).unwrap(), "never stored");
}

/// A frame that commits to no requests is whole by its header, but only where
/// that header would name them: an older one below the boundary may be a frame
/// whose bodies were pruned.
#[test]
fn an_empty_frame_from_before_committee_sessions_ends_the_run() {
    handoff_from(8);
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path());
    for n in 1..=12 {
        s.put_global_frame(&frame_with_bodies(n, 0, 0), None)
            .unwrap();
    }
    assert!(s.holds_global_frame_whole(5).unwrap(), "no boundary");
    s.prune_global_frame_requests(2).unwrap();
    assert_eq!(s.global_requests_retained_from(), Some(10), "the control");
    assert_eq!(
        s.lower_requests_boundary(100).unwrap(),
        Some(8),
        "PRUNED-TAKEN-AS-EMPTY"
    );
    assert!(!s.holds_global_frame_whole(5).unwrap());
}

/// A store that strips bodies, and a standalone worker's, keep their boundary.
#[test]
fn a_store_of_headers_alone_keeps_its_boundary() {
    handoff_from(0);
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path());
    s.strip_global_requests();
    for n in 1..=3 {
        s.put_global_frame(&frame_with_bodies(n, 0, 0), None)
            .unwrap();
    }
    assert_eq!(
        s.lower_requests_boundary(100).unwrap(),
        None,
        "STRIPPING-LOWERED"
    );
    assert_eq!(s.global_requests_retained_from(), Some(4));
    drop(s);
    let s = open(dir.path());
    s.keep_global_headers_only().unwrap();
    assert_eq!(s.lower_requests_boundary(100).unwrap(), None);
}

/// Before committee sessions govern, a node executes GLOBAL frames from its
/// records: those keep their bodies. So does a store that strips nothing.
#[test]
fn frames_executed_from_the_store_keep_their_bodies() {
    handoff_from(10);
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path());
    s.strip_global_requests();
    s.put_global_frame(&whole(8), None).unwrap();
    let t = s.new_transaction(false).unwrap();
    s.put_global_clock_frame(&whole(9), t.as_ref()).unwrap();
    t.commit().unwrap();
    drop(s);
    let s = open(dir.path());
    for n in [8, 9] {
        assert_eq!(s.get_global_frame(n).unwrap(), whole(n), "BODY-LOST: {n}");
    }
    assert_eq!(s.global_requests_retained_from(), None);
    assert!(!s.strips_global_requests());
    s.put_global_frame(&whole(10), None).unwrap();
    assert_eq!(request_rows(&s), 6, "a store that strips nothing");
}

/// A/B of what the frames of a regular master write, by hand on a real disk:
/// `QUIL_STRIP_AB_DIR=<dir>` with `--run-ignored only -E
/// 'test(header_only_write_volume)'`. Each arm stores the same frames in an
/// empty store of a master's options, passes between them.
#[test]
#[ignore = "writes several GB; needs QUIL_STRIP_AB_DIR"]
fn header_only_write_volume() {
    use rocksdb::statistics::Ticker;
    const FRAMES: u64 = 200;
    const BUNDLES: u64 = 512;
    let Ok(root) = std::env::var("QUIL_STRIP_AB_DIR") else {
        return;
    };
    handoff_from(0);
    let options = crate::write_stats::StoreClass::Master.options();
    for strip in [false, true, true, false] {
        let dir = tempfile::tempdir_in(&root).unwrap();
        let s = master_store(dir.path(), 0);
        if strip {
            s.strip_global_requests();
        }
        let tickers = || {
            [
                Ticker::WalFileBytes,
                Ticker::FlushWriteBytes,
                Ticker::CompactWriteBytes,
                Ticker::BlobDbBlobFileBytesWritten,
            ]
            .map(|ticker| options.get_ticker_count(ticker))
        };
        let before = tickers();
        for n in 1..=FRAMES {
            s.put_global_frame(&frame_with_bodies(n, BUNDLES, 7_000_000 / 512), None)
                .unwrap();
            if n % 45 == 0 {
                s.prune_global_frame_requests(100).unwrap();
            }
        }
        s.db.flush().unwrap();
        settle(&s);
        let after = tickers();
        let [wal, flush, compact, blob] = std::array::from_fn(|i| (after[i] - before[i]) >> 20);
        println!(
            "AB strip={strip} frames={FRAMES} wal_mib={wal} flush_mib={flush} \
             compaction_mib={compact} blob_mib={blob}"
        );
    }
}

/// The longest write of a store while its first pass clears a large backlog,
/// beside the longest before the pass, and how long the pass takes. Run on a
/// real disk, by hand; `QUIL_STRIP_AB_FRAMES` sets the backlog, two days of
/// frames by default.
#[test]
#[ignore = "20 GB of writes; needs QUIL_STRIP_AB_DIR on a real disk"]
fn backlog_drop_write_stall() {
    let Ok(root) = std::env::var("QUIL_STRIP_AB_DIR") else {
        return;
    };
    let frames: u64 =
        std::env::var("QUIL_STRIP_AB_FRAMES").map_or(2_880, |frames| frames.parse().unwrap());
    handoff_from(0);
    let dir = tempfile::tempdir_in(&root).unwrap();
    let s = master_store(dir.path(), 0);
    let longest = |frames: std::ops::RangeInclusive<u64>| {
        frames
            .map(|n| {
                let frame = frame_with_bodies(n, 512, 7_000_000 / 512);
                let started = std::time::Instant::now();
                s.put_global_frame(&frame, None).unwrap();
                started.elapsed().as_millis()
            })
            .max()
    };
    let whole_ms = longest(1..=frames);
    s.strip_global_requests();
    let alone_ms = longest(frames + 1..=frames + 100);
    let held_mib = blob_bytes_on_disk(dir.path()) >> 20;
    let started = std::time::Instant::now();
    let (pass, pass_ms, mut during) = std::thread::scope(|scope| {
        let pass = scope.spawn(|| {
            let pass = s.prune_global_frame_requests(100).unwrap();
            (pass, started.elapsed().as_millis())
        });
        let mut during = Vec::new();
        let mut n = frames + 101;
        while !pass.is_finished() {
            let at_ms = started.elapsed().as_millis();
            during.push((longest(n..=n), at_ms));
            n += 1;
        }
        let (pass, pass_ms) = pass.join().unwrap();
        (pass, pass_ms, during)
    });
    let writes = during.len();
    during.sort_unstable_by(|a, b| b.cmp(a));
    during.truncate(5);
    println!(
        "STALL frames={frames} held_mib={held_mib} whole_ms={whole_ms:?} alone_ms={alone_ms:?} \
         pass_ms={pass_ms} writes={writes} longest_ms_at={during:?} left_mib={} pass={pass:?}",
        blob_bytes_on_disk(dir.path()) >> 20,
    );
}
