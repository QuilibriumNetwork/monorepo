//! A settlement waiting for memory under strict (macOS) admission gives up
//! once its epoch's window closes ([`Admission::reserve_settlement_until`]):
//! its lane runs one job at a time, so the next epoch's settlement queued
//! behind it reaches its own reservation (a macOS node's 3.5 GiB part waited
//! with no end and held its shard's next epoch behind it).

use super::frame_verifier_tests::{running, strict};
use super::*;
use std::sync::{mpsc, Arc};

const GIB: u64 = 1 << 30;

/// The part the macOS node waited on: 3.5 GiB.
const PART: u64 = 3 * GIB + GIB / 2;

/// A failure bound only: each step waits on progress, never on this.
const HANG: Duration = Duration::from_secs(120);

fn normal() -> HostMemory {
    HostMemory {
        pressure: Some(1),
        capacity: None,
    }
}

/// Wait until `seen` holds, at most [`HANG`]; panics with `what` after.
fn until(what: &str, seen: impl Fn() -> bool) {
    let hang = Instant::now() + HANG;
    while !seen() {
        assert!(Instant::now() < hang, "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_settlement_waiting_past_its_window_lets_the_next_epoch_reach_its_memory() {
    // 1 GiB available: a 768 MiB share, below the part.
    let admission: &'static Admission =
        Box::leak(Box::new(strict(GIB, normal, running, Duration::ZERO)));
    let (epoch, window_end) = (1734, 1_250_400);
    let lane = b"settlement expiry test lane".to_vec();
    let closed = Arc::new(AtomicBool::new(false));
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let (gave_up, gave_up_rx) = mpsc::channel();
    {
        let (closed, logs) = (closed.clone(), logs.clone());
        spawn_in_epoch(&lane, SETTLEMENT_PART, Some(epoch), move || {
            let _logs = logs.install();
            let reservation = admission.reserve_settlement_until(
                PART,
                epoch,
                window_end,
                &|| closed.load(Ordering::SeqCst),
                &|| false,
            );
            let _ = gave_up.send(reservation.is_none());
            Ok(())
        });
    }
    let (reached, reached_rx) = mpsc::channel();
    spawn_in_epoch(&lane, SETTLEMENT_PART, Some(epoch + 1), move || {
        let _ = reached.send(());
        Ok(())
    });
    until(
        "setup: the settlement of the first epoch never waited",
        || admission.state().waiting.len() == 1,
    );
    assert_eq!(
        queued_in_lane(&lane),
        1,
        "setup: the next epoch is not queued"
    );
    assert!(reached_rx.try_recv().is_err(), "setup: the next epoch ran");

    closed.store(true, Ordering::SeqCst);
    admission.changed.notify_all();
    assert_eq!(
        gave_up_rx.recv_timeout(HANG),
        Ok(true),
        "EXPIRY-KEPT: the settlement still waits for memory after its window closed"
    );
    reached_rx
        .recv_timeout(HANG)
        .expect("LANE-BLOCKED: the next epoch's settlement never reached its memory");
    assert_eq!(
        admission.held_bytes(),
        0,
        "the expired settlement held memory"
    );
    let lines = logs.lines_with("storage settlement gave up waiting for memory");
    assert_eq!(lines.len(), 1, "EXPIRY-UNLOGGED: {lines:?}");
    assert!(
        lines[0].contains("WARN")
            && lines[0].contains(&format!("epoch={epoch}"))
            && lines[0].contains(&format!("window_end={window_end}"))
            && lines[0].contains(&format!("bytes={PART}")),
        "EXPIRY-LINE: {lines:?}"
    );
    assert!(wait_lane_idle(&lane, HANG), "the lane never emptied");
}

/// A settlement's memory wait as every node runs it
/// (`crate::storage_snapshot::settlement_memory_in`), under `admission`
/// in its lane, for `bytes` of `epoch`. Returns whether it gave up.
fn settlement_memory_in_lane(
    admission: &'static Admission,
    lane: &[u8],
    bytes: u64,
    epoch: u64,
    logs: crate::outage::test_logs::CapturedLogs,
) -> mpsc::Receiver<bool> {
    let (gave_up, gave_up_rx) = mpsc::channel();
    spawn_in_epoch(lane, SETTLEMENT_PART, Some(epoch), move || {
        let _logs = logs.install();
        let reservation = crate::storage_snapshot::settlement_memory_in(admission, bytes, epoch);
        let _ = gave_up.send(reservation.is_none());
        Ok(())
    });
    gave_up_rx
}

/// Drive a settlement of `epoch` waiting for `bytes` under `admission`
/// through the GLOBAL frame this process saw crossing its window's end:
/// it waits while the frame is inside the window and gives up, warned
/// with that end, once the frame reaches it.
fn gives_up_at_window_end(admission: &'static Admission, lane: &[u8], bytes: u64, epoch: u64) {
    let (from, window_end) =
        quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
    crate::storage_snapshot::note_global_frame(from + 1);
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let gave_up = settlement_memory_in_lane(admission, lane, bytes, epoch, logs.clone());
    until("setup: the settlement never waited", || {
        admission.state().waiting.len() == 1
    });
    // Woken inside its window, it keeps waiting.
    admission.changed.notify_all();
    assert!(
        gave_up.recv_timeout(Duration::from_millis(200)).is_err(),
        "EXPIRY-EARLY: the settlement gave up inside its window"
    );
    crate::storage_snapshot::note_global_frame(window_end);
    admission.changed.notify_all();
    assert_eq!(
        gave_up.recv_timeout(HANG),
        Ok(true),
        "EXPIRY-WIRING: the settlement still waits for memory once GLOBAL passed its window's end"
    );
    assert_eq!(admission.state().waiting.len(), 0, "it kept its place");
    let lines = logs.lines_with("storage settlement gave up waiting for memory");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains(&format!("epoch={epoch}"))
            && lines[0].contains(&format!("window_end={window_end}")),
        "{lines:?}"
    );
    assert!(wait_lane_idle(lane, HANG), "the lane never emptied");
}

/// Under strict (macOS) admission, the node's own wiring gives a
/// settlement's memory wait up once the GLOBAL frame this process saw
/// reaches its window's end, not an injected closure.
#[test]
fn a_strict_settlement_gives_up_as_global_passes_its_window() {
    let admission: &'static Admission =
        Box::leak(Box::new(strict(GIB, normal, running, Duration::ZERO)));
    gives_up_at_window_end(admission, b"strict settlement wiring lane", PART, 1734);
}

/// Under the Linux admission, with a job holding memory so the settlement
/// can neither start beside it nor alone, the node's own wiring gives its
/// wait up once the GLOBAL frame reaches its window's end.
#[test]
fn a_settlement_beside_a_job_gives_up_as_global_passes_its_window() {
    let mut admission = Admission::new(8, Box::new(|| Some(40 * GIB)));
    admission.window = Duration::from_secs(1);
    admission.ahead_jobs = usize::MAX;
    let admission: &'static Admission = Box::leak(Box::new(admission));
    assert!(!admission.strict_due, "setup: the admission is strict");
    let held = admission.reserve(20 * GIB);
    assert_eq!(admission.state().holders, 1, "setup: no job holds memory");
    gives_up_at_window_end(admission, b"settlement beside a job lane", 20 * GIB, 1735);
    drop(held);
}
