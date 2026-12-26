//! Settlements starting beside the jobs' share
//! ([`Admission::settle_beside`]) count together against the headroom it
//! leaves, whichever process of the node they run in: each judged by itself,
//! as many as asked started at once.

use super::*;
use std::sync::mpsc;

const GIB: u64 = 1 << 30;

/// A failure bound only: each step waits on progress, never on this.
const HANG: Duration = Duration::from_secs(120);

impl Admission {
    /// An admission as Linux nodes have, of 8 slots and `available` bytes.
    pub(crate) fn with_available_for_tests(available: u64) -> &'static Admission {
        Box::leak(Box::new(Admission::new(
            8,
            Box::new(move || Some(available)),
        )))
    }

    /// Wait until `jobs` reservations hold memory or wait for it, and passes
    /// that began after looked at those waiting; whether any still waits.
    pub(crate) fn waits_of_for_tests(&self, jobs: usize) -> bool {
        let hang = Instant::now() + HANG;
        loop {
            let state = self.state();
            if state.holders + state.waiting.len() >= jobs {
                break;
            }
            drop(state);
            assert!(Instant::now() < hang, "setup: fewer than {jobs} jobs asked");
            std::thread::sleep(Duration::from_millis(2));
        }
        self.waits_through_for_tests(3)
    }
}

/// Ask for a settlement of `bytes` under `admission`, which then has `jobs`
/// holding memory or waiting: its reservation comes on the receiver, and
/// whether it waits.
fn settle(
    admission: &'static Admission,
    bytes: u64,
    jobs: usize,
) -> (mpsc::Receiver<Reservation>, bool) {
    let (memory, granted) = mpsc::channel();
    std::thread::spawn(move || memory.send(admission.reserve_settlement(bytes)));
    (granted, admission.waits_of_for_tests(jobs))
}

/// Two admissions of one node on one host, their records in one directory.
fn pair(dir: &std::path::Path, available: u64) -> [&'static Admission; 2] {
    ["a", "b"].map(|id| {
        let admission = Admission::with_available_for_tests(available);
        assert!(admission.use_ledger(HostLedger::open_as(dir, id).unwrap()));
        admission
    })
}

/// Beside seals holding the whole share one settlement starts in the
/// headroom; a second that fits there only by itself waits, and starts as
/// the first ends, the seals still running.
#[test]
fn a_second_settlement_beside_seals_waits_for_the_first() {
    let admission = Admission::with_available_for_tests(8 * GIB);
    let _seals = admission.reserve(6 * GIB);
    let (first, _) = settle(admission, 2 * GIB, 2);
    let first = first
        .recv_timeout(HANG)
        .expect("the headroom takes one settlement beside the seals");
    let (second, waits) = settle(admission, 2 * GIB, 3);
    assert!(
        waits,
        "SETTLEMENTS-OVER-HEADROOM: a second settlement started beside the first, {} bytes \
         reserved of 8 GiB available",
        admission.held_bytes()
    );
    drop(first);
    let second = second.recv_timeout(HANG);
    assert!(
        second.is_ok(),
        "TURN-LOST: the headroom is free again and the second settlement still waits behind the \
         seals"
    );
    assert_eq!(admission.held_bytes(), 8 * GIB, "the seals still run");
}

/// So does one beside a settlement of the node's other process.
#[test]
fn a_settlement_beside_seals_waits_for_another_processes_settlement() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = pair(dir.path(), 8 * GIB);
    let _seals = a.reserve(6 * GIB);
    let (first, _) = settle(a, 2 * GIB, 2);
    let first = first
        .recv_timeout(HANG)
        .expect("the headroom takes one settlement beside the seals");
    let (second, waits) = settle(b, 2 * GIB, 1);
    assert!(
        waits,
        "SETTLEMENTS-OVER-ELSEWHERE: a settlement started beside another process's, {} bytes \
         reserved of 8 GiB available",
        a.held_bytes() + b.held_bytes()
    );
    drop(first);
    assert!(
        second.recv_timeout(HANG).is_ok(),
        "the other process's settlement ended and this one still waits"
    );
}

/// What a process's settlements held counts no more once it died: its
/// record goes with it.
#[test]
fn a_dead_processes_settlement_leaves_the_headroom() {
    let dir = tempfile::tempdir().unwrap();
    let [a, _] = pair(dir.path(), 8 * GIB);
    let _seals = a.reserve(6 * GIB);
    let dying = HostLedger::open_as(dir.path(), "dying").unwrap();
    dying
        .publish(crate::storage_ledger::Held {
            bytes: 2 * GIB,
            settling: 2 * GIB,
            ..Default::default()
        })
        .unwrap();
    let (settlement, waits) = settle(a, 2 * GIB, 2);
    assert!(
        waits,
        "DYING-UNCOUNTED: a settlement started beside a running process's"
    );
    drop(dying);
    assert!(
        settlement.recv_timeout(HANG).is_ok(),
        "the process died and its settlement still counts"
    );
}

/// With nothing else holding memory a settlement starts whatever its size,
/// also where the memory available cannot be told.
#[test]
fn a_settlement_alone_in_memory_starts_whatever_its_size() {
    let unknown = Box::leak(Box::new(Admission::new(8, Box::new(|| None))));
    for (admission, what) in [
        (Admission::with_available_for_tests(8 * GIB), "above 8 GiB"),
        (unknown, "with the memory unknown"),
    ] {
        let (_alone, waits) = settle(admission, 20 * GIB, 1);
        assert!(
            !waits,
            "ALONE-WAITS: a settlement alone in memory, {what}, waits"
        );
    }
}

/// A settlement running alone above the share leaves no headroom: another
/// waits until it ends.
#[test]
fn a_settlement_above_the_share_leaves_no_headroom() {
    let admission = Admission::with_available_for_tests(8 * GIB);
    let (alone, _) = settle(admission, 7 * GIB, 1);
    let alone = alone
        .recv_timeout(HANG)
        .expect("alone, it starts above the share");
    let (second, waits) = settle(admission, 2 * GIB, 2);
    assert!(
        waits,
        "SETTLEMENTS-OVER-ALONE: a settlement started beside one above the share, {} bytes \
         reserved of 8 GiB available",
        admission.held_bytes()
    );
    drop(alone);
    assert!(second.recv_timeout(HANG).is_ok(), "it never had its turn");
}
