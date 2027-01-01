//! Work due now that waits behind the rest of it ([`reserve_behind_due`]):
//! what it waits for holds back neither labelling ahead in the host's other
//! processes nor frames' checks.

use super::frame_verifier_tests::{
    elsewhere, held, running, warning, VerifierLines, GIB, HANG, MIB, PLACE,
};
use super::*;
use std::sync::mpsc;

/// A reservation for `bytes` behind other work due now on a thread of its
/// own, given up after [`HANG`]; what it returns comes on the receiver.
fn behind_due(admission: &'static Admission, bytes: u64) -> mpsc::Receiver<Option<Reservation>> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let until = Instant::now() + HANG;
        let expired = move || Instant::now() >= until;
        let _ = sender.send(admission.reserve_behind_due(bytes, &expired, &|| false, u64::MAX));
    });
    receiver
}

/// The host's other processes are told of work due now that waits, whose
/// labelling ahead gives its memory back to it, but not of work that waits
/// behind it.
#[test]
fn work_behind_work_due_now_asks_no_memory_of_other_processes() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = ["a", "b"].map(|id| {
        let admission = Admission::new(4, Box::new(|| Some(8 * GIB)));
        assert!(admission.use_ledger(HostLedger::open_as(dir.path(), id).unwrap()));
        let admission: &'static Admission = Box::leak(Box::new(admission));
        admission
    });
    let _held = a.reserve(4 * GIB);
    let late = behind_due(b, 4 * GIB);
    held(b, &late, "setup: both fit the share");
    assert!(b.waits_through_for_tests(3), "setup: it waits");
    let told = || a.ledger.get().unwrap().others().due_waiting;
    assert!(
        !told(),
        "BEHIND-PUBLISHED: work behind other work due now asks the host's other processes for \
         their memory"
    );
    std::thread::spawn(move || b.reserve(5 * GIB));
    assert!(b.waits_of_for_tests(2) && told(), "setup: none is told");
}

/// Work that waits behind other work due now never takes its place before
/// a frame's check in another process, however many were granted while it
/// waited.
#[test]
fn work_behind_work_due_now_takes_no_place_before_a_frames_check() {
    let _lines = VerifierLines::watch(3 * GIB);
    let dir = tempfile::tempdir().unwrap();
    let (storage, _first, _frame) = elsewhere(&dir, warning, running, PLACE);
    let late = behind_due(storage, MIB);
    held(storage, &late, "setup: it started while a check waits");
    {
        let mut state = storage.state();
        assert_eq!(state.frame_held.len(), 1, "setup: the check holds it back");
        for held in state.frame_held.values_mut() {
            held.grants = PASS_LIMIT;
        }
    }
    assert!(
        storage.waits_through_for_tests(3),
        "BEHIND-OVERDUE: work behind other work due now took its place before a frame's check"
    );
}
