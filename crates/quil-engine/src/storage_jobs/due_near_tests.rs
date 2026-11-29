//! Work due now near its window's end (a seat's encode near its renewal's
//! grace), under strict (macOS) admission ([`reserve_until_near`]): with
//! nothing else of the node holding memory it starts alone within the
//! host's room at warning pressure; not near, at critical pressure, or
//! beside another job holding memory, it waits.

use super::frame_verifier_tests::{held, running, started, strict};
use super::*;
use std::sync::atomic::AtomicU64;
use std::sync::{mpsc, Arc};

const GIB: u64 = 1 << 30;

/// A seat's encode reserves about this much (2026-11-29: 1 GiB and 4 MiB).
const ENCODE: u64 = GIB;

/// Warning pressure on a host whose capacity holds [`ENCODE`].
fn warning_roomy() -> HostMemory {
    HostMemory {
        pressure: Some(2),
        capacity: Some(8 * GIB),
    }
}

/// Critical pressure on a host whose capacity holds [`ENCODE`].
fn critical_roomy() -> HostMemory {
    HostMemory {
        pressure: Some(PRESSURE_CRITICAL),
        capacity: Some(8 * GIB),
    }
}

/// A strict admission with no headroom (pressure zeroes it) on a host of
/// `memory`.
fn no_headroom(memory: fn() -> HostMemory) -> &'static Admission {
    Box::leak(Box::new(strict(0, memory, running, Duration::ZERO)))
}

/// A reservation for `bytes` of work due now, near its window's end while
/// `near` says so, on a thread of its own; what it returns comes on the
/// receiver.
fn due_near(
    admission: &'static Admission,
    bytes: u64,
    near: &Arc<AtomicBool>,
) -> mpsc::Receiver<Option<Reservation>> {
    let (sender, receiver) = mpsc::channel();
    let near = near.clone();
    std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(120);
        let reservation = admission.reserve_until_near(
            bytes,
            Urgency::Due,
            &move || Instant::now() >= until,
            &|| near.load(Ordering::SeqCst),
        );
        let _ = sender.send(reservation);
    });
    receiver
}

/// The reservation on `receiver`, granted once its waiter saw its work near
/// its window's end; panics with `kept` once it waits so: its waiter
/// records `near` and runs a pass under one hold of the lock.
fn started_once_near(
    admission: &Admission,
    receiver: &mpsc::Receiver<Option<Reservation>>,
    kept: &str,
) -> Reservation {
    let hang = Instant::now() + Duration::from_secs(120);
    loop {
        match receiver.try_recv() {
            Ok(Some(reservation)) => return reservation,
            Ok(None) => panic!("setup: the work due now gave up"),
            Err(mpsc::TryRecvError::Disconnected) => {
                panic!("setup: the work due now's thread ended")
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
        let state = admission.state();
        if state
            .waiting
            .iter()
            .any(|waiting| waiting.urgency == Urgency::Due && waiting.near)
        {
            panic!("{kept}");
        }
        drop(state);
        assert!(
            Instant::now() < hang,
            "setup: the waiter never looked again"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn near_due_work_starts_alone_at_warning_pressure_within_capacity() {
    let admission = no_headroom(warning_roomy);
    let near = Arc::new(AtomicBool::new(true));
    let work = due_near(admission, ENCODE, &near);
    println!("NEAR-REACH");
    let held = started(
        admission,
        &work,
        "TAG-NEAR-WAITS: work due near its window's end waited at warning pressure with \
         nothing held and room for it",
    )
    .expect("setup: the work due now gave up");
    assert_eq!(admission.held_bytes(), ENCODE, "TAG-NEAR-WAITS");
    drop(held);
    assert_eq!(admission.held_bytes(), 0);
}

#[test]
fn due_work_waits_at_warning_pressure_until_near_its_windows_end() {
    let admission = no_headroom(warning_roomy);
    let near = Arc::new(AtomicBool::new(false));
    let work = due_near(admission, ENCODE, &near);
    held(
        admission,
        &work,
        "TAG-NOT-NEAR: work due now not near its window's end started alone at warning \
         pressure",
    );
    println!("NEAR-REACH");
    assert_eq!(admission.held_bytes(), 0, "TAG-NOT-NEAR");
    near.store(true, Ordering::SeqCst);
    admission.changed.notify_all();
    let held = started_once_near(
        admission,
        &work,
        "TAG-NEAR-WAITS: work due now still waited once near its window's end",
    );
    assert_eq!(admission.held_bytes(), ENCODE);
    drop(held);
}

#[test]
fn near_due_work_waits_at_critical_pressure() {
    let admission = no_headroom(critical_roomy);
    let near = Arc::new(AtomicBool::new(true));
    let work = due_near(admission, ENCODE, &near);
    held(
        admission,
        &work,
        "TAG-CRITICAL: work due near its window's end started alone at critical pressure",
    );
    println!("NEAR-REACH");
    assert_eq!(admission.held_bytes(), 0, "TAG-CRITICAL");
}

#[test]
fn near_due_work_waits_while_a_job_here_holds_memory() {
    let available = Arc::new(AtomicU64::new(8 * GIB));
    let probe = available.clone();
    let mut admission = Admission::new(6, Box::new(move || Some(probe.load(Ordering::SeqCst))));
    admission.strict_due = true;
    admission.memory = warning_roomy;
    let admission: &'static Admission = Box::leak(Box::new(admission));
    let job = admission.reserve(ENCODE);
    // The pressure rises while the job runs: nothing more fits the share.
    available.store(0, Ordering::SeqCst);
    let near = Arc::new(AtomicBool::new(true));
    let work = due_near(admission, ENCODE, &near);
    held(
        admission,
        &work,
        "TAG-HELD-HERE: work due near its window's end started beside a job holding memory",
    );
    println!("NEAR-REACH");
    assert_eq!(admission.held_bytes(), ENCODE, "TAG-HELD-HERE");
    drop(job);
}

#[test]
fn near_due_work_waits_while_another_process_holds_memory() {
    let dir = tempfile::tempdir().unwrap();
    let mut roomy = Admission::new(6, Box::new(|| Some(8 * GIB)));
    roomy.strict_due = true;
    assert!(roomy.use_ledger(HostLedger::open_as(dir.path(), "roomy").unwrap()));
    let roomy: &'static Admission = Box::leak(Box::new(roomy));
    let short = strict(0, warning_roomy, running, Duration::ZERO);
    assert!(short.use_ledger(HostLedger::open_as(dir.path(), "short").unwrap()));
    let short: &'static Admission = Box::leak(Box::new(short));
    let job = roomy.reserve(ENCODE);
    let near = Arc::new(AtomicBool::new(true));
    let work = due_near(short, ENCODE, &near);
    held(
        short,
        &work,
        "TAG-HELD-ELSEWHERE: work due near its window's end started alone while another \
         process of the node held memory",
    );
    println!("NEAR-REACH");
    assert_eq!(short.held_bytes(), 0, "TAG-HELD-ELSEWHERE");
    drop(job);
}
