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

/// The warning that work due now is refused near its window's end.
const REFUSED: &str = "is refused near its window's end";

/// A failure bound only: each step waits on progress, never on this.
const HANG: Duration = Duration::from_secs(120);

/// Wait until `seen` holds, at most [`HANG`]; panics with `what` after.
fn until(what: &str, seen: impl Fn() -> bool) {
    let hang = Instant::now() + HANG;
    while !seen() {
        assert!(Instant::now() < hang, "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Work due now near its window's end on a thread of its own, its lines
/// captured, until it starts or its window `closed`.
struct NearWork {
    admission: &'static Admission,
    logs: crate::outage::test_logs::CapturedLogs,
    closed: Arc<AtomicBool>,
    looks: Arc<AtomicU64>,
    ended: mpsc::Receiver<Option<Reservation>>,
}

impl NearWork {
    fn ask(admission: &'static Admission, bytes: u64) -> Self {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let closed = Arc::new(AtomicBool::new(false));
        let looks = Arc::new(AtomicU64::new(0));
        let (sender, ended) = mpsc::channel();
        let (seen, gone, looked) = (logs.clone(), closed.clone(), looks.clone());
        std::thread::spawn(move || {
            let _logs = seen.install();
            let reservation = admission.reserve_until_near(
                bytes,
                Urgency::Due,
                &|| gone.load(Ordering::SeqCst),
                &|| {
                    looked.fetch_add(1, Ordering::SeqCst);
                    true
                },
            );
            let _ = sender.send(reservation);
        });
        Self {
            admission,
            logs,
            closed,
            looks,
            ended,
        }
    }

    /// Wait until it looked at the memory `count` times more, a pass
    /// before each look.
    fn looked_again(&self, count: u64) {
        let from = self.looks.load(Ordering::SeqCst);
        until("setup: the work due now never looked again", || {
            self.admission.changed.notify_all();
            self.looks.load(Ordering::SeqCst) >= from + count
        });
    }

    /// Its one warning once it was refused, naming `reason` and `fields`,
    /// then its end with how long that lasted once its window closes.
    fn refused_for(self, reason: &str, fields: &[String]) {
        self.looked_again(3);
        println!("NEAR-REACH");
        let lines = self.logs.lines_with(REFUSED);
        assert!(!lines.is_empty(), "TAG-REASON-{reason}: no line names it");
        assert_eq!(lines.len(), 1, "TAG-ONE-LINE: {lines:?}");
        assert!(
            lines[0].contains("WARN") && lines[0].contains(&format!("reason=\"{reason}\"")),
            "TAG-REASON-{reason}: {lines:?}"
        );
        for field in fields {
            assert!(
                lines[0].contains(field.as_str()),
                "TAG-FIELD {field}: {lines:?}"
            );
        }
        self.closed.store(true, Ordering::SeqCst);
        self.admission.changed.notify_all();
        assert!(
            matches!(self.ended.recv_timeout(HANG), Ok(None)),
            "setup: the refused work did not give up"
        );
        let end = self.logs.lines_with("storage job leaves the queue for");
        assert!(
            end.len() == 1
                && end[0].contains(&format!("near_refused_by=\"{reason}\""))
                && end[0].contains("near_refused_seconds="),
            "TAG-END: {end:?}"
        );
    }
}

/// An encode larger than the host's capacity is refused at any pressure,
/// however long it waits: its line says so and what to change.
#[test]
fn a_near_encode_over_the_capacity_says_waiting_does_not_start_it() {
    fn short() -> HostMemory {
        HostMemory {
            pressure: Some(2),
            capacity: Some(GIB),
        }
    }
    let work = NearWork::ask(no_headroom(short), 2 * GIB);
    work.refused_for(
        "over_capacity",
        &[
            format!("bytes={}", 2 * GIB),
            format!("capacity={GIB}"),
            "pressure=2".into(),
            "other_processes_bytes=0".into(),
            "alone_lock_elsewhere=false".into(),
            "waiting does not start it".into(),
        ],
    );
}

#[test]
fn a_near_encode_at_critical_pressure_names_it() {
    let work = NearWork::ask(no_headroom(critical_roomy), ENCODE);
    work.refused_for("critical_pressure", &["pressure=4".into()]);
}

/// A strict admission with no headroom at warning pressure, sharing the
/// host's ledger in `dir`.
fn short_in(dir: &std::path::Path) -> &'static Admission {
    let short = strict(0, warning_roomy, running, Duration::ZERO);
    assert!(short.use_ledger(HostLedger::open_as(dir, "short").unwrap()));
    Box::leak(Box::new(short))
}

#[test]
fn a_near_encode_beside_another_processes_job_names_what_it_holds() {
    let dir = tempfile::tempdir().unwrap();
    let roomy = Admission::new(6, Box::new(|| Some(8 * GIB)));
    assert!(roomy.use_ledger(HostLedger::open_as(dir.path(), "roomy").unwrap()));
    let roomy: &'static Admission = Box::leak(Box::new(roomy));
    let _job = roomy.reserve(ENCODE);
    let work = NearWork::ask(short_in(dir.path()), ENCODE);
    work.refused_for(
        "held_elsewhere",
        &[format!("other_processes_bytes={ENCODE}")],
    );
}

#[test]
fn a_near_encode_without_the_alone_lock_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let other = HostLedger::open_as(dir.path(), "other").unwrap();
    let _lock = other
        .try_alone()
        .unwrap()
        .expect("setup: the lock is taken");
    let work = NearWork::ask(short_in(dir.path()), ENCODE);
    work.refused_for("alone_lock_held", &["alone_lock_elsewhere=true".into()]);
}

/// A strict admission at warning pressure whose memory available reads
/// `then` once a job of [`ENCODE`] bytes holds memory, with that job.
fn beside_a_job(then: Option<u64>) -> (&'static Admission, Reservation) {
    let holds = Arc::new(AtomicBool::new(false));
    let probe = holds.clone();
    let mut admission = Admission::new(
        6,
        Box::new(move || {
            if probe.load(Ordering::SeqCst) {
                then
            } else {
                Some(8 * GIB)
            }
        }),
    );
    admission.strict_due = true;
    admission.memory = warning_roomy;
    let admission: &'static Admission = Box::leak(Box::new(admission));
    let job = admission.reserve(ENCODE);
    holds.store(true, Ordering::SeqCst);
    (admission, job)
}

#[test]
fn a_near_encode_beside_a_job_here_names_it() {
    let (admission, _job) = beside_a_job(Some(0));
    let work = NearWork::ask(admission, ENCODE);
    work.refused_for(
        "held_here",
        &["jobs=1".into(), format!("reserved={ENCODE}")],
    );
}

#[test]
fn a_near_encode_beside_a_job_with_unreadable_memory_names_it() {
    let (admission, _job) = beside_a_job(None);
    let work = NearWork::ask(admission, ENCODE);
    work.refused_for("memory_unknown", &["jobs=1".into()]);
}

#[test]
fn a_near_encode_behind_a_frames_check_names_it() {
    let (admission, _job) = beside_a_job(Some(0));
    std::thread::spawn(move || {
        let _ = admission.reserve_verifier(ENCODE, Instant::now() + HANG, FrameCheck::Queued);
    });
    until("setup: the frame's check never waited", || {
        frame_check_waits(&admission.state())
    });
    let work = NearWork::ask(admission, ENCODE);
    work.refused_for("frame_check_waits", &[]);
}

/// Work due now not near its window's end, passed by an encode that ran
/// alone, holds its place: the next encode near its end waits behind it.
#[test]
fn a_near_encode_behind_work_holding_its_place_names_the_order() {
    let mut admission = strict(0, warning_roomy, running, Duration::ZERO);
    admission.pass_window = Duration::ZERO;
    let admission: &'static Admission = Box::leak(Box::new(admission));
    let _smaller = due_near(admission, ENCODE / 2, &Arc::new(AtomicBool::new(false)));
    until("setup: the smaller work never waited", || {
        admission.state().waiting.len() == 1
    });
    let first = NearWork::ask(admission, ENCODE)
        .ended
        .recv_timeout(HANG)
        .unwrap()
        .expect("setup: the first encode gave up");
    drop(first);
    let work = NearWork::ask(admission, ENCODE);
    work.refused_for("queue_order", &["jobs=0".into()]);
}

/// The refusal is logged as it begins, then once per interval, never per
/// look; once the encode starts, its line says how long it was refused.
#[test]
fn a_near_encodes_refusal_repeats_bounded_and_ends_as_it_starts() {
    static PRESSURE: std::sync::atomic::AtomicU32 =
        std::sync::atomic::AtomicU32::new(PRESSURE_CRITICAL);
    fn easing() -> HostMemory {
        HostMemory {
            pressure: Some(PRESSURE.load(Ordering::SeqCst)),
            capacity: Some(8 * GIB),
        }
    }
    let every = |repeat| {
        let mut admission = strict(0, easing, running, Duration::ZERO);
        admission.due_wait_repeat = repeat;
        NearWork::ask(Box::leak(Box::new(admission)), ENCODE)
    };
    let hourly = every(Duration::from_secs(3600));
    hourly.looked_again(20);
    let lines = hourly.logs.lines_with(REFUSED);
    assert_eq!(lines.len(), 1, "TAG-UNBOUNDED: {lines:?}");

    let always = every(Duration::ZERO);
    always.looked_again(3);
    assert!(
        always.logs.lines_with(REFUSED).len() >= 2,
        "TAG-NO-REPEAT: the refusal was logged once"
    );
    let still = always.logs.lines_with("still waits to start");
    assert!(still.is_empty(), "TAG-TWO-LINES: {still:?}");

    // The host's pressure eases: the encode starts alone at its next pass.
    PRESSURE.store(2, Ordering::SeqCst);
    assert!(
        matches!(hourly.ended.recv_timeout(HANG), Ok(Some(_))),
        "setup: it never started"
    );
    let end = hourly.logs.lines_with("storage job has its memory");
    assert!(
        end.len() == 1
            && end[0].contains("near_refused_by=\"critical_pressure\"")
            && end[0].contains("near_refused_seconds="),
        "TAG-END: {end:?}"
    );
}

/// An encode refused at critical pressure on a host of `memory`, a changed
/// reason logged at soonest `every` after its last line, the same one
/// hourly.
fn refused_at_critical(memory: fn() -> HostMemory, every: Duration) -> NearWork {
    let mut admission = strict(0, memory, running, Duration::ZERO);
    admission.due_wait_repeat = Duration::from_secs(3600);
    admission.near_reason_every = every;
    let work = NearWork::ask(Box::leak(Box::new(admission)), ENCODE);
    refused_by(&work, NearReason::CriticalPressure);
    work
}

/// Wait until a pass refused `work` for `reason`: its waiter logs what it
/// does of that under the same hold of the lock.
fn refused_by(work: &NearWork, reason: NearReason) {
    until("setup: no pass refused the encode for the reason", || {
        let mut state = work.admission.state();
        if state.near_refused.values().any(|by| by.reason == reason) {
            return true;
        }
        state.stale = true;
        drop(state);
        work.admission.changed.notify_all();
        false
    });
}

/// Critical pressure with room for [`ENCODE`], or room for less of it once
/// `over` is set.
fn critical_or_over(over: &AtomicBool) -> HostMemory {
    HostMemory {
        capacity: Some(if over.load(Ordering::SeqCst) {
            GIB / 2
        } else {
            8 * GIB
        }),
        ..critical_roomy()
    }
}

/// What refuses the encode changes: a second line names the new reason and
/// its action long before the hourly repeat, once, not per look.
#[test]
fn a_near_encodes_changed_refusal_is_logged_as_it_changes() {
    static OVER: AtomicBool = AtomicBool::new(false);
    let work = refused_at_critical(|| critical_or_over(&OVER), Duration::ZERO);
    OVER.store(true, Ordering::SeqCst);
    refused_by(&work, NearReason::OverCapacity);
    println!("NEAR-REACH");
    work.looked_again(20);
    let lines = work.logs.lines_with(REFUSED);
    assert_eq!(lines.len(), 2, "TAG-REASON-CHANGED: {lines:?}");
    assert!(
        lines[0].contains("reason=\"critical_pressure\"")
            && lines[1].contains("reason=\"over_capacity\"")
            && lines[1].contains("waiting does not start it"),
        "TAG-REASON-CHANGED: {lines:?}"
    );
}

/// Within the interval of its last line a changed reason logs nothing.
#[test]
fn a_near_encodes_changing_refusals_log_bounded() {
    static OVER: AtomicBool = AtomicBool::new(false);
    let work = refused_at_critical(|| critical_or_over(&OVER), Duration::from_secs(3600));
    for over in [true, false, true] {
        OVER.store(over, Ordering::SeqCst);
        refused_by(
            &work,
            if over {
                NearReason::OverCapacity
            } else {
                NearReason::CriticalPressure
            },
        );
    }
    println!("NEAR-REACH");
    let lines = work.logs.lines_with(REFUSED);
    assert_eq!(lines.len(), 1, "TAG-REASON-UNBOUNDED: {lines:?}");
}

/// A reason that changed within the interval is logged once that is over.
#[test]
fn a_near_encodes_early_changed_refusal_is_logged_later() {
    static OVER: AtomicBool = AtomicBool::new(false);
    let work = refused_at_critical(|| critical_or_over(&OVER), Duration::from_secs(2));
    OVER.store(true, Ordering::SeqCst);
    refused_by(&work, NearReason::OverCapacity);
    println!("NEAR-REACH");
    until(
        "TAG-REASON-LOST: the changed reason was never logged",
        || {
            work.admission.changed.notify_all();
            work.logs.lines_with(REFUSED).len() == 2
        },
    );
}

/// Near its window's end while another process keeps the turn to decide, no
/// pass refuses the encode: its wait is logged until one does, then only
/// what refuses it.
#[test]
fn a_near_encode_no_pass_refused_yet_says_it_still_waits() {
    const STILL: &str = "still waits to start";
    let dir = tempfile::tempdir().unwrap();
    let other = HostLedger::open_as(dir.path(), "other").unwrap();
    let turn = other
        .grant_turn(Duration::ZERO)
        .unwrap()
        .expect("setup: the turn is taken");
    let mut admission = strict(0, critical_roomy, running, Duration::ZERO);
    admission.grant_patience = Duration::from_secs(3600);
    admission.due_wait_repeat = Duration::ZERO;
    assert!(admission.use_ledger(HostLedger::open_as(dir.path(), "short").unwrap()));
    let work = NearWork::ask(Box::leak(Box::new(admission)), ENCODE);
    work.looked_again(3);
    println!("NEAR-REACH");
    let refused = work.logs.lines_with(REFUSED);
    assert!(refused.is_empty(), "setup: a pass refused it: {refused:?}");
    assert!(
        !work.logs.lines_with(STILL).is_empty(),
        "TAG-SILENT-WAIT: near its window's end, refused by no pass, it logged nothing"
    );

    drop(turn);
    refused_by(&work, NearReason::CriticalPressure);
    let still = work.logs.lines_with(STILL).len();
    work.looked_again(3);
    assert_eq!(
        work.logs.lines_with(STILL).len(),
        still,
        "TAG-TWO-LINES: refused, it logged its wait too"
    );
    assert!(
        !work.logs.lines_with(REFUSED).is_empty(),
        "TAG-NO-REFUSAL: the refusal was not logged"
    );
}

/// Work due now under pressure, its window's end not near, waits by
/// design: its line says from which GLOBAL frame it is tried alone, and
/// warns of nothing.
#[test]
fn due_work_under_pressure_says_when_it_is_tried_alone() {
    let epoch = 1734;
    let (from, end) = quil_execution::global_intrinsic::storage_seat::settlement_window(epoch);
    crate::storage_snapshot::note_global_frame(from + 1);
    let admission = no_headroom(warning_roomy);
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let seen = logs.clone();
    std::thread::spawn(move || {
        let _logs = seen.install();
        crate::storage_snapshot::settlement_memory_in(admission, ENCODE, epoch)
    });
    until("setup: the settlement never waited", || {
        !logs.lines_with("storage job").is_empty()
    });
    let refused = logs.lines_with(REFUSED);
    assert!(refused.is_empty(), "TAG-NOT-NEAR-WARNED: {refused:?}");
    let lines = logs.lines_with("storage job waits to start:");
    let alone_from = end - (end - from) / 8;
    assert!(
        lines[0].contains("INFO")
            && lines[0].contains(&format!("alone_from_frame={alone_from}"))
            && lines[0].contains(&format!("global_frame={}", from + 1)),
        "TAG-ALONE-FROM {alone_from}: {lines:?}"
    );
}
