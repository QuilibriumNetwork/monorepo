use super::*;
use quil_forest::advance_execution_clock;
use quil_types::error::QuilError;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const ROLE: &str = "QUIL_TEST_WIDE_ROLE";
const DIR: &str = "QUIL_TEST_WIDE_DIR";

fn wanted() -> Result<()> {
    Ok(())
}

/// Another process of the node over the store directory `dir`; returns once
/// it reports ready.
fn process(role: &str, dir: &Path) -> Child {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "private_wide::tests::other_process",
            "--ignored",
            "--nocapture",
        ])
        .env(ROLE, role)
        .env(DIR, dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let ready = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(std::result::Result::ok)
        .any(|line| line.contains("child-ready"));
    assert!(ready, "the other process ended before it was ready");
    child
}

fn end(mut child: Child) {
    child.kill().unwrap();
    child.wait().unwrap();
}

/// Not a test of its own: what [`process`] runs, until it is killed.
#[test]
#[ignore = "run by the tests of this module as another process"]
fn other_process() {
    let Some(dir) = std::env::var_os(DIR) else {
        return;
    };
    let slots = WideSlots::new(PathBuf::from(dir), 1, 1);
    let held: Box<dyn std::any::Any> = match std::env::var(ROLE).unwrap().as_str() {
        "holder" => Box::new(slots.try_slot().unwrap().expect("the slot is free")),
        // Whether anyone sees it is for the other process to say.
        "waiter" => Box::new(slots.announce().unwrap()),
        role => panic!("no role {role}"),
    };
    println!("child-ready");
    loop {
        std::thread::park();
        std::hint::black_box(&held);
    }
}

#[test]
fn processes_over_one_store_share_the_slots() {
    let dir = tempfile::tempdir().unwrap();
    let holder = process("holder", dir.path());
    let slots = WideSlots::new(dir.path().to_path_buf(), 1, 1);
    assert!(
        slots.try_slot().unwrap().is_none(),
        "a second wide execution runs beside the one the host admits"
    );
    // The kernel drops the lock with its process, whatever ended it.
    end(holder);
    assert!(slots.try_slot().unwrap().is_some());
}

#[test]
fn a_waiter_of_another_process_is_seen_until_it_ends() {
    let dir = tempfile::tempdir().unwrap();
    let slots = WideSlots::new(dir.path().to_path_buf(), 1, 1);
    assert!(!slots.waiter_known());
    let waiter = process("waiter", dir.path());
    assert!(slots.waiter_known(), "the waiter is not seen");
    end(waiter);
    assert!(!slots.waiter_known(), "a dead process still waits");
}

#[test]
fn a_reaper_at_work_is_not_taken_for_a_waiter() {
    let dir = tempfile::tempdir().unwrap();
    let probing = WideSlots::new(dir.path().to_path_buf(), 1, 1);
    let other = WideSlots::new(dir.path().to_path_buf(), 1, 1);
    let seen = Arc::new(Mutex::new(None));
    let hook = {
        let seen = seen.clone();
        move || *lock(&seen) = Some(other.waiter_known())
    };
    *lock(&probing.probing) = Some(Arc::new(hook));
    assert!(!probing.waiter_known());
    assert_eq!(
        *lock(&seen),
        Some(false),
        "a reaper reads another's probe as a waiter, and gives a kept branch up for nobody"
    );
}

#[test]
fn a_wait_for_a_slot_ends_with_base_limits() {
    let dir = tempfile::tempdir().unwrap();
    let slots = WideSlots::new(dir.path().to_path_buf(), 1, 1);
    let _held = slots.try_slot().unwrap().unwrap();
    let asked = AtomicUsize::new(0);
    let acquired = slots
        .acquire(&|| {
            // The first look finds no slot; the next is past the wait.
            if asked.fetch_add(1, Ordering::SeqCst) == 1 {
                advance_execution_clock(SLOT_WAIT);
            }
            Ok(())
        })
        .unwrap();
    assert!(acquired.slot.is_none());
    assert!(acquired.waited >= SLOT_WAIT);
    assert!(lock(&slots.queue).waiting.is_empty());
}

#[test]
fn an_unwanted_wait_ends_and_leaves_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let slots = WideSlots::new(dir.path().to_path_buf(), 1, 1);
    let held = slots.try_slot().unwrap().unwrap();
    let ended = slots.acquire(&|| Err(QuilError::ExecutionUnavailable("stopped".into())));
    assert!(ended.is_err());
    drop(held);
    assert!(slots.acquire(&wanted).unwrap().slot.is_some());
}

#[test]
fn waiters_of_one_process_take_turns() {
    let dir = tempfile::tempdir().unwrap();
    let slots = WideSlots::new(dir.path().to_path_buf(), 1, 1);
    let (stall, looks, order) = (Mutex::new(()), AtomicUsize::new(0), Mutex::new(Vec::new()));
    let stalled = lock(&stall);
    std::thread::scope(|threads| {
        let stalled = stalled;
        threads.spawn(|| {
            let acquired = slots
                .acquire(&|| {
                    drop(lock(&stall));
                    Ok(())
                })
                .unwrap();
            lock(&order).push(1);
            drop(acquired);
        });
        while lock(&slots.queue).waiting.is_empty() {
            std::thread::yield_now();
        }
        threads.spawn(|| {
            let acquired = slots
                .acquire(&|| {
                    looks.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .unwrap();
            lock(&order).push(2);
            drop(acquired);
        });
        // The slot is free, but the first in line has not looked yet.
        while looks.load(Ordering::SeqCst) < 2 && lock(&order).is_empty() {
            std::thread::yield_now();
        }
        drop(stalled);
    });
    assert_eq!(*lock(&order), [1, 2], "the order they got the slot in");
}

#[test]
fn a_directory_without_lock_files_gives_base_limits() {
    let dir = tempfile::tempdir().unwrap();
    let slots = WideSlots::new(dir.path().join("missing"), 1, 1);
    assert!(slots.acquire(&wanted).unwrap().slot.is_none());
    assert!(!slots.waiter_known());
}

#[test]
fn slots_are_a_quarter_of_the_memory_and_at_least_one() {
    assert_eq!(slots_for(None, WIDE_CHARGE), 1);
    assert_eq!(slots_for(Some((4 << 30) - 1), WIDE_CHARGE), 1);
    assert_eq!(slots_for(Some((8 << 30) - 1), WIDE_CHARGE), 1);
    assert_eq!(slots_for(Some(8 << 30), WIDE_CHARGE), 2);
    assert_eq!(slots_for(Some(32 << 30), WIDE_CHARGE), 8);
    assert_eq!(slots_for(Some(64 << 30), WIDE_CHARGE), 16);
    assert_eq!(slots_for(Some(256 << 30), WIDE_CHARGE), 64);
}
