use super::*;
use crate::{CoordinatedDb, ExecutionOverlay, ExecutionViewAdmission, OverlayLimits};

// The clock and the free space are process-wide: nextest gives each test its
// own process.

const WINDOW: Duration = Duration::from_secs(3_600);

fn limits() -> OverlayLimits {
    OverlayLimits {
        max_delta_bytes: 1 << 20,
        max_delta_entries: 10_000,
        max_record_bytes: 1 << 16,
        max_read_bytes: 1 << 20,
        max_read_operations: 100_000,
        max_cursors: 8,
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    db: CoordinatedDb,
    admission: Arc<ExecutionViewAdmission>,
}

fn rig(max_age: u64) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let db = CoordinatedDb::new(rocksdb::DB::open_default(dir.path()).unwrap());
    db.put(b"k", b"v").unwrap();
    set_execution_free_bytes(Some(MIN_HELD_VIEW_FREE_BYTES));
    Rig {
        _dir: dir,
        db,
        admission: ExecutionViewAdmission::new(4, Duration::from_secs(max_age)),
    }
}

impl Rig {
    fn capture(&self) -> ExecutionOverlay {
        ExecutionOverlay::capture_admitted(self.db.clone(), limits(), &self.admission).unwrap()
    }
}

fn secs(secs: u64) {
    advance_execution_clock(Duration::from_secs(secs));
}

fn hold(view: &ExecutionView, for_secs: u64) -> Result<ViewHold, HoldDenied> {
    view.hold(execution_clock() + Duration::from_secs(for_secs), WINDOW)
}

#[test]
fn reads_and_writes_renew_a_view_while_its_owner_makes_progress() {
    let rig = rig(10);
    let overlay = rig.capture();
    let progress = overlay.view().unwrap().progress();
    for step in 0..100u32 {
        secs(1);
        if step % 2 == 0 {
            overlay.get(b"k").unwrap();
        } else {
            let write = crate::OverlayMutation::Put(b"w".to_vec(), vec![step as u8]);
            overlay.apply(&[write]).unwrap();
        }
    }
    assert_eq!(rig.admission.release_expired(), 0);
    // Writes alone renew it as well.
    for step in 0..20u8 {
        secs(1);
        let write = crate::OverlayMutation::Put(b"w".to_vec(), vec![step]);
        overlay.apply(&[write]).unwrap();
    }
    overlay.get(b"k").unwrap();
    drop(progress);
}

#[test]
fn a_stalled_owner_loses_its_view() {
    let rig = rig(10);
    let overlay = rig.capture();
    let _progress = overlay.view().unwrap().progress();
    overlay.get(b"k").unwrap();
    secs(11);
    assert!(overlay
        .get(b"k")
        .unwrap_err()
        .to_string()
        .contains("expired"));
}

#[test]
fn a_retained_view_is_not_renewed_by_its_readers() {
    let rig = rig(10);
    let overlay = rig.capture();
    drop(overlay.view().unwrap().progress());
    for _ in 0..9 {
        secs(1);
        overlay.get(b"k").unwrap();
    }
    secs(2);
    assert!(overlay.get(b"k").is_err(), "reads after the install");
}

#[test]
fn a_held_view_survives_its_verification_and_the_sweep() {
    let rig = rig(600);
    let overlay = rig.capture();
    let held = hold(&overlay.view().unwrap(), 1_800).unwrap();
    secs(1_700);
    assert_eq!(rig.admission.release_expired(), 0);
    overlay.get(b"k").unwrap();
    drop(held);
    // Its end counts as use.
    secs(599);
    overlay.get(b"k").unwrap();
    secs(2);
    assert_eq!(rig.admission.release_expired(), 1);
}

#[test]
fn a_hold_that_ends_first_leaves_the_longer_one() {
    let rig = rig(600);
    let overlay = rig.capture();
    let view = overlay.view().unwrap();
    let long = hold(&view, 1_200).unwrap();
    let twin = hold(&view, 1_200);
    let short = hold(&view, 100).unwrap();
    secs(100);
    drop(short);
    drop(twin);
    secs(1_050);
    overlay
        .get(b"k")
        .expect("the 1,200 s verification still runs");
    drop(long);
}

#[test]
fn a_verification_never_holds_its_view_past_the_first_ones_window() {
    let rig = rig(600);
    let overlay = rig.capture();
    let view = overlay.view().unwrap();
    assert_eq!(view.hold_window_left(WINDOW), WINDOW);
    let mut admitted = 0;
    while let Ok(held) = hold(&view, 1_000) {
        secs(1_000);
        drop(held);
        admitted += 1;
        assert!(admitted < 10, "the window never closed");
    }
    assert_eq!(admitted, 3, "3,600 s take three of 1,000 s");
    assert_eq!(hold(&view, 1_000).err(), Some(HoldDenied::Window));
    assert!(hold(&view, 500).is_ok(), "one that fits is still admitted");
    assert!(view.age() <= WINDOW);
}

#[test]
fn a_full_volume_admits_no_hold_and_drops_a_held_view() {
    let rig = rig(600);
    let overlay = rig.capture();
    let view = overlay.view().unwrap();
    set_execution_free_bytes(Some(MIN_HELD_VIEW_FREE_BYTES - 1));
    assert_eq!(
        hold(&view, 1).err(),
        Some(HoldDenied::FreeSpace(MIN_HELD_VIEW_FREE_BYTES - 1))
    );
    assert_eq!(view.short_of_space(), None);
    set_execution_free_bytes(Some(MIN_HELD_VIEW_FREE_BYTES / 2 - 1));
    assert!(view.short_of_space().is_some());
    assert!(view.held() && view.release() && !view.held());
    assert!(overlay.get(b"k").is_err());
    assert_eq!(rig.admission.active(), 0);
}
