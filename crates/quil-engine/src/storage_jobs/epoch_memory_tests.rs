//! The line of what the storage jobs' memory did in a GLOBAL epoch, through
//! the node's own admission and the GLOBAL frames it notes.

use crate::storage_snapshot::note_global_frame;
use quil_types::consensus::epoch_start_frame;

const MIB: u64 = 1 << 20;

/// The text of an epoch's line.
const LINE: &str = "storage jobs' memory in the epoch that ended";

/// Jobs granted at once, which log no line of their own, show in their
/// epoch's line as the next epoch begins: how many, the most they held at
/// once and the largest. The first frame the process sees ends no epoch,
/// frames within an epoch log none, and an epoch with no job logs none.
#[test]
fn jobs_granted_at_once_show_in_their_epochs_line() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logging = logs.install();
    // Before any frame: counted in the first epoch seen.
    drop(super::reserve(MIB));
    note_global_frame(epoch_start_frame(1501));
    let first = super::reserve(MIB);
    drop(super::reserve(3 * MIB));
    drop(first);
    drop(super::reserve(2 * MIB));
    note_global_frame(epoch_start_frame(1502) - 1);
    let early = logs.lines_with(LINE);
    assert!(early.is_empty(), "epoch_line_early: {early:?}");
    note_global_frame(epoch_start_frame(1502));
    let lines = logs.lines_with(LINE);
    assert_eq!(lines.len(), 1, "epoch_line_missing: {lines:?}");
    for field in [
        "epoch=1501",
        " jobs=4",
        "verifications=0",
        "gave_up=0",
        "peak_bytes=4194304",
        "largest_bytes=3145728",
        "largest_label=\"due\"",
        "longest_wait_seconds=",
        "held_bytes=0",
        "held_jobs=0",
        "waiting=0",
    ] {
        assert!(
            lines[0].contains(field),
            "field_missing {field}: {}",
            lines[0]
        );
    }
    note_global_frame(epoch_start_frame(1503));
    let lines = logs.lines_with(LINE);
    assert_eq!(lines.len(), 1, "idle_epoch_logged: {lines:?}");
}
