//! RocksDB's own log files (`LOG`, `LOG.old.<microseconds>`) stay within a
//! bound across a store's reopens and while it runs.

use super::*;
use crate::write_stats::StoreClass;

/// The log files a store keeps at most, the one it writes included.
const KEPT: usize = 32;
/// The size a worker store's log file rolls at.
const WORKER_ROLL_BYTES: u64 = 1 << 20;

/// The name of the `index`th log file an earlier run left: older than any
/// this test writes.
fn earlier(index: usize) -> String {
    format!("LOG.old.{}", 1_600_000_000_000_000u64 + index as u64)
}

/// Leave `count` log files of earlier runs in `dir`.
fn leave_earlier_logs(dir: &Path, count: usize) {
    for index in 0..count {
        std::fs::write(dir.join(earlier(index)), b"an earlier run\n").unwrap();
    }
}

/// The names of the log files in `dir`, sorted: the current one, then the
/// oldest first.
fn log_files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name == "LOG" || name.starts_with("LOG.old."))
        .collect();
    names.sort();
    names
}

fn open(dir: &Path, class: Option<StoreClass>) -> RocksDb {
    match class {
        Some(class) => RocksDb::open_counted(dir, class),
        None => RocksDb::open(dir),
    }
    .unwrap()
}

/// The value of `name` in the options file `dir`'s store wrote as it opened.
fn stored_option(dir: &Path, name: &str) -> String {
    let newest = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("OPTIONS-")
        })
        .max()
        .unwrap();
    std::fs::read_to_string(newest)
        .unwrap()
        .lines()
        .find_map(|line| line.trim().strip_prefix(&format!("{name}=")))
        .unwrap()
        .to_owned()
}

#[test]
fn a_reopened_store_keeps_the_newest_log_files_within_the_bound() {
    for class in [Some(StoreClass::Master), Some(StoreClass::Workers), None] {
        let dir = tempfile::tempdir().unwrap();
        let left = KEPT + 8;
        leave_earlier_logs(dir.path(), left);
        for reopened in 0..3 {
            drop(open(dir.path(), class));
            let files = log_files(dir.path());
            assert!(
                files.len() <= KEPT,
                "a store of class {class:?} reopened {reopened} times holds {} log files, over \
                 the bound of {KEPT}",
                files.len()
            );
            assert_eq!(files.len(), KEPT, "no more go than the bound asks");
            assert_eq!(files[0], "LOG");
            // The current file and one per reopen take the oldest's places.
            assert_eq!(files[1], earlier(left - (KEPT - 1 - reopened)));
            assert!(files.contains(&earlier(left - 1)), "the newest stays");
        }
    }
}

#[test]
fn a_running_worker_store_rolls_its_log_file_within_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    leave_earlier_logs(dir.path(), KEPT - 1);
    let store = open(dir.path(), Some(StoreClass::Workers));
    let db = store.inner();
    let rolled = || -> Vec<String> {
        log_files(dir.path())
            .into_iter()
            .filter(|name| name.as_str() > earlier(KEPT).as_str())
            .collect()
    };
    while rolled().len() < 2 {
        // Logs every option of the column family.
        db.set_options(&[("disable_auto_compactions", "false")])
            .unwrap();
        let current = std::fs::metadata(dir.path().join("LOG")).map_or(0, |file| file.len());
        assert!(
            current < 2 * WORKER_ROLL_BYTES,
            "the log file grew to {current} bytes without a roll"
        );
    }
    let files = log_files(dir.path()).len();
    assert!(
        files <= KEPT,
        "a running store holds {files} log files, over the bound of {KEPT}"
    );
    for name in rolled() {
        let bytes = std::fs::metadata(dir.path().join(&name)).unwrap().len();
        assert!(
            bytes >= WORKER_ROLL_BYTES,
            "{name} rolled early, at {bytes} bytes"
        );
    }
}

#[test]
fn a_store_that_may_be_a_masters_keeps_larger_log_files_than_a_workers() {
    for (class, roll_bytes) in [
        (Some(StoreClass::Master), 4 * WORKER_ROLL_BYTES),
        (Some(StoreClass::Workers), WORKER_ROLL_BYTES),
        // A maintenance command opens a master's store without a class.
        (None, 4 * WORKER_ROLL_BYTES),
    ] {
        let dir = tempfile::tempdir().unwrap();
        drop(open(dir.path(), class));
        assert_eq!(
            stored_option(dir.path(), "max_log_file_size"),
            roll_bytes.to_string(),
            "the size a log file of class {class:?} rolls at"
        );
        assert_eq!(
            stored_option(dir.path(), "keep_log_file_num"),
            KEPT.to_string(),
            "the log files a store of class {class:?} keeps"
        );
    }
}
