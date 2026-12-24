//! Every process that executes or votes takes the owner key frame of its
//! network when it starts: without it a frame counts as reached.

use std::path::Path;
use std::process::{Command, Stdio};

/// What the logs under `dir` hold.
fn logs(dir: &Path) -> String {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return String::new();
    };
    entries
        .flatten()
        .map(|entry| match entry.path() {
            path if path.is_dir() => logs(&path),
            path => std::fs::read_to_string(path).unwrap_or_default(),
        })
        .collect()
}

/// The log of the node started with `role` on a test network whose owner key
/// frame is 12345, up to a line that follows the network's frames.
fn started(role: &[&str]) -> String {
    let dir = tempfile::tempdir().unwrap();
    let mut node = Command::new(env!("CARGO_BIN_EXE_quil-node"))
        .current_dir(dir.path())
        .env("QUIL_OWNER_KEY_FRAME", "12345")
        .args(["--config", ".config", "--network", "1"])
        .arg("--signature-check=false")
        .args(role)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let logs = loop {
        let ended = node.try_wait().unwrap();
        let logs = logs(&dir.path().join(".config"));
        if logs.contains("fee_vote_bound_frame") {
            break logs;
        }
        if let Some(status) = ended {
            panic!("harness: the node ended before its frames ({role:?}, {status}): {logs}");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let _ = node.kill();
    node.wait().unwrap();
    logs
}

#[test]
fn every_role_takes_the_owner_key_frame_at_start() {
    for role in [&["--core", "0"][..], &["--archive"], &["--core", "1"]] {
        let logs = started(role);
        let line = logs.lines().find(|line| line.contains("owner_key_frame"));
        assert!(
            line.is_some_and(|line| line.contains("12345")),
            "OWNER-FRAME-UNSET: {role:?} started without its network's owner key frame: {line:?}"
        );
    }
}
