//! System commands that qclient runs under the update lock and waits on
//! for a limited time only: one that never ends would hold the lock, and
//! every later install and update would be refused.

use std::process::{Command, Output, Stdio};
use std::time::Duration;

/// How long a command that only reads the host's state may take. Each
/// takes milliseconds, or seconds on a host whose disk is busy.
pub(crate) const COMMAND_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 10 } else { 30 });

/// Run `command` without input and return its output, or `None` if it has
/// not ended after `limit`: then it is killed with the processes it
/// started, and not waited on, as a process blocked in the kernel does not
/// end when killed.
pub(crate) fn output_within(
    command: &mut Command,
    limit: Duration,
) -> std::io::Result<Option<Output>> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Its own process group, so its children are killed with it.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(command, 0);
    let child = command.spawn()?;
    #[cfg(unix)]
    let group = child.id() as libc::pid_t;
    let (ended, end) = std::sync::mpsc::channel();
    std::thread::spawn(move || ended.send(child.wait_with_output()));
    if let Ok(output) = end.recv_timeout(limit) {
        return output.map(Some);
    }
    // SAFETY: `kill` takes no pointers. The group is the command's: its
    // leader is not reaped before every holder of its output has ended.
    #[cfg(unix)]
    unsafe {
        libc::kill(-group, libc::SIGKILL);
    }
    Ok(None)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A command that ends in time gives its output and exit status.
    #[test]
    fn a_command_that_ends_gives_its_output() {
        let mut command = Command::new("sh");
        command.args(["-c", "echo out; echo err >&2; exit 3"]);
        let output = output_within(&mut command, Duration::from_secs(60))
            .unwrap()
            .expect("ended_command_timed_out");
        assert_eq!(output.stdout, b"out\n");
        assert_eq!(output.stderr, b"err\n");
        assert_eq!(output.status.code(), Some(3));
    }

    /// A command that is not there is an error, not a timeout.
    #[test]
    fn a_missing_command_is_an_error() {
        let ran = output_within(&mut Command::new("no-such-command-here"), COMMAND_LIMIT);
        assert_eq!(ran.unwrap_err().kind(), std::io::ErrorKind::NotFound);
    }

    /// Past the limit, the command's children are killed too: `ldd` is a
    /// script, and the loader it runs is what hangs.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_command_past_its_limit_is_killed_with_its_children() {
        let tmp = tempfile::TempDir::new().unwrap();
        let pid_file = tmp.path().join("pid");
        let mut command = Command::new("sh");
        command
            .args(["-c", "sleep 120 & echo $! > \"$0\"; wait"])
            .arg(&pid_file);
        let ran = output_within(&mut command, Duration::from_secs(5)).unwrap();
        assert!(ran.is_none(), "{ran:?}");
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        // Ended: gone, or a zombie its new parent has not reaped.
        let runs = || {
            std::fs::read_to_string(format!("/proc/{}/stat", pid.trim()))
                .is_ok_and(|stat| !stat.contains(") Z "))
        };
        let killed = std::time::Instant::now();
        while runs() {
            assert!(
                killed.elapsed() < Duration::from_secs(60),
                "child_left_running: {pid}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
