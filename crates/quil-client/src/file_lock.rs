//! The lock a file qclient keeps is read, changed and written back under, so
//! two qclient processes at once never lose each other's change.

use std::path::Path;
use std::time::Duration;

/// How long a change waits for another qclient's: one takes milliseconds,
/// so only a suspended process holds the lock this long.
pub(crate) const LOCK_WAIT: Duration = Duration::from_secs(10);

/// Take the exclusive lock on `<path>.lock` that every change of the file at
/// `path` holds from its read to its write, waiting at most `wait` for
/// another qclient to release it; released when the returned file drops. The
/// file itself cannot carry the lock: each write replaces it.
pub(crate) fn lock_beside(path: &Path, wait: Duration) -> anyhow::Result<std::fs::File> {
    lock_beside_as(path, &path.display().to_string(), wait)
}

/// [`lock_beside`], with `name` for `path` in its errors.
pub(crate) fn lock_beside_as(
    path: &Path,
    name: &str,
    wait: Duration,
) -> anyhow::Result<std::fs::File> {
    let mut file_name = path.file_name().unwrap_or_default().to_os_string();
    file_name.push(".lock");
    let file = quil_config::open_private_create(
        &path.with_file_name(file_name),
        quil_config::PrivateCreate::Lock,
    )
    .map_err(|e| anyhow::anyhow!("lock {name}.lock: {e}"))?;
    let start = std::time::Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => anyhow::ensure!(
                start.elapsed() < wait,
                "{name}.lock is still held by another qclient after {} ms: let it finish (a \
                 suspended one holds it until resumed or stopped), then retry",
                wait.as_millis()
            ),
            Err(std::fs::TryLockError::Error(e)) => {
                anyhow::bail!("lock {name}.lock: {e}")
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
