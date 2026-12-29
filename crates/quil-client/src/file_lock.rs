//! The lock a file qclient keeps is read, changed and written back under, so
//! two qclient processes at once never lose each other's change. Where no
//! lock can be had, however long one waits, the change goes ahead without
//! it, with one warning: the lock must not cost the write it protects.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// How long a change waits for another qclient's: one takes milliseconds,
/// so only a suspended process holds the lock this long.
pub(crate) const LOCK_WAIT: Duration = Duration::from_secs(10);

/// [`LOCK_WAIT`] for the record of what was already paid or sent, which
/// nothing can take back: the lock was free just before ([`check_beside`]).
#[cfg(feature = "native-proof")]
pub(crate) const RECORD_WAIT: Duration = Duration::from_secs(60);

/// Whether this run said that it writes without a lock.
static SAID: AtomicBool = AtomicBool::new(false);

/// What a change of a kept file holds until it drops; without a lock when
/// none can be had there.
#[derive(Debug)]
#[must_use]
pub(crate) struct FileLock {
    _file: Option<std::fs::File>,
}

/// What one try at a lock gives.
enum Attempt {
    /// The lock, or the leave to go on without one; a warning to show with
    /// the first such leave of a run.
    Taken(FileLock, Option<String>),
    /// Another process holds it.
    Held,
}

/// Take the exclusive lock on `<path>.lock` that every change of the file at
/// `path` holds from its read to its write, waiting at most `wait` for
/// another qclient to release it; released when the returned lock drops. The
/// file itself cannot carry the lock: each write replaces it. A link at
/// `path` is followed, as the write follows it, so every link to one file
/// shares its lock.
pub(crate) fn lock_beside(path: &Path, wait: Duration) -> anyhow::Result<FileLock> {
    lock_beside_quietly(path, wait).map(said)
}

/// [`lock_beside`], returning its warning for a caller that owns the
/// terminal to show.
pub(crate) fn lock_beside_quietly(
    path: &Path,
    wait: Duration,
) -> anyhow::Result<(FileLock, Option<String>)> {
    let target = quil_config::write_target(path)
        .map_err(|e| anyhow::anyhow!("lock {}: {e}", path.display()))?;
    wait_beside(&target, &target.display().to_string(), wait)
}

/// [`lock_beside`] for the file at `path` itself, with `name` for it in
/// errors and the warning.
pub(crate) fn lock_beside_as(path: &Path, name: &str, wait: Duration) -> anyhow::Result<FileLock> {
    wait_beside(path, name, wait).map(said)
}

fn said((lock, warning): (FileLock, Option<String>)) -> FileLock {
    if let Some(warning) = warning {
        crate::commands::token::output::err_line(warning);
    }
    lock
}

fn wait_beside(
    path: &Path,
    name: &str,
    wait: Duration,
) -> anyhow::Result<(FileLock, Option<String>)> {
    #[cfg(test)]
    let wait = seam::wait(wait);
    let start = std::time::Instant::now();
    loop {
        if let Attempt::Taken(lock, warning) = try_beside_as(path, name)? {
            return Ok((lock, warning));
        }
        anyhow::ensure!(
            start.elapsed() < wait,
            "{name}.lock is still held by another qclient after {} ms: let it finish (a \
             suspended one holds it until resumed or stopped), then retry",
            wait.as_millis()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Fail unless [`lock_beside`] would now take the lock for the file at
/// `path`: called before a step nothing can take back, whose record then
/// changes that file.
#[cfg(feature = "native-proof")]
pub(crate) fn check_beside(path: &Path) -> anyhow::Result<()> {
    lock_beside(path, LOCK_WAIT).map(drop)
}

/// The lock [`lock_beside`] takes, for a file that is no link, if it is free
/// now; `None` while another process holds it.
#[cfg(feature = "native-proof")]
pub(crate) fn hold_beside(path: &Path) -> anyhow::Result<Option<FileLock>> {
    Ok(match try_beside_as(path, &path.display().to_string())? {
        Attempt::Taken(lock, warning) => Some(said((lock, warning))),
        Attempt::Held => None,
    })
}

/// Try once for the lock of the file at `path`, `name` in errors and the
/// warning. Only two refusals do without it, as waiting ends neither: the
/// file system takes no lock, or a root run may not give the lock file its
/// directory's owner. Any other error fails the change: a lock that exists
/// but may not be opened can be held by its owner, a planted link or special
/// file is not followed, and a full, read-only or failing disk would fail
/// the write too.
fn try_beside_as(path: &Path, name: &str) -> anyhow::Result<Attempt> {
    let mut file_name = path.file_name().unwrap_or_default().to_os_string();
    file_name.push(".lock");
    let opened = quil_config::open_private_create(
        &path.with_file_name(file_name),
        quil_config::PrivateCreate::Lock,
    );
    #[cfg(test)]
    let opened = seam::opened(opened);
    let file = match opened {
        Ok(file) => file,
        Err(e) if quil_config::LockUnavailable::is(&e) => return Ok(without(name, &e)),
        Err(e) => anyhow::bail!("lock {name}.lock: {e}"),
    };
    let locked = file.try_lock();
    #[cfg(test)]
    let locked = seam::locked(locked);
    match locked {
        Ok(()) => Ok(Attempt::Taken(FileLock { _file: Some(file) }, None)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(Attempt::Held),
        Err(std::fs::TryLockError::Error(e)) if locks_unsupported(&e) => Ok(without(name, &e)),
        Err(std::fs::TryLockError::Error(e)) => anyhow::bail!("lock {name}.lock: {e}"),
    }
}

/// The leave to change `name` without a lock, which `error` says cannot be
/// had; warned of once per run.
fn without(name: &str, error: &io::Error) -> Attempt {
    let warning = (!SAID.swap(true, Ordering::Relaxed)).then(|| {
        format!(
            "warning: {name} is changed without a lock, since none can be had there ({error}): \
             of two qclient commands run at once, one may lose the other's change to it. Run one \
             at a time."
        )
    });
    Attempt::Taken(FileLock { _file: None }, warning)
}

/// Whether `error`, of taking a lock, says that the file system takes none.
fn locks_unsupported(error: &io::Error) -> bool {
    #[cfg(unix)]
    if error.raw_os_error().is_some_and(|errno| {
        [libc::EOPNOTSUPP, libc::ENOTSUP, libc::ENOSYS, libc::ENOLCK].contains(&errno)
    }) {
        return true;
    }
    error.kind() == io::ErrorKind::Unsupported
}

/// What a test makes of this thread's locks.
#[cfg(test)]
pub(crate) mod seam {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Refusal {
        /// The file system takes no lock.
        Unsupported,
        /// The lock file may not be given its owner.
        Owner,
        /// Neither: the disk fails.
        Failing,
    }

    thread_local! {
        static REFUSAL: Cell<Option<Refusal>> = const { Cell::new(None) };
        static WAIT: Cell<Option<Duration>> = const { Cell::new(None) };
        static ASKED: RefCell<Vec<Duration>> = const { RefCell::new(Vec::new()) };
    }

    /// Wait only this long for a held lock on this thread.
    #[cfg(feature = "native-proof")]
    pub(crate) fn wait_only(wait: Duration) {
        WAIT.set(Some(wait));
    }

    /// The waits this thread asked for since it last did, in order.
    #[cfg(feature = "native-proof")]
    pub(crate) fn asked() -> Vec<Duration> {
        ASKED.take()
    }

    /// `write` run with every lock refused so, its result and the lines it
    /// showed.
    pub(crate) fn refused<T>(refusal: Refusal, write: impl FnOnce() -> T) -> (T, Vec<String>) {
        let (sink, mut lines) = tokio::sync::mpsc::unbounded_channel();
        REFUSAL.set(Some(refusal));
        let written = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(crate::commands::token::output::capture(sink, async {
                write()
            }));
        REFUSAL.set(None);
        let mut shown = Vec::new();
        while let Ok(line) = lines.try_recv() {
            shown.push(line);
        }
        (written, shown)
    }

    /// `write`, which changes the file named `file` more than once and checks
    /// that each change is in it, run as a run of its own under each reason
    /// for having no lock: it must show one warning, naming the file.
    pub(crate) fn writes_without_lock(file: &str, write: impl Fn()) {
        for refusal in [Refusal::Unsupported, Refusal::Owner] {
            SAID.store(false, Ordering::Relaxed);
            let ((), lines) = refused(refusal, &write);
            assert!(
                matches!(&lines[..], [line] if line.contains(file)
                    && line.contains("without a lock") && line.contains("may lose")),
                "{refusal:?}: not one warning naming {file}: {lines:?}"
            );
        }
    }

    pub(super) fn wait(asked: Duration) -> Duration {
        ASKED.with_borrow_mut(|all| all.push(asked));
        WAIT.get().unwrap_or(asked)
    }

    pub(super) fn opened(opened: io::Result<std::fs::File>) -> io::Result<std::fs::File> {
        match REFUSAL.get() {
            Some(Refusal::Owner) => Err(quil_config::LockUnavailable::error(
                io::ErrorKind::PermissionDenied,
                "the owner change was refused (injected)".into(),
            )),
            Some(Refusal::Failing) => Err(io::Error::other("the disk failed (injected)")),
            _ => opened,
        }
    }

    pub(super) fn locked(
        locked: Result<(), std::fs::TryLockError>,
    ) -> Result<(), std::fs::TryLockError> {
        match REFUSAL.get() {
            Some(Refusal::Unsupported) => Err(std::fs::TryLockError::Error(
                io::ErrorKind::Unsupported.into(),
            )),
            _ => locked,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lock that fails for a reason other than the two that no wait ends
    /// fails the change.
    #[test]
    fn a_failing_lock_is_not_done_without() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kept.yml");
        let (taken, lines) =
            seam::refused(seam::Refusal::Failing, || lock_beside(&path, LOCK_WAIT));
        let error = taken
            .expect_err("a failing lock was done without")
            .to_string();
        assert!(error.contains("kept.yml.lock: the disk failed"), "{error}");
        assert_eq!(lines, Vec::<String>::new());
        #[cfg(unix)]
        for (errno, none) in [
            (libc::ENOLCK, true),
            (libc::EOPNOTSUPP, true),
            (libc::ENOSYS, true),
            (libc::EIO, false),
            (libc::EACCES, false),
        ] {
            let error = io::Error::from_raw_os_error(errno);
            assert_eq!(locks_unsupported(&error), none, "{error}");
        }
    }

    /// Two links to one file, and the file's own path, share one lock.
    #[cfg(unix)]
    #[test]
    fn links_to_one_file_share_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.yml");
        std::fs::write(&target, "a").unwrap();
        let link = |name: &str| {
            let home = dir.path().join(name);
            std::fs::create_dir(&home).unwrap();
            let link = home.join("config.yml");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            link
        };
        let (one, two) = (link("one"), link("two"));
        let _held = lock_beside(&one, Duration::ZERO).unwrap();
        for path in [&two, &target] {
            let error = lock_beside(path, Duration::ZERO)
                .expect_err("one file was locked twice")
                .to_string();
            assert!(error.contains("target.yml.lock is still held"), "{error}");
        }
    }
}
