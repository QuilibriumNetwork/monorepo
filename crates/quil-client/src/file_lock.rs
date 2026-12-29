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

/// How long to wait before the next try of a lock another qclient holds.
const HELD_RETRY: Duration = Duration::from_millis(5);

/// How long to wait before the next try of a lock service that failed: it
/// may be a network's, already in trouble.
const FAILED_RETRY: Duration = Duration::from_millis(100);

/// What one try at a lock gives.
enum Attempt {
    Taken(std::fs::File),
    /// Another process holds it.
    Held,
    /// None can be had, however long one waits.
    None(io::Error),
    /// The lock service failed ([`lock_service_failed`]): it may answer
    /// again, and another host may hold the lock meanwhile.
    Failed(io::Error),
}

/// What waiting for a lock gives.
enum Waited {
    Taken(std::fs::File),
    /// Another process holds it.
    Held,
    /// None can be had.
    None(io::Error),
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
#[cfg(any(test, feature = "native-proof"))]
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
    match wait_for(path, name, wait, wait)? {
        Waited::Taken(file) => Ok((FileLock { _file: Some(file) }, None)),
        Waited::None(error) => Ok(without(|| changed_without(name, &error))),
        Waited::Held => anyhow::bail!(
            "{name}.lock is still held by another qclient after {} ms: let it finish (a \
             suspended one holds it until resumed or stopped), then retry",
            wait.as_millis()
        ),
    }
}

/// Try for the lock of the file at `path` until it is taken or cannot be
/// had, for at most `held` while another process holds it and at most
/// `failed` while the lock service fails. A lock seen held counts as held
/// when the service then fails to the end.
fn wait_for(path: &Path, name: &str, held: Duration, failed: Duration) -> anyhow::Result<Waited> {
    let start = std::time::Instant::now();
    let mut was_held = false;
    loop {
        let retry = match try_beside_as(path, name)? {
            Attempt::Taken(file) => return Ok(Waited::Taken(file)),
            Attempt::None(error) => return Ok(Waited::None(error)),
            Attempt::Held if start.elapsed() >= held => return Ok(Waited::Held),
            Attempt::Held => {
                was_held = true;
                HELD_RETRY
            }
            Attempt::Failed(_) if start.elapsed() < failed => FAILED_RETRY,
            Attempt::Failed(_) if was_held => return Ok(Waited::Held),
            Attempt::Failed(error) => return Ok(Waited::None(error)),
        };
        std::thread::sleep(retry);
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
    let name = path.display().to_string();
    hold_beside_or(path, |error| Ok(changed_without(&name, error)))
}

/// [`hold_beside`], with `unavailable` deciding where no lock can be had: the
/// warning to go on without it, or the error that refuses.
#[cfg(feature = "native-proof")]
pub(crate) fn hold_beside_or(
    path: &Path,
    unavailable: impl FnOnce(&io::Error) -> anyhow::Result<String>,
) -> anyhow::Result<Option<FileLock>> {
    let wait = LOCK_WAIT;
    #[cfg(test)]
    let wait = seam::wait(wait);
    let name = path.display().to_string();
    Ok(match wait_for(path, &name, Duration::ZERO, wait)? {
        Waited::Taken(file) => Some(FileLock { _file: Some(file) }),
        Waited::None(error) => {
            let warning = unavailable(&error)?;
            Some(said(without(|| warning)))
        }
        Waited::Held => None,
    })
}

/// Try once for the lock of the file at `path`, `name` in errors. Only two
/// refusals do without it, as waiting ends neither: the file system takes no
/// lock, or there is no lock file and a root run may not create one with its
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
        Err(e) if quil_config::LockUnavailable::is(&e) => return Ok(Attempt::None(e)),
        Err(e) => anyhow::bail!("lock {name}.lock: {e}"),
    };
    let locked = file.try_lock();
    #[cfg(test)]
    let locked = seam::locked(locked);
    match locked {
        Ok(()) => Ok(Attempt::Taken(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(Attempt::Held),
        Err(std::fs::TryLockError::Error(e)) if lock_service_failed(&e) => Ok(Attempt::Failed(e)),
        Err(std::fs::TryLockError::Error(e)) if locks_unsupported(&e) => Ok(Attempt::None(e)),
        Err(std::fs::TryLockError::Error(e)) => anyhow::bail!("lock {name}.lock: {e}"),
    }
}

/// The leave to go on without a lock, with `warning` once per run.
fn without(warning: impl FnOnce() -> String) -> (FileLock, Option<String>) {
    let warning = (!SAID.swap(true, Ordering::Relaxed)).then(warning);
    (FileLock { _file: None }, warning)
}

/// The warning that `name` is changed without a lock, for `error`.
fn changed_without(name: &str, error: &io::Error) -> String {
    format!(
        "warning: {name} is changed without a lock, since none can be had there ({error}): of \
         two qclient commands run at once, one may lose the other's change to it. Run one at a \
         time."
    )
}

/// Whether `error`, of taking a lock, is ENOLCK: a network lock service that
/// cannot be reached for now, or a file system that never has a lock.
fn lock_service_failed(error: &io::Error) -> bool {
    #[cfg(unix)]
    let failed = error.raw_os_error() == Some(libc::ENOLCK);
    #[cfg(not(unix))]
    let failed = {
        let _ = error;
        false
    };
    failed
}

/// Whether `error`, of taking a lock, says that the file system takes none.
fn locks_unsupported(error: &io::Error) -> bool {
    #[cfg(unix)]
    if error
        .raw_os_error()
        .is_some_and(|errno| [libc::EOPNOTSUPP, libc::ENOTSUP, libc::ENOSYS].contains(&errno))
    {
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
        /// The lock service fails this many tries, then answers.
        #[cfg(unix)]
        Service(u32),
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

    /// Begin a run that has shown no warning yet.
    pub(crate) fn new_run() {
        SAID.store(false, Ordering::Relaxed);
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
            new_run();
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
            #[cfg(unix)]
            Some(Refusal::Service(tries @ 1..)) => {
                REFUSAL.set(Some(Refusal::Service(tries - 1)));
                let failed = io::Error::from_raw_os_error(libc::ENOLCK);
                Err(std::fs::TryLockError::Error(failed))
            }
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
            (libc::ENOLCK, false),
            (libc::EOPNOTSUPP, true),
            (libc::ENOSYS, true),
            (libc::EIO, false),
            (libc::EACCES, false),
        ] {
            let error = io::Error::from_raw_os_error(errno);
            assert_eq!(locks_unsupported(&error), none, "{error}");
        }
    }

    /// A lock service that fails once hides no lock another qclient holds:
    /// the change is refused, whether it waits for a held lock or not. One
    /// that answers again gives the lock, with no warning.
    #[cfg(unix)]
    #[test]
    fn a_failing_lock_service_is_asked_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kept.yml");
        let failing = |tries, wait| {
            seam::new_run();
            seam::refused(seam::Refusal::Service(tries), || lock_beside(&path, wait))
        };
        let held = lock_beside(&path, Duration::ZERO).unwrap();
        // Well past the pause between tries, so that the held lock is seen.
        let (taken, lines) = failing(1, FAILED_RETRY * 5);
        let error = taken
            .expect_err("SERVICE-UNASKED: a held lock was done without")
            .to_string();
        assert!(error.contains("kept.yml.lock is still held"), "{error}");
        assert_eq!(lines, Vec::<String>::new());
        #[cfg(feature = "native-proof")]
        {
            let (taken, lines) =
                seam::refused(seam::Refusal::Service(1), || hold_beside(&path).unwrap());
            assert!(taken.is_none(), "SERVICE-UNASKED: not held: {lines:?}");
        }
        drop(held);
        let (taken, lines) = failing(2, LOCK_WAIT);
        assert!(
            taken.unwrap()._file.is_some() && lines.is_empty(),
            "SERVICE-UNASKED: a free lock was done without: {lines:?}"
        );
    }

    /// A lock service that fails throughout costs no change: it is made
    /// after the wait, not before, with one warning.
    #[cfg(unix)]
    #[test]
    fn a_lock_service_down_throughout_is_done_without() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kept.yml");
        let wait = Duration::from_millis(250);
        seam::new_run();
        let start = std::time::Instant::now();
        let (waited, lines) = seam::refused(seam::Refusal::Service(u32::MAX), || {
            drop(lock_beside(&path, wait).unwrap());
            let waited = start.elapsed();
            drop(lock_beside(&path, Duration::ZERO).unwrap());
            waited
        });
        assert!(
            waited >= wait,
            "SERVICE-UNASKED: done without after {waited:?}"
        );
        assert!(
            matches!(&lines[..], [line] if line.contains("kept.yml is changed without a lock")),
            "{lines:?}"
        );
    }

    /// A root run that may not give files away, in another user's directory,
    /// writes nothing beside a lock held there and writes once it is
    /// released; without a lock file it writes, with one warning. Only this
    /// test's own thread gives up that right.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_root_run_that_may_not_give_the_owner_finds_the_held_lock() {
        use std::os::unix::fs::{chown, MetadataExt};
        const NOBODY: u32 = 65_534;
        let dir = tempfile::tempdir().unwrap();
        if dir.path().metadata().unwrap().uid() != 0 {
            println!("skipped: only root can give a file another owner");
            return;
        }
        let node = dir.path().join("node");
        std::fs::create_dir(&node).unwrap();
        let path = node.join("alias.yml");
        std::fs::write(&path, "before").unwrap();
        let lock = node.join("alias.yml.lock");
        let held = std::fs::File::create(&lock).unwrap();
        held.lock().unwrap();
        for owned in [&node, &path, &lock] {
            chown(owned, Some(NOBODY), Some(NOBODY)).unwrap();
        }
        let write = |text: &str, wait| {
            let _lock = lock_beside(&path, wait)?;
            std::fs::write(&path, text)?;
            anyhow::Ok(())
        };
        let run = || {
            drop_chown();
            let probe = dir.path().join("probe");
            std::fs::write(&probe, "").unwrap();
            let refused = chown(&probe, Some(NOBODY), Some(NOBODY));
            let refused = refused.expect_err("premise: this thread gives no owner");
            assert_eq!(refused.raw_os_error(), Some(libc::EPERM));
            println!("REACH root-owner held-lock");
            let error = write("beside the holder", Duration::from_millis(20))
                .expect_err("HELD-LOCK-MISSED: written beside a held lock")
                .to_string();
            assert!(error.contains("alias.yml.lock is still held"), "{error}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "before");
            held.unlock().unwrap();
            write("after", LOCK_WAIT).unwrap();
            std::fs::remove_file(&lock).unwrap();
            seam::new_run();
            // Refuses nothing by itself: only for the lines shown.
            let (written, lines) = seam::refused(seam::Refusal::Service(0), || {
                write("one", LOCK_WAIT).and_then(|()| write("two", LOCK_WAIT))
            });
            written.unwrap();
            assert!(
                matches!(&lines[..], [line] if line.contains("alias.yml is changed without a lock")),
                "{lines:?}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "two");
            assert!(!lock.exists(), "a lock the node user cannot open was left");
        };
        std::thread::scope(|scope| scope.spawn(run).join())
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    }

    /// Give up this thread's right to change a file's owner.
    #[cfg(target_os = "linux")]
    fn drop_chown() {
        #[repr(C)]
        struct Header {
            version: u32,
            pid: libc::c_int,
        }
        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct Data {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        const CAP_CHOWN: u32 = 0;
        // _LINUX_CAPABILITY_VERSION_3, of this thread.
        let mut header = Header {
            version: 0x2008_0522,
            pid: 0,
        };
        let mut data = [Data::default(); 2];
        // SAFETY: both calls get one header and the two data entries that
        // version 3 reads and writes, alive throughout.
        let read = unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) };
        assert_eq!(read, 0);
        data[0].effective &= !(1 << CAP_CHOWN);
        // SAFETY: as above.
        let set = unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) };
        assert_eq!(set, 0);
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
