//! Create a directory as the user who is to own it.

use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{Error, ErrorKind};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;

/// Why [`make_dir_as`] created no directory.
#[derive(Debug)]
pub enum MakeDirError {
    /// This process may not act as the owner: it has no right to, or its
    /// user namespace does not map that owner.
    Owner(Error),
    /// The directory could not be created.
    Create(Error),
}

impl From<MakeDirError> for Error {
    fn from(error: MakeDirError) -> Self {
        match error {
            MakeDirError::Owner(e) | MakeDirError::Create(e) => e,
        }
    }
}

/// Added to the error number in the child's exit code when it could not
/// take the owner's ids. No error of `mkdirat` is this high.
const NOT_OWNER: i32 = 0x80;

/// Create the directory `name` with exactly `mode` in the open directory
/// `parent`, as the user and group `owner` (`None`: as this process). It has
/// its owner and mode from the start: whoever can write `parent` can swap a
/// new directory for another, and an owner or mode given afterwards could
/// go to that one. A child process creates it, so that the ids and the umask
/// of this one, which its threads share, stay as they are.
pub fn make_dir_as(
    parent: &File,
    name: &OsStr,
    mode: libc::mode_t,
    owner: Option<(u32, u32)>,
) -> Result<(), MakeDirError> {
    let name = CString::new(name.as_bytes()).map_err(|e| MakeDirError::Create(e.into()))?;
    // SAFETY: geteuid and getegid have no preconditions and cannot fail.
    let me = unsafe { (libc::geteuid(), libc::getegid()) };
    // Taking other ids needs a right that keeping one's own does not.
    let owner = owner.filter(|owner| *owner != me);
    // SAFETY: the child calls only `make_dir_in_child`, which allocates
    // nothing and takes no lock, and `_exit`.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(MakeDirError::Create(Error::last_os_error()));
    }
    if child == 0 {
        let code = make_dir_in_child(parent.as_raw_fd(), &name, mode, owner);
        // SAFETY: ends the child without running this process's exit handlers.
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    // SAFETY: `child` is this process's own and `status` valid for writes.
    while unsafe { libc::waitpid(child, &mut status, 0) } < 0 {
        let e = Error::last_os_error();
        if e.kind() != ErrorKind::Interrupted {
            return Err(MakeDirError::Create(e));
        }
    }
    match (libc::WIFEXITED(status), libc::WEXITSTATUS(status)) {
        (true, 0) => Ok(()),
        (true, code) if code & NOT_OWNER != 0 => Err(MakeDirError::Owner(
            Error::from_raw_os_error(code & !NOT_OWNER),
        )),
        (true, code) => Err(MakeDirError::Create(Error::from_raw_os_error(code))),
        (false, _) => Err(MakeDirError::Create(Error::other(
            "the process creating it was killed",
        ))),
    }
}

/// The child's part of [`make_dir_as`]: take the ids `owner`, if any, then
/// create `name` in the open directory `parent`. Returns the exit code: 0,
/// or the error number, with [`NOT_OWNER`] when the ids were refused. Between
/// fork and exit only async-signal-safe calls are allowed: system calls, no
/// allocation.
fn make_dir_in_child(
    parent: RawFd,
    name: &CStr,
    mode: libc::mode_t,
    owner: Option<(u32, u32)>,
) -> i32 {
    let errno = || Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
    if let Some((uid, gid)) = owner {
        // The user goes last: without root the groups cannot change.
        // SAFETY: an empty group list is read from nowhere; the others take
        // plain ids.
        let taken = unsafe {
            libc::setgroups(0, std::ptr::null()) == 0
                && libc::setgid(gid) == 0
                && libc::setuid(uid) == 0
        };
        if !taken {
            return NOT_OWNER | errno();
        }
    }
    // SAFETY: `parent` is open and `name` NUL-terminated for the call.
    let made = unsafe {
        libc::umask(0);
        libc::mkdirat(parent, name.as_ptr(), mode)
    };
    match made {
        0 => 0,
        _ => errno(),
    }
}
