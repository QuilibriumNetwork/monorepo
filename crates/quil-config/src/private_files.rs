//! Files that hold private keys: the config (the keystore's encryption key
//! and the Ed448 peer key) and the keystore. They are created readable by
//! their owner only, as the Go node created them, whatever the umask.

use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use crate::MakeDirError;

/// Create `dir` and its missing parents, a new directory accessible by its
/// owner only (mode 0700). An existing directory keeps its mode and owner.
/// A directory it creates while running as root in another user's
/// directory is created as that directory's owner ([`new_entry_owner`]),
/// so `sudo qclient` on the node directory of the user the node runs as
/// leaves a directory that user can still write. A root run that may not
/// act as that owner creates it as its own, with one warning. No owner or
/// mode is changed afterwards. Each new directory is made in the one before
/// it, opened without following a link, so a link planted on the way after
/// the first one it creates is not followed.
pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        create_private_dirs(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::DirBuilder::new().recursive(true).create(dir)
    }
}

/// [`create_private_dir_all`] on Unix: the missing names below the deepest
/// existing directory on `dir`, each made in the directory opened before it.
#[cfg(unix)]
fn create_private_dirs(dir: &Path) -> io::Result<()> {
    create_private_dirs_as(dir, &new_entry_owner)
}

/// [`create_private_dirs`], each directory made as what `owner_in` returns
/// for the metadata of the existing directory above them (`None`: as this
/// process).
#[cfg(unix)]
fn create_private_dirs_as(
    dir: &Path,
    owner_in: &dyn Fn(&std::fs::Metadata) -> Option<(u32, u32)>,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let mut missing = Vec::new();
    let mut base = dir;
    loop {
        if base.as_os_str().is_empty() {
            base = Path::new(".");
        }
        match std::fs::metadata(base) {
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        match (base.file_name(), base.parent()) {
            (Some(name), Some(parent)) => {
                missing.push(name);
                base = parent;
            }
            // A missing path ending in `..` or a missing root: as before.
            _ => {
                use std::os::unix::fs::DirBuilderExt;
                return std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir);
            }
        }
    }
    if missing.is_empty() {
        // `dir` exists: an existing directory is kept, anything else refused.
        return match std::fs::metadata(dir)?.is_dir() {
            true => Ok(()),
            false => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a directory", dir.display()),
            )),
        };
    }
    // Links to the existing directory on the way are followed, as before.
    let mut at = open_dir(None, &c_name(base.as_os_str().as_bytes())?, true)?;
    let mut made_path = base.to_path_buf();
    // One owner for all: a directory swapped in on the way has no say.
    let mut owner = owner_in(&at.metadata()?);
    for name in missing.into_iter().rev() {
        made_path.push(name);
        let c_name = c_name(name.as_bytes())?;
        let make_own = || {
            // SAFETY: `at` is an open directory and `c_name` NUL-terminated.
            match unsafe { libc::mkdirat(at.as_raw_fd(), c_name.as_ptr(), 0o700) } {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            }
        };
        let made = match owner {
            None => make_own(),
            Some((uid, gid)) => match make_private_dir_as(&at, name, &made_path, (uid, gid)) {
                Err(MakeDirError::Owner(e)) if owner_refused(&e) => {
                    owner = None;
                    make_own().inspect(|()| {
                        warn_owner_refused(&made_path, (uid, gid), NO_REPLACE, &e);
                    })
                }
                made => made.map_err(|e| {
                    let e = io::Error::from(e);
                    io::Error::new(
                        e.kind(),
                        format!(
                            "create the new directory {} as its parent's owner (uid {uid} gid \
                             {gid}): {e}",
                            made_path.display()
                        ),
                    )
                }),
            },
        };
        match made {
            Ok(()) => {
                #[cfg(test)]
                tests::after_dir_made(&made_path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        at = open_dir(Some(&at), &c_name, false)?;
    }
    Ok(())
}

/// `name` for a system call.
#[cfg(unix)]
fn c_name(name: &[u8]) -> io::Result<std::ffi::CString> {
    std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a NUL in the path"))
}

/// Open the directory `name` in the open directory `at` (`None`: the
/// working directory). A link in its place is followed only with `follow`.
#[cfg(unix)]
fn open_dir(at: Option<&File>, name: &std::ffi::CStr, follow: bool) -> io::Result<File> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | if follow { 0 } else { libc::O_NOFOLLOW };
    open_at(at, name, flags, 0)
}

/// Open `name` in the open directory `at` (`None`: the working directory)
/// with `flags`, closed on exec; a file it creates has `mode` less the
/// umask.
#[cfg(unix)]
fn open_at(
    at: Option<&File>,
    name: &std::ffi::CStr,
    flags: libc::c_int,
    mode: libc::c_uint,
) -> io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let at = at.map_or(libc::AT_FDCWD, |fd| fd.as_raw_fd());
    // SAFETY: `name` is NUL-terminated and outlives the call, and the mode
    // is passed for the flags that read it.
    let fd = unsafe { libc::openat(at, name.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and is owned by nothing else.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Open the directory holding `path`, links to it followed, and return it
/// with the name of `path` in it. Every step of a write goes through this one
/// handle: a user who may rename the directory could otherwise put another
/// one in its place between two steps, and have a root run create, give away
/// or replace a file there.
#[cfg(unix)]
fn open_parent(path: &Path) -> io::Result<(File, std::ffi::CString)> {
    use std::os::unix::ffi::OsStrExt;
    let no_name = || io::Error::new(io::ErrorKind::InvalidInput, "the path names no file");
    let name = c_name(path.file_name().ok_or_else(no_name)?.as_bytes())?;
    let parent = c_name(parent_dir(path).as_os_str().as_bytes())?;
    Ok((open_dir(None, &parent, true)?, name))
}

/// The result of a system call that returns 0 when it succeeded.
#[cfg(unix)]
fn succeeded(result: libc::c_int) -> io::Result<()> {
    match result {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The metadata of `name` in the open directory `dir`, a link's own.
#[cfg(unix)]
fn stat_in(dir: &File, name: &std::ffi::CStr) -> io::Result<libc::stat> {
    use std::os::fd::AsRawFd;
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: `dir` is open, `name` NUL-terminated and `stat` valid for the
    // write.
    succeeded(unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    // SAFETY: the call succeeded, so it filled `stat`.
    Ok(unsafe { stat.assume_init() })
}

/// The metadata of the open `file`, to compare with [`stat_in`]'s.
#[cfg(unix)]
fn stat_of(file: &File) -> io::Result<libc::stat> {
    use std::os::fd::AsRawFd;
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: `file` is open and `stat` valid for the write.
    succeeded(unsafe { libc::fstat(file.as_raw_fd(), stat.as_mut_ptr()) })?;
    // SAFETY: the call succeeded, so it filled `stat`.
    Ok(unsafe { stat.assume_init() })
}

/// Whether `stat` is of a file of the type `kind` (`S_IFLNK`, ...).
#[cfg(unix)]
fn is_type(stat: &libc::stat, kind: libc::mode_t) -> bool {
    stat.st_mode & libc::S_IFMT == kind
}

/// Rename `from` over `to`, both in the open directory `dir`.
#[cfg(unix)]
fn rename_in(dir: &File, from: &std::ffi::CStr, to: &std::ffi::CStr) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let dir = dir.as_raw_fd();
    // SAFETY: `dir` is open and both names NUL-terminated for the call.
    succeeded(unsafe { libc::renameat(dir, from.as_ptr(), dir, to.as_ptr()) })
}

/// Link `from` to the new name `to`, both in the open directory `dir`.
#[cfg(unix)]
fn link_in(dir: &File, from: &std::ffi::CStr, to: &std::ffi::CStr) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let dir = dir.as_raw_fd();
    // SAFETY: `dir` is open and both names NUL-terminated for the call.
    succeeded(unsafe { libc::linkat(dir, from.as_ptr(), dir, to.as_ptr(), 0) })
}

/// Remove the file `name` in the open directory `dir`.
#[cfg(unix)]
fn unlink_in(dir: &File, name: &std::ffi::CStr) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: `dir` is open and `name` NUL-terminated for the call.
    succeeded(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) })
}

/// Create the file at `path`, which must not exist, for writing, readable
/// by its owner only (mode 0600 less the umask). Anything in its place, a
/// link too, fails it with `AlreadyExists`, and nothing is created or
/// opened where a link points. A root run gives it the owner of the
/// directory it is in ([`new_entry_owner`]), or leaves it its own with one
/// warning where it may not. That directory is opened once, for its owner
/// and for the create, so one swapped in between has no say.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        let (dir, name) = open_parent(path)?;
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
        let file = open_at(Some(&dir), &name, flags, 0o600)?;
        if let Some(owner) = new_entry_owner(&dir.metadata()?) {
            give_new_entry_owner(&file, path, owner, NO_REPLACE)?;
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        File::create_new(path)
    }
}

/// Create the directory `name`, mode 0700, in the open directory `at` as
/// the user and group `owner`; `path` is its path.
#[cfg(unix)]
// `path` is read by the test hook only.
#[cfg_attr(not(test), allow(unused_variables))]
fn make_private_dir_as(
    at: &File,
    name: &std::ffi::OsStr,
    path: &Path,
    owner: (u32, u32),
) -> Result<(), MakeDirError> {
    #[cfg(test)]
    tests::before_owner_given(path).map_err(MakeDirError::Owner)?;
    crate::make_dir_as(at, name, 0o700, Some(owner))
}

/// The owner and group a new file or directory in a directory with the
/// metadata `dir` gets: the directory's, when this runs as root and
/// the directory is another user's (a root run on the node directory of
/// the user the node runs as would otherwise leave entries that user
/// cannot open or replace), else `None`: the creator's, as the system
/// gives it. The one rule every private create here applies.
#[cfg(unix)]
fn new_entry_owner(dir: &std::fs::Metadata) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid and getegid have no preconditions and cannot fail.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if euid != 0 || (dir.uid(), dir.gid()) == (euid, egid) {
        return None;
    }
    Some((dir.uid(), dir.gid()))
}

/// What the user owning the directory may be refused on an entry of
/// root's: replacing a file or directory, appending to a log.
#[cfg(unix)]
const NO_REPLACE: &str = "that user may be refused replacing it";
#[cfg(unix)]
const NO_APPEND: &str =
    "that user cannot append to it, so a qclient run as that user records no action in it";

/// Whether `error` says that this process may not give or take an owner:
/// it has no right to, or its user namespace does not map that owner.
#[cfg(unix)]
fn owner_refused(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EPERM | libc::EINVAL))
}

/// Whether `error`, of a hard link in one directory, says that its file
/// system has none.
#[cfg(unix)]
fn links_unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS)
    )
}

/// Warn that the new entry at `path` in another user's directory stays this
/// user's, with `effect`, what that user is then refused.
#[cfg(unix)]
fn warn_owner_refused(path: &Path, (uid, gid): (u32, u32), effect: &str, error: &io::Error) {
    tracing::warn!(
        path = %path.display(),
        uid,
        gid,
        error = %error,
        "created this in another user's directory but may not make it that user's (no right to, \
         or that user is not mapped here); it stays this user's, so {effect}: chown it to \
         uid:gid, or run as that user"
    );
}

/// Give the file `entry`, just created at `path` in another user's
/// directory, that owner (`uid`, `gid`; [`new_entry_owner`]), through its
/// descriptor. A root run that may not ([`owner_refused`]) leaves the entry
/// its own, as earlier releases did, and warns with `effect`: the write goes
/// ahead.
#[cfg(unix)]
fn give_new_entry_owner(
    entry: &File,
    path: &Path,
    (uid, gid): (u32, u32),
    effect: &str,
) -> io::Result<()> {
    match set_owner(entry, path, (uid, gid)) {
        Err(e) if owner_refused(&e) => {
            warn_owner_refused(path, (uid, gid), effect, &e);
            Ok(())
        }
        result => result,
    }
}

/// Change the owner of `file`, just created at `path`, to `uid` and `gid`.
#[cfg(unix)]
// `path` is read by the test hook only.
#[cfg_attr(not(test), allow(unused_variables))]
fn set_owner(file: &File, path: &Path, (uid, gid): (u32, u32)) -> io::Result<()> {
    #[cfg(test)]
    tests::before_owner_given(path)?;
    std::os::unix::fs::fchown(file, Some(uid), Some(gid))
}

/// The directory holding `path`.
#[cfg(unix)]
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// Replace `path` with `contents` readable by its owner only (mode 0600,
/// or an existing file's narrower mode) through [`atomic_write`]: a failure
/// at any step leaves the previous file whole.
pub fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    atomic_write(path, contents, 0o600)
}

/// Replace the file at `path` with `contents` so that it holds either its
/// previous or its new contents whatever fails (a full disk, an I/O error,
/// a crash or a power loss): the contents go to a new temporary file in
/// the same directory, which is flushed to disk and renamed over `path`,
/// and the directory is flushed. A new file gets `mode` less the umask,
/// and the owner [`new_entry_owner`] gives it; an existing one keeps its
/// mode within `mode`, and its owner and group, so `sudo qclient` leaves a
/// node directory readable by the user the node runs as. A user who may not give the replacement that owner gets a
/// `PermissionDenied` error naming the file and its owner, and the file
/// is left as it was. A symbolic link at `path` is followed, so its target
/// is replaced and the link kept, when root, the user this runs as or the
/// owner of what it names owns it; so is a link to a directory on the way
/// (`check_links`). The directory is opened once, for its owner and for
/// every step in it, so one swapped in on the way has no say. On failure the
/// temporary file is removed.
pub fn atomic_write(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let target = write_target(path)?;
    #[cfg(unix)]
    {
        replace_in_its_dir(&target, contents, mode)
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        let tmp = target.with_file_name(temporary_name(&target));
        let mut options = std::fs::OpenOptions::new();
        let written = options
            .write(true)
            .create_new(true)
            .open(&tmp)
            .and_then(|mut file| {
                file.write_all(contents)?;
                file.sync_all()
            })
            .and_then(|()| std::fs::rename(&tmp, &target));
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written
    }
}

/// The file [`atomic_write`] replaces for `path`: `path` itself, or what a
/// symbolic link there names. Fails where it refuses the link.
pub fn write_target(path: &Path) -> io::Result<PathBuf> {
    #[cfg(unix)]
    check_links(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => std::fs::canonicalize(path),
        _ => Ok(path.to_path_buf()),
    }
}

/// [`atomic_write`] to `target`, its links resolved, every step in the
/// directory opened first.
#[cfg(unix)]
fn replace_in_its_dir(target: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let (dir, name) = open_parent(target)?;
    let existing = match stat_in(&dir, &name) {
        Ok(stat) if is_type(&stat, libc::S_IFLNK) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "a link took its place, which is not followed; nothing was written",
            ))
        }
        Ok(stat) => Some(stat),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let tmp = c_name(temporary_name(target).as_bytes())?;
    #[cfg(test)]
    tests::after_dir_opened();
    let written = write_new_file(&dir, &tmp, target, contents, mode, existing.as_ref())
        .and_then(|()| rename_in(&dir, &tmp, &name));
    if let Err(e) = written {
        let _ = unlink_in(&dir, &tmp);
        return Err(e);
    }
    // So the rename survives a crash. Best effort: some file systems refuse
    // it.
    let _ = dir.sync_all();
    Ok(())
}

/// Refuse `path` when a symbolic link on it, the file itself or a directory
/// on the way, is owned by a user other than root, the user this runs as
/// and the owner of what it names: a user who may write a directory could
/// otherwise point a file that a root run replaces at any file of root's
/// (the rule Linux applies to links in shared directories,
/// `fs.protected_symlinks`). A link of the user this runs as only leads
/// where that user may write.
#[cfg(unix)]
fn check_links(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component);
        let link = match std::fs::symlink_metadata(&prefix) {
            Ok(meta) if meta.file_type().is_symlink() => meta,
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        // A link naming nothing is not followed to anything here; the write
        // fails at it.
        let named = match std::fs::metadata(&prefix) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if link.uid() != 0 && link.uid() != euid && link.uid() != named.uid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is a link of uid {} to a file of uid {}, which is not followed: \
                     replace the link with what it names, or have its owner own the \
                     link; nothing was written",
                    prefix.display(),
                    link.uid(),
                    named.uid()
                ),
            ));
        }
    }
    Ok(())
}

/// A name in `target`'s directory no other writer uses: `.<name>.<pid>.<n>.tmp`.
fn temporary_name(target: &Path) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// Create `tmp` (it must not exist) in the open directory `dir`, write
/// `contents` and flush them, with the owner and mode [`atomic_write`] gives
/// `target`, the path of the file to replace, which has the metadata
/// `existing` unless it is new.
#[cfg(unix)]
fn write_new_file(
    dir: &File,
    tmp: &std::ffi::CStr,
    target: &Path,
    contents: &[u8],
    mode: u32,
    existing: Option<&libc::stat>,
) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    let mut file = open_at(Some(dir), tmp, flags, mode)?;
    match existing {
        Some(existing) => {
            // A mode has 16 bits on macOS.
            #[allow(clippy::useless_conversion)]
            let kept = u32::from(existing.st_mode) & mode & 0o7777;
            keep_owner(&file, target, (existing.st_uid, existing.st_gid), kept)?;
            file.set_permissions(std::fs::Permissions::from_mode(kept))?;
        }
        None => {
            if let Some((uid, gid)) = new_entry_owner(&dir.metadata()?) {
                give_new_entry_owner(&file, target, (uid, gid), NO_REPLACE).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "give the new file {} its directory's owner (uid {uid} gid \
                             {gid}): {e}; nothing was written",
                            target.display()
                        ),
                    )
                })?;
            }
        }
    }
    file.write_all(contents)?;
    file.sync_all()
}

/// Give `file`, the replacement of `target`, the owner and group `target`
/// has (`uid`, `gid`), so that a root run leaves another user's file
/// theirs. Without the right to, a file of another user is refused rather
/// than taken over; only a group that `kept` (the new mode) gives no access
/// may stay ours.
#[cfg(unix)]
fn keep_owner(file: &File, target: &Path, (uid, gid): (u32, u32), kept: u32) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let ours = file.metadata()?;
    if (ours.uid(), ours.gid()) == (uid, gid) {
        return Ok(());
    }
    match std::os::unix::fs::fchown(file, Some(uid), Some(gid)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            if ours.uid() == uid && kept & 0o070 == 0 {
                return Ok(());
            }
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is owned by uid {uid} gid {gid}, which this user (uid {} \
                     gid {}) may not give its replacement: run this as root or \
                     as that user; the file is unchanged",
                    target.display(),
                    ours.uid(),
                    ours.gid()
                ),
            ))
        }
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!(
                "keep the owner of {}: {e}; the file is unchanged",
                target.display()
            ),
        )),
    }
}

/// Restrict an existing regular file that group or others can access to
/// its owner (mode 0600). Returns the mode it had when it changed it, and
/// `None` when the file is missing, not a regular file or already private,
/// and on systems without Unix permissions. A link at `path` is followed,
/// so the private file an operator links there is restricted and the link
/// kept. The mode is set through the open file, which this user must be
/// able to read, so a link that takes the file's place on the way is not
/// followed.
pub fn restrict_private_file(path: &Path) -> io::Result<Option<u32>> {
    #[cfg(unix)]
    {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if mode_open_to_others(&metadata).is_none() {
            return Ok(None);
        }
        restrict_unfollowed(&std::fs::canonicalize(path)?)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(None)
    }
}

/// The mode of a regular file that group or others can access.
#[cfg(unix)]
fn mode_open_to_others(metadata: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = metadata.permissions().mode() & 0o7777;
    (metadata.is_file() && mode & 0o077 != 0).then_some(mode)
}

/// [`restrict_private_file`] for the file at `path` itself: a link there
/// is refused.
#[cfg(unix)]
fn restrict_unfollowed(path: &Path) -> io::Result<Option<u32>> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let name = c_name(path.as_os_str().as_bytes())?;
    let file = open_at(None, &name, flags, 0).map_err(|e| match e.raw_os_error() {
        Some(libc::ELOOP) => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "a link took its place, which is not followed; no mode was changed",
        ),
        _ => e,
    })?;
    let Some(mode) = mode_open_to_others(&file.metadata()?) else {
        return Ok(None);
    };
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(Some(mode))
}

/// What [`open_private_create`] opens its file for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateCreate {
    /// Appending records.
    Append,
    /// Holding a lock on it; nothing is written.
    Lock,
}

/// Why no lock can be had on a file here, however long one waits: its file
/// system has none, or there is no lock file yet and this process may not
/// create one with its owner.
#[derive(Debug)]
pub struct LockUnavailable(String);

impl LockUnavailable {
    /// An error of `kind` saying `why`, which [`Self::is`] knows.
    pub fn error(kind: io::ErrorKind, why: String) -> io::Error {
        io::Error::new(kind, Self(why))
    }

    /// Whether `error` says so.
    pub fn is(error: &io::Error) -> bool {
        error.get_ref().is_some_and(|inner| inner.is::<Self>())
    }
}

impl std::fmt::Display for LockUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LockUnavailable {}

/// Open the regular file at `path` for `how`, created owner-only (mode
/// 0600 less the umask) when missing. The open follows no link in its
/// place: a user who may write the directory and plants one there, also
/// one naming nothing yet, gets a refusal, and nothing is created or
/// opened where it points. A FIFO or other special file there is refused
/// without waiting on it, and so is a file swapped in while it was
/// opened. Links to the directory on the way are followed; it is opened
/// once, for its owner and for every step in it, so one swapped in on the
/// way has no say. A file it creates while running as root in another
/// user's directory is given that directory's owner and group ([`new_entry_owner`]) before it
/// appears at `path`, so `sudo qclient` on the node directory of the user
/// the node runs as leaves a lock or log that user can always open (the
/// rule [`atomic_write`] applies to the files it replaces). A root run
/// that may not give that owner writes a log as its own, with one warning,
/// and creates no lock: it opens the one that exists, which another process
/// may hold, and fails with [`LockUnavailable`] only where there is none. An
/// existing file keeps its owner, and is never
/// removed. The file closes on exec. Errors name no path; the caller names
/// the file.
pub fn open_private_create(path: &Path, how: PrivateCreate) -> io::Result<File> {
    #[cfg(unix)]
    {
        open_private_create_as(path, how, new_entry_owner)
    }
    #[cfg(not(unix))]
    {
        let mut options = std::fs::OpenOptions::new();
        match how {
            PrivateCreate::Append => options.append(true),
            PrivateCreate::Lock => options.write(true),
        };
        options.truncate(false).create(true).open(path)
    }
}

/// [`open_private_create`], a file it creates given the owner `owner_in`
/// names for its directory; `None` leaves it this process's own.
#[cfg(unix)]
fn open_private_create_as(
    path: &Path,
    how: PrivateCreate,
    owner_in: impl FnOnce(&std::fs::Metadata) -> Option<(u32, u32)>,
) -> io::Result<File> {
    let (dir, name) = open_parent(path)?;
    let append = match how {
        PrivateCreate::Append => libc::O_APPEND,
        PrivateCreate::Lock => 0,
    };
    let flags = libc::O_WRONLY | append | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    #[cfg(test)]
    tests::after_dir_opened();
    // A file created while running as root in another user's
    // directory is given that owner under a name of its own first,
    // then linked into place; see `create_owned`. A link in its place
    // fails either create.
    let created = match owner_in(&dir.metadata()?) {
        None => {
            let create = flags | libc::O_CREAT | libc::O_EXCL;
            open_at(Some(&dir), &name, create, 0o600)
        }
        Some(owner) => create_owned(&dir, &name, path, flags, how, owner),
    };
    let file = match created {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => open_at(Some(&dir), &name, flags, 0),
        // The create was refused before it could find the name taken: only
        // where none exists is there no lock to be had.
        Err(refused) if LockUnavailable::is(&refused) => {
            match open_at(Some(&dir), &name, flags, 0) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Err(refused),
                existing => existing,
            }
        }
        created => created,
    };
    let file = file.map_err(|e| match stat_in(&dir, &name) {
        Ok(stat) if is_type(&stat, libc::S_IFLNK) => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "a link stands in its place, which is not followed; nothing was created",
        ),
        _ => e,
    })?;
    let opened = stat_of(&file)?;
    let named = stat_in(&dir, &name)?;
    if !is_type(&opened, libc::S_IFREG)
        || opened.st_dev != named.st_dev
        || opened.st_ino != named.st_ino
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file, or replaced while it was opened",
        ));
    }
    Ok(file)
}

/// Create the file `name` (it must not exist) in the open directory `dir`,
/// opened with `flags` for `how`, owned by `uid` and `gid`; `path` is its
/// path. It is created under a temporary name in that directory, given that
/// owner and only then linked into place, so no other process ever finds it
/// there with another owner (a node process opening a lock a root run is
/// creating would be refused), and a failure removes only the temporary
/// name, never a file another process may already have opened and locked. An
/// entry already at `name` fails it with `AlreadyExists`.
#[cfg(unix)]
fn create_owned(
    dir: &File,
    name: &std::ffi::CStr,
    path: &Path,
    flags: libc::c_int,
    how: PrivateCreate,
    (uid, gid): (u32, u32),
) -> io::Result<File> {
    let tmp = c_name(temporary_name(path).as_bytes())?;
    let create = flags | libc::O_CREAT | libc::O_EXCL;
    let file = open_at(Some(dir), &tmp, create, 0o600)?;
    // A log a root run may not give its owner stays root's and is written,
    // as a file or directory is ([`give_new_entry_owner`]); a lock is
    // refused without its owner: the node user could not open a lock of
    // root's.
    let placed = (|| {
        match how {
            PrivateCreate::Append => give_new_entry_owner(&file, path, (uid, gid), NO_APPEND),
            PrivateCreate::Lock => set_owner(&file, path, (uid, gid)),
        }
        .map_err(|e| {
            let why = format!(
                "give the new file its directory's owner (uid {uid} gid {gid}): {e}; \
                 nothing was created"
            );
            if how == PrivateCreate::Lock && owner_refused(&e) {
                LockUnavailable::error(e.kind(), why)
            } else {
                io::Error::new(e.kind(), why)
            }
        })?;
        let place = || {
            #[cfg(test)]
            tests::before_linked()?;
            link_in(dir, &tmp, name)
        };
        place().map_err(|e| {
            if how == PrivateCreate::Lock && links_unsupported(&e) {
                let why = format!("its file system refuses the hard link that places it: {e}");
                LockUnavailable::error(e.kind(), why)
            } else {
                e
            }
        })
    })();
    let _ = unlink_in(dir, &tmp);
    placed.map(|()| file)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    type OwnerHook = Box<dyn FnMut(&Path) -> io::Result<()>>;
    type LinkHook = Box<dyn FnMut() -> io::Result<()>>;
    type MadeHook = Box<dyn FnMut(&Path)>;

    thread_local! {
        /// Runs where a private create gives a new file its directory's
        /// owner, or creates a directory as that owner, just before it does;
        /// an error it returns fails that.
        static OWNER_HOOK: std::cell::RefCell<Option<OwnerHook>> =
            const { std::cell::RefCell::new(None) };
        /// Runs where a private create links a new file into place, just
        /// before it does; an error it returns fails that.
        static LINK_HOOK: std::cell::RefCell<Option<LinkHook>> =
            const { std::cell::RefCell::new(None) };
        /// Runs once a private directory is created, before it is opened.
        static MADE_HOOK: std::cell::RefCell<Option<MadeHook>> =
            const { std::cell::RefCell::new(None) };
        /// Runs once a write has opened the directory it writes in, before
        /// its first step there.
        static OPENED_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// The point where the new directory `path` exists and is not yet open
    /// ([`MADE_HOOK`]).
    pub(super) fn after_dir_made(path: &Path) {
        MADE_HOOK.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(path);
            }
        });
    }

    /// The point where a private create gives the new entry at `path` its
    /// directory's owner, just before it does ([`OWNER_HOOK`]).
    pub(super) fn before_owner_given(path: &Path) -> io::Result<()> {
        OWNER_HOOK.with(|hook| match hook.borrow_mut().as_mut() {
            Some(hook) => hook(path),
            None => Ok(()),
        })
    }

    /// The point where a private create links a new file into place, just
    /// before it does ([`LINK_HOOK`]).
    pub(super) fn before_linked() -> io::Result<()> {
        LINK_HOOK.with(|hook| match hook.borrow_mut().as_mut() {
            Some(hook) => hook(),
            None => Ok(()),
        })
    }

    /// The point where a write has opened its directory ([`OPENED_HOOK`]).
    pub(super) fn after_dir_opened() {
        OPENED_HOOK.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook();
            }
        });
    }

    fn tempdir(name: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "quil-config-private-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A new file is created owner-only; an existing readable one is
    /// restricted and its old contents replaced.
    #[test]
    fn private_files_are_owner_only() {
        let dir = tempdir("write");
        let fresh = dir.join("fresh");
        write_private_file(&fresh, b"secret").unwrap();
        assert_eq!(mode(&fresh), 0o600);
        assert_eq!(std::fs::read(&fresh).unwrap(), b"secret");

        let existing = dir.join("existing");
        std::fs::write(&existing, b"an older and longer secret").unwrap();
        set_mode(&existing, 0o644);
        write_private_file(&existing, b"new").unwrap();
        assert_eq!(mode(&existing), 0o600);
        assert_eq!(std::fs::read(&existing).unwrap(), b"new");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A write that fails part way, here at the file size limit, leaves the
    /// previous config whole and no temporary file behind.
    #[test]
    fn a_failed_write_keeps_the_previous_file() {
        if let Ok(path) = std::env::var(FAILING_WRITE) {
            // The child: write past the limit its parent set.
            let result = write_private_file(Path::new(&path), &[b'n'; 64 * 1024]);
            assert!(result.is_err(), "the write must hit the file size limit");
            return;
        }
        let dir = tempdir("failing");
        let path = dir.join("config.yml");
        let old = b"encryptionKey: the only copy\n".repeat(4);
        write_private_file(&path, &old).unwrap();
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("trap '' XFSZ; ulimit -f 8; exec \"$0\" --exact \"$1\" --nocapture")
            .arg(std::env::current_exe().unwrap())
            .arg("private_files::tests::a_failed_write_keeps_the_previous_file")
            .env(FAILING_WRITE, &path)
            .status()
            .unwrap();
        assert!(status.success(), "the child write failed as planned");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            old,
            "the previous config.yml survives a failed write whole"
        );
        assert_eq!(mode(&path), 0o600);
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("config.yml")]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    const FAILING_WRITE: &str = "QUIL_CONFIG_TEST_FAILING_WRITE";

    /// The replaced file keeps an owner-only mode narrower than 0600, and
    /// a symbolic link to it stays a link.
    #[test]
    fn atomic_writes_keep_the_mode_and_follow_links() {
        let dir = tempdir("atomic");
        let path = dir.join("keys.yml");
        write_private_file(&path, b"one").unwrap();
        set_mode(&path, 0o400);
        write_private_file(&path, b"two").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        assert_eq!(mode(&path), 0o400);
        let link = dir.join("link.yml");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        set_mode(&path, 0o600);
        write_private_file(&link, b"three").unwrap();
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read(&path).unwrap(), b"three");
        let public = dir.join("public.yaml");
        atomic_write(&public, b"a", 0o644).unwrap();
        assert_eq!(mode(&public) & 0o700, 0o600, "the owner can rewrite it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The user and group `nobody`, which tests run as root give files.
    const NOBODY: u32 = 65_534;

    /// Whether this process runs as root, read from a file it creates in
    /// `dir`.
    fn running_as_root(dir: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        let probe = dir.join("probe");
        std::fs::write(&probe, b"").unwrap();
        let root = std::fs::metadata(&probe).unwrap().uid() == 0;
        std::fs::remove_file(&probe).unwrap();
        root
    }

    fn owner(path: &Path) -> (u32, u32) {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).unwrap();
        (meta.uid(), meta.gid())
    }

    /// Run as root (`sudo qclient ...`) on the node directory of the user
    /// the node runs as, a replaced key or state file stays that user's,
    /// so the node can still read it; a new file is root's as before.
    #[test]
    fn replaced_files_keep_their_owner() {
        let dir = tempdir("owner");
        if !running_as_root(&dir) {
            println!("skipped: only root can give a file another owner");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let config = dir.join("config.yml");
        write_private_file(&config, b"old").unwrap();
        std::os::unix::fs::chown(&config, Some(NOBODY), Some(NOBODY)).unwrap();
        write_private_file(&config, b"new").unwrap();
        assert_eq!(
            owner(&config),
            (NOBODY, NOBODY),
            "config.yml replaced by root keeps its owner"
        );
        assert_eq!(std::fs::read(&config).unwrap(), b"new");
        assert_eq!(mode(&config), 0o600);

        let aliases = dir.join("aliases.yaml");
        atomic_write(&aliases, b"a", 0o644).unwrap();
        std::os::unix::fs::chown(&aliases, Some(NOBODY), Some(NOBODY)).unwrap();
        atomic_write(&aliases, b"b", 0o644).unwrap();
        assert_eq!(
            owner(&aliases),
            (NOBODY, NOBODY),
            "aliases keep their owner"
        );

        let fresh = dir.join("keys.yml");
        write_private_file(&fresh, b"null:\n").unwrap();
        assert_eq!(owner(&fresh).0, 0, "a new file is root's");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run as root on the node directory of the user the node runs as, a
    /// lock or log a private create makes there is that user's, so the
    /// node can still open it; a file there already keeps its owner, and a
    /// new one in root's own directory stays root's.
    #[test]
    fn a_root_private_create_gives_the_file_its_directorys_owner() {
        let dir = tempdir("create-owner");
        if !running_as_root(&dir) {
            println!("skipped: only root can give a file another owner");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        println!("REACH root-owner private-create");
        let node = dir.join("node");
        std::fs::create_dir(&node).unwrap();
        std::os::unix::fs::chown(&node, Some(NOBODY), Some(NOBODY)).unwrap();
        for (name, how) in [
            ("keys.yml.lock", PrivateCreate::Lock),
            ("actions.jsonl", PrivateCreate::Append),
        ] {
            let path = node.join(name);
            drop(open_private_create(&path, how).unwrap());
            assert_eq!(
                owner(&path),
                (NOBODY, NOBODY),
                "OWNER: {name} a root run created is root's, refusing the node user"
            );
            assert_eq!(mode(&path), 0o600);
            drop(open_private_create(&path, how).unwrap());
            assert_eq!(owner(&path), (NOBODY, NOBODY));
        }
        let roots = node.join("roots.lock");
        std::fs::write(&roots, b"").unwrap();
        drop(open_private_create(&roots, PrivateCreate::Lock).unwrap());
        assert_eq!(owner(&roots).0, 0, "an existing file keeps its owner");
        let own = dir.join("batch.lock");
        drop(open_private_create(&own, PrivateCreate::Lock).unwrap());
        assert_eq!(owner(&own), owner(&dir), "a new file in root's directory");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run as root on the node directory of the user the node runs as, a
    /// new file or directory made there is that user's, parents included,
    /// so the node can still open, replace and write in it; in root's own
    /// directory a new one stays root's.
    #[test]
    fn a_root_run_gives_new_files_and_directories_their_directorys_owner() {
        let dir = tempdir("new-owner");
        if !running_as_root(&dir) {
            println!("skipped: only root can give a file another owner");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        println!("REACH root-owner new-entries");
        let node = dir.join("node");
        std::fs::create_dir(&node).unwrap();
        std::os::unix::fs::chown(&node, Some(NOBODY), Some(NOBODY)).unwrap();
        let journal = node.join("pending-spends");
        atomic_write(&journal, b"spend\n", 0o600).unwrap();
        assert_eq!(
            owner(&journal),
            (NOBODY, NOBODY),
            "OWNER: a new file a root run wrote in the node directory is root's, refusing \
             the node user"
        );
        assert_eq!(mode(&journal), 0o600);
        let store = node.join("store");
        let nested = store.join("keys");
        create_private_dir_all(&nested).unwrap();
        for made in [&store, &nested] {
            assert_eq!(
                owner(made),
                (NOBODY, NOBODY),
                "OWNER: {} a root run created in the node directory is root's, refusing \
                 the node user",
                made.display()
            );
            assert_eq!(mode(made), 0o700);
        }
        let keys = nested.join("keys.yml");
        write_private_file(&keys, b"null:\n").unwrap();
        assert_eq!(
            owner(&keys),
            (NOBODY, NOBODY),
            "OWNER: a new file in a new directory"
        );
        let mut names: Vec<_> = std::fs::read_dir(&node)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["pending-spends", "store"],
            "nothing else is left behind"
        );
        let own = dir.join("own").join("deeper");
        create_private_dir_all(&own).unwrap();
        assert_eq!(owner(&own), owner(&dir), "a new directory in root's own");
        let fresh = dir.join("fresh");
        write_private_file(&fresh, b"x").unwrap();
        assert_eq!(
            owner(&fresh),
            owner(&dir),
            "a new file in root's own directory"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run as root on the node directory of another user, a lock a private
    /// create makes appears at its path only once it is that user's (the
    /// node opening it before would be refused), and a create that cannot
    /// give it that owner removes no lock another process may hold.
    #[test]
    fn a_root_lock_create_shows_no_lock_without_its_owner_and_removes_none() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempdir("create-race");
        if !running_as_root(&dir) {
            println!("skipped: only root can give a file another owner");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        println!("REACH root-owner lock-create");
        let node = dir.join("node");
        std::fs::create_dir(&node).unwrap();
        std::os::unix::fs::chown(&node, Some(NOBODY), Some(NOBODY)).unwrap();
        let path = node.join("keys.yml.lock");
        let ran = std::rc::Rc::new(std::cell::Cell::new(false));
        let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
        {
            let (ran, seen, path) = (ran.clone(), seen.clone(), path.clone());
            OWNER_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |at: &Path| {
                    assert_eq!(at, path);
                    ran.set(true);
                    // Another process (the node) opens and locks the lock
                    // the moment it is there.
                    if let Ok(meta) = std::fs::symlink_metadata(at) {
                        let held = File::open(at).unwrap();
                        held.lock().unwrap();
                        *seen.borrow_mut() = Some((meta.uid(), held));
                    }
                    Err(io::Error::other("the owner change failed (injected)"))
                }))
            });
        }
        let result = open_private_create(&path, PrivateCreate::Lock);
        OWNER_HOOK.with(|hook| *hook.borrow_mut() = None);
        assert!(ran.get(), "premise: the create gives the lock an owner");
        assert!(result.is_err(), "premise: the injected failure fails it");
        if let Some((uid, held)) = seen.borrow_mut().take() {
            let now = std::fs::metadata(&path).map(|meta| meta.ino()).ok();
            panic!(
                "EXPOSED: the lock was at its path, uid {uid}'s, before it had its \
                 directory's owner (a node opening it then is refused), and the failed \
                 create {} it while another process held it",
                if now == Some(held.metadata().unwrap().ino()) {
                    "kept"
                } else {
                    "removed"
                }
            );
        }
        let left: Vec<_> = std::fs::read_dir(&node).unwrap().collect();
        assert!(left.is_empty(), "a failed create left {left:?}");
        drop(open_private_create(&path, PrivateCreate::Lock).unwrap());
        assert_eq!(owner(&path), (NOBODY, NOBODY));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lock refused its directory's owner says so by type, whoever runs
    /// it, so its caller can write without it; any other failure does not.
    #[test]
    fn a_lock_refused_its_owner_is_unavailable_by_type() {
        let dir = tempdir("lock-unavailable");
        let path = dir.join("config.yml.lock");
        let create = |errno: i32| {
            OWNER_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |_: &Path| {
                    Err(io::Error::from_raw_os_error(errno))
                }))
            });
            let (parent, name) = open_parent(&path).unwrap();
            let flags = libc::O_WRONLY | libc::O_NOFOLLOW;
            let created = create_owned(&parent, &name, &path, flags, PrivateCreate::Lock, my_ids());
            OWNER_HOOK.with(|hook| *hook.borrow_mut() = None);
            created.expect_err("the injected refusal fails the create")
        };
        for errno in [libc::EPERM, libc::EINVAL] {
            let error = create(errno);
            assert!(LockUnavailable::is(&error), "{error}");
        }
        let error = create(libc::EIO);
        assert!(!LockUnavailable::is(&error), "{error}");
        for (errno, none) in [(libc::EPERM, true), (libc::ENOSPC, false)] {
            let error = io::Error::from_raw_os_error(errno);
            assert_eq!(links_unsupported(&error), none, "{error}");
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A create refused a new lock's owner, or its hard link, opens the lock
    /// another process holds, also one that appears meanwhile, and that lock
    /// can be taken once released.
    fn a_held_lock_is_found(owner_is_refused: bool) {
        let dir = tempdir("lock-held");
        let path = dir.join("config.yml.lock");
        let hold = |path: &Path| {
            let held = File::create(path).unwrap();
            held.lock().unwrap();
            held
        };
        for appears in [false, true] {
            let held = std::rc::Rc::new(std::cell::RefCell::new(None));
            if !appears {
                *held.borrow_mut() = Some(hold(&path));
            }
            let refuse = {
                let (held, path) = (held.clone(), path.clone());
                move || -> io::Result<()> {
                    held.borrow_mut().get_or_insert_with(|| hold(&path));
                    Err(io::Error::from_raw_os_error(libc::EPERM))
                }
            };
            if owner_is_refused {
                OWNER_HOOK.set(Some(Box::new(move |_: &Path| refuse())));
            } else {
                LINK_HOOK.set(Some(Box::new(refuse)));
            }
            // As root's in another user's directory, whoever runs this.
            let opened = open_private_create_as(&path, PrivateCreate::Lock, |_| Some(my_ids()));
            OWNER_HOOK.set(None);
            LINK_HOOK.set(None);
            let opened = opened.unwrap_or_else(|e| {
                panic!("HELD-LOCK-MISSED: appears {appears}: a held lock was reported as: {e}")
            });
            assert!(
                matches!(opened.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
                "appears {appears}: the file opened is not the lock held"
            );
            drop(held.borrow_mut().take());
            opened
                .try_lock()
                .unwrap_or_else(|e| panic!("appears {appears}: the released lock: {e}"));
            std::fs::remove_file(&path).unwrap();
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_held_lock_is_found_when_a_new_one_is_refused_its_owner() {
        a_held_lock_is_found(true);
    }

    #[test]
    fn a_held_lock_is_found_when_a_new_one_is_refused_its_link() {
        a_held_lock_is_found(false);
    }

    /// With no lock file, the refused create says by type that no lock can
    /// be had; a link or special file there is refused, not done without.
    #[test]
    fn a_refused_lock_is_unavailable_only_where_none_exists() {
        let dir = tempdir("lock-none");
        let path = dir.join("config.yml.lock");
        let refused = || {
            LINK_HOOK.set(Some(Box::new(|| {
                Err(io::Error::from_raw_os_error(libc::EPERM))
            })));
            let opened = open_private_create_as(&path, PrivateCreate::Lock, |_| Some(my_ids()));
            LINK_HOOK.set(None);
            opened.expect_err("no lock could be opened")
        };
        let none = refused();
        assert!(LockUnavailable::is(&none), "{none}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::os::unix::fs::symlink(dir.join("elsewhere"), &path).unwrap();
        let link = refused();
        assert!(
            !LockUnavailable::is(&link) && link.to_string().contains("a link stands"),
            "{link}"
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let special = refused();
        assert!(!LockUnavailable::is(&special), "{special}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run as root where it may not give a new entry its directory's owner
    /// (no CAP_CHOWN, or an owner its user namespace does not map), a file
    /// or directory it writes in another user's directory stays its own,
    /// as earlier releases left it, and the write goes ahead, a log's too;
    /// only a lock, which the node user could not open as root's, is
    /// refused.
    #[test]
    fn a_root_run_that_may_not_give_an_owner_still_writes() {
        let dir = tempdir("owner-refused");
        if !running_as_root(&dir) {
            println!("skipped: only root can give a file another owner");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        println!("REACH root-owner owner-refused");
        let node = dir.join("node");
        std::fs::create_dir(&node).unwrap();
        std::os::unix::fs::chown(&node, Some(NOBODY), Some(NOBODY)).unwrap();
        let asked = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        {
            let asked = asked.clone();
            OWNER_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |at: &Path| {
                    asked.borrow_mut().push(at.to_path_buf());
                    Err(io::Error::from_raw_os_error(libc::EPERM))
                }))
            });
        }
        let journal = node.join("pending-spends");
        let written = atomic_write(&journal, b"spend\n", 0o600);
        let store = node.join("store");
        let nested = store.join("keys");
        let made = create_private_dir_all(&nested);
        let lock_path = node.join("keys.yml.lock");
        let lock = open_private_create(&lock_path, PrivateCreate::Lock);
        let log_path = node.join("actions.jsonl");
        let log = open_private_create(&log_path, PrivateCreate::Append);
        OWNER_HOOK.with(|hook| *hook.borrow_mut() = None);
        let asked = asked.borrow().clone();
        assert!(
            [&journal, &store, &lock_path, &log_path]
                .iter()
                .all(|path| asked.contains(path)),
            "premise: each create was refused the owner change: {asked:?}"
        );
        for (what, result) in [("a new file", written), ("new directories", made)] {
            if let Err(e) = result {
                panic!(
                    "BLOCKED: {what} a root run may not give the node user failed the write: {e}"
                );
            }
        }
        match log {
            Ok(mut log) => std::io::Write::write_all(&mut log, b"record\n").unwrap(),
            Err(e) => {
                panic!("BLOCKED: a log a root run may not give the node user was not created: {e}")
            }
        }
        assert_eq!(std::fs::read(&log_path).unwrap(), b"record\n");
        assert_eq!(owner(&log_path), owner(&dir), "the log stays root's");
        assert_eq!(mode(&log_path), 0o600);
        let names: Vec<_> = std::fs::read_dir(&node)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 3, "no temporary name is left: {names:?}");
        assert_eq!(std::fs::read(&journal).unwrap(), b"spend\n");
        assert_eq!(owner(&journal), owner(&dir), "the file stays root's");
        assert_eq!(mode(&journal), 0o600);
        for made in [&store, &nested] {
            assert!(made.is_dir(), "{} was made", made.display());
            assert_eq!(owner(made), owner(&dir), "{} stays root's", made.display());
            assert_eq!(mode(made), 0o700);
        }
        assert!(
            lock.is_err(),
            "a lock without the node user's owner is refused"
        );
        assert!(
            std::fs::symlink_metadata(&lock_path).is_err(),
            "no lock is left"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// This process's user and group.
    fn my_ids() -> (u32, u32) {
        // SAFETY: geteuid and getegid have no preconditions and cannot fail.
        unsafe { (libc::geteuid(), libc::getegid()) }
    }

    /// The directory `node` in `dir`, and the owner new directories in it
    /// get: run as root, another user's by the rule itself; else this
    /// user's own, so that the same code runs without root.
    fn node_dir(dir: &Path) -> (PathBuf, (u32, u32)) {
        let node = dir.join("node");
        std::fs::create_dir(&node).unwrap();
        if my_ids().0 != 0 {
            return (node, my_ids());
        }
        println!("REACH root-owner make-dir");
        std::os::unix::fs::chown(&node, Some(NOBODY), Some(NOBODY)).unwrap();
        let given = new_entry_owner(&std::fs::metadata(&node).unwrap());
        assert_eq!(given, Some((NOBODY, NOBODY)));
        (node, (NOBODY, NOBODY))
    }

    /// New directories in another user's directory are that user's and
    /// accessible by that user only. The switch to another user is shown
    /// when run as root only.
    #[test]
    fn new_private_dirs_are_made_as_the_owner() {
        let dir = tempdir("made-as");
        let (node, ids) = node_dir(&dir);
        let nested = node.join("store").join("keys");
        create_private_dirs_as(&nested, &|_| Some(ids)).unwrap();
        for made in [node.join("store"), nested] {
            assert_eq!(owner(&made), ids, "{}", made.display());
            assert_eq!(mode(&made), 0o700, "not_private: {}", made.display());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A new directory swapped for another before it is opened: that one
    /// keeps its owner and mode, as no owner is given to a directory that is
    /// already there. Run as root it is root's in another user's directory;
    /// else every owner is this user's, and the attempt itself is caught.
    #[test]
    fn a_directory_swapped_for_a_new_one_keeps_its_owner() {
        use std::cell::Cell;
        use std::rc::Rc;
        let dir = tempdir("swapped");
        let (node, ids) = node_dir(&dir);
        let other = dir.join("other");
        std::fs::create_dir(&other).unwrap();
        set_mode(&other, 0o750);
        let before = (owner(&other), mode(&other));
        let store = node.join("store");

        let swapped = Rc::new(Cell::new(false));
        MADE_HOOK.with(|hook| {
            let swapped = swapped.clone();
            *hook.borrow_mut() = Some(Box::new(move |made: &Path| {
                std::fs::remove_dir(made).unwrap();
                std::fs::rename(&other, made).unwrap();
                swapped.set(true);
            }));
        });
        let changed = Rc::new(Cell::new(false));
        OWNER_HOOK.with(|hook| {
            let changed = changed.clone();
            *hook.borrow_mut() = Some(Box::new(move |at: &Path| {
                changed.set(changed.get() || at.exists());
                Ok(())
            }));
        });
        let result = create_private_dirs_as(&store, &|_| Some(ids));
        MADE_HOOK.with(|hook| *hook.borrow_mut() = None);
        OWNER_HOOK.with(|hook| *hook.borrow_mut() = None);

        assert!(swapped.get(), "premise: the new directory was swapped");
        let after = (owner(&store), mode(&store));
        assert!(
            after == before && !changed.get(),
            "swapped_dir_changed: {before:?} to {after:?}, {result:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run `write` on `keys.yml`, holding `before` if any, in a directory of
    /// the node user that is swapped for a link to another one as soon as the
    /// write has opened it. The other directory must stay empty, and the
    /// opened one hold `after` alone, the node user's. Run as root, that is
    /// another user; else this one.
    fn write_in_a_swapped_dir(
        what: &str,
        before: Option<&[u8]>,
        after: &[u8],
        write: impl Fn(&Path) -> io::Result<()>,
    ) {
        let dir = tempdir("swapped-parent");
        let (node, ids) = node_dir(&dir);
        let path = node.join("keys.yml");
        if let Some(before) = before {
            std::fs::write(&path, before).unwrap();
            std::os::unix::fs::chown(&path, Some(ids.0), Some(ids.1)).unwrap();
        }
        let other = dir.join("other");
        std::fs::create_dir(&other).unwrap();
        let moved = dir.join("moved");
        let swapped = std::rc::Rc::new(std::cell::Cell::new(false));
        OPENED_HOOK.with(|hook| {
            let (swapped, other, moved) = (swapped.clone(), other.clone(), moved.clone());
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::rename(&node, &moved).unwrap();
                std::os::unix::fs::symlink(&other, &node).unwrap();
                swapped.set(true);
            }));
        });
        let result = write(&path);
        OPENED_HOOK.with(|hook| *hook.borrow_mut() = None);

        assert!(swapped.get(), "premise: the directory was swapped");
        println!("REACH swapped-parent {what}");
        let names = |dir: &Path| -> Vec<_> {
            std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect()
        };
        let strays: Vec<_> = names(&other)
            .into_iter()
            .map(|name| (owner(&other.join(&name)), name))
            .collect();
        assert!(
            strays.is_empty(),
            "SWAPPED-DIR-WRITTEN: {what} went to the directory swapped in: {strays:?}, {result:?}"
        );
        result.unwrap_or_else(|e| panic!("{what} in the directory it opened: {e}"));
        assert_eq!(names(&moved), ["keys.yml"], "{what}");
        let written = moved.join("keys.yml");
        assert_eq!(std::fs::read(&written).unwrap(), after, "{what}");
        assert_eq!(owner(&written), ids, "{what}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A replaced or new file stays in the directory the write opened, also
    /// when another one takes that directory's place on the way.
    #[test]
    fn an_atomic_write_stays_in_the_directory_it_opened() {
        let write = |path: &Path| write_private_file(path, b"new");
        write_in_a_swapped_dir("a new file", None, b"new", write);
        write_in_a_swapped_dir("a replaced file", Some(b"old"), b"new", write);
    }

    /// So does a lock or log a private create makes, or opens.
    #[test]
    fn a_private_create_stays_in_the_directory_it_opened() {
        let lock = |path: &Path| open_private_create(path, PrivateCreate::Lock).map(drop);
        write_in_a_swapped_dir("a lock", None, b"", lock);
        let log = |path: &Path| open_private_create(path, PrivateCreate::Append)?.write_all(b"new");
        write_in_a_swapped_dir("a new log", None, b"new", log);
        write_in_a_swapped_dir("a log", Some(b"old "), b"old new", log);
    }

    /// And so does one created for the directory's owner, as a root run
    /// does; any user may do it for itself.
    #[test]
    fn a_file_created_for_its_owner_stays_in_the_directory_opened() {
        use std::os::unix::fs::MetadataExt;
        write_in_a_swapped_dir("an owned lock", None, b"", |path| {
            let (dir, name) = open_parent(path)?;
            after_dir_opened();
            let meta = dir.metadata()?;
            let ids = (meta.uid(), meta.gid());
            let flags = libc::O_WRONLY | libc::O_NOFOLLOW;
            create_owned(&dir, &name, path, flags, PrivateCreate::Lock, ids).map(drop)
        });
    }

    /// Counts the warnings of the thread it is the default of.
    struct Warnings(std::sync::Arc<AtomicU64>);

    impl tracing::Subscriber for Warnings {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// Where this process may not act as the owner of the directory above,
    /// new directories are made as its own, private, with one warning.
    /// Without root the system refuses the switch to another user; run as
    /// root the refusal is injected.
    #[test]
    fn dirs_are_made_with_a_warning_when_the_owner_is_refused() {
        let dir = tempdir("dir-refused");
        if my_ids().0 == 0 {
            OWNER_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(|_: &Path| {
                    Err(io::Error::from_raw_os_error(libc::EPERM))
                }))
            });
        }
        let nested = dir.join("store").join("keys");
        let warned = std::sync::Arc::new(AtomicU64::new(0));
        let result = tracing::subscriber::with_default(Warnings(warned.clone()), || {
            create_private_dirs_as(&nested, &|_| Some((NOBODY, NOBODY)))
        });
        OWNER_HOOK.with(|hook| *hook.borrow_mut() = None);
        if let Err(e) = result {
            panic!("refused_owner_blocks: {e}");
        }
        for made in [dir.join("store"), nested] {
            assert_eq!(owner(&made).0, my_ids().0, "{}", made.display());
            assert_eq!(mode(&made), 0o700, "{}", made.display());
        }
        assert_eq!(warned.load(Ordering::SeqCst), 1, "refused_owner_warnings");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A user who may not give a replacement the owner of the file it
    /// replaces is refused, with the file and its owner named, and the file
    /// is left whole and its owner's: here `nobody` in a directory open to
    /// all, replacing a file of root's.
    #[test]
    fn another_users_file_is_refused() {
        if let Ok(path) = std::env::var(FOREIGN_OWNER) {
            // The child, run as `nobody`.
            let path = Path::new(&path);
            let err = write_private_file(path, b"taken over")
                .expect_err("nobody must not replace a file of root's");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
            let text = err.to_string();
            assert!(text.contains(&path.display().to_string()), "{text}");
            assert!(text.contains("owned by uid 0"), "{text}");
            return;
        }
        let dir = tempdir("foreign");
        if !running_as_root(&dir) {
            println!("skipped: only root can run the test as another user");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        set_mode(&dir, 0o777);
        let path = dir.join("config.yml");
        write_private_file(&path, b"root's").unwrap();
        let status = {
            use std::os::unix::process::CommandExt;
            std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("private_files::tests::another_users_file_is_refused")
                .arg("--nocapture")
                .env(FOREIGN_OWNER, &path)
                .uid(NOBODY)
                .gid(NOBODY)
                .status()
                .expect("run the test as nobody")
        };
        assert!(status.success(), "the write as nobody was refused");
        assert_eq!(std::fs::read(&path).unwrap(), b"root's");
        assert_eq!(owner(&path), (0, 0), "the file stays root's");
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("config.yml")]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    const FOREIGN_OWNER: &str = "QUIL_CONFIG_TEST_FOREIGN_OWNER";

    /// Run as root, a link is followed only when it is root's or belongs to
    /// the owner of what it names: one another user planted to a file or a
    /// directory not theirs is refused and what it names left whole.
    #[test]
    fn a_link_to_what_its_owner_does_not_own_is_refused() {
        use std::os::unix::fs::{chown, lchown, symlink};
        let dir = tempdir("planted");
        if !running_as_root(&dir) {
            println!("skipped: only root can give a link another owner");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let roots = dir.join("roots.conf");
        std::fs::write(&roots, b"root's").unwrap();
        let link = dir.join("config.yml");
        symlink(&roots, &link).unwrap();
        lchown(&link, Some(NOBODY), Some(NOBODY)).unwrap();
        let written = write_private_file(&link, b"replaced");
        eprintln!("REACH planted-link written={}", written.is_ok());
        assert_eq!(
            std::fs::read(&roots).unwrap(),
            b"root's",
            "FOREIGN-LINK-FOLLOWED: the file a planted link names was replaced"
        );
        let err = written.expect_err("FOREIGN-LINK-FOLLOWED: the write went through");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");

        let elsewhere = dir.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("keys.yml"), b"root's").unwrap();
        let node = dir.join("node");
        std::fs::create_dir(&node).unwrap();
        chown(&node, Some(NOBODY), Some(NOBODY)).unwrap();
        let configs = node.join("configs");
        symlink(&elsewhere, &configs).unwrap();
        lchown(&configs, Some(NOBODY), Some(NOBODY)).unwrap();
        let written = write_private_file(&configs.join("keys.yml"), b"replaced");
        assert_eq!(
            std::fs::read(elsewhere.join("keys.yml")).unwrap(),
            b"root's",
            "FOREIGN-LINK-FOLLOWED: a file under a planted directory link was replaced"
        );
        assert!(
            written.is_err(),
            "FOREIGN-LINK-FOLLOWED: the write went through"
        );

        // A link of the owner of what it names is followed.
        let theirs = dir.join("theirs.yml");
        std::fs::write(&theirs, b"old").unwrap();
        chown(&theirs, Some(NOBODY), Some(NOBODY)).unwrap();
        let own = dir.join("own.yml");
        symlink(&theirs, &own).unwrap();
        lchown(&own, Some(NOBODY), Some(NOBODY)).unwrap();
        write_private_file(&own, b"new").unwrap();
        assert_eq!(std::fs::read(&theirs).unwrap(), b"new");
        assert_eq!(owner(&theirs), (NOBODY, NOBODY));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A link of the user this runs as is followed, also to a directory
    /// another user owns: here `nobody`, through its own link, writes into
    /// a directory of root's that it may write.
    #[test]
    fn a_users_own_link_is_followed() {
        if let Ok(path) = std::env::var(OWN_LINK) {
            // The child, run as `nobody`.
            let written = write_private_file(Path::new(&path), b"theirs");
            eprintln!("REACH own-link written={written:?}");
            written.expect("OWN-LINK-REFUSED: nobody's own link was not followed");
            return;
        }
        use std::os::unix::fs::{chown, lchown, symlink};
        let dir = tempdir("own-link");
        if !running_as_root(&dir) {
            println!("skipped: only root can run the test as another user");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        set_mode(&dir, 0o755);
        let shared = dir.join("shared");
        std::fs::create_dir(&shared).unwrap();
        set_mode(&shared, 0o777);
        let node = dir.join("node");
        std::fs::create_dir(&node).unwrap();
        chown(&node, Some(NOBODY), Some(NOBODY)).unwrap();
        let configs = node.join("configs");
        symlink(&shared, &configs).unwrap();
        lchown(&configs, Some(NOBODY), Some(NOBODY)).unwrap();
        let status = {
            use std::os::unix::process::CommandExt;
            std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("private_files::tests::a_users_own_link_is_followed")
                .arg("--nocapture")
                .env(OWN_LINK, configs.join("keys.yml"))
                .uid(NOBODY)
                .gid(NOBODY)
                .status()
                .expect("run the test as nobody")
        };
        let read = std::fs::read(shared.join("keys.yml"));
        eprintln!(
            "REACH own-link child_ok={} read={:?}",
            status.success(),
            read.as_deref().ok()
        );
        assert!(
            status.success(),
            "OWN-LINK-REFUSED: the write as nobody through its own link failed"
        );
        assert_eq!(read.unwrap(), b"theirs");
        let _ = std::fs::remove_dir_all(&dir);
    }

    const OWN_LINK: &str = "QUIL_CONFIG_TEST_OWN_LINK";

    /// New directories, parents included, are owner-only; an existing one
    /// keeps its mode.
    #[test]
    fn private_dirs_are_owner_only() {
        let dir = tempdir("dirs");
        let nested = dir.join("a").join("b");
        create_private_dir_all(&nested).unwrap();
        assert_eq!(mode(&nested), 0o700);
        assert_eq!(mode(&dir.join("a")), 0o700);
        set_mode(&dir, 0o755);
        create_private_dir_all(&dir).unwrap();
        assert_eq!(mode(&dir), 0o755);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only a regular file that group or others can access is restricted,
    /// and the old mode is reported.
    #[test]
    fn restricting_reports_the_old_mode() {
        let dir = tempdir("restrict");
        let path = dir.join("config.yml");
        assert_eq!(restrict_private_file(&path).unwrap(), None, "missing");
        std::fs::write(&path, b"x").unwrap();
        set_mode(&path, 0o644);
        assert_eq!(restrict_private_file(&path).unwrap(), Some(0o644));
        assert_eq!(mode(&path), 0o600);
        assert_eq!(
            restrict_private_file(&path).unwrap(),
            None,
            "already private"
        );
        set_mode(&path, 0o640);
        assert_eq!(restrict_private_file(&path).unwrap(), Some(0o640));
        assert_eq!(mode(&path), 0o600);
        set_mode(&path, 0o400);
        assert_eq!(restrict_private_file(&path).unwrap(), None);
        assert_eq!(mode(&path), 0o400, "an owner-only mode is kept");
        set_mode(&dir, 0o755);
        assert_eq!(restrict_private_file(&dir).unwrap(), None, "a directory");
        assert_eq!(mode(&dir), 0o755);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A link that took the place of the file to restrict: the file it
    /// names keeps its mode.
    #[test]
    fn a_link_in_place_of_a_file_to_restrict_is_not_followed() {
        let dir = tempdir("restrict-swapped");
        let other = dir.join("other");
        std::fs::write(&other, b"x").unwrap();
        set_mode(&other, 0o644);
        let path = dir.join("config.yml");
        std::os::unix::fs::symlink(&other, &path).unwrap();

        let result = restrict_unfollowed(&path);

        assert_eq!(mode(&other), 0o644, "restricted_through_a_link");
        let error = result.expect_err("a link is refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A private file an operator links into the config directory is
    /// restricted where it is, and the link is kept.
    #[test]
    fn a_linked_private_file_is_restricted_and_stays_linked() {
        let dir = tempdir("restrict-linked");
        let real = dir.join("real.yml");
        std::fs::write(&real, b"x").unwrap();
        set_mode(&real, 0o644);
        let path = dir.join("config.yml");
        std::os::unix::fs::symlink(&real, &path).unwrap();

        assert_eq!(restrict_private_file(&path).unwrap(), Some(0o644));

        assert_eq!(mode(&real), 0o600);
        assert_eq!(std::fs::read_link(&path).unwrap(), real);
        assert_eq!(std::fs::read(&path).unwrap(), b"x");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A new private file is owner-only and replaces nothing: a file in its
    /// place is kept, and a link naming nothing yet creates nothing.
    #[test]
    fn a_new_private_file_takes_no_place_already_taken() {
        let dir = tempdir("create-new");
        let path = dir.join("keys.yml");
        create_private_file(&path)
            .unwrap()
            .write_all(b"one")
            .unwrap();
        assert_eq!(mode(&path), 0o600);
        let taken = create_private_file(&path).unwrap_err();
        assert_eq!(taken.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"one");

        let elsewhere = dir.join("elsewhere");
        let link = dir.join("config.yml");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        let linked = create_private_file(&link).unwrap_err();
        assert_eq!(linked.kind(), io::ErrorKind::AlreadyExists);
        assert!(!elsewhere.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run as root, a new private file in another user's directory is that
    /// user's.
    #[test]
    fn a_new_private_file_of_roots_gets_its_directorys_owner() {
        let dir = tempdir("create-new-owner");
        if !running_as_root(&dir) {
            println!("skipped: only root can give a file another owner");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        std::os::unix::fs::chown(&dir, Some(NOBODY), Some(NOBODY)).unwrap();
        let path = dir.join("keys.yml");
        drop(create_private_file(&path).unwrap());
        assert_eq!(owner(&path), (NOBODY, NOBODY));
        assert_eq!(mode(&path), 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A private create makes a missing file 0600 and opens an existing
    /// one in place, appending or for a lock, without truncating it.
    #[test]
    fn a_private_create_makes_the_file_owner_only_and_keeps_its_contents() {
        use std::io::Write as _;
        let dir = tempdir("create");
        let path = dir.join("actions.jsonl");
        open_private_create(&path, PrivateCreate::Append)
            .unwrap()
            .write_all(b"one\n")
            .unwrap();
        assert_eq!(mode(&path), 0o600);
        open_private_create(&path, PrivateCreate::Append)
            .unwrap()
            .write_all(b"two\n")
            .unwrap();
        drop(open_private_create(&path, PrivateCreate::Lock).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"one\ntwo\n");
        let lock = dir.join("batch.lock");
        drop(open_private_create(&lock, PrivateCreate::Lock).unwrap());
        assert_eq!(mode(&lock), 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A private create follows no link in its place, one naming nothing
    /// or a file, and waits on no FIFO: each is refused and nothing is
    /// created or changed where it points.
    #[test]
    fn a_private_create_follows_no_link_and_waits_on_no_fifo() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        let dir = tempdir("create-link");
        for how in [PrivateCreate::Append, PrivateCreate::Lock] {
            let target = dir.join("nologin");
            let link = dir.join("dangling");
            symlink(&target, &link).unwrap();
            let error = open_private_create(&link, how).expect_err("a dangling link was followed");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
            assert!(
                std::fs::symlink_metadata(&target).is_err(),
                "{how:?} created the file a dangling link names"
            );
            std::fs::remove_file(&link).unwrap();

            let file = dir.join("roots");
            std::fs::write(&file, b"root's").unwrap();
            symlink(&file, &link).unwrap();
            let error = open_private_create(&link, how).expect_err("a link to a file was followed");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
            assert_eq!(std::fs::read(&file).unwrap(), b"root's");
            std::fs::remove_file(&link).unwrap();
        }
        let fifo = dir.join("fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        // An open of a FIFO with no reader returns at once or never: the
        // wait is a cap, not a pace.
        let (tx, rx) = std::sync::mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(open_private_create(&path, PrivateCreate::Append).is_err());
        });
        let refused = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the open waited on a FIFO");
        assert!(refused, "a FIFO was opened");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
