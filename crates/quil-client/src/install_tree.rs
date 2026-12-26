//! The host's install tree stays root's. qclient, run as root, installs and
//! checks releases under the install root by path, so whoever can write a
//! directory there can replace what root runs. The Go client gave the node
//! release tree to the operator's account; before each install or update
//! step qclient takes it back: the install root, `bin/`, its release type
//! directories and their version directories.
//!
//! Any of these may be a link, which keeps releases on another disk. Each
//! is reached by walking its path from `/`, links included, through
//! directories that only root can write, and changed through its
//! descriptor, from the top down: once a directory is root's, no one else
//! can swap what is in it. Files keep their owner: a release binary another
//! account owns is never used ([`is_own_file`]), but fetched again.

use std::fs::File;
use std::path::{Path, PathBuf};

use quil_config::release_source::Stat;

use crate::system;

/// Reads the `(owner uid, mode)` of the open directory at a path.
type DirStat<'a> = &'a dyn Fn(&Path, &File) -> std::io::Result<(u32, u32)>;

/// How the tree's directories are read and taken back, so a test sets
/// owners without root.
#[derive(Clone, Copy)]
pub(crate) struct Access<'a> {
    pub stat: DirStat<'a>,
    /// The `(owner uid, mode)` of what is at a path; of a link, its own.
    pub lstat: Stat<'a>,
    /// Give the open directory at a path to root.
    pub give_root: &'a dyn Fn(&Path, &File) -> std::io::Result<()>,
    /// The home directory of an owner uid in the user database.
    pub home_of: &'a dyn Fn(u32) -> Option<PathBuf>,
}

/// [`Access`] to this host's tree when run as root; none otherwise, as no
/// other account can take a directory back.
#[cfg(unix)]
pub(crate) fn as_root() -> Option<Access<'static>> {
    use std::os::unix::fs::MetadataExt;
    system::is_root().then_some(Access {
        stat: &|_, dir| dir.metadata().map(|meta| (meta.uid(), meta.mode())),
        lstat: &|path| std::fs::symlink_metadata(path).map(|meta| (meta.uid(), meta.mode())),
        give_root: &|_, dir| std::os::unix::fs::fchown(dir, Some(0), Some(0)),
        home_of: &system::home_of,
    })
}

/// Off unix no directory has an owner to check.
#[cfg(not(unix))]
pub(crate) fn as_root() -> Option<Access<'static>> {
    None
}

/// Whether only root and the account `me` can write what has this `(owner
/// uid, mode)`.
fn own_only((uid, mode): (u32, u32), me: u32) -> bool {
    (uid == 0 || uid == me) && mode & 0o022 == 0
}

/// Whether only root can write what has this `(owner uid, mode)`.
#[cfg(unix)]
fn root_only(found: (u32, u32)) -> bool {
    own_only(found, 0)
}

/// Where `path` leads, links resolved, if only root can write that and
/// every directory above it (`stat` reads each one's owner and mode).
pub(crate) fn root_only_path(path: &Path, stat: Stat) -> Option<PathBuf> {
    own_path(path, 0, stat)
}

/// [`root_only_path`], where the account `me` may write too.
pub(crate) fn own_path(path: &Path, me: u32, stat: Stat) -> Option<PathBuf> {
    let real = std::fs::canonicalize(path).ok()?;
    let own = |p: &Path| stat(p).is_ok_and(|found| own_only(found, me));
    let safe = real.ancestors().all(own);
    safe.then_some(real)
}

/// Whether the release binary at `path` is a regular file, not a link,
/// that only root or this process's account can write (`stat` reads its
/// owner and mode): any other may change after its signatures were checked,
/// so it is neither run nor kept as verified.
pub(crate) fn is_own_file(path: &Path, stat: Stat) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
        && stat(path).is_ok_and(|found| own_only(found, system::euid()))
}

/// Take back the install root `root`, created if absent, after checking
/// that only root can write the directories above it.
#[cfg(unix)]
pub(crate) fn take_root(root: &Path, access: Access) -> anyhow::Result<()> {
    if !take_dir(root, false, access)? {
        system::ensure_install_dir(root)?;
    }
    Ok(())
}

/// Off unix there are no owners to set.
#[cfg(not(unix))]
pub(crate) fn take_root(_root: &Path, _access: Access) -> anyhow::Result<()> {
    Ok(())
}

/// Take back `<root>/bin`, its release type directories and, with
/// `versions`, the version directories in them, skipping any that is
/// absent. [`take_root`] goes first.
#[cfg(unix)]
pub(crate) fn take_bin(root: &Path, versions: bool, access: Access) -> anyhow::Result<()> {
    let bin = root.join("bin");
    if !take_dir(&bin, true, access)? || !versions {
        return Ok(());
    }
    for release_type in [system::RELEASE_TYPE_NODE, system::RELEASE_TYPE_QCLIENT] {
        let path = bin.join(release_type);
        if !take_dir(&path, true, access)? {
            continue;
        }
        let failed = |e: std::io::Error| anyhow::anyhow!("read {}: {e}", path.display());
        for entry in std::fs::read_dir(&path).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let name = entry.file_name();
            let is_version = name
                .to_str()
                .is_some_and(crate::release::is_release_version);
            if is_version && entry.path().is_dir() {
                take_dir(&entry.path(), true, access)?;
            }
        }
    }
    Ok(())
}

/// Off unix there are no owners to set.
#[cfg(not(unix))]
pub(crate) fn take_bin(_root: &Path, _versions: bool, _access: Access) -> anyhow::Result<()> {
    Ok(())
}

/// Take back the tree's directory at `path`, which may be a link; returns
/// whether it exists. Refused, each with what clears it:
/// - its owner's home directory, reached through a link: root's, it would
///   lock that account out. This goes first, as what clears the other cases
///   could copy that home or lead root to take it;
/// - a directory on the way that another account can write: it is not the
///   tree's, so qclient does not change it ([`clear_open`]);
/// - a link to nothing, such as a disk that is not mounted;
/// - another account's link to a directory that is not root's: root would
///   take a directory that account chose, which may be a third one's.
#[cfg(unix)]
fn take_dir(path: &Path, holds_releases: bool, access: Access) -> anyhow::Result<bool> {
    let walk = walk(path, access)?;
    let is_link = std::fs::read_link(path).is_ok();
    if let (Some((dir, owner)), Some(first)) = (&walk.dir, walk.links.first()) {
        if !root_only(*owner) && is_home(&walk.at, dir, owner.0, access)? {
            anyhow::bail!(
                "{} leads through the link {} to {}, the home directory of its owner (uid {}): \
                 made root's, it would lock that account out, so qclient does not install there. \
                 Stop the node, move qclient's files from there into a directory that only root \
                 can write, link {} to that directory and retry",
                path.display(),
                if is_link { path } else { first }.display(),
                walk.at.display(),
                owner.0,
                path.display()
            );
        }
    }
    if !walk.open.is_empty() {
        let found: Vec<String> = walk
            .open
            .iter()
            .map(|(dir, uid, mode)| {
                let mode = mode & 0o7777;
                format!("{} (owner uid {uid}, mode {mode:o})", dir.display())
            })
            .collect();
        anyhow::bail!(
            "{} must be owned by root and writable only by root: qclient installs under {} as \
             root; {} and retry",
            found.join(", "),
            path.display(),
            clear_open(path, holds_releases, is_link, &walk)
        );
    }
    let Some((dir, owner)) = walk.dir else {
        if is_link {
            anyhow::bail!(
                "{} links to {}, which does not exist: mount the disk it is on, or, if it is on \
                 none, run 'sudo mkdir -p {}' and retry",
                path.display(),
                walk.at.display(),
                shell_word(&walk.at)
            );
        }
        return Ok(false);
    };
    if !root_only(owner) && !walk.foreign_links.is_empty() {
        anyhow::bail!(
            "{} leads to {}, which another account can write, through a link that is not root's; \
             if root may take that directory, run 'sudo chown -h root {}' and retry",
            path.display(),
            walk.at.display(),
            shell_words(&walk.foreign_links)
        );
    }
    take_back(&walk.at, &dir, access)?;
    Ok(true)
}

/// Whether the open directory `dir`, at `path`, is the home directory of its
/// owner `uid`, however the user database spells it. One that is not there
/// is not `dir`; one that cannot be read for another reason may be.
#[cfg(unix)]
fn is_home(path: &Path, dir: &File, uid: u32, access: Access) -> anyhow::Result<bool> {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    let Some(home) = (access.home_of)(uid) else {
        return Ok(false);
    };
    match is_at(dir, &home) {
        Err(e) if !matches!(e.kind(), NotFound | NotADirectory) => anyhow::bail!(
            "cannot tell whether {} is the home directory of its owner (uid {uid}): stat {}: {e}",
            path.display(),
            home.display()
        ),
        same => Ok(same.unwrap_or(false)),
    }
}

/// Whether `path` leads to the open directory `dir`.
#[cfg(unix)]
fn is_at(dir: &File, path: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let (found, dir) = (std::fs::metadata(path)?, dir.metadata()?);
    Ok(found.dev() == dir.dev() && found.ino() == dir.ino())
}

/// What clears the directories on the `walk` to `path` that another account
/// can write. Only those that hold `path` itself, such as `/var`, are given
/// to root by a printed command. One that a link leads through may be an
/// account's home, which that account and its node could no longer read:
/// - `path` links there and `holds_releases` alone: a copy replaces the
///   link. The command starts over when it is run again, as a copy onto a
///   partial one would write through the links in it, and fails before the
///   swap once the link is replaced;
/// - the install root links there: it may hold a running node's store, so
///   where to move it is the operator's choice;
/// - the link leads to nothing: it can go.
#[cfg(unix)]
fn clear_open(path: &Path, holds_releases: bool, is_link: bool, walk: &Walk) -> String {
    let link = shell_word(path);
    let holds_path = walk.open.iter().all(|(dir, ..)| path.starts_with(dir));
    if holds_path && !is_link {
        let dirs = shell_words(walk.open.iter().map(|(dir, ..)| dir));
        return format!("run 'sudo chown root {dirs} && sudo chmod go-w {dirs}'");
    }
    if holds_path || !is_link {
        return "give that back to root".to_string();
    }
    if walk.dir.is_none() {
        return format!(
            "{} links through there to {}, which does not exist: mount the disk it is on, or, if \
             it is on none, run 'sudo rm {link}'",
            path.display(),
            walk.at.display()
        );
    }
    if !holds_releases {
        return format!(
            "{} links through there: stop the node, move {} into a directory that only root can \
             write, link {} to its new place",
            path.display(),
            walk.at.display(),
            path.display()
        );
    }
    let copy = shell_word(&with_suffix(path, ".qclient-copy"));
    format!(
        "run 'sudo rm -rf {copy} && sudo cp -a {} {copy} && sudo rm -f {link} && sudo mv {copy} \
         {link}'",
        shell_word(&walk.at)
    )
}

/// `path` with `suffix` added to its last name.
#[cfg(unix)]
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// `path` as one word of a shell command, in double quotes if it needs any.
pub(crate) fn shell_word(path: &Path) -> String {
    let path = path.display().to_string();
    let plain = |c: char| c.is_alphanumeric() || "/._-+:@%,=".contains(c);
    if path.chars().all(plain) {
        return path;
    }
    let mut word = String::from('"');
    for c in path.chars() {
        if "\"\\$`".contains(c) {
            word.push('\\');
        }
        word.push(c);
    }
    word + "\""
}

/// [`shell_word`] of each of `paths`, separated by spaces.
#[cfg(unix)]
fn shell_words<'a>(paths: impl IntoIterator<Item = &'a PathBuf>) -> String {
    let words: Vec<String> = paths.into_iter().map(|path| shell_word(path)).collect();
    words.join(" ")
}

/// What [`walk`] found on the way to a path.
#[cfg(unix)]
struct Walk {
    /// Where the path leads, links resolved; past the first directory that
    /// does not exist, as the path spells it.
    at: PathBuf,
    /// The directory there, open, and its `(owner uid, mode)`; `None` when
    /// it does not exist.
    dir: Option<(File, (u32, u32))>,
    /// Each directory on the way that another account can write, with its
    /// owner uid and mode.
    open: Vec<(PathBuf, u32, u32)>,
    /// The links followed, in order.
    links: Vec<PathBuf>,
    /// Those of them that another account owns.
    foreign_links: Vec<PathBuf>,
}

/// Walk the absolute `path` from `/`, following links and noting each
/// directory above its end that another account can write. When there is
/// none, only root can change where the path leads.
#[cfg(unix)]
fn walk(path: &Path, access: Access) -> anyhow::Result<Walk> {
    use std::ffi::OsString;
    use std::os::unix::fs::OpenOptionsExt;
    /// Links followed before the path counts as a loop, as Linux does.
    const MAX_LINKS: usize = 40;
    let parts = |path: &Path| -> Vec<OsString> {
        let parts = path.components().map(|c| c.as_os_str().to_owned());
        parts.rev().collect()
    };
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    let mut left = parts(path);
    let mut walk = Walk {
        at: PathBuf::from("/"),
        dir: None,
        open: Vec::new(),
        links: Vec::new(),
        foreign_links: Vec::new(),
    };
    loop {
        let at = walk.at.clone();
        let dir = options
            .open(&at)
            .map_err(|e| anyhow::anyhow!("open directory {}: {e}", at.display()))?;
        let owner =
            (access.stat)(&at, &dir).map_err(|e| anyhow::anyhow!("stat {}: {e}", at.display()))?;
        let Some(part) = left.pop() else {
            walk.dir = Some((dir, owner));
            return Ok(walk);
        };
        if !root_only(owner) && !walk.open.iter().any(|(seen, ..)| *seen == at) {
            walk.open.push((at.clone(), owner.0, owner.1));
        }
        if part == ".." {
            walk.at.pop();
            continue;
        }
        let next = at.join(&part);
        let meta = match std::fs::symlink_metadata(&next) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                walk.at = next;
                walk.at.extend(left.iter().rev());
                return Ok(walk);
            }
            Err(e) => anyhow::bail!("stat {}: {e}", next.display()),
        };
        if meta.is_symlink() {
            walk.links.push(next.clone());
            if walk.links.len() > MAX_LINKS {
                anyhow::bail!("too many links on the way to {}", path.display());
            }
            let (uid, _) = (access.lstat)(&next)
                .map_err(|e| anyhow::anyhow!("stat {}: {e}", next.display()))?;
            if uid != 0 {
                walk.foreign_links.push(next.clone());
            }
            let target = std::fs::read_link(&next)
                .map_err(|e| anyhow::anyhow!("read link {}: {e}", next.display()))?;
            left.extend(parts(&target));
        } else if meta.is_dir() {
            walk.at = next;
        } else {
            // What a link names may be any file of the host's: not moved.
            if !std::fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_symlink()) {
                anyhow::bail!(
                    "{} leads to {}, which is not a directory; link it to one and retry",
                    path.display(),
                    next.display()
                );
            }
            let mut old = with_suffix(&next, ".old");
            while std::fs::symlink_metadata(&old).is_ok() {
                old = with_suffix(&old, ".old");
            }
            anyhow::bail!(
                "{} is not a directory, and qclient needs one there; run 'sudo mv {} {}' and \
                 retry",
                next.display(),
                shell_word(&next),
                shell_word(&old)
            );
        }
    }
}

/// Make the open directory `dir`, at `path`, root's unless only root can
/// write it already, and fail if another account still can. Its mode gets
/// no wider than it was, but for the search right that the node's account
/// needs to run a release below it.
#[cfg(unix)]
fn take_back(path: &Path, dir: &File, access: Access) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let stat =
        || (access.stat)(path, dir).map_err(|e| anyhow::anyhow!("stat {}: {e}", path.display()));
    let (uid, mode) = stat()?;
    if root_only((uid, mode)) {
        return Ok(());
    }
    let given = match uid {
        0 => Ok(()),
        _ => (access.give_root)(path, dir),
    };
    let closed = std::fs::Permissions::from_mode((mode | 0o711) & 0o755);
    let taken = given.and_then(|()| dir.set_permissions(closed));
    let (now_uid, now_mode) = stat()?;
    if taken.is_err() || !root_only((now_uid, now_mode)) {
        anyhow::bail!(
            "{} stays writable by another account (owner uid {now_uid}, mode {:o}), so root does \
             not install in it: {}",
            path.display(),
            now_mode & 0o7777,
            not_taken(taken.err())
        );
    }
    println!(
        "Took {} back to root: another account could write it (owner uid {uid}, mode {:o})",
        path.display(),
        mode & 0o7777
    );
    Ok(())
}

/// Why root could not take a directory back, from the `error` it got, and
/// what to change: the same chown by hand would fail too.
#[cfg(unix)]
fn not_taken(error: Option<std::io::Error>) -> String {
    use std::io::ErrorKind::{PermissionDenied, ReadOnlyFilesystem};
    match error {
        Some(e) if e.kind() == ReadOnlyFilesystem => {
            "its file system is mounted read-only; remount it writable and retry".to_string()
        }
        Some(e) if e.kind() != PermissionDenied => e.to_string(),
        _ => "root may not change its owner here, as it runs without CAP_CHOWN (a container) or \
              the file system keeps its own owners (a network mount that squashes root, a disk \
              without unix owners); allow that, or keep the install tree on a local disk"
            .to_string(),
    }
}

/// Remove what another account put at the lock path `lock`, in the install
/// root, which [`take_root`] took back: whoever can open the file can hold
/// its lock for good. The next run to open the path creates root's own,
/// which nothing removes, so two runs never hold different files.
///
/// Two runs may find the same foreign file. Each removes it only under a
/// second lock, and only if it is still there then: else the slower one
/// would remove the lock that the faster one created and holds.
#[cfg(unix)]
pub(crate) fn clear_foreign_lock(lock: &Path, access: Access) -> anyhow::Result<()> {
    if !is_foreign_lock(lock, access)? {
        return Ok(());
    }
    let Some(_replacing) = lock_replacement(lock, access)? else {
        return Ok(());
    };
    let is_dir = std::fs::symlink_metadata(lock).is_ok_and(|meta| meta.is_dir());
    if !is_foreign_lock(lock, access)? || is_dir {
        return Ok(()); // replaced by another run, or refused when opened
    }
    std::fs::remove_file(lock).map_err(|e| anyhow::anyhow!("remove {}: {e}", lock.display()))?;
    println!(
        "Replaced {}: another account could hold it and stop every update",
        lock.display()
    );
    Ok(())
}

/// Off unix there are no owners to check.
#[cfg(not(unix))]
pub(crate) fn clear_foreign_lock(_lock: &Path, _access: Access) -> anyhow::Result<()> {
    Ok(())
}

/// Whether something is at `lock` other than a regular file that only root
/// can open.
#[cfg(unix)]
fn is_foreign_lock(lock: &Path, access: Access) -> anyhow::Result<bool> {
    let found = std::fs::symlink_metadata(lock)
        .and_then(|meta| (access.lstat)(lock).map(|owner| (meta.is_file(), owner)));
    match found {
        Ok((is_file, (uid, mode))) => Ok(!is_file || uid != 0 || mode & 0o077 != 0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => anyhow::bail!("stat {}: {e}", lock.display()),
    }
}

/// The lock held while a foreign file at `lock` is replaced: the first of
/// `<lock>.1`, `<lock>.2`, ... that is not foreign itself, created if
/// absent. Only root can write their directory now, so no name turns
/// foreign any more, none is ever removed, and every run takes the same.
/// Only another replacement can hold it, so this waits for its end.
///
/// `None` on a file system that does not keep a new file's owner and mode:
/// a new lock there would count as foreign in each run, which would remove
/// the one another run holds.
#[cfg(unix)]
fn lock_replacement(lock: &Path, access: Access) -> anyhow::Result<Option<File>> {
    let mut number = 1u32;
    loop {
        let path = with_suffix(lock, &format!(".{number}"));
        if is_foreign_lock(&path, access)? {
            number += 1;
            continue;
        }
        let file = crate::commands::node::lifecycle::open_lock(&path)?;
        if is_foreign_lock(&path, access)? {
            let _ = std::fs::remove_file(&path);
            return Ok(None);
        }
        file.lock()
            .map_err(|e| anyhow::anyhow!("lock {}: {e}", path.display()))?;
        return Ok(Some(file));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::commands::node::lifecycle::lock_install_tree;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    const OPERATOR: u32 = 1000;
    /// The install tree's directories, each of which may be a link.
    const DIRS: [&str; 5] = ["", "bin", "bin/node", "bin/qclient", "bin/node/2.1.0.25"];

    /// An install tree in a temporary directory, its owners faked: those
    /// in `owners`, by inode, as listed, everything else root's. Modes are
    /// real below the temporary directory; that one and those above it are
    /// root's with the mode `above`.
    struct Tree {
        _tmp: tempfile::TempDir,
        base: PathBuf,
        root: PathBuf,
        owners: RefCell<BTreeMap<u64, u32>>,
        above: Cell<u32>,
        /// The directories given to root, in order.
        given: RefCell<Vec<PathBuf>>,
        /// The error that giving a directory to root gets.
        refuse: Cell<Option<i32>>,
        /// The user database: each uid's home directory.
        homes: RefCell<BTreeMap<u32, PathBuf>>,
    }

    impl Tree {
        fn new() -> Self {
            let tmp = tempfile::TempDir::new().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            Self {
                _tmp: tmp,
                root: base.join("quilibrium"),
                base,
                owners: RefCell::default(),
                above: Cell::new(0o755),
                given: RefCell::default(),
                refuse: Cell::default(),
                homes: RefCell::default(),
            }
        }

        fn set_owner(&self, path: &Path, uid: u32) {
            let inode = std::fs::symlink_metadata(path).unwrap().ino();
            self.owners.borrow_mut().insert(inode, uid);
        }

        /// Create the directory `path` and those above it, root's and 0755;
        /// itself `uid`'s with `mode`.
        fn dir(&self, path: &Path, uid: u32, mode: u32) {
            let above: Vec<&Path> = path.ancestors().collect();
            for dir in above.into_iter().rev().filter(|dir| !dir.exists()) {
                std::fs::create_dir(dir).unwrap();
                set_mode(dir, 0o755);
            }
            set_mode(path, mode);
            self.set_owner(path, uid);
        }

        /// Link `link` to `target`, the link being `uid`'s.
        fn link(&self, link: &Path, target: &Path, uid: u32) {
            self.dir(link.parent().unwrap(), 0, 0o755);
            symlink(target, link).unwrap();
            self.set_owner(link, uid);
        }

        fn owner_mode(&self, path: &Path, meta: &std::fs::Metadata) -> (u32, u32) {
            if path == self.base || !path.starts_with(&self.base) {
                return (0, 0o40000 | self.above.get());
            }
            let owner = self.owners.borrow().get(&meta.ino()).copied();
            (owner.unwrap_or(0), meta.mode())
        }

        fn lstat(&self, path: &Path) -> std::io::Result<(u32, u32)> {
            Ok(self.owner_mode(path, &std::fs::symlink_metadata(path)?))
        }

        fn lock_path(&self) -> PathBuf {
            self.root.join(".auto-update.lock")
        }

        /// Lock the tree as root.
        fn lock(&self) -> anyhow::Result<File> {
            self.lock_with(&|path| self.lstat(path))
        }

        /// [`Self::lock`], reading what is at a path with `lstat`.
        fn lock_with(&self, lstat: Stat) -> anyhow::Result<File> {
            let access = Access {
                stat: &|path, dir| Ok(self.owner_mode(path, &dir.metadata()?)),
                lstat,
                give_root: &|path, dir| {
                    if let Some(code) = self.refuse.get() {
                        return Err(std::io::Error::from_raw_os_error(code));
                    }
                    self.owners.borrow_mut().insert(dir.metadata()?.ino(), 0);
                    self.given.borrow_mut().push(path.to_path_buf());
                    Ok(())
                },
                home_of: &|uid| self.homes.borrow().get(&uid).cloned(),
            };
            lock_install_tree(&self.lock_path(), true, Some(access))
        }

        /// Assert that `result` refuses, and that `home` stays the
        /// operator's with `home_mode`.
        fn assert_home_kept(&self, home: &Path, home_mode: u32, result: &anyhow::Result<File>) {
            let owner = self.lstat(home).unwrap();
            assert_eq!(
                (owner.0, owner.1 & 0o7777),
                (OPERATOR, home_mode),
                "linked_home_taken: {result:?}"
            );
            assert!(result.is_err(), "linked_home_accepted");
        }

        /// Run the command that `error` prints, then retry.
        fn retry_after_command(&self, error: &anyhow::Error) -> anyhow::Result<File> {
            let command = printed_command(error).unwrap_or_else(|| panic!("{error}"));
            assert!(self.run(&command, ""), "command_fails: {command}");
            self.lock()
        }

        /// Run `command` after the shell text `before`; returns whether it
        /// succeeds. Its owner and mode changes apply to this tree's owners.
        fn run(&self, command: &str, before: &str) -> bool {
            let log = self.base.join("commands.log");
            let script = format!(
                "umask 022\n\
                 sudo() {{ \"$@\"; }}\n\
                 chown() {{ printf '%s\\n' chown \"$@\" >> \"$LOG\"; }}\n\
                 chmod() {{ printf '%s\\n' chmod \"$@\" >> \"$LOG\"; }}\n\
                 {before}\n\
                 {command}\n"
            );
            let status = std::process::Command::new("sh")
                .args(["-c", &script])
                .env("LOG", &log)
                .status()
                .unwrap();
            let mut tool = "";
            let words = std::fs::read_to_string(&log).unwrap_or_default();
            for word in words.lines() {
                let path = Path::new(word);
                if word == "chown" || word == "chmod" {
                    tool = word;
                } else if !path.is_absolute() {
                    continue;
                } else if path == self.base || !path.starts_with(&self.base) {
                    self.above.set(0o755);
                } else if tool == "chown" {
                    self.set_owner(path, 0);
                } else {
                    set_mode(path, mode(path) & !0o022);
                }
            }
            let _ = std::fs::remove_file(&log);
            status.success()
        }
    }

    /// The command that `error` prints, if it prints one.
    fn printed_command(error: &anyhow::Error) -> Option<String> {
        let error = error.to_string();
        let command = error.split_once("run '")?.1;
        Some(command.split_once("' and retry")?.0.to_string())
    }

    /// The path of `rel` under `root`; `root` for an empty one.
    fn under(root: &Path, rel: &str) -> PathBuf {
        match rel {
            "" => root.to_path_buf(),
            _ => root.join(rel),
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().mode() & 0o7777
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The Go client gave the node release tree to the operator: it is
    /// root's again, 0755, from the top down, before anything is installed;
    /// what is not a release directory keeps its owner.
    #[test]
    fn a_tree_another_account_owns_is_taken_back() {
        let tree = Tree::new();
        let dirs = ["", "bin", "bin/node", "bin/node/2.1.0.25"].map(|d| under(&tree.root, d));
        let notes = tree.root.join("bin/node/notes");
        for dir in dirs.iter().chain([&notes]) {
            tree.dir(dir, OPERATOR, 0o775);
        }
        let held = tree.lock();
        assert_eq!(*tree.given.borrow(), dirs, "tree_not_taken_back: {held:?}");
        for dir in &dirs {
            assert_eq!(mode(dir), 0o755, "{}", dir.display());
        }
        assert_eq!(mode(&notes), 0o775);
        drop(held.unwrap());
        assert!(tree.lock_path().is_file());
        tree.given.borrow_mut().clear();
        drop(tree.lock().unwrap());
        assert!(tree.given.borrow().is_empty(), "a tree of root's is kept");
    }

    /// An operator keeps releases on another disk behind a link root made:
    /// it is followed, and what it links taken back as any directory here.
    #[test]
    fn a_link_to_another_disk_is_followed() {
        for rel in DIRS {
            let tree = Tree::new();
            let target = under(&tree.base.join("disk"), rel);
            tree.dir(&target, OPERATOR, 0o775);
            let link = under(&tree.root, rel);
            tree.link(&link, &target, 0);
            let held = tree.lock();
            assert!(held.is_ok(), "link_in_tree_refused: {rel:?}: {held:?}");
            assert_eq!(*tree.given.borrow(), [target.clone()], "{rel:?}");
            assert_eq!(mode(&target), 0o755, "{rel:?}");
            assert_eq!(std::fs::read_link(&link).unwrap(), target);
        }
    }

    /// Another account's link in the tree, planted while the tree was its
    /// own, may name a third account's directory: root does not take that
    /// one until root owns the link. One to a directory of root's is
    /// followed, as the Go client gave the operator such links too.
    #[test]
    fn a_planted_link_takes_no_other_directory() {
        for rel in DIRS {
            let tree = Tree::new();
            let target = under(&tree.base.join("disk"), rel);
            tree.dir(&target, OPERATOR + 1, 0o700);
            tree.link(&under(&tree.root, rel), &target, OPERATOR);
            let result = tree.lock();
            assert!(
                tree.given.borrow().is_empty() && mode(&target) == 0o700,
                "planted_link_followed: {rel:?}: {result:?}"
            );
            let retry = tree.retry_after_command(&result.unwrap_err());
            assert!(retry.is_ok(), "{rel:?}: {retry:?}");
            assert_eq!(*tree.given.borrow(), [target], "{rel:?}");

            let tree = Tree::new();
            let target = under(&tree.base.join("disk"), rel);
            tree.dir(&target, 0, 0o755);
            tree.link(&under(&tree.root, rel), &target, OPERATOR);
            let held = tree.lock();
            assert!(held.is_ok(), "{rel:?}: {held:?}");
        }
    }

    /// A link through directories another account can write is refused, as
    /// that account can swap what it leads to. The printed command makes
    /// the retry pass: a copy of the releases replaces a link in the tree.
    #[test]
    fn a_link_through_another_accounts_directory_is_refused() {
        for rel in &DIRS[1..] {
            let tree = Tree::new();
            let disk = tree.base.join("op $disk");
            tree.dir(&disk, OPERATOR, 0o775);
            let mid = disk.join("mid");
            tree.dir(&mid, OPERATOR, 0o755);
            let target = under(&mid.join("quil"), rel);
            tree.dir(&target, OPERATOR, 0o775);
            std::fs::write(target.join("kept"), "kept").unwrap();
            let link = under(&tree.root, rel);
            tree.link(&link, &target, OPERATOR);
            let result = tree.lock();
            assert!(result.is_err(), "open_link_path_accepted: {rel:?}");
            assert!(tree.given.borrow().is_empty(), "{rel:?}");
            let retry = tree.retry_after_command(&result.unwrap_err());
            assert!(retry.is_ok(), "{rel:?}: {retry:?}");
            assert_eq!(std::fs::read(link.join("kept")).unwrap(), b"kept");
            assert!(target.join("kept").exists(), "{rel:?}: moved");
            assert!(std::fs::read_link(&link).is_err(), "{rel:?}: link kept");
            assert_eq!(tree.lstat(&disk).unwrap().0, OPERATOR, "{rel:?}");
        }
    }

    /// A link, whoever owns it, leads to an account's home: root does not
    /// take that, and no command is printed, as it would copy the home or
    /// give it away. Moving the releases out and linking there clears it.
    #[test]
    fn a_link_to_an_accounts_home_is_refused() {
        for rel in &DIRS[..3] {
            for home_mode in [0o700, 0o755, 0o775] {
                for link_owner in [0, OPERATOR, OPERATOR + 1] {
                    let tree = Tree::new();
                    let home = tree.base.join("home/op");
                    tree.dir(&home, OPERATOR, home_mode);
                    tree.homes.borrow_mut().insert(OPERATOR, home.clone());
                    let link = under(&tree.root, rel);
                    tree.link(&link, &home, link_owner);
                    let result = tree.lock();
                    tree.assert_home_kept(&home, home_mode, &result);
                    let err = result.unwrap_err().to_string();
                    assert!(!err.contains("sudo"), "home_command: {err}");
                    for named in [&link, &home] {
                        assert!(err.contains(&named.display().to_string()), "{err}");
                    }
                    assert!(err.contains("uid 1000"), "{err}");

                    let moved = tree.base.join("srv");
                    tree.dir(&moved, 0, 0o755);
                    std::fs::remove_file(&link).unwrap();
                    tree.link(&link, &moved, 0);
                    let retry = tree.lock();
                    assert!(retry.is_ok(), "{rel:?}: {retry:?}");
                }
            }
        }
    }

    /// The user database may spell a home through a link, such as `/home`
    /// on another disk, and a link above the tree's directory may lead to
    /// the home too.
    #[test]
    fn a_home_behind_a_linked_parent_is_refused() {
        let tree = Tree::new();
        let home = tree.base.join("disk/home/op");
        tree.dir(&home, OPERATOR, 0o700);
        tree.link(&tree.base.join("home"), &tree.base.join("disk/home"), 0);
        let spelled = tree.base.join("home/op");
        tree.homes.borrow_mut().insert(OPERATOR, spelled.clone());
        for target in [&home, &spelled] {
            tree.link(&tree.root, target, 0);
            tree.assert_home_kept(&home, 0o700, &tree.lock());
            std::fs::remove_file(&tree.root).unwrap();
        }

        let tree = Tree::new();
        let home = tree.base.join("disk/bin");
        tree.dir(&home, OPERATOR, 0o700);
        tree.homes.borrow_mut().insert(OPERATOR, home.clone());
        tree.link(&tree.root, &tree.base.join("disk"), 0);
        tree.assert_home_kept(&home, 0o700, &tree.lock());
    }

    /// Below a directory another account can write, a home gets the home's
    /// refusal: the other one's command would copy all of it.
    #[test]
    fn a_home_below_an_open_directory_is_not_copied() {
        let tree = Tree::new();
        tree.dir(&tree.base.join("users"), OPERATOR, 0o775);
        let home = tree.base.join("users/op");
        tree.dir(&home, OPERATOR, 0o700);
        tree.homes.borrow_mut().insert(OPERATOR, home.clone());
        tree.link(&tree.root.join("bin"), &home, 0);
        let result = tree.lock();
        tree.assert_home_kept(&home, 0o700, &result);
        let err = result.unwrap_err();
        assert!(printed_command(&err).is_none(), "home_copied: {err}");
    }

    /// A home that cannot be read may be the linked directory: refused.
    #[test]
    fn an_unreadable_home_is_not_ruled_out() {
        let tree = Tree::new();
        let disk = tree.base.join("disk");
        tree.dir(&disk, OPERATOR, 0o700);
        tree.link(&tree.root, &disk, 0);
        let home = tree.base.join("loop");
        symlink(&home, &home).unwrap();
        tree.homes.borrow_mut().insert(OPERATOR, home);
        let result = tree.lock();
        assert!(result.is_err(), "unread_home_passed");
        assert!(tree.given.borrow().is_empty(), "{result:?}");
    }

    /// Not refused as a home: a linked disk of an account whose home is
    /// elsewhere or missing, a service account's home that is the tree's own
    /// directory, and a home that only root can write.
    #[test]
    fn a_directory_that_is_no_linked_home_is_taken() {
        for home in ["home/op", "missing", "file/op"] {
            let tree = Tree::new();
            tree.dir(&tree.base.join("home/op"), OPERATOR, 0o700);
            std::fs::write(tree.base.join("file"), "").unwrap();
            tree.homes
                .borrow_mut()
                .insert(OPERATOR, tree.base.join(home));
            let disk = tree.base.join("disk");
            tree.dir(&disk, OPERATOR, 0o775);
            tree.link(&tree.root, &disk, 0);
            let held = tree.lock();
            assert!(held.is_ok(), "linked_disk_refused: {home}: {held:?}");
            assert_eq!(*tree.given.borrow(), [disk], "{home}");
        }

        let tree = Tree::new();
        tree.dir(&tree.root, OPERATOR, 0o755);
        tree.homes.borrow_mut().insert(OPERATOR, tree.root.clone());
        let held = tree.lock();
        assert!(held.is_ok(), "unlinked_home_refused: {held:?}");
        assert_eq!(*tree.given.borrow(), [tree.root.clone()]);

        let tree = Tree::new();
        let home = tree.base.join("root");
        tree.dir(&home, 0, 0o700);
        tree.homes.borrow_mut().insert(0, home.clone());
        tree.link(&tree.root, &home, 0);
        let held = tree.lock();
        assert!(held.is_ok(), "roots_home_refused: {held:?}");
    }

    /// Inode numbers repeat between file systems: the same one on another
    /// device is another directory.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_directory_is_told_by_device_and_inode() {
        let (proc, sys) = (Path::new("/proc"), Path::new("/sys"));
        let inode = |path| std::fs::metadata(path).unwrap().ino();
        assert_eq!(inode(proc), inode(sys), "both are 1 on Linux");
        let dir = File::open(proc).unwrap();
        assert!(is_at(&dir, proc).unwrap());
        assert!(!is_at(&dir, sys).unwrap(), "device_ignored");
    }

    /// The install root, or a link in the tree to a disk not mounted, leads
    /// through an operator's home. Clearing that leaves the home the
    /// operator's, with its mode: root's and 0700, it would lock them and
    /// their node out of it.
    #[test]
    fn a_home_that_a_link_leads_through_stays_its_owners() {
        for home_mode in [0o700, 0o755] {
            for (rel, exists) in [("", true), ("", false), ("bin", false), ("bin/node", false)] {
                let tree = Tree::new();
                let home = tree.base.join("home/op");
                tree.dir(&home, OPERATOR, home_mode);
                let target = home.join("quil");
                if exists {
                    tree.dir(&target, OPERATOR, 0o755);
                    std::fs::write(target.join("config"), "kept").unwrap();
                }
                let link = under(&tree.root, rel);
                tree.link(&link, &target, 0);
                let err = tree.lock().unwrap_err();
                let command = printed_command(&err);
                if let Some(command) = &command {
                    tree.run(command, "");
                }
                let owner = tree.lstat(&home).unwrap();
                assert_eq!(
                    (owner.0, owner.1 & 0o7777),
                    (OPERATOR, home_mode),
                    "home_taken: {rel:?}: {err}"
                );
                if exists {
                    // What the text says: move it, link the root there.
                    assert!(command.is_none(), "{err}");
                    assert!(err.to_string().contains("stop the node"), "{err}");
                    let moved = tree.base.join("srv");
                    std::fs::rename(&target, &moved).unwrap();
                    std::fs::remove_file(&link).unwrap();
                    tree.link(&link, &moved, 0);
                }
                let retry = tree.lock();
                assert!(retry.is_ok(), "{rel:?}: {retry:?}");
                assert_eq!(link.join("config").exists(), exists);
                assert_eq!(tree.lstat(&home).unwrap().0, OPERATOR);
            }
        }
    }

    /// The command that replaces a link by a copy stops half-way, in the
    /// copy or just before the swap. Run again it ends in the whole tree,
    /// and writes nowhere else: a link copied by the first run, with a file
    /// in its place since, would lead root to a file of the host's. Once
    /// more, it leaves the tree as it is.
    #[test]
    fn a_copy_stopped_half_way_starts_over() {
        let in_copy = "cp() {\n\
                       for copy; do :; done\n\
                       command mkdir -p \"$copy\"\n\
                       printf part > \"$copy/kept\"\n\
                       ln -s \"$HOST_FILE\" \"$copy/planted\"\n\
                       printf gone > \"$copy/removed\"\n\
                       return 1\n\
                       }";
        let before_swap = "mv() { return 1; }";
        for rel in &DIRS[1..] {
            for stop in [in_copy, before_swap] {
                let tree = Tree::new();
                let home = tree.base.join("op");
                tree.dir(&home, OPERATOR, 0o700);
                let target = under(&home, rel);
                tree.dir(&target, OPERATOR, 0o755);
                for name in ["kept", "planted"] {
                    std::fs::write(target.join(name), name).unwrap();
                }
                let host_file = tree.base.join("host_file");
                std::fs::write(&host_file, "host").unwrap();
                let link = under(&tree.root, rel);
                tree.link(&link, &target, 0);
                let command = printed_command(&tree.lock().unwrap_err()).unwrap();
                let stop = format!("HOST_FILE=\"{}\"\n{stop}", host_file.display());
                assert!(!tree.run(&command, &stop), "{command}");

                let ended = tree.run(&command, "");
                let host = std::fs::read(&host_file).unwrap();
                assert_eq!(host, b"host", "written_through_link: {command}");
                assert!(ended, "stopped_command_stuck: {command}");
                let is_whole = || {
                    let read = |name| std::fs::read(link.join(name)).unwrap_or_default();
                    std::fs::read_link(&link).is_err()
                        && read("kept") == b"kept"
                        && read("planted") == b"planted"
                        && !link.join("removed").exists()
                };
                assert!(is_whole(), "partial_tree_swapped_in: {command}");
                drop(tree.lock().unwrap());
                assert!(!tree.run(&command, ""), "swapped_again: {command}");
                assert!(is_whole(), "{command}");
                drop(tree.lock().unwrap());
            }
        }
    }

    /// Taking a directory back opens it to no one but for the search right
    /// that the node's account needs.
    #[test]
    fn a_directory_taken_back_is_no_wider_than_it_was() {
        for (was, now) in [(0o700, 0o711), (0o750, 0o751), (0o2777, 0o755)] {
            let tree = Tree::new();
            let node = tree.root.join("bin/node");
            tree.dir(&node, OPERATOR, was);
            drop(tree.lock().unwrap());
            assert_eq!(mode(&node), now, "taken_back_wider: from {was:o}");
        }
    }

    /// A link to nothing is most likely to a disk that is not mounted:
    /// refused saying so, and the link is kept. One to an old version's
    /// directory stops nothing.
    #[test]
    fn a_link_to_nothing_is_refused() {
        for rel in ["", "bin", "bin/node", "bin/qclient"] {
            let tree = Tree::new();
            let link = under(&tree.root, rel);
            let target = tree.base.join("disk/quil");
            tree.link(&link, &target, 0);
            let result = tree.lock();
            assert!(
                matches!(&result, Err(e) if e.to_string().contains("mount the disk")),
                "dangling_link_unexplained: {rel:?}: {result:?}"
            );
            let retry = tree.retry_after_command(&result.unwrap_err());
            assert!(retry.is_ok(), "{rel:?}: {retry:?}");
            assert_eq!(std::fs::read_link(&link).unwrap(), target);
        }
        let tree = Tree::new();
        let link = tree.root.join("bin/node/2.1.0.24");
        tree.link(&link, &tree.base.join("gone"), 0);
        tree.lock().unwrap();
    }

    /// A file where the tree has a directory is refused, and the printed
    /// command keeps it.
    #[test]
    fn a_file_in_place_of_a_directory_is_refused() {
        for rel in ["", "bin", "bin/node"] {
            let tree = Tree::new();
            let file = under(&tree.root, rel);
            tree.dir(file.parent().unwrap(), 0, 0o755);
            std::fs::write(&file, "kept").unwrap();
            let err = tree.lock().unwrap_err();
            assert!(
                err.to_string().contains("run 'sudo mv"),
                "file_unexplained: {rel:?}: {err}"
            );
            let retry = tree.retry_after_command(&err);
            assert!(retry.is_ok(), "{rel:?}: {retry:?}");
            let old = format!("{}.old", file.display());
            assert_eq!(std::fs::read(&old).unwrap(), b"kept");

            // Another file there later: the first one stays too.
            drop(retry);
            let command = printed_command(&err).unwrap();
            assert!(!tree.run(&command, ""), "{rel:?}: directory moved");
            let _ = std::fs::remove_dir_all(&file);
            std::fs::write(&file, "second").unwrap();
            let retry = tree.retry_after_command(&tree.lock().unwrap_err());
            assert!(retry.is_ok(), "{rel:?}: {retry:?}");
            assert_eq!(std::fs::read(&old).unwrap(), b"kept", "old_file_lost");
        }
    }

    /// A link in the tree may name any file of the host's: no printed
    /// command moves that file.
    #[test]
    fn a_file_that_a_link_names_is_not_moved() {
        for rel in DIRS {
            let tree = Tree::new();
            let file = tree.base.join("host_file");
            std::fs::write(&file, "host").unwrap();
            let link = under(&tree.root, rel);
            tree.link(&link, &file, OPERATOR);
            let result = tree.lock();
            if rel == DIRS[4] {
                assert!(result.is_ok(), "no version's directory: {result:?}");
                continue;
            }
            let err = result.unwrap_err();
            if let Some(command) = printed_command(&err) {
                tree.run(&command, "");
            }
            assert!(file.exists(), "linked_file_moved: {rel:?}: {err}");
            assert!(err.to_string().contains("link it to one"), "{err}");
        }
    }

    /// A directory that root cannot take back is refused with the reason,
    /// not with the chown that just failed; once that is cleared, the retry
    /// takes it.
    #[test]
    fn a_directory_that_stays_another_accounts_is_refused() {
        for (code, cause) in [(libc::EPERM, "CAP_CHOWN"), (libc::EROFS, "read-only")] {
            let tree = Tree::new();
            let node = tree.root.join("bin/node");
            tree.dir(&node, OPERATOR, 0o775);
            tree.refuse.set(Some(code));
            let result = tree.lock();
            assert!(result.is_err(), "still_foreign_accepted: {result:?}");
            let err = result.unwrap_err().to_string();
            assert!(
                err.contains(cause) && !err.contains("sudo chown"),
                "failed_chown_advised: {err}"
            );
            tree.refuse.set(None);
            drop(tree.lock().unwrap());
            assert_eq!(*tree.given.borrow(), [node]);
        }
    }

    /// Root's own directory that its group can write needs no new owner:
    /// without CAP_CHOWN it is closed all the same.
    #[test]
    fn a_group_writable_directory_of_roots_needs_no_chown() {
        let tree = Tree::new();
        let node = tree.root.join("bin/node");
        tree.dir(&node, 0, 0o775);
        tree.refuse.set(Some(libc::EPERM));
        let held = tree.lock();
        assert!(held.is_ok(), "roots_directory_refused: {held:?}");
        assert_eq!(mode(&node), 0o755);
    }

    /// Whoever can write a directory above the install root can replace
    /// the root: refused before anything is created, naming every such
    /// directory, so one command clears it.
    #[test]
    fn an_install_root_others_can_replace_is_refused() {
        let tree = Tree::new();
        tree.above.set(0o777);
        let result = tree.lock();
        assert!(result.is_err(), "open_parent_accepted: {result:?}");
        let err = result.unwrap_err();
        assert!(err.to_string().contains("sudo chmod go-w"), "{err}");
        assert!(!tree.root.exists());
        let retry = tree.retry_after_command(&err);
        assert!(retry.is_ok(), "{retry:?}");
    }

    /// Another account's lock file, or one it can open, is replaced, though
    /// that account holds its lock: else no update would run again.
    #[test]
    fn a_lock_file_another_account_can_hold_is_replaced() {
        for (case, uid, mode) in [("owner", OPERATOR, 0o600), ("mode", 0, 0o644)] {
            let tree = Tree::new();
            tree.dir(&tree.root, OPERATOR, 0o755);
            // Its first replacement lock is planted and held too.
            let guard = tree.root.join(".auto-update.lock.1");
            let planted = [tree.lock_path(), guard].map(|path| {
                let file = File::create(&path).unwrap();
                set_mode(&path, mode);
                tree.set_owner(&path, uid);
                file.try_lock().unwrap();
                file
            });
            let held = tree.lock();
            assert!(held.is_ok(), "foreign_lock_kept_{case}: {held:?}");
            let lock = std::fs::symlink_metadata(tree.lock_path()).unwrap();
            assert_ne!(lock.ino(), planted[0].metadata().unwrap().ino());
            assert_eq!(lock.mode() & 0o7777, 0o600);
            let err = tree.lock().unwrap_err().to_string();
            assert!(err.contains("another qclient"), "{err}");
            drop(held);
            drop(tree.lock().unwrap());
        }
    }

    /// Two updates find the same foreign lock file. The first replaces it
    /// and holds the new one before the second goes on: the second does not
    /// remove that one too, and is refused.
    #[test]
    fn two_updates_replacing_a_lock_still_exclude_each_other() {
        let tree = Tree::new();
        tree.dir(&tree.root, 0, 0o755);
        let path = tree.lock_path();
        let planted = File::create(&path).unwrap();
        tree.set_owner(&path, OPERATOR);
        planted.try_lock().unwrap();
        let first = RefCell::new(None);
        let second = tree.lock_with(&|at| {
            let found = tree.lstat(at);
            if at == path && first.borrow().is_none() {
                let held = tree.lock();
                *first.borrow_mut() = Some(held);
            }
            found
        });
        let first = first.into_inner();
        assert!(matches!(first, Some(Ok(_))), "foreign_lock_kept: {first:?}");
        assert!(second.is_err(), "both_hold_the_lock");
        let err = second.unwrap_err().to_string();
        assert!(err.contains("another qclient"), "{err}");
        let held = first.unwrap().unwrap().metadata().unwrap().ino();
        assert_eq!(held, std::fs::symlink_metadata(&path).unwrap().ino());
    }

    /// The last look at a foreign lock file before it is removed is under
    /// the replacement lock: no other run replaces it in between.
    #[test]
    fn a_lock_is_replaced_by_one_run_at_a_time() {
        let tree = Tree::new();
        tree.dir(&tree.root, 0, 0o755);
        let path = tree.lock_path();
        let planted = File::create(&path).unwrap();
        tree.set_owner(&path, OPERATOR);
        let looks = RefCell::new(Vec::new());
        let held = tree.lock_with(&|at| {
            if at == path {
                let guard = File::open(tree.root.join(".auto-update.lock.1"));
                let is_held = guard.map(|guard| guard.try_lock().is_err()).ok();
                looks.borrow_mut().push(is_held);
            }
            tree.lstat(at)
        });
        assert!(held.is_ok(), "{held:?}");
        assert_eq!(
            *looks.borrow(),
            [None, Some(true)],
            "replacement_not_exclusive"
        );
        drop(planted);
    }

    /// Where a new file's mode is not kept, every lock looks like another
    /// account's: it is used as it is, and updates still exclude each
    /// other.
    #[test]
    fn a_lock_whose_mode_is_not_kept_is_not_replaced() {
        let tree = Tree::new();
        let loose = |at: &Path| tree.lstat(at).map(|(uid, mode)| (uid, mode | 0o055));
        let first = tree.lock_with(&loose).unwrap();
        let second = tree.lock_with(&loose);
        assert!(second.is_err(), "modeless_lock_replaced");
        drop(first);
        tree.lock_with(&loose).unwrap();
        assert_eq!(std::fs::read_dir(&tree.root).unwrap().count(), 1);
    }

    /// A link another account planted at the lock path does not stop
    /// updates, and nothing is created where it leads.
    #[test]
    fn a_link_planted_at_the_lock_path_is_replaced() {
        let tree = Tree::new();
        let target = tree.base.join("planted");
        tree.link(&tree.lock_path(), &target, OPERATOR);
        let held = tree.lock();
        assert!(held.is_ok(), "planted_lock_link_kept: {held:?}");
        assert!(!target.exists());
        let lock = std::fs::symlink_metadata(tree.lock_path()).unwrap();
        assert!(lock.is_file());
    }

    /// A directory at the lock path is refused, and the printed command
    /// clears it.
    #[test]
    fn a_directory_at_the_lock_path_is_refused() {
        let tree = Tree::new();
        tree.dir(&tree.lock_path().join("in it"), 0, 0o755);
        let err = tree.lock().unwrap_err();
        let retry = tree.retry_after_command(&err);
        assert!(retry.is_ok(), "{retry:?}");
    }

    /// The command that clears the lock path, run again while an update
    /// holds the new lock, leaves that lock: without it a second update
    /// would run beside the first. A file system that keeps no modes gets
    /// here with a link too.
    #[test]
    fn clearing_the_lock_path_again_keeps_a_held_lock() {
        for is_link in [false, true] {
            let tree = Tree::new();
            let loose = |at: &Path| tree.lstat(at).map(|(uid, mode)| (uid, mode | 0o055));
            let path = tree.lock_path();
            if is_link {
                tree.link(&path, &tree.base.join("planted"), OPERATOR);
            } else {
                tree.dir(&path, 0, 0o755);
            }
            let command = printed_command(&tree.lock_with(&loose).unwrap_err()).unwrap();
            assert!(tree.run(&command, ""), "command_fails: {command}");
            let held = tree.lock_with(&loose).unwrap();
            tree.run(&command, "");
            let second = tree.lock_with(&loose);
            assert!(second.is_err(), "held_lock_removed: {command}");
            drop(held);
        }
    }

    /// Where a path leads is root's only if each directory on the way, and
    /// what it names, is.
    #[test]
    fn a_root_only_path_is_roots_all_the_way() {
        let tree = Tree::new();
        let dir = tree.base.join("disk/node");
        tree.dir(&dir, 0, 0o755);
        let link = tree.base.join("link");
        symlink(&dir, &link).unwrap();
        let stat = |path: &Path| tree.lstat(path);
        assert_eq!(root_only_path(&link, &stat), Some(dir.clone()));
        tree.set_owner(dir.parent().unwrap(), OPERATOR);
        assert_eq!(root_only_path(&link, &stat), None, "foreign_parent_taken");
    }

    /// Only a regular file that root or this account alone can write is
    /// this host's own: not a link to one, nor one others can write.
    #[test]
    fn own_files_are_regular_and_written_by_no_one_else() {
        let tmp = tempfile::TempDir::new().unwrap();
        let file = tmp.path().join("node");
        std::fs::write(&file, "node").unwrap();
        let link = tmp.path().join("link");
        symlink(&file, &link).unwrap();
        assert!(is_own_file(&file, &|_| Ok((0, 0o100755))));
        assert!(
            !is_own_file(&link, &|_| Ok((0, 0o100755))),
            "link_kept_as_own"
        );
        assert!(!is_own_file(&file, &|_| Ok((0, 0o100775))));
        assert!(!is_own_file(&tmp.path().join("none"), &|_| Ok((0, 0))));
    }
}
