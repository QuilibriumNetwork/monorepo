//! The install tree stays root's. qclient, run as root, installs and
//! checks releases under the install root by path, so whoever can write a
//! directory there can replace what root runs. The Go client gave the node
//! release tree to the operator's account; before each install or update
//! step qclient takes it back: the install root, `bin/`, its release type
//! directories and their version directories.
//!
//! Each directory is opened under its parent without following a link, and
//! changed through that descriptor, from the top down: once a directory is
//! root's, no one else can swap what is in it. Files keep their owner: a
//! release binary another account owns is never used ([`is_own_file`]),
//! but fetched again.

#[cfg(unix)]
use std::ffi::OsStr;
use std::fs::File;
use std::path::Path;

use quil_config::release_source::Stat;

use crate::system;

/// Reads the `(owner uid, mode)` of the open directory at a path.
type DirStat<'a> = &'a dyn Fn(&Path, &File) -> std::io::Result<(u32, u32)>;

/// How the tree's directories are read and taken back, so a test sets
/// owners without root.
#[derive(Clone, Copy)]
pub(crate) struct Access<'a> {
    pub stat: DirStat<'a>,
    /// Give the open directory at a path to root.
    pub give_root: &'a dyn Fn(&Path, &File) -> std::io::Result<()>,
}

/// [`Access`] to this host's tree when run as root; none otherwise, as no
/// other account can take a directory back.
#[cfg(unix)]
pub(crate) fn as_root() -> Option<Access<'static>> {
    use std::os::unix::fs::MetadataExt;
    system::is_root().then_some(Access {
        stat: &|_, dir| dir.metadata().map(|meta| (meta.uid(), meta.mode())),
        give_root: &|_, dir| std::os::unix::fs::fchown(dir, Some(0), Some(0)),
    })
}

/// Off unix no directory has an owner to check.
#[cfg(not(unix))]
pub(crate) fn as_root() -> Option<Access<'static>> {
    None
}

/// Whether only root can write what has this `(owner uid, mode)`.
#[cfg(unix)]
fn root_only((uid, mode): (u32, u32)) -> bool {
    uid == 0 && mode & 0o022 == 0
}

/// Whether the release binary at `path` is a regular file, not a link,
/// that only root or this process's account can write (`stat` reads its
/// owner and mode): any other may change after its signatures were checked,
/// so it is neither run nor kept as verified.
pub(crate) fn is_own_file(path: &Path, stat: Stat) -> bool {
    let own = |uid: u32| {
        #[cfg(unix)]
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        #[cfg(not(unix))]
        let me = 0;
        uid == 0 || uid == me
    };
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
        && stat(path).is_ok_and(|(uid, mode)| own(uid) && mode & 0o022 == 0)
}

/// Take back the install root `root`, created if absent, after checking
/// that only root can write the directories above it.
#[cfg(unix)]
pub(crate) fn take_root(root: &Path, access: Access) -> anyhow::Result<()> {
    let (Some(above), Some(name)) = (root.parent(), root.file_name()) else {
        anyhow::bail!("invalid install root {}", root.display());
    };
    let Some(parent) = open_above(above, root, access)? else {
        return system::ensure_symlink_dir(root);
    };
    if let Ok(target) = std::fs::read_link(root) {
        anyhow::bail!(
            "{0} is a link to {1}, where qclient needs a directory: root does not install \
             through it; run 'sudo rm {0} && sudo mv {1} {0}' and retry",
            root.display(),
            above.join(target).display()
        );
    }
    match open_dir(&parent, name, root)? {
        Some(dir) => take_back(root, &dir, access),
        None => system::ensure_symlink_dir(root),
    }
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
    let top = File::open(root).map_err(|e| anyhow::anyhow!("open {}: {e}", root.display()))?;
    let bin_path = root.join("bin");
    let Some(bin) = open_dir(&top, "bin".as_ref(), &bin_path)? else {
        return Ok(());
    };
    take_back(&bin_path, &bin, access)?;
    if !versions {
        return Ok(());
    }
    for release_type in [system::RELEASE_TYPE_NODE, system::RELEASE_TYPE_QCLIENT] {
        let path = bin_path.join(release_type);
        let Some(dir) = open_dir(&bin, release_type.as_ref(), &path)? else {
            continue;
        };
        take_back(&path, &dir, access)?;
        let failed = |e: std::io::Error| anyhow::anyhow!("read {}: {e}", path.display());
        for entry in std::fs::read_dir(&path).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let name = entry.file_name();
            let is_version = name
                .to_str()
                .is_some_and(crate::release::is_release_version);
            if !is_version || entry.file_type().map_err(failed)?.is_file() {
                continue;
            }
            if let Some(version) = open_dir(&dir, &name, &entry.path())? {
                take_back(&entry.path(), &version, access)?;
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

/// Open the directory `above`, which holds the install root `root`,
/// following links (macOS's `/var` is one) only out of directories that
/// only root can write; `None` when it does not exist. Fails naming the
/// first directory on the way that another account can write: they are the
/// system's, so qclient does not change them.
#[cfg(unix)]
fn open_above(above: &Path, root: &Path, access: Access) -> anyhow::Result<Option<File>> {
    use std::ffi::OsString;
    /// Links followed before the path counts as a loop, as Linux does.
    const MAX_LINKS: usize = 40;
    let parts = |path: &Path| -> Vec<OsString> {
        let parts = path.components().map(|c| c.as_os_str().to_owned());
        parts.rev().collect()
    };
    let mut left = parts(above);
    let mut at = std::path::PathBuf::from("/");
    let mut links = 0;
    loop {
        let dir = File::open(&at).map_err(|e| anyhow::anyhow!("open {}: {e}", at.display()))?;
        let (uid, mode) =
            (access.stat)(&at, &dir).map_err(|e| anyhow::anyhow!("stat {}: {e}", at.display()))?;
        if !root_only((uid, mode)) {
            anyhow::bail!(
                "{0} must be owned by root and writable only by root (owner uid {uid}, mode \
                 {1:o}): qclient installs under {2} as root; run 'sudo chown root {0} && sudo \
                 chmod go-w {0}' and retry",
                at.display(),
                mode & 0o7777,
                root.display()
            );
        }
        let Some(part) = left.pop() else {
            return Ok(Some(dir));
        };
        if part == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&part);
        let meta = match std::fs::symlink_metadata(&next) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => anyhow::bail!("stat {}: {e}", next.display()),
        };
        if meta.is_symlink() {
            links += 1;
            if links > MAX_LINKS {
                anyhow::bail!("too many links above {}", root.display());
            }
            let target = std::fs::read_link(&next)
                .map_err(|e| anyhow::anyhow!("read link {}: {e}", next.display()))?;
            left.extend(parts(&target));
        } else {
            at = next;
        }
    }
}

/// Open the directory `name` in `parent`, at `path`, following no link;
/// `None` when it is absent. A link or file there is refused.
#[cfg(unix)]
fn open_dir(parent: &File, name: &OsStr, path: &Path) -> anyhow::Result<Option<File>> {
    let error = match system::open_dir_at(parent, name) {
        Ok(dir) => return Ok(Some(dir)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => e,
    };
    match std::fs::read_link(path) {
        Ok(target) => anyhow::bail!(
            "{0} is a link to {1}, where qclient needs a directory: root does not install \
             through it; run 'sudo rm {0}' (which keeps {1}) and retry",
            path.display(),
            target.display()
        ),
        Err(_) => anyhow::bail!("open directory {}: {error}", path.display()),
    }
}

/// Make the open directory `dir`, at `path`, root's and 0755 unless only
/// root can write it already, and fail if another account still can.
#[cfg(unix)]
fn take_back(path: &Path, dir: &File, access: Access) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let stat =
        || (access.stat)(path, dir).map_err(|e| anyhow::anyhow!("stat {}: {e}", path.display()));
    let (uid, mode) = stat()?;
    if root_only((uid, mode)) {
        return Ok(());
    }
    let taken = (access.give_root)(path, dir)
        .and_then(|()| dir.set_permissions(std::fs::Permissions::from_mode(0o755)));
    let (now_uid, now_mode) = stat()?;
    if taken.is_err() || !root_only((now_uid, now_mode)) {
        anyhow::bail!(
            "{0} stays writable by another account (owner uid {now_uid}, mode {1:o}{2}): root \
             does not install in it; run 'sudo chown root {0} && sudo chmod 755 {0}' and retry",
            path.display(),
            now_mode & 0o7777,
            taken.err().map(|e| format!(", {e}")).unwrap_or_default()
        );
    }
    println!(
        "Took {} back to root: another account could write it (owner uid {uid}, mode {:o})",
        path.display(),
        mode & 0o7777
    );
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::commands::node::lifecycle::lock_install_tree;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    const OPERATOR: u32 = 1000;

    /// An install tree in a temporary directory, its owners faked: those
    /// in `owners` as listed, every other path root's. Modes are real in
    /// the tree; above it every directory is 0755, or 0777 with
    /// `open_above`.
    struct Tree {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        owners: RefCell<BTreeMap<PathBuf, u32>>,
        /// The directories given to root, in order.
        given: RefCell<Vec<PathBuf>>,
        open_above: bool,
    }

    impl Tree {
        fn new() -> Self {
            let tmp = tempfile::TempDir::new().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            Self {
                _tmp: tmp,
                root: base.join("quilibrium"),
                owners: RefCell::default(),
                given: RefCell::default(),
                open_above: false,
            }
        }

        /// The path of `rel` in the tree; the root for an empty one.
        fn path(&self, rel: &str) -> PathBuf {
            match rel {
                "" => self.root.clone(),
                _ => self.root.join(rel),
            }
        }

        /// Create the directory `rel` of the tree, the operator's and
        /// group-writable.
        fn operators(&self, rel: &str) -> PathBuf {
            let path = self.path(rel);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o775)).unwrap();
            self.owners.borrow_mut().insert(path.clone(), OPERATOR);
            path
        }

        fn stat(&self, path: &Path, dir: &File) -> std::io::Result<(u32, u32)> {
            if !path.starts_with(&self.root) {
                return Ok((0, if self.open_above { 0o40777 } else { 0o40755 }));
            }
            let owner = self.owners.borrow().get(path).copied().unwrap_or(0);
            Ok((owner, dir.metadata()?.mode()))
        }

        /// Lock the tree as root, where `give` says whether a directory
        /// given to root becomes root's.
        fn lock(&self, give: bool) -> anyhow::Result<File> {
            let access = Access {
                stat: &|path, dir| self.stat(path, dir),
                give_root: &|path, _| {
                    if give {
                        self.owners.borrow_mut().insert(path.to_path_buf(), 0);
                        self.given.borrow_mut().push(path.to_path_buf());
                    }
                    Ok(())
                },
            };
            lock_install_tree(&self.root.join(".auto-update.lock"), true, Some(access))
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().mode() & 0o7777
    }

    /// The Go client gave the node release tree to the operator: it is
    /// root's again, 0755, from the top down, before anything is installed;
    /// what is not a release directory keeps its owner.
    #[test]
    fn a_tree_another_account_owns_is_taken_back() {
        let tree = Tree::new();
        let dirs = ["", "bin", "bin/node", "bin/node/2.1.0.25"].map(|d| tree.operators(d));
        let notes = tree.operators("bin/node/notes");
        let held = tree.lock(true);
        assert_eq!(*tree.given.borrow(), dirs, "tree_not_taken_back: {held:?}");
        for dir in &dirs {
            assert_eq!(mode(dir), 0o755, "{}", dir.display());
        }
        assert_eq!(mode(&notes), 0o775);
        drop(held.unwrap());
        assert!(tree.root.join(".auto-update.lock").is_file());
        tree.given.borrow_mut().clear();
        drop(tree.lock(true).unwrap());
        assert!(tree.given.borrow().is_empty(), "a tree of root's is kept");
    }

    /// A link where the tree has a directory is refused, naming it and the
    /// command that clears it; what it links is not changed.
    #[test]
    fn a_link_in_the_tree_is_refused() {
        for rel in ["", "bin", "bin/node", "bin/node/2.1.0.25"] {
            let tree = Tree::new();
            let link = tree.path(rel);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            let elsewhere = tree.root.with_file_name("elsewhere");
            std::fs::create_dir(&elsewhere).unwrap();
            std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o775)).unwrap();
            symlink(&elsewhere, &link).unwrap();
            let result = tree.lock(true);
            assert!(result.is_err(), "link_in_tree_followed: {rel:?}");
            let err = result.unwrap_err().to_string();
            assert!(
                err.contains(&format!("sudo rm {}", link.display())),
                "{err}"
            );
            assert_eq!(mode(&elsewhere), 0o775);
            assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
        }
    }

    /// A directory that stays another account's is refused with the
    /// command that gives it to root.
    #[test]
    fn a_directory_that_stays_another_accounts_is_refused() {
        let tree = Tree::new();
        let node = tree.operators("bin/node");
        let result = tree.lock(false);
        assert!(result.is_err(), "still_foreign_accepted: {result:?}");
        let err = result.unwrap_err().to_string();
        let command = format!("sudo chown root {0} && sudo chmod 755 {0}", node.display());
        assert!(err.contains(&command), "{err}");
    }

    /// Whoever can write a directory above the install root can replace
    /// the root: refused before anything is created.
    #[test]
    fn an_install_root_others_can_replace_is_refused() {
        let mut tree = Tree::new();
        tree.open_above = true;
        let result = tree.lock(true);
        assert!(result.is_err(), "open_parent_accepted: {result:?}");
        let err = result.unwrap_err().to_string();
        assert!(err.contains("sudo chmod go-w"), "{err}");
        assert!(!tree.root.exists());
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
