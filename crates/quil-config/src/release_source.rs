//! The release source an operator stored for a host: the file qclient's
//! `node auto-update enable --release-source` writes in the install root,
//! and the trust rules every reader applies to it.
//!
//! The file names an `https://` base URL, the Ed448 public keys (hex) whose
//! signatures make a release from it trusted and how many of them must
//! sign; a repeated key is refused, as each signer counts once. It decides
//! what is installed and which binaries start, so two rules say whose file
//! is used:
//!
//! - Root's ([`load_release_source_at`]): root owns the file and every
//!   directory above it and no one else can write them.
//! - The owner's: a source of one other account, which already decides what
//!   runs, so its source gives it nothing new; any third account is still
//!   refused. For a starting binary that account is the binary's owner
//!   ([`load_release_source_to_start`]); for an install it is the account
//!   installing ([`load_release_source_to_install`]), which then owns the
//!   binary, so both agree. Root installs and starts under root's alone.
//!
//! Both read owners and mode bits, so neither sees a writer that those do
//! not show: an access list of macOS or NFSv4, root on an NFS client, or a
//! mount whose owner is a mount option (vfat, CIFS, FUSE) or an id map.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The release source file's name in the install root.
pub const RELEASE_SOURCE_FILE: &str = "release-source.yaml";

/// The length of an Ed448 public key, in bytes.
const ED448_PUBLIC_KEY_LEN: usize = 57;

/// The release source file as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSourceFile {
    /// The source's base URL.
    pub url: String,
    /// Its signers' Ed448 public keys (hex); the i-th verifies
    /// `.dgst.sig.<i+1>`.
    pub keys: Vec<String>,
    /// How many of them must sign a release (default 1).
    #[serde(default)]
    pub quorum: Option<usize>,
}

/// A stored release source whose file passed the trust rules: its keys
/// checked and lowercase, its quorum between 1 and their count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedReleaseSource {
    /// The source's base URL, as stored.
    pub url: String,
    /// Its signers' Ed448 public keys (lowercase hex).
    pub keys: Vec<String>,
    /// How many of [`Self::keys`] must sign a release.
    pub quorum: usize,
}

/// `keys` as release signer keys (lowercase hex) and `quorum` (default 1)
/// as their quorum: each key an Ed448 public key in hex, none repeated,
/// the quorum between 1 and their count.
pub fn check_release_keys(
    keys: &[String],
    quorum: Option<usize>,
) -> Result<(Vec<String>, usize), String> {
    if keys.is_empty() {
        return Err("a release source names no signer key".into());
    }
    let mut seen = BTreeSet::new();
    let mut checked = Vec::with_capacity(keys.len());
    for (i, key) in keys.iter().enumerate() {
        let key = key.trim().to_ascii_lowercase();
        let bytes =
            hex::decode(&key).map_err(|e| format!("release key #{} is not hex: {e}", i + 1))?;
        if bytes.len() != ED448_PUBLIC_KEY_LEN {
            return Err(format!(
                "release key #{} is {} bytes; an Ed448 public key is {ED448_PUBLIC_KEY_LEN}",
                i + 1,
                bytes.len()
            ));
        }
        if !seen.insert(key.clone()) {
            return Err(format!(
                "release key #{} repeats an earlier key: each signer counts once",
                i + 1
            ));
        }
        checked.push(key);
    }
    let quorum = quorum.unwrap_or(1);
    if quorum == 0 || quorum > checked.len() {
        return Err(format!(
            "release quorum {quorum} must be between 1 and the {} key(s) given",
            checked.len()
        ));
    }
    Ok((checked, quorum))
}

/// A path's `(owner uid, mode)`.
pub type Stat<'a> = &'a dyn Fn(&Path) -> std::io::Result<(u32, u32)>;

/// The `(owner uid, mode)` of `path`, following links.
#[cfg(unix)]
pub fn owner_and_mode(path: &Path) -> std::io::Result<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path)?;
    Ok((meta.uid(), meta.mode()))
}

/// No owners off unix: every path counts as root's, 0644.
#[cfg(not(unix))]
pub fn owner_and_mode(_path: &Path) -> std::io::Result<(u32, u32)> {
    Ok((0, 0o644))
}

/// Reads the `(owner uid, mode)` of the open file at a path.
pub type OpenStat<'a> = &'a dyn Fn(&Path, &File) -> std::io::Result<(u32, u32)>;

/// The `(owner uid, mode)` of the open `file` itself, whatever is at its
/// path now.
#[cfg(unix)]
fn open_owner_and_mode(_path: &Path, file: &File) -> std::io::Result<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok((meta.uid(), meta.mode()))
}

/// No owners off unix, as in [`owner_and_mode`].
#[cfg(not(unix))]
fn open_owner_and_mode(path: &Path, _file: &File) -> std::io::Result<(u32, u32)> {
    owner_and_mode(path)
}

/// What [`load_release_source_to_start`] reads of the host, so a test sets
/// owners and accounts without root.
#[derive(Clone, Copy)]
pub struct StartCheck<'a> {
    /// Reads the binary and the directories.
    pub stat: Stat<'a>,
    /// Reads the open source file.
    pub open_stat: OpenStat<'a>,
    /// Whether the starting process is root. One of another account that
    /// holds capabilities is not: it follows the same rule as without them.
    pub is_root: bool,
    /// The uids that name no single account.
    pub unmapped_uids: &'a dyn Fn() -> Result<Vec<u32>, String>,
}

impl<'a> StartCheck<'a> {
    /// This process on this host, `stat` reading the binary and the
    /// directories.
    pub fn host(stat: Stat<'a>) -> Self {
        #[cfg(unix)]
        // SAFETY: geteuid has no preconditions and cannot fail.
        let is_root = unsafe { libc::geteuid() } == 0;
        #[cfg(not(unix))]
        let is_root = false;
        Self {
            stat,
            open_stat: &open_owner_and_mode,
            is_root,
            unmapped_uids: &unmapped_uids,
        }
    }
}

/// The uids the system shows for an owner it cannot name, so that two
/// files showing one may belong to different accounts. On Linux it is the
/// kernel's overflow uid, for owners that a user namespace does not map; not
/// knowing it is an error, never a guess.
#[cfg(target_os = "linux")]
fn unmapped_uids() -> Result<Vec<u32>, String> {
    const FILE: &str = "/proc/sys/kernel/overflowuid";
    let text = std::fs::read_to_string(FILE).map_err(|e| format!("read {FILE}: {e}"))?;
    let uid = text.trim().parse().map_err(|e| format!("{FILE}: {e}"))?;
    Ok(vec![uid])
}

/// Other systems have no such setting. Fixed uids stand in for it: macOS's
/// 99 (`_unknown`, the owner on a volume that ignores ownership) and
/// `nobody`, -2 on macOS and 65534 on the BSDs, to which NFS maps the
/// owners it cannot name.
#[cfg(not(target_os = "linux"))]
fn unmapped_uids() -> Result<Vec<u32>, String> {
    Ok(vec![99, 65534, u32::MAX - 1])
}

/// The release source stored at `path`, or `None` when there is no file.
/// Fails unless the file is a regular file and root owns it and each
/// directory above it, links resolved, and no one else can write them
/// (`stat` reads each `(owner uid, mode)`): whoever can write the file
/// chooses what root installs and runs. The URL is returned as stored; its
/// reader checks it.
pub fn load_release_source_at(
    path: &Path,
    stat: Stat,
) -> Result<Option<TrustedReleaseSource>, String> {
    let Some(real) = resolve_source(path)? else {
        return Ok(None);
    };
    check_only_root_writes(path, &real, stat)?;
    parse_source(path, &read_source(path, &real)?).map(Some)
}

/// The release source stored at `path` for the start of the binary `exe`,
/// or `None` when there is no file: root's, as
/// [`load_release_source_at`] takes it for any binary, else one of the
/// account that owns `exe`. For that one all of this must hold:
///
/// 1. the process is not root, and the owner of `exe` is neither root nor a
///    uid that names no single account ([`StartCheck::unmapped_uids`]);
/// 2. the source, `exe` and every directory above each, links resolved,
///    belong to root or to that owner;
/// 3. no one else can write any of them, sticky directories included, where
///    anyone may create the next name;
/// 4. the source is a regular file, opened once without following a link;
///    its owner, mode and text are read from that open file.
///
/// The rule asks who owns the binary, not who runs it, so the check before
/// a link and the one at the start agree.
pub fn load_release_source_to_start(
    path: &Path,
    exe: &Path,
    check: StartCheck,
) -> Result<Option<TrustedReleaseSource>, String> {
    let Some(real) = resolve_source(path)? else {
        return Ok(None);
    };
    let text = match check_only_root_writes(path, &real, check.stat) {
        Ok(()) => read_source(path, &real)?,
        Err(not_roots) => {
            check_not_root(check.is_root, &not_roots)?;
            let exe = std::fs::canonicalize(exe)
                .map_err(|e| format!("resolve {}: {e}", exe.display()))?;
            let (uid, _) =
                (check.stat)(&exe).map_err(|e| format!("stat {}: {e}", exe.display()))?;
            let owner = Owner {
                uid,
                who: format!("the owner of {}", exe.display()),
                exe: Some(&exe),
            };
            read_owners_source(path, &real, owner, check, not_roots)?
        }
    };
    parse_source(path, &text).map(Some)
}

/// The release source stored at `path` for an install by the account
/// `installer`, or `None` when there is no file: root's, else, unless
/// `installer` is root, one of that account, under the rule of
/// [`load_release_source_to_start`] for the binary it is about to own.
pub fn load_release_source_to_install(
    path: &Path,
    installer: u32,
    check: StartCheck,
) -> Result<Option<TrustedReleaseSource>, String> {
    let Some(real) = resolve_source(path)? else {
        return Ok(None);
    };
    let text = match check_only_root_writes(path, &real, check.stat) {
        Ok(()) => read_source(path, &real)?,
        Err(not_roots) => {
            check_not_root(installer == 0, &not_roots)?;
            let owner = Owner {
                uid: installer,
                who: "the installing account".into(),
                exe: None,
            };
            read_owners_source(path, &real, owner, check, not_roots)?
        }
    };
    parse_source(path, &text).map(Some)
}

/// Where the source file `path` is, the links on the way to it resolved, or
/// `None` when there is no file. The file itself must be no link.
fn resolve_source(path: &Path) -> Result<Option<PathBuf>, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat {}: {e}", path.display())),
        Ok(meta) if !meta.is_file() => return Err(not_a_file(path)),
        Ok(_) => {}
    }
    // The directories that hold the file, not the links naming them: a
    // link's own directory says nothing of who can replace its target.
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = std::fs::canonicalize(dir).map_err(|e| format!("resolve {}: {e}", dir.display()))?;
    Ok(Some(dir.join(path.file_name().unwrap_or_default())))
}

fn not_a_file(path: &Path) -> String {
    format!("{} is not a regular file; refusing it", path.display())
}

fn read_source(path: &Path, real: &Path) -> Result<String, String> {
    std::fs::read_to_string(real).map_err(|e| format!("read {}: {e}", path.display()))
}

fn parse_source(path: &Path, text: &str) -> Result<TrustedReleaseSource, String> {
    let stored: ReleaseSourceFile =
        serde_yaml::from_str(text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    let (keys, quorum) = check_release_keys(&stored.keys, stored.quorum)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(TrustedReleaseSource {
        url: stored.url,
        keys,
        quorum,
    })
}

/// Fail unless root owns the source at `real` and every directory above it
/// and no one else can write them.
fn check_only_root_writes(path: &Path, real: &Path, stat: Stat) -> Result<(), String> {
    for p in real.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        let (uid, mode) = stat(p).map_err(|e| format!("stat {}: {e}", p.display()))?;
        if uid != 0 || mode & 0o022 != 0 {
            return Err(format!(
                "refusing the release source in {}: {} must be owned by root and writable \
                 only by root (owner uid {uid}, mode {:o}); {}",
                path.display(),
                p.display(),
                mode & 0o7777,
                fix(p, uid, mode, 0)
            ));
        }
    }
    Ok(())
}

/// What makes `p`, of owner `uid` and `mode`, one that only root and the
/// account `owner` can write.
fn fix(p: &Path, uid: u32, mode: u32, owner: u32) -> String {
    let p = p.display();
    if uid != 0 && uid != owner {
        return format!("if uid {owner} should own it, run 'sudo chown {owner} {p}'");
    }
    let who = match (mode & 0o020 != 0, mode & 0o002 != 0) {
        // Such as /tmp, which must stay as it is.
        (_, true) if mode & 0o1000 != 0 => {
            return "every account can write there: install in another directory".into()
        }
        (true, true) => "go",
        (true, false) => "g",
        _ => "o",
    };
    let sudo = if uid == 0 { "sudo " } else { "" };
    format!("run '{sudo}chmod {who}-w {p}'")
}

/// Open `path` for reading if it is a regular file and no link; a pipe put
/// there does not block.
fn open_regular(path: &Path) -> Result<File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let failed = |e: std::io::Error| format!("open {}: {e}", path.display());
    let file = options.open(path).map_err(failed)?;
    if !file.metadata().map_err(failed)?.is_file() {
        return Err(not_a_file(path));
    }
    Ok(file)
}

/// Fail for root, which uses no source but root's; `not_roots` says why the
/// stored one is not.
fn check_not_root(is_root: bool, not_roots: &str) -> Result<(), String> {
    if is_root {
        return Err(format!(
            "{not_roots}; as root only root's release source is used: if it is your own \
             account's, run without sudo"
        ));
    }
    Ok(())
}

/// The account besides root whose source the owner's rule takes.
struct Owner<'a> {
    uid: u32,
    /// What makes it that account, for a refusal.
    who: String,
    /// Its binary, which the rule covers too.
    exe: Option<&'a Path>,
}

/// The text of the source at `real` under the rule of
/// [`load_release_source_to_start`] for `owner`; `not_roots` says why it is
/// not root's.
fn read_owners_source(
    path: &Path,
    real: &Path,
    owner: Owner,
    check: StartCheck,
    not_roots: String,
) -> Result<String, String> {
    let Owner {
        uid: owner,
        who,
        exe,
    } = owner;
    if owner == 0 {
        return Err(not_roots);
    }
    let unmapped = (check.unmapped_uids)().map_err(|e| {
        format!("{not_roots}; cannot tell whether uid {owner} names a single account: {e}")
    })?;
    if unmapped.contains(&owner) {
        return Err(format!(
            "{not_roots}; {who} shows as uid {owner}, which stands for every account this \
             system cannot name"
        ));
    }
    let check_closed = |p: &Path, (uid, mode): (u32, u32)| {
        if (uid == 0 || uid == owner) && mode & 0o022 == 0 {
            return Ok(());
        }
        Err(format!(
            "refusing the release source in {}: {} must be owned by root or by uid {owner}, \
             {who}, and writable by no one else (owner uid {uid}, mode {:o}); {}",
            path.display(),
            p.display(),
            mode & 0o7777,
            fix(p, uid, mode, owner)
        ))
    };
    let mut file = open_regular(real)?;
    let found = (check.open_stat)(real, &file);
    check_closed(
        real,
        found.map_err(|e| format!("stat {}: {e}", real.display()))?,
    )?;
    let binary = exe.into_iter().flat_map(Path::ancestors);
    for p in real.ancestors().skip(1).chain(binary) {
        let found = (check.stat)(p).map_err(|e| format!("stat {}: {e}", p.display()))?;
        check_closed(p, found)?;
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(text)
}
