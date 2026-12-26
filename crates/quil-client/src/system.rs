//! OS / filesystem plumbing shared across commands.
//!
//! Port of `client/utils/system.go`, `client/utils/client.go`, and the
//! path constants in `client/utils/fileUtils.go` / `client/utils/node.go`.

#[cfg(unix)]
use std::fs::File;
use std::path::{Path, PathBuf};

/// Install root on Linux (`client/utils/fileUtils.go:18`), and on macOS
/// for an install made there before [`OPT_ROOT_PATH`]: see
/// [`InstallLayout`].
pub const VAR_ROOT_PATH: &str = "/var/quilibrium";
/// Install root on macOS: see [`InstallLayout`].
pub const OPT_ROOT_PATH: &str = "/opt/quilibrium";
/// `client/utils/fileUtils.go:20` — `/usr/local/bin`.
pub const DEFAULT_SYMLINK_DIR: &str = "/usr/local/bin";
/// The service log directory of the [`VAR_ROOT_PATH`] layout
/// (`client/utils/node.go:24`).
pub const VAR_LOG_PATH: &str = "/var/log/quilibrium";

/// Release-type discriminator (`client/utils/types.go`).
pub const RELEASE_TYPE_QCLIENT: &str = "qclient";
pub const RELEASE_TYPE_NODE: &str = "node";

/// `NodeServiceName` (`client/utils/node.go:22`).
pub const NODE_SERVICE_NAME: &str = "quilibrium-node";
/// Default node config directory name (`client/utils/node.go:19`).
pub const DEFAULT_NODE_CONFIG_NAME: &str = "node-quickstart";
/// Default auto-update cron interval (`client/utils/types.go`).
pub const DEFAULT_AUTO_UPDATE_INTERVAL: &str = "*/10 * * * *";
/// The link in the qclient install directory ([`client_data_path`]) to
/// the release `qclient update` or install-qclient.sh installed last.
/// Root's auto-update cron entry runs it: unlike
/// [`default_qclient_symlink_path`], it sits in a directory only root
/// writes.
pub const QCLIENT_ROOT_LINK: &str = "current";

/// Base release URL (`client/utils/download.go:13`).
pub const BASE_RELEASE_URL: &str = "https://releases.quilibrium.com";

/// Where qclient installs releases and the node service keeps its files.
///
/// On Linux the root is `/var/quilibrium`, as the Go client had it. On
/// macOS the root is `/opt/quilibrium`, and the launchd service writes the
/// node's stdout and stderr (`node.log`, `node.err`) beside the node's own
/// log files, in the `.log` directory of its config; except that when
/// `/var/quilibrium` exists and `/opt/quilibrium` does not, an install made
/// there before keeps its whole `/var` layout, service logs in
/// `/var/log/quilibrium` included: upgrades then find its releases,
/// environment file, update lock and service logs where it left them.
/// Releases sit in `<root>/bin/{node,qclient}/<version>`; the links stay in
/// [`DEFAULT_SYMLINK_DIR`] and configs in `~/.quilibrium/configs`.
///
/// An account other than root can hold an install of its own, which takes
/// no root to make or to change: the root is [`USER_ROOT_DIR`] in its home,
/// the links are in [`USER_LINK_DIR`] there, and its own service manager
/// runs the node. See [`InstallLayout::for_account`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallLayout {
    /// Holds `bin/`, `quilibrium.env` and the auto-update lock.
    pub root: PathBuf,
    /// The `/var` layout: Linux, or on macOS kept for an existing install.
    pub var_layout: bool,
    /// macOS only: the `/var` layout kept for an existing install.
    pub kept_var_install: bool,
    /// The home of the account whose own install this is; `None` for the
    /// host's install, which root makes.
    pub user_home: Option<PathBuf>,
}

/// The root of an account's own install, in its home.
pub const USER_ROOT_DIR: &str = ".local/share/quilibrium";
/// The links of an account's own install, in its home.
pub const USER_LINK_DIR: &str = ".local/bin";

impl InstallLayout {
    /// The layout on `os` (`darwin` or `linux`, as [`os_type`] names
    /// them), where `exists` tells whether a path exists.
    pub fn for_os(os: &str, exists: &dyn Fn(&Path) -> bool) -> Self {
        let var = |kept_var_install| Self {
            root: PathBuf::from(VAR_ROOT_PATH),
            var_layout: true,
            kept_var_install,
            user_home: None,
        };
        if os != "darwin" {
            return var(false);
        }
        if !exists(Path::new(OPT_ROOT_PATH)) && exists(Path::new(VAR_ROOT_PATH)) {
            return var(true);
        }
        Self {
            root: PathBuf::from(OPT_ROOT_PATH),
            var_layout: false,
            kept_var_install: false,
            user_home: None,
        }
    }

    /// The own install of the account whose home is `home`.
    pub fn for_user(home: &Path) -> Self {
        Self {
            root: home.join(USER_ROOT_DIR),
            var_layout: false,
            kept_var_install: false,
            user_home: Some(home.to_path_buf()),
        }
    }

    /// The layout on `os` for an account whose home is `home`, `None` for
    /// root. Root has the host's install. Another account has its own once
    /// that exists, else the host's where there is one, as before accounts
    /// could hold one, else its own.
    pub fn for_account(os: &str, home: Option<&Path>, exists: &dyn Fn(&Path) -> bool) -> Self {
        let host = Self::for_os(os, exists);
        let Some(home) = home else { return host };
        let own = Self::for_user(home);
        if exists(&own.root) || !exists(&host.root) {
            own
        } else {
            host
        }
    }

    /// Where the `qclient` and `quilibrium-node` links go.
    pub fn link_dir(&self) -> PathBuf {
        match &self.user_home {
            Some(home) => home.join(USER_LINK_DIR),
            None => PathBuf::from(DEFAULT_SYMLINK_DIR),
        }
    }

    /// What a command changing `path` starts with: nothing in the home of
    /// an account's own install, else `sudo `.
    pub fn sudo_for(&self, path: &Path) -> &'static str {
        match &self.user_home {
            Some(home) if path.starts_with(home) => "",
            _ => "sudo ",
        }
    }

    /// The line that puts [`InstallLayout::link_dir`] on `PATH`, `None`
    /// when `path_var` has it or it is the host's.
    pub fn path_note(&self, path_var: Option<&std::ffi::OsStr>) -> Option<String> {
        self.user_home.as_ref()?;
        let dir = self.link_dir();
        if std::env::split_paths(path_var?).any(|p| p == dir) {
            return None;
        }
        Some(format!(
            "{} is not on PATH; add it: export PATH=\"$HOME/{USER_LINK_DIR}:$PATH\" (in \
             ~/.profile, to keep it)",
            dir.display()
        ))
    }

    /// Where the node service's stdout and stderr go for the node config
    /// directory `node_config_dir` the service runs: `/var/log/quilibrium`
    /// in the `/var` layout, else beside the node's own log files in its
    /// default log directory, `<node_config_dir>/.log`.
    pub fn service_log_dir(&self, node_config_dir: &Path) -> PathBuf {
        if self.var_layout {
            PathBuf::from(VAR_LOG_PATH)
        } else {
            node_config_dir.join(quil_config::DEFAULT_LOG_DIR)
        }
    }

    /// `<root>/bin`, holding the installed releases.
    pub fn binary_path(&self) -> PathBuf {
        self.root.join("bin")
    }

    /// `<root>/bin/qclient`, also the client config's default `dataDir`.
    pub fn client_data_path(&self) -> PathBuf {
        self.binary_path().join(RELEASE_TYPE_QCLIENT)
    }

    /// `<root>/bin/node`.
    pub fn node_data_path(&self) -> PathBuf {
        self.binary_path().join(RELEASE_TYPE_NODE)
    }

    /// `<root>/quilibrium.env`, the node service's environment file.
    pub fn node_env_path(&self) -> PathBuf {
        self.root.join("quilibrium.env")
    }

    /// `<root>/.auto-update.lock`, held by `node install` and `node
    /// update`.
    pub fn update_lock_path(&self) -> PathBuf {
        self.root.join(".auto-update.lock")
    }

    /// `<root>/release-source.yaml`, the release source `node auto-update
    /// enable --release-source` stores.
    pub fn release_source_path(&self) -> PathBuf {
        self.root
            .join(quil_config::release_source::RELEASE_SOURCE_FILE)
    }

    /// The line naming the layout in use.
    pub fn notice(&self) -> String {
        if self.kept_var_install {
            format!(
                "qclient: using the existing install under {} (service logs in \
                 {VAR_LOG_PATH}), as {OPT_ROOT_PATH} does not exist",
                self.root.display(),
            )
        } else {
            format!(
                "qclient: install root {} (service logs beside the node's, in its \
                 config's {})",
                self.root.display(),
                quil_config::DEFAULT_LOG_DIR
            )
        }
    }
}

/// The layout [`install_layout`] resolved.
static LAYOUT: std::sync::OnceLock<InstallLayout> = std::sync::OnceLock::new();

/// This process's [`InstallLayout`], resolved once. On macOS the first call
/// prints its [`InstallLayout::notice`] to stderr. The home is the user
/// database's: `$HOME` can name another account's.
pub fn install_layout() -> &'static InstallLayout {
    LAYOUT.get_or_init(|| {
        let layout = InstallLayout::for_account(os_type(), own_home().as_deref(), &|p| p.exists());
        if os_type() == "darwin" {
            eprintln!("{}", layout.notice());
        }
        layout
    })
}

/// The home of the account this process runs as; `None` for root and for
/// one without a home of its own.
fn own_home() -> Option<PathBuf> {
    if is_root() {
        return None;
    }
    home_of(euid()).filter(|home| is_own_home(home))
}

/// Whether `home`, as the user database gives it, is an account's own: a
/// service account's can be empty or `/`.
fn is_own_home(home: &Path) -> bool {
    home.is_absolute() && home.parent().is_some()
}

/// Use this account's own install, though the host has one (`node install
/// --user`). Called before anything asks for the layout.
pub fn use_own_install() -> anyhow::Result<()> {
    let home = own_home().ok_or_else(|| {
        anyhow::anyhow!(
            "--user makes an install of your own account: run it as that account, not as root, \
             and give the account a home directory if it has none"
        )
    })?;
    let own = InstallLayout::for_user(&home);
    if LAYOUT.get_or_init(|| own.clone()) != &own {
        anyhow::bail!("--user came after the host's install was chosen");
    }
    Ok(())
}

/// Why root may not run a node command here: it runs under sudo for an
/// account that holds its own install, and the host has none. Root would
/// make a second one, and a second service on the same config.
pub fn refuse_sudo_on_own_install() -> anyhow::Result<()> {
    let sudo_home = std::env::var("SUDO_UID")
        .ok()
        .and_then(|uid| uid.parse().ok())
        .filter(|uid| is_root() && *uid != 0)
        .and_then(home_of);
    match sudo_refusal(sudo_home.as_deref(), os_type(), &|p| p.exists()) {
        Some(refusal) => anyhow::bail!(refusal),
        None => Ok(()),
    }
}

/// [`refuse_sudo_on_own_install`] for the home `sudo_home` of the account
/// that ran sudo.
fn sudo_refusal(
    sudo_home: Option<&Path>,
    os: &str,
    exists: &dyn Fn(&Path) -> bool,
) -> Option<String> {
    let own = InstallLayout::for_user(sudo_home?).root;
    let host = InstallLayout::for_os(os, exists).root;
    (exists(&own) && !exists(&host)).then(|| {
        format!(
            "the install is your own account's, in {}: run the command again without sudo. \
             For an install run by root instead, first remove yours: 'qclient node uninstall', \
             then delete that directory",
            own.display()
        )
    })
}

/// Print [`InstallLayout::path_note`], after a command that set a link.
pub fn print_path_note() {
    let path = std::env::var_os("PATH").unwrap_or_default();
    if let Some(note) = install_layout().path_note(Some(&path)) {
        println!("{note}");
    }
}

/// [`InstallLayout::sudo_for`] of this process's install.
pub fn sudo_for(path: &Path) -> &'static str {
    install_layout().sudo_for(path)
}

/// What an error on `path` ends with: ` (root required)`, or nothing where
/// [`sudo_for`] needs none.
pub fn root_hint(path: &Path) -> &'static str {
    if sudo_for(path).is_empty() {
        ""
    } else {
        " (root required)"
    }
}

/// [`InstallLayout::binary_path`] of this host.
pub fn binary_path() -> PathBuf {
    install_layout().binary_path()
}

/// [`InstallLayout::service_log_dir`] of this host for the config the node
/// service runs, `~/.quilibrium/configs/default`.
pub fn service_log_dir() -> anyhow::Result<PathBuf> {
    Ok(install_layout().service_log_dir(&node_config_home_dir()?.join("default")))
}

/// [`InstallLayout::client_data_path`] of this host
/// (`client/utils/client.go`).
pub fn client_data_path() -> PathBuf {
    install_layout().client_data_path()
}

/// [`InstallLayout::node_data_path`] of this host
/// (`client/utils/client.go`).
pub fn node_data_path() -> PathBuf {
    install_layout().node_data_path()
}

/// [`InstallLayout::update_lock_path`] of this host.
pub fn update_lock_path() -> PathBuf {
    install_layout().update_lock_path()
}

/// [`InstallLayout::release_source_path`] of this host.
pub fn release_source_path() -> PathBuf {
    install_layout().release_source_path()
}

/// `qclient` in [`InstallLayout::link_dir`].
pub fn default_qclient_symlink_path() -> PathBuf {
    install_layout().link_dir().join(RELEASE_TYPE_QCLIENT)
}

/// `quilibrium-node` in [`InstallLayout::link_dir`].
pub fn default_node_symlink_path() -> PathBuf {
    install_layout().link_dir().join(NODE_SERVICE_NAME)
}

/// [`InstallLayout::node_env_path`] of this host
/// (`client/utils/node.go:21`).
pub fn node_env_path() -> PathBuf {
    install_layout().node_env_path()
}

/// Normalized OS name — `darwin` or `linux` (matches Go `runtime.GOOS`).
/// Others pass through unchanged; `system_info` refuses them.
pub fn os_type() -> &'static str {
    quil_crypto::release_check::go_os(std::env::consts::OS)
}

/// Normalized architecture — `amd64` or `arm64` (matches Go `runtime.GOARCH`).
pub fn arch() -> &'static str {
    quil_crypto::release_check::go_arch(std::env::consts::ARCH)
}

/// Validate + return `(os, arch)`. Port of `GetSystemInfo`
/// (`client/utils/system.go:15`).
pub fn system_info() -> anyhow::Result<(&'static str, &'static str)> {
    let os = os_type();
    if os != "darwin" && os != "linux" {
        anyhow::bail!("unsupported operating system: {os}");
    }
    let arch = arch();
    if arch != "amd64" && arch != "arm64" {
        anyhow::bail!("unsupported architecture: {arch}");
    }
    Ok((os, arch))
}

/// The home directory of the invoking user, honoring `SUDO_USER` when
/// running under sudo. Port of `GetCurrentSudoUser` + `GetUserQuilibriumDir`
/// (`client/utils/system.go:37`).
///
/// When `euid != 0` we use the current user's `$HOME`. When running as
/// root under sudo we resolve `$SUDO_USER`'s home so config files land in
/// the operator's `~/.quilibrium`, not root's. With `$HOME` unset or empty
/// the home is the effective user's in the user database.
#[cfg(unix)]
pub fn current_user_home() -> anyhow::Result<PathBuf> {
    let euid = euid();
    let sudo_user = std::env::var("SUDO_USER").ok();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    home_for(
        euid,
        sudo_user.as_deref(),
        home,
        &user_by_name,
        &user_by_uid,
    )
    .ok_or_else(|| {
        anyhow::anyhow!(
            "could not determine home directory: $HOME is unset or empty and the user \
             database has no entry for user id {euid}"
        )
    })
}

#[cfg(not(unix))]
pub fn current_user_home() -> anyhow::Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("could not determine home directory ($HOME unset)"))
}

/// [`current_user_home`] for the effective user id `euid`, `$SUDO_USER`
/// `sudo_user` and `$HOME` `home`, looking users up by name with `by_name`
/// and by id with `by_uid`.
#[cfg(unix)]
fn home_for(
    euid: libc::uid_t,
    sudo_user: Option<&str>,
    home: Option<PathBuf>,
    by_name: &dyn Fn(&str) -> Option<UserEntry>,
    by_uid: &dyn Fn(libc::uid_t) -> Option<UserEntry>,
) -> Option<PathBuf> {
    sudo_user
        .filter(|user| euid == 0 && !user.is_empty() && *user != "root")
        .and_then(by_name)
        .map(|entry| entry.home)
        .or_else(|| home.filter(|home| !home.as_os_str().is_empty()))
        .or_else(|| by_uid(euid).map(|entry| entry.home))
}

/// The name of the invoking (sudo-aware) user, by the rule of
/// [`current_user_home`]: `$SUDO_USER` when root runs under sudo for a
/// user the user database knows, else the effective user.
#[cfg(unix)]
pub fn current_user_name() -> anyhow::Result<String> {
    let euid = euid();
    let sudo_user = std::env::var("SUDO_USER").ok();
    user_name_for(euid, sudo_user.as_deref(), &user_by_name, &user_by_uid)
        .ok_or_else(|| anyhow::anyhow!("no user database entry for user id {euid}"))
}

#[cfg(not(unix))]
pub fn current_user_name() -> anyhow::Result<String> {
    anyhow::bail!("no user database on this platform")
}

/// [`current_user_name`] for the effective user id `euid` and `$SUDO_USER`
/// `sudo_user`, looking users up by name with `by_name` and by id with
/// `by_uid`.
#[cfg(unix)]
fn user_name_for(
    euid: libc::uid_t,
    sudo_user: Option<&str>,
    by_name: &dyn Fn(&str) -> Option<UserEntry>,
    by_uid: &dyn Fn(libc::uid_t) -> Option<UserEntry>,
) -> Option<String> {
    match sudo_user {
        Some(user)
            if euid == 0 && !user.is_empty() && user != "root" && by_name(user).is_some() =>
        {
            Some(user.to_string())
        }
        _ => by_uid(euid).map(|entry| entry.name),
    }
}

/// `~/.quilibrium` for the invoking (sudo-aware) user.
pub fn user_quilibrium_dir() -> anyhow::Result<PathBuf> {
    Ok(current_user_home()?.join(".quilibrium"))
}

/// `~/.quilibrium/configs` — the node config home
/// (`client/utils/node.go:GetNodeConfigHomeDir`).
pub fn node_config_home_dir() -> anyhow::Result<PathBuf> {
    Ok(user_quilibrium_dir()?.join("configs"))
}

/// A user database entry: the fields qclient reads.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct UserEntry {
    name: String,
    home: PathBuf,
}

/// The user database entry of `name` (`getpwnam_r`). The C library
/// answers from the system's user database, which on macOS is Directory
/// Services rather than `/etc/passwd`.
#[cfg(unix)]
fn user_by_name(name: &str) -> Option<UserEntry> {
    let name = std::ffi::CString::new(name).ok()?;
    user_entry(|pwd, buf, len, result| {
        // SAFETY: `name` is NUL-terminated and outlives the call; the
        // other pointers come from `user_entry`, valid for `len` bytes.
        unsafe { libc::getpwnam_r(name.as_ptr(), pwd, buf, len, result) }
    })
}

/// The user database entry of user id `uid` (`getpwuid_r`).
#[cfg(unix)]
fn user_by_uid(uid: libc::uid_t) -> Option<UserEntry> {
    user_entry(|pwd, buf, len, result| {
        // SAFETY: the pointers come from `user_entry`, valid for `len`
        // bytes.
        unsafe { libc::getpwuid_r(uid, pwd, buf, len, result) }
    })
}

/// The home directory of user id `uid` in the user database; `None` when it
/// has no entry, as off unix.
pub(crate) fn home_of(uid: u32) -> Option<PathBuf> {
    #[cfg(unix)]
    return user_by_uid(uid).map(|entry| entry.home);
    #[cfg(not(unix))]
    {
        let _ = uid;
        None
    }
}

/// The largest buffer [`user_entry`] offers a lookup, 1 MiB.
#[cfg(unix)]
const USER_ENTRY_MAX_BUF: usize = 1 << 20;

/// Run a `getpw*_r` style `lookup` (entry, buffer, buffer length, result),
/// doubling its buffer from 1 KiB while it reports `ERANGE`. `None` when
/// the user is unknown, the lookup fails, or the name is not UTF-8.
#[cfg(unix)]
fn user_entry(
    lookup: impl Fn(
        *mut libc::passwd,
        *mut libc::c_char,
        libc::size_t,
        *mut *mut libc::passwd,
    ) -> libc::c_int,
) -> Option<UserEntry> {
    use std::ffi::{CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;
    let mut len = 1024;
    loop {
        let mut buf: Vec<libc::c_char> = vec![0; len];
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = lookup(pwd.as_mut_ptr(), buf.as_mut_ptr(), buf.len(), &mut result);
        if rc == libc::ERANGE && len < USER_ENTRY_MAX_BUF {
            len *= 2;
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        // SAFETY: on success `result` points at the filled `pwd`, whose
        // strings are NUL-terminated within `buf`; both live to the end of
        // this iteration.
        let entry = unsafe { &*result };
        let field = |p: *mut libc::c_char| {
            // SAFETY: as above, a non-null field is a NUL-terminated string.
            (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_bytes())
        };
        let name = std::str::from_utf8(field(entry.pw_name)?).ok()?.to_string();
        let home = PathBuf::from(OsStr::from_bytes(field(entry.pw_dir)?));
        return Some(UserEntry { name, home });
    }
}

/// This process's effective user id.
#[cfg(unix)]
pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Off unix, where nothing has an owner: an id that is not root's.
#[cfg(not(unix))]
pub fn euid() -> u32 {
    u32::MAX
}

/// Whether this process runs as root (effective user id 0): never off unix.
pub fn is_root() -> bool {
    euid() == 0
}

/// Create a directory of the install, `dir` (one of the tree, or that of
/// the links, which a fresh macOS host may lack), and any missing parents:
/// each new one mode 0755 whatever the umask, as a stored release source is
/// refused below one others can write, and, run as root, owned by root and
/// group 0 (`wheel` on macOS), or the parent's group where the system
/// passes that on. An existing directory is left as it is.
#[cfg(unix)]
pub fn ensure_install_dir(dir: &Path) -> anyhow::Result<()> {
    create_dirs(dir, is_root().then_some((0, 0)))
}

/// Off unix: create `dir` and its parents.
#[cfg(not(unix))]
pub fn ensure_install_dir(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("create {}: {e}", dir.display()))
}

/// Create `dir` and any missing parents, each mode 0755 and, run as root,
/// owned like the directory it is created in: the operator's for a
/// directory in their home, root's for one under `/var/log`.
#[cfg(unix)]
pub fn ensure_dir_owned_like_parent(dir: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !is_root() {
        return create_dirs(dir, None);
    }
    let owner = |_: &Path, parent: &File| {
        let meta = parent.metadata()?;
        Ok(Some((meta.uid(), meta.gid())))
    };
    create_dirs_with(dir, &owner, &make_dir_as, &|_| {})
}

/// Off unix: create `dir` and its parents.
#[cfg(not(unix))]
pub fn ensure_dir_owned_like_parent(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("create {}: {e}", dir.display()))
}

/// Open the directory `name` in the open directory `parent`, following no
/// link in its place.
#[cfg(unix)]
fn open_dir_at(parent: &File, name: &std::ffi::OsStr) -> std::io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(name.as_bytes())?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `parent` is open and `name` NUL-terminated for the call.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and has no other owner.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Create the directory at `path`, mode 0755, in its open parent directory
/// `parent`, as the user and group `owner` (`None`: as this process); see
/// [`quil_config::make_dir_as`].
#[cfg(unix)]
fn make_dir_as(path: &Path, parent: &File, owner: Option<(u32, u32)>) -> std::io::Result<()> {
    let name = path.file_name().ok_or(std::io::ErrorKind::InvalidInput)?;
    Ok(quil_config::make_dir_as(parent, name, 0o755, owner)?)
}

/// [`ensure_install_dir`], creating each directory as `owner`, `(uid, gid)`.
#[cfg(unix)]
fn create_dirs(dir: &Path, owner: Option<(u32, u32)>) -> anyhow::Result<()> {
    create_dirs_noting(dir, owner, &|_| {})
}

/// [`create_dirs`], calling `made` with the path of each directory once it
/// is created and before it is opened.
#[cfg(unix)]
fn create_dirs_noting(
    dir: &Path,
    owner: Option<(u32, u32)>,
    made: &dyn Fn(&Path),
) -> anyhow::Result<()> {
    create_dirs_with(dir, &|_, _| Ok(owner), &make_dir_as, made)
}

/// The `(uid, gid)` that new directories below an existing one (its path,
/// open) are created as; `None` for this process's own.
#[cfg(unix)]
type OwnerIn<'a> = &'a dyn Fn(&Path, &File) -> std::io::Result<Option<(u32, u32)>>;

/// Creates the directory at a path in its open parent as `(uid, gid)`; see
/// [`make_dir_as`].
#[cfg(unix)]
type MakeDir<'a> = &'a dyn Fn(&Path, &File, Option<(u32, u32)>) -> std::io::Result<()>;

/// Create `dir` and any missing parents, each 0755 and created by `make` as
/// what `owner_in` returns for the existing directory above them. No owner
/// or mode is changed afterwards: whoever can write a parent can swap a new
/// directory for another, and root would change that one. A new directory is
/// opened without following a link, and refused unless it has the owner and
/// mode it was created with; that finds most swaps, not one for a directory
/// that has both.
#[cfg(unix)]
fn create_dirs_with(
    dir: &Path,
    owner_in: OwnerIn,
    make: MakeDir,
    made: &dyn Fn(&Path),
) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let missing: Vec<&Path> = dir
        .ancestors()
        .take_while(|p| !p.as_os_str().is_empty() && !p.is_dir())
        .collect();
    let Some(first) = missing.last() else {
        return Ok(());
    };
    let parent_path = match first.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut parent = File::open(parent_path).map_err(|e| {
        anyhow::anyhow!(
            "open {}: {e}{}",
            parent_path.display(),
            root_hint(parent_path)
        )
    })?;
    // One owner for all: a directory swapped in on the way has no say.
    let owner = owner_in(parent_path, &parent)
        .map_err(|e| anyhow::anyhow!("stat {}: {e}", parent_path.display()))?;
    for path in missing.into_iter().rev() {
        let name = path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("invalid directory {}", path.display()))?;
        let open = || {
            open_dir_at(&parent, name)
                .map_err(|e| anyhow::anyhow!("open the new directory {}: {e}", path.display()))
        };
        let new = match make(path, &parent, owner) {
            Ok(()) => {
                made(path);
                let new = open()?;
                let meta = new
                    .metadata()
                    .map_err(|e| anyhow::anyhow!("stat {}: {e}", path.display()))?;
                let uid = owner.map_or_else(euid, |(uid, _)| uid);
                if meta.uid() != uid || meta.mode() & 0o777 != 0o755 {
                    anyhow::bail!(
                        "{} is not as qclient created it: owner uid {}, mode {:o}, not uid \
                         {uid}, mode 755. Another program may have replaced or changed it; \
                         qclient did not change its owner or mode. Check it, then retry",
                        path.display(),
                        meta.uid(),
                        meta.mode() & 0o7777
                    );
                }
                new
            }
            // Created meanwhile by another run: it is that run's to set up.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => open()?,
            Err(e) => match owner {
                Some((uid, gid)) => {
                    anyhow::bail!("create {} as uid {uid}, gid {gid}: {e}", path.display())
                }
                None => anyhow::bail!("create {}: {e}{}", path.display(), root_hint(path)),
            },
        };
        parent = new;
    }
    Ok(())
}

/// Whether a file/dir exists (`client/utils/fileUtils.go` `FileExists`).
pub fn file_exists<P: AsRef<Path>>(p: P) -> bool {
    p.as_ref().exists()
}

/// The node binary to run for this host: see [`resolve_node_binary`].
pub fn node_binary() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().ok();
    let cwd_entries: Vec<PathBuf> = std::fs::read_dir(".")
        .map(|dir| dir.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    resolve_node_binary(
        find_on_path(NODE_SERVICE_NAME),
        exe.as_deref(),
        &|p| p.is_file(),
        &cwd_entries,
        os_type(),
        arch(),
    )
}

/// The first executable file `name` in a `$PATH` directory, as the shell
/// would run it.
fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|p| is_executable(p))
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

/// Locate the node binary, in order: `on_path`, the `quilibrium-node` that
/// `qclient node install`/`link` put on PATH; the release file beside the
/// running qclient `exe`, its leading `qclient` replaced by `node`
/// (`qclient-2.1.0.25-linux-amd64` runs `node-2.1.0.25-linux-amd64`); else
/// the one `node-<version>-<os>-<arch>` file among `cwd_entries`, as a node
/// run from its release files keeps it. Copies with a further suffix
/// (`.bak-…`, `.candidate-…`, `.dgst`) never qualify, and of several
/// versions none is picked.
fn resolve_node_binary(
    on_path: Option<PathBuf>,
    exe: Option<&Path>,
    is_file: &dyn Fn(&Path) -> bool,
    cwd_entries: &[PathBuf],
    os: &str,
    arch: &str,
) -> anyhow::Result<PathBuf> {
    if let Some(path) = on_path {
        return Ok(path);
    }
    let beside = exe.and_then(|exe| {
        let rest = exe
            .file_name()?
            .to_str()?
            .strip_prefix(RELEASE_TYPE_QCLIENT)?;
        // Only a versioned name: a bare `qclient` would map to `node`,
        // which on many hosts is Node.js.
        rest.starts_with('-')
            .then(|| exe.with_file_name(format!("{RELEASE_TYPE_NODE}{rest}")))
    });
    if let Some(path) = beside.filter(|p| is_file(p)) {
        return Ok(path);
    }
    let suffix = format!("-{os}-{arch}");
    let found: Vec<&PathBuf> = cwd_entries
        .iter()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix("node-"))
                .and_then(|n| n.strip_suffix(suffix.as_str()))
                .is_some_and(is_release_version)
                && is_file(p)
        })
        .collect();
    match found.as_slice() {
        [one] => Ok((*one).clone()),
        [] => anyhow::bail!(
            "no node binary found: {NODE_SERVICE_NAME} is not on PATH, no node-… file \
             matching this qclient's name sits beside it, and the current directory \
             holds no node-<version>{suffix}; run 'qclient node link' to put an installed \
             version on PATH, or run qclient from the node directory"
        ),
        several => {
            let mut names: Vec<String> = several
                .iter()
                .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .collect();
            names.sort();
            anyhow::bail!(
                "several node binaries in the current directory ({}) and none beside this \
                 qclient matches its name; run the qclient-<version>{suffix} of the version \
                 to use from this directory, or move the others away",
                names.join(", ")
            )
        }
    }
}

/// A release version such as `2.1.0.25`: digits and dots.
fn is_release_version(v: &str) -> bool {
    v.starts_with(|c: char| c.is_ascii_digit()) && v.chars().all(|c| c.is_ascii_digit() || c == '.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arch_and_os_are_normalized() {
        // Whatever host we run on, the value is one of the Go-style names
        // or the raw fallback; the important invariant is the mapping.
        assert_eq!(
            arch(),
            match std::env::consts::ARCH {
                "x86_64" => "amd64",
                "aarch64" => "arm64",
                o => o,
            }
        );
    }

    #[test]
    fn the_hosts_links_stay_in_usr_local_bin() {
        for os in ["linux", "darwin"] {
            assert_eq!(
                layout(os, false, false).link_dir(),
                Path::new("/usr/local/bin")
            );
        }
    }

    /// The layout an account with the home `/home/op` gets where only
    /// `there` exist.
    fn account(home: Option<&str>, there: &[&str]) -> InstallLayout {
        InstallLayout::for_account("linux", home.map(Path::new), &|p| {
            there.iter().any(|t| Path::new(t) == p)
        })
    }

    /// Root has the host's install whatever exists. Another account keeps
    /// using a host install, gets one of its own where there is none, and
    /// uses its own once it exists.
    #[test]
    fn an_account_gets_its_own_install_only_without_a_hosts() {
        const VAR: &str = "/var/quilibrium";
        const OWN: &str = "/home/op/.local/share/quilibrium";
        let own = InstallLayout::for_user(Path::new("/home/op"));
        assert_eq!(own.root, Path::new(OWN));
        assert_eq!(own.link_dir(), Path::new("/home/op/.local/bin"));
        for (there, root) in [
            (&[][..], OWN),
            (&[VAR][..], VAR),
            (&[OWN][..], OWN),
            (&[VAR, OWN][..], OWN),
        ] {
            let got = account(Some("/home/op"), there);
            assert_eq!(got.root, Path::new(root), "own_tree_choice: {there:?}");
            assert_eq!(got.user_home.is_some(), root == OWN, "{there:?}");
            assert_eq!(account(None, there).root, Path::new(VAR), "{there:?}");
        }
        for (home, own) in [("/home/op", true), ("/", false), ("", false)] {
            assert_eq!(is_own_home(Path::new(home)), own, "home {home:?}");
        }
    }

    /// `sudo qclient node ...` is refused, naming the command without sudo,
    /// only where the account that ran sudo holds the one install.
    #[test]
    fn sudo_is_refused_where_only_the_users_own_install_exists() {
        let home = Path::new("/home/op");
        let own = InstallLayout::for_user(home).root;
        let refuse = |there: &[&Path], home: Option<&Path>| {
            sudo_refusal(home, "linux", &|p| there.contains(&p))
        };
        let text = refuse(&[&own], Some(home)).expect("sudo_made_a_second_install");
        assert!(text.contains("without sudo"), "{text}");
        let var = Path::new(VAR_ROOT_PATH);
        assert_eq!(refuse(&[&own, var], Some(home)), None);
        assert_eq!(refuse(&[], Some(home)), None);
        assert_eq!(refuse(&[&own], None), None);
    }

    /// The own install's commands take no sudo, another path's do; and the
    /// line for `PATH` is given until its link directory is there.
    #[test]
    fn an_own_install_names_no_sudo_and_its_path_line() {
        let own = InstallLayout::for_user(Path::new("/home/op"));
        assert_eq!(own.sudo_for(&own.update_lock_path()), "", "own_names_sudo");
        assert_eq!(own.sudo_for(Path::new("/var/quilibrium")), "sudo ");
        let host = layout("linux", false, true);
        assert_eq!(host.sudo_for(&own.root), "sudo ");
        let path = std::ffi::OsStr::new;
        assert!(own
            .path_note(Some(path("/usr/bin")))
            .is_some_and(|n| n.contains("export PATH=")));
        let with = path("/usr/bin:/home/op/.local/bin");
        assert_eq!(own.path_note(Some(with)), None);
        assert_eq!(host.path_note(Some(path("/usr/bin"))), None);
    }

    /// Under umask 002, many hosts' default, the parents made for an
    /// account's install are closed to its group all the same: the start
    /// check refuses a stored source below one the group can write.
    #[cfg(unix)]
    #[test]
    fn an_installs_parents_are_closed_under_umask_002() {
        use std::os::unix::fs::PermissionsExt;
        const HOME: &str = "QUIL_TEST_UMASK_HOME";
        if let Some(home) = std::env::var_os(HOME) {
            ensure_install_dir(&InstallLayout::for_user(Path::new(&home)).root).unwrap();
            return;
        }
        let tmp = tempfile::TempDir::new().unwrap();
        // A umask is the whole process's: set it in one of its own.
        let done = std::process::Command::new("sh")
            .args(["-c", "umask 002 && exec \"$@\"", "sh"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture"])
            .arg("system::tests::an_installs_parents_are_closed_under_umask_002")
            .env(HOME, tmp.path())
            .output()
            .unwrap();
        assert!(done.status.success(), "{done:?}");
        let root = InstallLayout::for_user(tmp.path()).root;
        for dir in root.ancestors().take_while(|d| *d != tmp.path()) {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o755, "umask_opened_parent: {}", dir.display());
        }
    }

    /// A missing link directory and its missing parents are created 0755;
    /// an existing parent keeps its mode.
    #[cfg(unix)]
    #[test]
    fn a_missing_link_dir_is_created_0755_and_an_existing_one_kept() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let tmp = tempfile::TempDir::new().unwrap();
        let usr = tmp.path().join("usr");
        std::fs::create_dir(&usr).unwrap();
        std::fs::set_permissions(&usr, std::fs::Permissions::from_mode(0o700)).unwrap();
        let bin = usr.join("local").join("bin");
        create_dirs(&bin, None).unwrap();
        assert_eq!(mode(&usr.join("local")), 0o755);
        assert_eq!(mode(&bin), 0o755);
        assert_eq!(mode(&usr), 0o700);
        create_dirs(&bin, None).unwrap();
        assert_eq!(mode(&bin), 0o755);
    }

    /// Every directory missing below an existing one is created as that
    /// one's owner, which is read once. The creation is recorded and done as
    /// this user, so the result does not depend on the host's users or
    /// privileges.
    #[cfg(unix)]
    #[test]
    fn a_new_dir_is_created_as_the_owner_of_its_nearest_parent() {
        use std::cell::RefCell;
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let me = std::fs::metadata(tmp.path()).unwrap().uid();
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let quil = home.join(".quilibrium");
        let log = quil.join("configs").join(".log");

        let asked = RefCell::new(Vec::new());
        let created = RefCell::new(Vec::new());
        create_dirs_with(
            &log,
            &|parent, _| {
                asked.borrow_mut().push(parent.to_path_buf());
                Ok(Some((me, 1001)))
            },
            &|p, parent, owner| {
                created.borrow_mut().push((p.to_path_buf(), owner));
                make_dir_as(p, parent, None)
            },
            &|_| {},
        )
        .unwrap();
        let want: Vec<(PathBuf, Option<(u32, u32)>)> =
            [quil.clone(), quil.join("configs"), log.clone()]
                .into_iter()
                .map(|p| (p, Some((me, 1001))))
                .collect();
        assert_eq!(*created.borrow(), want, "created_as_another");
        assert_eq!(*asked.borrow(), [home]);
        assert!(log.is_dir());
    }

    /// The service's directories, set up below one of the operator's, are the
    /// operator's and 0755, and that one keeps its owner and mode. Run as
    /// root, the operator is another user, who cannot reach that directory
    /// by its path.
    #[cfg(unix)]
    #[test]
    fn service_dirs_get_their_parents_owner_and_mode_0755() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        const NOBODY: u32 = 65534;
        let owner_and_mode = |p: &Path| {
            let meta = std::fs::metadata(p).unwrap();
            (meta.uid(), meta.gid(), meta.mode() & 0o7777)
        };
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        if is_root() {
            std::os::unix::fs::chown(&home, Some(NOBODY), Some(NOBODY)).unwrap();
        }
        let (uid, gid, mode) = owner_and_mode(&home);
        let log = home.join(".quilibrium").join("logs");
        ensure_dir_owned_like_parent(&log).unwrap();
        for dir in [home.join(".quilibrium"), log] {
            assert_eq!(owner_and_mode(&dir), (uid, gid, 0o755), "{}", dir.display());
        }
        assert_eq!(owner_and_mode(&home), (uid, gid, mode));
    }

    /// The layout on `os` where of the two roots only those flagged exist.
    fn layout(os: &str, opt_exists: bool, var_exists: bool) -> InstallLayout {
        InstallLayout::for_os(os, &|p: &Path| {
            (opt_exists && p == Path::new(OPT_ROOT_PATH))
                || (var_exists && p == Path::new(VAR_ROOT_PATH))
        })
    }

    /// The node config directory the service runs, in the tests.
    const SERVICE_CONFIG: &str = "/Users/op/.quilibrium/configs/default";

    /// Every path of a layout, the service logs for [`SERVICE_CONFIG`]
    /// last.
    fn paths(layout: &InstallLayout) -> [PathBuf; 6] {
        [
            layout.root.clone(),
            layout.client_data_path(),
            layout.node_data_path(),
            layout.node_env_path(),
            layout.update_lock_path(),
            layout.service_log_dir(Path::new(SERVICE_CONFIG)),
        ]
    }

    fn expected(root: &str, log: &str) -> [PathBuf; 6] {
        [
            PathBuf::from(root),
            PathBuf::from(format!("{root}/bin/qclient")),
            PathBuf::from(format!("{root}/bin/node")),
            PathBuf::from(format!("{root}/quilibrium.env")),
            PathBuf::from(format!("{root}/.auto-update.lock")),
            PathBuf::from(log),
        ]
    }

    /// Linux keeps the Go client's layout whichever roots exist.
    #[test]
    fn linux_keeps_the_var_layout() {
        for (opt, var) in [(false, false), (true, false), (false, true), (true, true)] {
            let linux = layout("linux", opt, var);
            assert_eq!(
                paths(&linux),
                expected("/var/quilibrium", "/var/log/quilibrium"),
                "opt={opt} var={var}"
            );
            assert!(!linux.kept_var_install);
        }
    }

    /// A macOS host without an earlier install gets the layout under
    /// `/opt/quilibrium`, the service logs beside the node's own.
    #[test]
    fn macos_installs_under_opt() {
        let mac = layout("darwin", false, false);
        assert_eq!(
            paths(&mac),
            expected(
                "/opt/quilibrium",
                "/Users/op/.quilibrium/configs/default/.log"
            )
        );
        assert!(!mac.kept_var_install);
    }

    /// Once `/opt/quilibrium` exists it is the root, also beside an older
    /// `/var/quilibrium`.
    #[test]
    fn macos_prefers_opt_once_it_exists() {
        for var in [false, true] {
            let mac = layout("darwin", true, var);
            assert_eq!(mac.root, PathBuf::from("/opt/quilibrium"), "var={var}");
            assert!(!mac.kept_var_install);
        }
    }

    /// An earlier macOS install under `/var/quilibrium` keeps its whole
    /// layout while `/opt/quilibrium` does not exist, so upgrades find its
    /// releases, lock, environment file and logs.
    #[test]
    fn macos_keeps_an_existing_var_install() {
        let mac = layout("darwin", false, true);
        assert_eq!(
            paths(&mac),
            expected("/var/quilibrium", "/var/log/quilibrium")
        );
        assert!(mac.kept_var_install);
    }

    /// The printed line names the root and log directory, and says why an
    /// existing `/var` install is kept.
    #[test]
    fn the_layout_in_use_is_named() {
        let opt = InstallLayout {
            root: PathBuf::from("/opt/quilibrium"),
            var_layout: false,
            kept_var_install: false,
            user_home: None,
        };
        assert_eq!(
            opt.notice(),
            "qclient: install root /opt/quilibrium (service logs beside the node's, in its \
             config's .log)"
        );
        let kept = InstallLayout {
            root: PathBuf::from("/var/quilibrium"),
            var_layout: true,
            kept_var_install: true,
            user_home: None,
        };
        assert_eq!(
            kept.notice(),
            "qclient: using the existing install under /var/quilibrium (service logs in \
             /var/log/quilibrium), as /opt/quilibrium does not exist"
        );
    }

    /// `resolve_node_binary` over a fake file system: `files` are the
    /// regular files, `cwd` the current directory's entries.
    fn resolve(
        on_path: Option<&str>,
        exe: &str,
        files: &[&str],
        cwd: &[&str],
    ) -> anyhow::Result<PathBuf> {
        let cwd: Vec<PathBuf> = cwd.iter().map(PathBuf::from).collect();
        resolve_node_binary(
            on_path.map(PathBuf::from),
            Some(Path::new(exe)),
            &|p| files.iter().any(|f| Path::new(f) == p),
            &cwd,
            "linux",
            "amd64",
        )
    }

    #[test]
    fn node_binary_on_path_comes_first() {
        let node = "./node-2.1.0.25-linux-amd64";
        let found = resolve(
            Some("/usr/local/bin/quilibrium-node"),
            "/opt/q/qclient-2.1.0.25-linux-amd64",
            &["/opt/q/node-2.1.0.25-linux-amd64", node],
            &[node],
        )
        .unwrap();
        assert_eq!(found, PathBuf::from("/usr/local/bin/quilibrium-node"));
    }

    #[test]
    fn node_binary_beside_qclient_matches_its_name() {
        // The sibling wins over the current directory's other version.
        let other = "./node-2.1.0.24-linux-amd64";
        let found = resolve(
            None,
            "/opt/q/qclient-2.1.0.25-linux-amd64",
            &["/opt/q/node-2.1.0.25-linux-amd64", other],
            &[other],
        )
        .unwrap();
        assert_eq!(found, PathBuf::from("/opt/q/node-2.1.0.25-linux-amd64"));
    }

    #[test]
    fn node_binary_beside_bare_qclient_is_not_node_js() {
        let node = "./node-2.1.0.25-linux-amd64";
        let found = resolve(None, "/usr/bin/qclient", &["/usr/bin/node", node], &[node]).unwrap();
        assert_eq!(found, PathBuf::from(node));
    }

    #[test]
    fn node_binary_in_cwd_skips_copies_and_other_platforms() {
        let node = "./node-2.1.0.25-linux-amd64";
        let cwd = [
            node,
            "./node-2.1.0.24-linux-amd64.bak-20261020",
            "./node-2.1.0.25-linux-amd64.candidate-abc",
            "./node-2.1.0.25-linux-amd64.dgst",
            "./node-2.1.0.25-linux-arm64",
            "./node-2.1.0.25-darwin-amd64",
            "./node-linux-amd64",
            "./qclient-2.1.0.25-linux-amd64",
        ];
        // qclient was not started from here, so nothing sits beside it.
        let exe = "/opt/other/qclient-2.1.0.25-linux-amd64";
        let found = resolve(None, exe, &cwd, &cwd).unwrap();
        assert_eq!(found, PathBuf::from(node));
    }

    #[test]
    fn node_binary_in_cwd_must_be_a_regular_file() {
        let node = "./node-2.1.0.25-linux-amd64";
        let dir = "./node-2.1.0.24-linux-amd64";
        let found = resolve(None, "/opt/q/qclient", &[node], &[dir, node]).unwrap();
        assert_eq!(found, PathBuf::from(node));
    }

    #[test]
    fn node_binary_of_several_versions_is_none() {
        let cwd = ["./node-2.1.0.24-linux-amd64", "./node-2.1.0.25-linux-amd64"];
        let err = resolve(None, "/opt/q/qclient", &cwd, &cwd)
            .unwrap_err()
            .to_string();
        assert!(err.contains("several node binaries"), "{err}");
        assert!(
            err.contains("node-2.1.0.24-linux-amd64, node-2.1.0.25-linux-amd64"),
            "{err}"
        );
    }

    #[test]
    fn node_binary_not_found_names_the_fixes() {
        let err = resolve(None, "/opt/q/qclient", &[], &["./.config"])
            .unwrap_err()
            .to_string();
        assert!(err.contains("quilibrium-node is not on PATH"), "{err}");
        assert!(err.contains("node-<version>-linux-amd64"), "{err}");
        assert!(err.contains("qclient node link"), "{err}");
        assert!(err.contains("from the node directory"), "{err}");
    }

    /// A user database of `(name, uid, home)` rows.
    #[cfg(unix)]
    const USERS: &[(&str, libc::uid_t, &str)] = &[
        ("root", 0, "/root"),
        ("op", 1000, "/Users/op"),
        ("bare", 1001, "/srv/bare"),
    ];

    #[cfg(unix)]
    fn entry(&(name, _, home): &(&str, libc::uid_t, &str)) -> UserEntry {
        UserEntry {
            name: name.to_string(),
            home: PathBuf::from(home),
        }
    }

    #[cfg(unix)]
    fn by_name(name: &str) -> Option<UserEntry> {
        USERS.iter().find(|row| row.0 == name).map(entry)
    }

    #[cfg(unix)]
    fn by_uid(uid: libc::uid_t) -> Option<UserEntry> {
        USERS.iter().find(|row| row.1 == uid).map(entry)
    }

    /// The service user is the operator who ran `sudo`, else the effective
    /// user; never a user the user database lacks.
    #[cfg(unix)]
    #[test]
    fn invoking_user_name_is_the_sudo_user_or_the_effective_user() {
        let name = |euid, sudo| user_name_for(euid, sudo, &by_name, &by_uid);
        assert_eq!(name(0, Some("op")).as_deref(), Some("op"));
        assert_eq!(name(0, None).as_deref(), Some("root"));
        assert_eq!(name(0, Some("root")).as_deref(), Some("root"));
        assert_eq!(name(0, Some("ghost")).as_deref(), Some("root"));
        assert_eq!(name(0, Some("")).as_deref(), Some("root"));
        assert_eq!(name(1000, Some("bare")).as_deref(), Some("op"));
        assert_eq!(name(1001, None).as_deref(), Some("bare"));
        assert_eq!(name(4242, None), None);
    }

    /// The home is the operator's under sudo, else `$HOME`, else, with
    /// `$HOME` unset or empty, the effective user's in the user database.
    #[cfg(unix)]
    #[test]
    fn a_missing_home_falls_back_to_the_user_database() {
        let home = |euid, sudo, env: Option<&str>| {
            home_for(euid, sudo, env.map(PathBuf::from), &by_name, &by_uid)
        };
        let op = Some(PathBuf::from("/Users/op"));
        assert_eq!(home(1000, None, None), op);
        assert_eq!(home(1000, None, Some("")), op);
        assert_eq!(
            home(1000, None, Some("/tmp/h")),
            Some(PathBuf::from("/tmp/h"))
        );
        assert_eq!(home(0, Some("op"), Some("/var/root")), op);
        assert_eq!(home(0, Some("op"), None), op);
        assert_eq!(
            home(0, Some("ghost"), Some("/var/root")),
            Some(PathBuf::from("/var/root"))
        );
        assert_eq!(home(0, Some("ghost"), None), Some(PathBuf::from("/root")));
        assert_eq!(home(1000, Some("bare"), None), op);
        assert_eq!(home(4242, None, None), None);
    }

    /// The C library's user database answers for the current user by id
    /// and by name, whatever the host calls it; an unknown or malformed
    /// name has no entry.
    #[cfg(unix)]
    #[test]
    fn the_user_database_answers_for_the_current_user() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        let me = user_by_uid(uid).expect("the effective user has an entry");
        assert!(!me.name.is_empty(), "{me:?}");
        assert!(me.home.is_absolute(), "{me:?}");
        // Another name may share the id; the name found must answer for
        // itself.
        let named = user_by_name(&me.name).expect("the name found has an entry");
        assert_eq!(named.name, me.name);
        assert!(named.home.is_absolute(), "{named:?}");
        assert_eq!(user_by_name("qclient-test-no-such-user"), None);
        assert_eq!(user_by_name("ro\0ot"), None);
    }

    /// The home is the entry's home directory, not its comment (GECOS)
    /// field or its name.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn an_entrys_home_is_its_home_directory() {
        let found = user_entry(|pwd, buf, len, result| {
            let text = b"op\0/Users/op\0Op Q. User\0";
            assert!(len >= text.len());
            // SAFETY: `buf` holds `len` >= text.len() bytes, `pwd` and
            // `result` are valid for writes.
            unsafe {
                std::ptr::copy_nonoverlapping(text.as_ptr().cast(), buf, text.len());
                let mut entry: libc::passwd = std::mem::zeroed();
                entry.pw_name = buf;
                entry.pw_dir = buf.add(3);
                entry.pw_gecos = buf.add(13);
                pwd.write(entry);
                *result = pwd;
            }
            0
        });
        assert_eq!(
            found,
            Some(UserEntry {
                name: "op".to_string(),
                home: PathBuf::from("/Users/op"),
            })
        );
    }

    /// A lookup reporting `ERANGE` gets a doubled buffer until its entry
    /// fits; an unknown user (no result) is `None`.
    #[cfg(unix)]
    #[test]
    fn a_lookup_grows_its_buffer_until_the_entry_fits() {
        let lens = std::cell::RefCell::new(Vec::new());
        let found = user_entry(|pwd, buf, len, result| {
            lens.borrow_mut().push(len);
            if len < 4096 {
                return libc::ERANGE;
            }
            let text = b"op\0/Users/op\0";
            // SAFETY: `buf` holds `len` >= 4096 bytes, `pwd` and `result`
            // are valid for writes.
            unsafe {
                std::ptr::copy_nonoverlapping(text.as_ptr().cast(), buf, text.len());
                let mut entry: libc::passwd = std::mem::zeroed();
                entry.pw_name = buf;
                entry.pw_dir = buf.add(3);
                pwd.write(entry);
                *result = pwd;
            }
            0
        });
        assert_eq!(
            found,
            Some(UserEntry {
                name: "op".to_string(),
                home: PathBuf::from("/Users/op"),
            })
        );
        assert_eq!(*lens.borrow(), [1024, 2048, 4096]);
        assert_eq!(user_entry(|_, _, _, _| 0), None);
        assert_eq!(user_entry(|_, _, _, _| libc::EIO), None);
    }

    /// Run [`create_dirs_noting`] on a new directory that `swap` replaces
    /// right after it is made; returns the result and that directory's path.
    #[cfg(unix)]
    fn create_swapped(tmp: &Path, swap: &dyn Fn(&Path)) -> (anyhow::Result<()>, PathBuf) {
        let dir = tmp.join("log");
        let result = create_dirs_noting(&dir, None, &|path| {
            std::fs::remove_dir(path).unwrap();
            swap(path);
        });
        (result, dir)
    }

    /// A new directory swapped for a link before it is opened: the directory
    /// the link names keeps its owner and mode.
    #[cfg(unix)]
    #[test]
    fn a_new_dir_swapped_for_a_link_changes_nothing_else() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let victim = tmp.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (result, _) = create_swapped(tmp.path(), &|path| {
            std::os::unix::fs::symlink(&victim, path).unwrap()
        });
        let mode = std::fs::metadata(&victim).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700, "link_target_changed: {result:?}");
        assert!(result.is_err());
    }

    /// A new directory swapped for another one is refused, and that one
    /// keeps its mode.
    #[cfg(unix)]
    #[test]
    fn a_new_dir_swapped_for_another_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let (result, dir) = create_swapped(tmp.path(), &|path| {
            std::fs::create_dir(path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o770)).unwrap();
        });
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o770, "other_dir_changed: {result:?}");
        let err = result.unwrap_err().to_string();
        assert!(err.contains("is not as qclient created it"), "{err}");
    }

    /// A new directory swapped for a private one of the same owner that holds
    /// a file is refused, and that one keeps its owner and mode.
    #[cfg(unix)]
    #[test]
    fn a_new_dir_swapped_for_a_private_one_in_use_is_refused() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let owner_and_mode = |p: &Path| {
            let meta = std::fs::metadata(p).unwrap();
            (meta.uid(), meta.gid(), meta.mode() & 0o7777)
        };
        let tmp = tempfile::TempDir::new().unwrap();
        let private = tmp.path().join("private");
        std::fs::create_dir(&private).unwrap();
        std::fs::write(private.join("key"), b"k").unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
        let before = owner_and_mode(&private);
        let (result, dir) = create_swapped(tmp.path(), &|path| {
            std::fs::rename(&private, path).unwrap();
        });
        assert!(dir.join("key").exists());
        let after = owner_and_mode(&dir);
        assert_eq!(after, before, "private_dir_changed: {result:?}");
        assert!(result.is_err(), "private_dir_accepted");
    }
}
