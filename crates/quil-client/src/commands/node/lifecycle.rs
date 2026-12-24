//! `qclient node install|update|link|uninstall` — node binary lifecycle.
//!
//! Port of `client/cmd/node/{install,update,link,uninstall}.go`. Reuses the
//! shared release download+verify ([`crate::release`]) and service management
//! ([`super::service`]). Install/symlink paths require root.

use std::path::Path;

use quil_config::release_source::{owner_and_mode, Stat};

use crate::bounded_command::{output_within, COMMAND_LIMIT};
use crate::install_tree::{self, Access};
use crate::release_source::{self, ReleaseSource, ReleaseSourceArgs};
use crate::{release, system};

/// Take the exclusive lock at `path` (created 0600 if absent) until the
/// returned file closes; fail at once if another run holds it. `node
/// install`, `node update`, `node link`, `node uninstall`, `node clean`,
/// `qclient update` and `node auto-update enable` naming a source hold
/// [`system::update_lock_path`] while they change the install or its
/// release source, so auto-update runs (every 10 minutes) and manual runs
/// never overlap.
pub(crate) fn lock_node_updates(path: &Path) -> anyhow::Result<std::fs::File> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| anyhow::anyhow!("create {}: {e} (root required)", dir.display()))?;
    }
    let file = open_lock(path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => anyhow::bail!(
            "another qclient install, update or release source change is running (it \
             holds {}); nothing done",
            path.display()
        ),
        Err(std::fs::TryLockError::Error(e)) => {
            anyhow::bail!("lock {}: {e}", path.display())
        }
    }
}

/// Open the lock file at `path`, created 0600 if absent. It must be a
/// regular file: a link there is not followed and a FIFO is not waited on.
pub(crate) fn open_lock(path: &Path) -> anyhow::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // Each command fails on a lock file: run again, it removes no held lock.
    let refused = || {
        let lock = install_tree::shell_word(path);
        let command = match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.is_dir() => format!("sudo rm -r {lock}/"),
            Ok(meta) if meta.is_symlink() => format!("sudo test -L {lock} && sudo rm {lock}"),
            _ => format!("sudo test ! -f {lock} && sudo rm {lock}"),
        };
        anyhow::anyhow!(
            "{} is not a regular file; run '{command}' and retry",
            path.display()
        )
    };
    let file = options
        .open(path)
        .map_err(|e| match std::fs::symlink_metadata(path) {
            Ok(meta) if !meta.is_file() => refused(),
            _ => anyhow::anyhow!("open {}: {e} (root required)", path.display()),
        })?;
    let meta = file
        .metadata()
        .map_err(|e| anyhow::anyhow!("stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(refused());
    }
    Ok(file)
}

/// Take the update lock at `lock`, in the install root, and with `access`
/// first take the install root back to root and replace a lock file another
/// account could hold, then take back `bin/` and, with `versions`, the
/// release directories in it ([`install_tree`]).
pub(crate) fn lock_install_tree(
    lock: &Path,
    versions: bool,
    access: Option<Access>,
) -> anyhow::Result<std::fs::File> {
    let (Some(root), Some(access)) = (lock.parent(), access) else {
        return lock_node_updates(lock);
    };
    install_tree::take_root(root, access)?;
    install_tree::clear_foreign_lock(lock, access)?;
    let held = lock_node_updates(lock)?;
    install_tree::take_bin(root, versions, access)?;
    Ok(held)
}

/// [`lock_install_tree`] on this host, before releases are installed,
/// checked or linked.
pub(crate) fn lock_host_tree() -> anyhow::Result<std::fs::File> {
    lock_install_tree(&system::update_lock_path(), true, install_tree::as_root())
}

/// `node install [version]` — download+verify+install the node binary from
/// the release source `source` names (else the stored or official one),
/// then install the system service. An older version than the linked one
/// needs `--allow-downgrade` in `overrides`.
pub async fn install(
    version: Option<&str>,
    overrides: release::Overrides,
    source: &ReleaseSourceArgs,
) -> anyhow::Result<()> {
    source.named()?; // refuse flags that name no source before the tree is touched
    let _lock = lock_host_tree()?;
    let source = release_source::active(source)?;
    let version = resolve_version(version, &source).await?;
    super::service::check_install_user()?;
    println!("Installing Quilibrium node {version}...");
    let installed = release::download_and_install(
        &source,
        system::RELEASE_TYPE_NODE,
        &version,
        &system::default_node_symlink_path(),
        overrides,
    )
    .await?;
    println!("Installed node to {}", installed.path.display());
    super::service::run("install")?;
    Ok(())
}

/// `node update [version] [--restart]` — install a newer
/// node version from the release source `source` names (else the stored or
/// official one) and optionally restart the service if it runs; a stopped
/// service stays stopped. An older version than the linked one needs
/// `--allow-downgrade` in `overrides`.
pub async fn update(
    version: Option<&str>,
    restart: bool,
    overrides: release::Overrides,
    source: &ReleaseSourceArgs,
) -> anyhow::Result<()> {
    source.named()?; // refuse flags that name no source before the tree is touched
    let _lock = lock_host_tree()?;
    if system::is_root() {
        match current_crontab() {
            Ok(crontab) => {
                if let Some(warning) = cron_warning(&crontab, &owner_and_mode) {
                    eprintln!("{warning}");
                }
            }
            Err(e) => eprintln!("warning: root's auto-update job is not checked: {e}"),
        }
    }
    let source = release_source::active(source)?;
    let version = resolve_version(version, &source).await?;
    println!("Updating Quilibrium node to {version}...");
    let installed = release::download_and_install(
        &source,
        system::RELEASE_TYPE_NODE,
        &version,
        &system::default_node_symlink_path(),
        overrides,
    )
    .await?;
    finish_update(installed.fresh, &installed.path, restart, &version)
}

/// What `node update` does once `version` is installed at `path`
/// (`fresh`: by this run): with `restart`, restart the node service only
/// if it runs ([`restart_after_update`]). A release an earlier run
/// installed may still await its restart, if that one failed: then restart
/// a service that runs another file ([`super::service::restart_if_outdated`]).
fn finish_update(fresh: bool, path: &Path, restart: bool, version: &str) -> anyhow::Result<()> {
    if !fresh {
        println!("Node {version} is already installed; nothing to update");
        if restart {
            let found = super::service::restart_if_outdated(path)?;
            if let Some(line) = outdated_line(&found, version) {
                println!("{line}");
            }
        }
        return Ok(());
    }
    println!("Updated node to {}", path.display());
    let line = restart_after_update(restart, version, super::service::restart_if_running)?;
    if let Some(line) = line {
        println!("{line}");
    }
    Ok(())
}

/// What `node update --restart` says of the service it `found` when
/// `version` was installed already; nothing when all is as it should be.
fn outdated_line(found: &super::service::Outdated, version: &str) -> Option<String> {
    use super::service::Outdated;
    match found {
        Outdated::Stopped | Outdated::Current => None,
        Outdated::Restarted(ran) => Some(format!(
            "The node service still ran {}; restarted it on node {version}",
            ran.display()
        )),
        Outdated::StartsOther(runs) => Some(format!(
            "The node service runs {}, not the linked node {version}, and its service file does \
             not start {}: not restarted",
            runs.display(),
            system::default_node_symlink_path().display()
        )),
    }
}

/// The service step of `node update` after a fresh install: with
/// `restart`, only `restart_if_running`
/// ([`super::service::restart_if_running`]), so a stopped node stays
/// stopped. Returns the line saying so when it did not run.
fn restart_after_update(
    restart: bool,
    version: &str,
    restart_if_running: impl FnOnce() -> anyhow::Result<bool>,
) -> anyhow::Result<Option<String>> {
    if restart && !restart_if_running()? {
        return Ok(Some(format!(
            "The node service is not running; node {version} applies at its next start"
        )));
    }
    Ok(None)
}

/// `node link [version]` — point `/usr/local/bin/quilibrium-node` at an
/// installed version (latest if unspecified) that the node's startup check
/// starts: signed by the official signatories, or by the release source
/// stored in its install root. `skip_library_check` links it whatever
/// shared library the host seems to lack.
pub fn link(version: Option<&str>, skip_library_check: bool) -> anyhow::Result<()> {
    drop(lock_host_tree()?); // root's from here on; link_startable locks again
    let version = match version {
        Some(v) if !v.is_empty() && v != "latest" => v.to_string(),
        _ => latest_installed_node_version()?,
    };
    let base = release::release_filename(system::RELEASE_TYPE_NODE, &version)?;
    let bin_path = system::node_data_path().join(&version).join(&base);
    let link = system::default_node_symlink_path();
    link_startable(
        &bin_path,
        &version,
        &link,
        &system::update_lock_path(),
        skip_library_check,
        &owner_and_mode,
    )?;
    println!("Linked {} → {}", link.display(), bin_path.display());
    match current_crontab() {
        Ok(crontab) => {
            if let Some(note) = auto_update_note(&crontab, &version) {
                println!("{note}");
            }
        }
        Err(e) => eprintln!("warning: cannot tell whether auto-update will undo this: {e}"),
    }
    Ok(())
}

/// What `node link` says when `crontab` holds the auto-update job, whose
/// next run links the latest release again, undoing a rollback to
/// `version`.
fn auto_update_note(crontab: &str, version: &str) -> Option<String> {
    let runs = |l: &str| l.contains(CRON_MARKER) && !l.trim_start().starts_with('#');
    crontab.lines().any(runs).then(|| {
        format!(
            "Auto-update is on: within 10 minutes it links the latest release again, if that is \
             not {version}. To stay on {version}, run 'sudo qclient node auto-update disable'"
        )
    })
}

/// Point `link` at the installed release `bin_path` (of `version`) only if
/// the node's and qclient's startup check ([`release::check_starts`])
/// starts it, reading its install root's stored release source with
/// `stat`, no other account can write it, and, unless
/// `skip_library_check`, the host lacks no shared library it needs
/// ([`crate::runtime_libs::check`]). All run under the
/// update lock at `lock`, so no install, update or source change runs
/// between the check and the link: linked, a release the check refuses
/// stops the node at its next start.
fn link_startable(
    bin_path: &Path,
    version: &str,
    link: &Path,
    lock: &Path,
    skip_library_check: bool,
    stat: Stat,
) -> anyhow::Result<()> {
    let _lock = lock_node_updates(lock)?;
    if !bin_path.exists() {
        anyhow::bail!("node binary not found: {}", bin_path.display());
    }
    // Older than the linked one, when this is a rollback.
    let reinstall = format!("'sudo qclient node install {version} --allow-downgrade'");
    if !install_tree::is_own_file(bin_path, stat) {
        anyhow::bail!(
            "refusing {}: another account can write it or it is a link; reinstall it with \
             {reinstall}",
            bin_path.display()
        );
    }
    release::check_starts(bin_path, stat)
        .map_err(|e| anyhow::anyhow!("{e}; or reinstall it with {reinstall}"))?;
    if !skip_library_check {
        crate::runtime_libs::check(bin_path)?;
    }
    release::switch_symlink(bin_path, link)
}

/// `node uninstall` — stop+remove the service and delete the node binaries +
/// symlink (configs are preserved).
pub fn uninstall() -> anyhow::Result<()> {
    uninstall_with(
        &system::update_lock_path(),
        install_tree::as_root(),
        &system::default_node_symlink_path(),
        &system::node_data_path(),
        &|| super::service::run("uninstall"),
    )
}

/// [`uninstall`] of the link `link` and the node releases in `data`, with
/// `stop` removing the service, under the update lock at `lock`: an update
/// running meanwhile would put back what this removes. Without an install
/// root there is nothing to lock.
fn uninstall_with(
    lock: &Path,
    access: Option<Access>,
    link: &Path,
    data: &Path,
    stop: &dyn Fn() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let installed = lock
        .parent()
        .is_some_and(|root| std::fs::symlink_metadata(root).is_ok());
    let _lock = installed
        .then(|| lock_install_tree(lock, false, access))
        .transpose()?;
    let _ = stop();
    let _ = std::fs::remove_file(link);
    if data.exists() {
        std::fs::remove_dir_all(data)
            .map_err(|e| anyhow::anyhow!("remove {}: {e} (root required)", data.display()))?;
    }
    println!("Uninstalled node binaries (configs preserved)");
    Ok(())
}

const CRON_MARKER: &str = "# quilibrium-auto-update";
/// The comment lines the Go client wrote around its cron entry.
const GO_CRON_BLOCK: (&str, &str) = ("### qclient-auto-update", "### end-qclient-auto-update");

/// `node auto-update [enable|disable|status]` — manage a cron job that runs
/// `qclient node update --restart` every 10 minutes. The job lives in
/// root's crontab, so each action needs root. `enable` stores the release
/// source `source` names for the job ([`release_source::store`]).
pub fn auto_update(action: &str, source: &ReleaseSourceArgs) -> anyhow::Result<()> {
    let named = source.named()?;
    if named.is_some() && action != "enable" {
        anyhow::bail!("--release-source is taken by 'auto-update enable' only");
    }
    match action {
        "enable" | "disable" | "status" => {}
        other => anyhow::bail!("must specify 'enable', 'disable', or 'status' (got {other:?})"),
    }
    require_root(action, system::is_root())?;
    match action {
        "enable" => cron_enable(named),
        "disable" => cron_disable(),
        _ => cron_status(),
    }
}

/// Fail unless `is_root`. The job installs node releases and restarts the
/// service, which needs root, so it lives in root's crontab; without root,
/// `crontab` would edit or read the invoking user's, whose job fails on
/// every run.
fn require_root(action: &str, is_root: bool) -> anyhow::Result<()> {
    if !is_root {
        anyhow::bail!(
            "auto-update {action} needs root: the job installs node releases under {} and \
             restarts the node service, so it runs from root's crontab; run 'sudo qclient \
             node auto-update {action}'",
            system::binary_path().display()
        );
    }
    Ok(())
}

/// The invoking user's crontab, empty when there is none or no `crontab`
/// command. One that does not end is an error, never an empty crontab,
/// which `auto-update` would write back over the user's.
fn current_crontab() -> anyhow::Result<String> {
    let mut list = std::process::Command::new("crontab");
    list.arg("-l");
    match output_within(&mut list, COMMAND_LIMIT) {
        Ok(Some(output)) => Ok(String::from_utf8_lossy(&output.stdout).into_owned()),
        Ok(None) => anyhow::bail!(
            "'crontab -l' did not end within {} s",
            COMMAND_LIMIT.as_secs()
        ),
        Err(_) => Ok(String::new()),
    }
}

/// A/B reproducer of the auto-update finding; it calls only functions whose
/// signatures predate the fix.
#[cfg(test)]
mod repro_tests {
    use super::*;

    /// The root cron entry ran the file the enabling qclient was started
    /// from, which an operator's directory lets a non-root user replace.
    /// Without an installed root-owned qclient the entry is now refused.
    #[test]
    fn reproduces_cron_runs_current_exe() {
        let exe = std::env::current_exe().unwrap();
        if let Ok(line) = cron_line() {
            assert!(
                !line.contains(&*exe.to_string_lossy()),
                "the root auto-update cron entry runs the executable that enabled it, {}: {line}",
                exe.display()
            );
        }
    }

    /// Root's cron entry ran `/usr/local/bin/qclient`, a link in a
    /// directory that is not always root's: Homebrew on Intel macOS gives
    /// `/usr/local/bin` to the admin user. That user repoints the link and
    /// root runs their file within 10 minutes. On a host with an installed
    /// qclient, every directory above the path the entry names must be
    /// owned by root and writable by no one else.
    #[cfg(unix)]
    #[test]
    fn reproduces_root_cron_runs_a_link_others_can_write() {
        use std::os::unix::fs::MetadataExt;
        let Ok(line) = cron_line() else {
            return;
        };
        println!("root's auto-update cron entry: {line}");
        let exe = line.split_whitespace().nth(5).unwrap().to_string();
        for dir in Path::new(&exe).ancestors().skip(1) {
            let meta = std::fs::metadata(dir).unwrap();
            assert!(
                meta.uid() == 0 && meta.mode() & 0o022 == 0,
                "root's auto-update cron entry runs {exe} from {}, which uid {} owns with \
                 mode {:o}: whoever can write it makes root run their file: {line}",
                dir.display(),
                meta.uid(),
                meta.mode() & 0o7777
            );
        }
    }
}

fn write_crontab(contents: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut child = std::process::Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| anyhow::anyhow!("run crontab (is cron installed?): {e}"))?;
    child.stdin.take().unwrap().write_all(contents.as_bytes())?;
    if !child.wait()?.success() {
        anyhow::bail!("crontab write failed");
    }
    Ok(())
}

/// The cron entry. It runs `<install root>/current`
/// ([`system::QCLIENT_ROOT_LINK`]), which `qclient update` and
/// install-qclient.sh point at the release they verified: the job runs as
/// root, so it never runs `/usr/local/bin/qclient`, whose directory another
/// user may own (Homebrew gives it to the admin user on Intel macOS), nor
/// the file this qclient was started from.
fn cron_line() -> anyhow::Result<String> {
    let install_root = system::client_data_path();
    let install_root = std::fs::canonicalize(&install_root)
        .map_err(|e| anyhow::anyhow!("resolve {}: {e}", install_root.display()))?;
    let qclient = install_root.join(system::QCLIENT_ROOT_LINK);
    check_cron_target(&qclient, &install_root)?;
    Ok(cron_entry(&qclient))
}

fn cron_entry(qclient: &Path) -> String {
    format!(
        "{} {} node update --restart {CRON_MARKER}",
        system::DEFAULT_AUTO_UPDATE_INTERVAL,
        qclient.display()
    )
}

/// Root runs the auto-update job, so the path its entry names (`qclient`)
/// must resolve to an installed qclient release under `install_root`, and
/// the directories holding that path, the release and every directory
/// above it must be owned by root and writable by no one else: whoever can
/// write one of them can make root run their file.
#[cfg(unix)]
fn check_cron_target(qclient: &Path, install_root: &Path) -> anyhow::Result<()> {
    check_cron_target_with(qclient, install_root, &|path| {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path)?;
        Ok((meta.uid(), meta.mode()))
    })
}

/// [`check_cron_target`] reading each path's `(owner uid, mode)` from
/// `stat`, so a test sets owners and modes without chown or host paths.
#[cfg(unix)]
fn check_cron_target_with(
    qclient: &Path,
    install_root: &Path,
    stat: &dyn Fn(&Path) -> std::io::Result<(u32, u32)>,
) -> anyhow::Result<()> {
    let target = std::fs::canonicalize(qclient).map_err(|e| {
        anyhow::anyhow!(
            "resolve {}: {e}; install qclient with 'sudo qclient update' first",
            qclient.display()
        )
    })?;
    if !target.starts_with(install_root) {
        anyhow::bail!(
            "{} is not an installed qclient release under {}; run 'sudo qclient update' to \
             install one",
            target.display(),
            install_root.display()
        );
    }
    let root_only = |path: &Path| -> anyhow::Result<bool> {
        let (uid, mode) =
            stat(path).map_err(|e| anyhow::anyhow!("stat {}: {e}", path.display()))?;
        Ok(uid == 0 && mode & 0o022 == 0)
    };
    for dir in qclient.ancestors().skip(1) {
        if !dir.as_os_str().is_empty() && !root_only(dir)? {
            anyhow::bail!(
                "{} must be owned by root and writable only by root: the auto-update job \
                 runs {} from it as root",
                dir.display(),
                qclient.display()
            );
        }
    }
    for path in target.ancestors() {
        if !root_only(path)? {
            anyhow::bail!(
                "{} must be owned by root and writable only by root: the auto-update job \
                 runs as root",
                path.display()
            );
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_cron_target(_target: &Path, _install_root: &Path) -> anyhow::Result<()> {
    anyhow::bail!("auto-update requires cron, which this platform lacks")
}

/// Run `store` on the source `named` gives, under the update lock at
/// `lock` when it names one: an install or update running meanwhile has
/// checked its release against the stored source, and a change under it
/// could leave it linking a release that no longer starts. Naming none
/// only reads the stored source, so it runs beside the auto-update job.
fn store_locked(
    lock: &Path,
    named: Option<ReleaseSource>,
    store: impl FnOnce(Option<ReleaseSource>) -> anyhow::Result<ReleaseSource>,
) -> anyhow::Result<ReleaseSource> {
    let _lock = match named {
        Some(_) => Some(lock_node_updates(lock)?),
        None => None,
    };
    store(named)
}

fn cron_enable(named: Option<ReleaseSource>) -> anyhow::Result<()> {
    // The job runs from the install tree: root's, before it is checked. No
    // lock, as this may run during an update.
    let root = &system::install_layout().root;
    if let Some(access) = install_tree::as_root().filter(|_| root.exists()) {
        install_tree::take_root(root, access)?;
        install_tree::clear_foreign_lock(&system::update_lock_path(), access)?;
        install_tree::take_bin(root, true, access)?;
    }
    let current = current_crontab()?;
    let line = cron_line()?;
    let source = store_locked(&system::update_lock_path(), named, release_source::store)?;
    println!("Auto-update release source: {}", source.describe());
    let (ours, others) = split_crontab(&current);
    if ours == [line.as_str()] {
        println!("Auto-update is already enabled");
        return Ok(());
    }
    // An entry from an earlier qclient may run another executable: replace it.
    let mut lines = others;
    println!("Auto-update enabled (every 10 minutes): {line}");
    lines.push(&line);
    write_crontab(&(lines.join("\n") + "\n"))?;
    Ok(())
}

fn cron_disable() -> anyhow::Result<()> {
    let current = current_crontab()?;
    let (ours, kept) = split_crontab(&current);
    if ours.is_empty() {
        println!("Auto-update is not enabled");
        return Ok(());
    }
    write_crontab(&(kept.join("\n") + "\n"))?;
    println!("Auto-update disabled");
    Ok(())
}

/// The lines of `crontab` that hold the auto-update job, this client's
/// marked entry and the Go client's commented block, and the other lines.
fn split_crontab(crontab: &str) -> (Vec<&str>, Vec<&str>) {
    let (start, end) = GO_CRON_BLOCK;
    // A block without its end is no block: the lines after it are kept.
    let ends_after = |at: usize| crontab.lines().skip(at).any(|l| l.trim() == end);
    let mut in_block = false;
    let (mut ours, mut others) = (Vec::new(), Vec::new());
    for (at, line) in crontab.lines().enumerate() {
        if line.trim() == start && ends_after(at) {
            in_block = true;
        }
        if in_block || line.contains(CRON_MARKER) {
            ours.push(line);
        } else {
            others.push(line);
        }
        if line.trim() == end {
            in_block = false;
        }
    }
    (ours, others)
}

/// The programs that the auto-update job in `crontab` runs.
fn cron_runs(crontab: &str) -> Vec<&str> {
    let (ours, _) = split_crontab(crontab);
    ours.into_iter()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| line.split_whitespace().nth(5))
        .collect()
}

/// The warning for a program that the auto-update job in root's `crontab`
/// runs and another account can replace: it can write the file, or a
/// directory on the way to it (`stat` reads owners and modes).
fn cron_warning(crontab: &str, stat: Stat) -> Option<String> {
    let open = |path: &Path| install_tree::root_only_path(path, stat).is_none();
    let replaceable = |run: &&str| {
        let run = Path::new(*run);
        run.exists() && (open(run) || run.parent().is_some_and(open))
    };
    let run = cron_runs(crontab).into_iter().find(replaceable)?;
    Some(format!(
        "Warning: root's auto-update job runs {run}, which another account can replace; \
         {RENEW_CRON}"
    ))
}

/// How the auto-update job gets an entry that runs a qclient of root's.
const RENEW_CRON: &str =
    "renew it with 'sudo qclient update', then 'sudo qclient node auto-update enable'";

/// What `auto-update status` says of root's `crontab`: whether the job is
/// enabled, its [`cron_warning`] and, for an entry running a file outside
/// `install_dir`, where `qclient update` puts qclient, how to renew it. An
/// earlier qclient wrote such entries; the directory they name may be
/// another account's.
fn cron_state(crontab: &str, install_dir: &Path, stat: Stat) -> String {
    let runs = cron_runs(crontab);
    if runs.is_empty() {
        return "Auto-update is DISABLED".to_string();
    }
    if let Some(warning) = cron_warning(crontab, stat) {
        return format!("Auto-update is ENABLED\n{warning}");
    }
    let real = std::fs::canonicalize(install_dir).ok();
    let inside = |run: &&str| {
        let run = Path::new(*run);
        run.starts_with(install_dir) || real.as_ref().is_some_and(|dir| run.starts_with(dir))
    };
    match runs.iter().find(|run| !inside(run)) {
        None => "Auto-update is ENABLED".to_string(),
        Some(run) => format!(
            "Auto-update is ENABLED, but its cron entry is from an earlier qclient: it runs \
             {run} as root, outside {}; {RENEW_CRON}",
            install_dir.display()
        ),
    }
}

fn cron_status() -> anyhow::Result<()> {
    println!(
        "{}",
        cron_state(
            &current_crontab()?,
            &system::client_data_path(),
            &owner_and_mode
        )
    );
    let source = release_source::resolve(None, release_source::load_stored)?;
    println!("Release source: {}", source.describe());
    Ok(())
}

async fn resolve_version(version: Option<&str>, source: &ReleaseSource) -> anyhow::Result<String> {
    match version {
        Some(v) if !v.is_empty() => Ok(v.to_string()),
        _ => release::get_latest_version(source, system::RELEASE_TYPE_NODE).await,
    }
}

/// The highest installed node version directory.
fn latest_installed_node_version() -> anyhow::Result<String> {
    latest_version_in(&system::node_data_path())
}

/// The numerically highest release-version directory in `data`.
fn latest_version_in(data: &Path) -> anyhow::Result<String> {
    std::fs::read_dir(data)
        .map_err(|e| anyhow::anyhow!("read {}: {e}", data.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|v| release::is_release_version(v))
        .max_by(|a, b| release::compare_versions(a, b))
        .ok_or_else(|| anyhow::anyhow!("no installed node versions in {}", data.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without root, `auto-update enable` wrote the invoking user's
    /// crontab, whose `node update --restart` then failed on every run.
    #[test]
    fn auto_update_needs_root() {
        for action in ["enable", "disable", "status"] {
            let err = require_root(action, false).unwrap_err().to_string();
            assert!(
                err.contains(&format!("run 'sudo qclient node auto-update {action}'")),
                "{err}"
            );
        }
        require_root("enable", true).unwrap();
    }

    /// `node update --restart` (auto-update's command) goes through the
    /// running check after a fresh install, never an unconditional
    /// restart, which starts a node its operator stopped; without
    /// `--restart` it does not touch the service.
    #[test]
    fn update_restart_goes_through_the_running_check() {
        let mut checked = 0;
        let stopped = restart_after_update(true, "2.1.0.26", || {
            checked += 1;
            Ok(false)
        });
        let line = "The node service is not running; node 2.1.0.26 applies at its next start";
        assert!(
            checked == 1 && matches!(&stopped, Ok(Some(l)) if l == line),
            "update_restart_skips_running_check: checked {checked}, {stopped:?}"
        );
        assert_eq!(
            restart_after_update(true, "2.1.0.26", || Ok(true)).unwrap(),
            None
        );
        let untouched = restart_after_update(false, "2.1.0.26", || panic!("service_touched"));
        assert_eq!(untouched.unwrap(), None);
    }

    /// The service manager's commands and `sudo`, `tee`, stubbed first on
    /// PATH: each logs its name and arguments, and `sudo` runs the rest.
    /// The service runs as process `pid`, started from `program`.
    #[cfg(unix)]
    struct ServiceManager(tempfile::TempDir);

    #[cfg(unix)]
    impl ServiceManager {
        fn new(active: bool, pid: u32, program: &Path) -> Self {
            use std::os::unix::fs::PermissionsExt;
            // Beside the test binary, which runs from there: a temporary
            // directory may be mounted without exec.
            let exe = std::env::current_exe().unwrap();
            let tmp = tempfile::TempDir::new_in(exe.parent().unwrap()).unwrap();
            let script = format!(
                "#!/bin/sh\n\
                 dir='{dir}'\n\
                 echo \"${{0##*/}} $*\" >> \"$dir/log\"\n\
                 case \"${{0##*/}} $1\" in\n\
                 'sudo '*) exec \"$@\" ;;\n\
                 'tee '*) cat >> \"$dir/written\" ;;\n\
                 'systemctl is-active') exit {inactive} ;;\n\
                 'systemctl show') echo 'MainPID={pid}'\n\
                 echo 'ExecStart={{ path={program} ; argv[]={program} --config c ; }}' ;;\n\
                 'launchctl print') [ {inactive} = 0 ] || exit 113\n\
                 printf 'system/x = {{\\n\\tstate = running\\n\\tprogram = {program}\\n'\n\
                 printf '\\tpid = {pid}\\n}}\\n' ;;\n\
                 'systemctl try-restart'|'launchctl kickstart')\n\
                 if [ -e \"$dir/fail\" ]; then rm \"$dir/fail\"; exit 1; fi ;;\n\
                 esac\n",
                dir = tmp.path().display(),
                inactive = if active { 0 } else { 3 },
                program = program.display(),
            );
            for name in ["sudo", "tee", "systemctl", "launchctl"] {
                let path = tmp.path().join(name);
                std::fs::write(&path, &script).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            Self(tmp)
        }

        /// Make the next restart of the service fail.
        fn fail_next_restart(&self) {
            std::fs::write(self.0.path().join("fail"), b"").unwrap();
        }

        /// Run `step` with the stubs on PATH.
        fn run<T>(&self, step: impl FnOnce() -> T) -> T {
            crate::test_binaries::with_path(self.0.path(), step)
        }

        /// The commands run so far, one per line.
        fn ran(&self) -> Vec<String> {
            let log = std::fs::read_to_string(self.0.path().join("log")).unwrap_or_default();
            log.lines().map(String::from).collect()
        }

        /// How many of them restart the service.
        fn restarts(&self) -> usize {
            let restart = |l: &&String| {
                l.starts_with("systemctl try-restart ") || l.starts_with("launchctl kickstart ")
            };
            self.ran().iter().filter(restart).count()
        }

        /// What was written through `tee`.
        fn written(&self) -> String {
            std::fs::read_to_string(self.0.path().join("written")).unwrap_or_default()
        }
    }

    /// `node update --restart` on a stopped node runs the service state
    /// query alone, through the service manager itself: an unconditional
    /// restart there would start a node its operator stopped.
    #[cfg(unix)]
    #[test]
    fn update_restart_leaves_a_stopped_node_stopped() {
        for fresh in [true, false] {
            let manager = ServiceManager::new(false, 0, Path::new("/opt/node"));
            let done =
                manager.run(|| finish_update(fresh, Path::new("/opt/node"), true, "2.1.0.26"));
            let mut ran = manager.ran();
            ran.retain(|l| !l.starts_with("sudo "));
            assert!(
                done.is_ok()
                    && (ran.len() == 1 || !fresh)
                    && ran.iter().all(|l| l.starts_with("systemctl is-active ")
                        || l.starts_with("launchctl print ")),
                "update_started_a_stopped_node: fresh {fresh}, {done:?}, ran {ran:?}"
            );
        }
    }

    /// The release an update installed, linked as the service's program,
    /// in a new directory.
    #[cfg(unix)]
    fn linked_release() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let tmp = tempfile::TempDir::new().unwrap();
        let release = tmp.path().join("node-2.1.0.26");
        std::fs::write(&release, b"release").unwrap();
        let link = tmp.path().join("quilibrium-node");
        std::os::unix::fs::symlink(&release, &link).unwrap();
        (tmp, release, link)
    }

    /// An update whose restart failed has linked its release, so the next
    /// run finds it installed; that run restarts the service, which still
    /// runs the old one (here this test's own process).
    #[cfg(unix)]
    #[test]
    fn a_failed_restart_is_made_up_by_the_next_update() {
        let (_tmp, release, link) = linked_release();
        let manager = ServiceManager::new(true, std::process::id(), &link);
        manager.fail_next_restart();
        let first = manager.run(|| finish_update(true, &release, true, "2.1.0.26"));
        assert!(first.is_err() && manager.restarts() == 1, "{first:?}");
        let second = manager.run(|| finish_update(false, &release, true, "2.1.0.26"));
        assert!(
            second.is_ok() && manager.restarts() == 2,
            "restart_still_owed: {second:?}, ran {:?}",
            manager.ran()
        );
    }

    /// Auto-update runs `node update --restart` every 10 minutes: a service
    /// that runs the linked release is not restarted, nor one whose own
    /// service file starts another program, which a restart would not
    /// change.
    #[cfg(unix)]
    #[test]
    fn a_service_a_restart_would_not_change_is_left_alone() {
        let exe = std::env::current_exe().unwrap();
        let (_tmp, release, _link) = linked_release();
        for (linked, program, case) in [
            (&exe, &exe, "linked_release_restarted"),
            (&release, &exe, "other_program_restarted"),
        ] {
            let manager = ServiceManager::new(true, std::process::id(), program);
            let done = manager.run(|| finish_update(false, linked, true, "2.1.0.26"));
            assert!(
                done.is_ok() && manager.restarts() == 0,
                "{case}: {done:?}, ran {:?}",
                manager.ran()
            );
        }
    }

    /// Without `--restart`, an update that finds its release installed
    /// does not touch the service.
    #[cfg(unix)]
    #[test]
    fn an_update_without_restart_leaves_the_service() {
        let (_tmp, release, link) = linked_release();
        let manager = ServiceManager::new(true, std::process::id(), &link);
        manager
            .run(|| finish_update(false, &release, false, "2.1.0.26"))
            .unwrap();
        assert!(manager.ran().is_empty(), "{:?}", manager.ran());
    }

    /// `node link` says that auto-update will undo it, and how to stop
    /// that, only while the job is in the crontab.
    #[test]
    fn link_names_the_auto_update_that_undoes_it() {
        let job = cron_entry(Path::new("/q/current"));
        let note = auto_update_note(&format!("MAILTO=op\n{job}\n"), "2.1.0.25");
        let note = note.expect("rollback_undone_unsaid");
        assert!(
            note.contains("2.1.0.25") && note.contains("'sudo qclient node auto-update disable'"),
            "{note}"
        );
        assert_eq!(auto_update_note("MAILTO=op\n", "2.1.0.25"), None);
        assert_eq!(auto_update_note(&format!("#{job}\n"), "2.1.0.25"), None);
    }

    /// Reading the service's state on Linux takes no root.
    #[cfg(target_os = "linux")]
    #[test]
    fn status_runs_without_sudo() {
        let manager = ServiceManager::new(true, 0, Path::new("/opt/node"));
        manager
            .run(|| super::super::service::run("status"))
            .unwrap();
        assert_eq!(
            manager.ran(),
            ["systemctl status quilibrium-node"],
            "status_through_sudo"
        );
    }

    /// From a root shell with no sudo user, `node service install` writes
    /// nothing: the unit would run the node as root.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_root_shell_installs_no_root_unit() {
        let manager = ServiceManager::new(false, 0, Path::new("/opt/node"));
        let done = manager.run(|| super::super::service::install_systemd("root"));
        assert!(
            done.is_err() && manager.ran().is_empty(),
            "root_unit_written: {done:?}, {}",
            manager.written()
        );
    }

    #[test]
    fn cron_entry_runs_the_installed_qclient() {
        assert_eq!(
            cron_entry(&system::client_data_path().join(system::QCLIENT_ROOT_LINK)),
            "*/10 * * * * /var/quilibrium/bin/qclient/current node update --restart \
             # quilibrium-auto-update"
        );
    }

    /// The path root's cron entry runs must sit in a directory only root
    /// writes: a link elsewhere, even to an installed release, is refused.
    #[cfg(unix)]
    #[test]
    fn cron_link_in_a_directory_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("qclient");
        let dir = root.join("2.1.0.25");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("qclient-2.1.0.25-linux-amd64");
        std::fs::write(&target, b"bin").unwrap();
        let links = tmp.path().join("bin");
        std::fs::create_dir(&links).unwrap();
        std::fs::set_permissions(&links, std::fs::Permissions::from_mode(0o777)).unwrap();
        let link = links.join("qclient");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();

        let err = check_cron_target(&link, &root).unwrap_err().to_string();
        assert!(
            err.starts_with(&format!(
                "{} must be owned by root and writable only by root: the auto-update job \
                 runs {} from it",
                links.display(),
                link.display()
            )),
            "{err}"
        );
    }

    /// The cron target is an installed release whose every directory above
    /// it, and itself, root owns and no one else writes. Owners and modes
    /// are faked, so the result does not depend on the host's users or
    /// directories; each case changes one fact and names it in its error.
    #[cfg(unix)]
    #[test]
    fn cron_target_must_be_a_root_owned_installed_release() {
        use std::collections::HashMap;
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("qclient");
        let dir = root.join("2.1.0.25");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("qclient-2.1.0.25-linux-amd64");
        std::fs::write(&target, b"bin").unwrap();
        let links = tmp.path().join("bin");
        std::fs::create_dir(&links).unwrap();
        let link = links.join("current");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let elsewhere = tmp.path().join("qclient-2.1.0.25-linux-amd64");
        std::fs::write(&elsewhere, b"bin").unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        let target = std::fs::canonicalize(&target).unwrap();
        let release = target.parent().unwrap().to_path_buf();

        // Every path root-owned 0755, except the `(uid, mode)` set here.
        let check = |qclient: &Path, set: &[(&Path, (u32, u32))]| {
            let facts: HashMap<std::path::PathBuf, (u32, u32)> =
                set.iter().map(|(p, f)| (p.to_path_buf(), *f)).collect();
            check_cron_target_with(qclient, &root, &|p| {
                Ok(facts.get(p).copied().unwrap_or((0, 0o40755)))
            })
        };

        check(&link, &[]).expect("a root-owned installed release is accepted");

        let err = check(&elsewhere, &[]).unwrap_err();
        assert!(
            err.to_string().contains("not an installed qclient release"),
            "{err}"
        );

        // Owned by another user, mode 0755: only the owner check refuses.
        let err = check(&link, &[(&target, (1000, 0o100755))]).unwrap_err();
        assert!(
            err.to_string().starts_with(&format!(
                "{} must be owned by root and writable only by root",
                target.display()
            )),
            "{err}"
        );
        let err = check(&link, &[(&release, (1000, 0o40755))]).unwrap_err();
        assert!(
            err.to_string().contains(&release.display().to_string()),
            "{err}"
        );
        let err = check(&link, &[(&links, (1000, 0o40755))]).unwrap_err();
        assert!(
            err.to_string().starts_with(&format!(
                "{} must be owned by root and writable only by root",
                links.display()
            )),
            "{err}"
        );

        // Owned by root, but group- or world-writable: only the mode check
        // refuses.
        for mode in [0o100775, 0o100757] {
            let err = check(&link, &[(&target, (0, mode))]).unwrap_err();
            assert!(
                err.to_string().contains("writable only by root"),
                "{mode:o}: {err}"
            );
        }
    }

    #[test]
    fn latest_installed_version_is_numeric() {
        let tmp = tempfile::TempDir::new().unwrap();
        for dir in ["2.1.0.9", "2.1.0.25", "2.1.0.100-x", ".tmp", "latest"] {
            std::fs::create_dir(tmp.path().join(dir)).unwrap();
        }
        std::fs::write(tmp.path().join("2.1.0.30"), b"not a directory").unwrap();
        assert_eq!(latest_version_in(tmp.path()).unwrap(), "2.1.0.25");
    }

    /// While one install or update holds the lock, another fails at once;
    /// it runs once the first ends.
    #[cfg(unix)]
    #[test]
    fn overlapping_node_updates_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("quilibrium").join(".auto-update.lock");
        let held = lock_node_updates(&path).unwrap();
        let err = lock_node_updates(&path).unwrap_err().to_string();
        assert!(
            err.contains("another qclient install, update or release source change"),
            "{err}"
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        drop(held);
        lock_node_updates(&path).unwrap();
    }

    /// `auto-update enable` changes the release source only under the
    /// update lock: while an install or update holds it, the change is
    /// refused and nothing is stored; once it ends, the change runs.
    #[test]
    fn a_source_change_during_an_update_is_refused() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("quilibrium").join(".auto-update.lock");
        let held = lock_node_updates(&path).unwrap();
        let mut stored = false;
        let result = store_locked(&path, Some(ReleaseSource::official()), |named| {
            stored = true;
            Ok(named.unwrap())
        });
        assert!(
            !stored,
            "store_during_update: the source changed under a run"
        );
        let err = result.unwrap_err().to_string();
        assert!(err.contains("release source change is running"), "{err}");
        drop(held);
        let source = store_locked(&path, Some(ReleaseSource::official()), |named| {
            Ok(named.unwrap())
        })
        .unwrap();
        assert_eq!(source, ReleaseSource::official());
    }

    /// `auto-update enable` naming no source only reads the stored one, so
    /// it runs while the auto-update job (or another install or update)
    /// holds the update lock, as it did before release sources.
    #[test]
    fn enable_naming_no_source_runs_during_an_update() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("quilibrium").join(".auto-update.lock");
        let held = lock_node_updates(&path).unwrap();
        let result = store_locked(&path, None, |named| {
            assert_eq!(named, None, "nothing named, nothing stored");
            Ok(ReleaseSource::official())
        });
        match result {
            Ok(source) => assert_eq!(source, ReleaseSource::official()),
            Err(e) => panic!("keep_locked: enable naming no source failed under a run: {e}"),
        }
        drop(held);
    }

    /// Every path root-owned and writable only by root.
    fn root_only(_: &Path) -> std::io::Result<(u32, u32)> {
        Ok((0, 0o40755))
    }

    /// The node release 2.1.0.25 installed in the install root `root`, its
    /// `.dgst` separating label and checksum with `sep`, signed as
    /// `.dgst.sig.1` by the one key of the release source stored in `root`
    /// and by no official signatory; returns its path. qclient's own parse
    /// reads a space or a tab there.
    fn custom_release_in(root: &Path, sep: &str) -> std::path::PathBuf {
        custom_release_of(root, sep, b"node release".to_vec())
    }

    /// [`custom_release_in`], its binary `bin`.
    fn custom_release_of(root: &Path, sep: &str, bin: Vec<u8>) -> std::path::PathBuf {
        use quil_types::crypto::Signer;
        use sha3::{Digest, Sha3_256};
        let seed = [7u8; 57];
        let public = quil_crypto::Ed448Signer::derive_public(&seed).unwrap();
        let signer = quil_crypto::Ed448Signer::from_bytes(&seed, &public).unwrap();
        let key = hex::encode(public);
        let url = "https://releases.example.org";
        let source = ReleaseSource::custom(url, std::slice::from_ref(&key), None).unwrap();
        let path = root.join(quil_config::release_source::RELEASE_SOURCE_FILE);
        release_source::store_at(&path, Some(source), &root_only, &[]).unwrap();
        let base = release::release_filename(system::RELEASE_TYPE_NODE, "2.1.0.25").unwrap();
        let digest = format!(
            "SHA3-256({base})={sep}{}\n",
            hex::encode(Sha3_256::digest(&bin))
        );
        let release = release::Release {
            base,
            bin,
            sigs: vec![(1, signer.sign(digest.as_bytes()).unwrap())],
            digest: digest.into_bytes(),
        };
        let dest = root.join("bin").join("node").join("2.1.0.25");
        release.install_with(&dest, &[key.as_str()], 1).unwrap().0
    }

    /// `node link` links a release only if the startup check under its file
    /// name starts it: a custom release whose `.dgst` separates label and
    /// checksum with a tab, which qclient's own parse reads but the startup
    /// check does not, is refused and nothing is linked; with a space it
    /// links.
    #[cfg(unix)]
    #[test]
    fn link_takes_only_a_release_the_startup_check_starts() {
        for (sep, starts) in [(" ", true), ("\t", false)] {
            let tmp = tempfile::TempDir::new().unwrap();
            let root = std::fs::canonicalize(tmp.path()).unwrap();
            let bin = custom_release_in(&root, sep);
            let checked = quil_crypto::release_check::verify_release(
                &bin,
                &quil_config::SIGNATORIES,
                &root_only,
            );
            assert_eq!(checked.is_ok(), starts, "{sep:?}: {checked:?}");
            let link = root.join("quilibrium-node");
            let lock = root.join(".auto-update.lock");
            let result = link_startable(&bin, "2.1.0.25", &link, &lock, false, &root_only);
            let linked = std::fs::read_link(&link).ok();
            assert_eq!(
                linked.is_some(),
                starts,
                "link_unstartable: {sep:?} linked {linked:?}: {result:?}"
            );
            match result {
                Ok(()) => assert_eq!(linked, Some(bin)),
                Err(e) => assert!(e.to_string().contains("would not start it"), "{e}"),
            }
        }
    }

    /// `node link` does not link a release this host lacks a shared
    /// library for, though the startup check starts it: linked, the node
    /// would fail at its next start with only the loader's error.
    #[cfg(target_os = "linux")]
    #[test]
    fn link_refuses_a_release_missing_a_shared_library() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let bin = custom_release_of(&root, " ", crate::test_binaries::elf_missing_a_library());
        let link = root.join("quilibrium-node");
        let lock = root.join(".auto-update.lock");
        let result = link_startable(&bin, "2.1.0.25", &link, &lock, false, &root_only);
        let linked = std::fs::read_link(&link).ok();
        assert_eq!(linked, None, "linked_missing_library: {result:?}");
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("libQ.so.6"), "{err}");
    }

    /// With the library check skipped, `node link` links a release
    /// reported to miss a library.
    #[cfg(target_os = "linux")]
    #[test]
    fn link_skipping_the_library_check_links_the_release() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let bin = custom_release_of(&root, " ", crate::test_binaries::elf_missing_a_library());
        let link = root.join("quilibrium-node");
        let lock = root.join(".auto-update.lock");
        let result = link_startable(&bin, "2.1.0.25", &link, &lock, true, &root_only);
        assert!(result.is_ok(), "link_check_not_skipped: {result:?}");
        assert_eq!(std::fs::read_link(&link).unwrap(), bin);
    }

    /// An `ldd` that never ends: the release is linked and the update lock
    /// is free again for the next install or update.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_hung_ldd_frees_the_update_lock() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let bin = custom_release_in(&root, " ");
        let link = root.join("quilibrium-node");
        let lock = root.join(".auto-update.lock");
        let result = crate::test_binaries::with_command("ldd", crate::test_binaries::HUNG, || {
            link_startable(&bin, "2.1.0.25", &link, &lock, false, &root_only)
        });
        assert!(result.is_ok(), "hung_ldd_refused_link: {result:?}");
        assert_eq!(std::fs::read_link(&link).unwrap(), bin);
        lock_node_updates(&lock).expect("hung_ldd_kept_lock");
    }

    /// `node update` reads root's crontab under the update lock: a
    /// `crontab` that never ends is given up on, and is an error, since
    /// `auto-update` would write an empty crontab back.
    #[cfg(unix)]
    #[test]
    fn a_hung_crontab_is_an_error() {
        let hung = crate::test_binaries::HUNG;
        let read = crate::test_binaries::with_command("crontab", hung, current_crontab);
        let err = read.expect_err("hung_crontab_read_as_empty").to_string();
        assert!(err.contains("did not end within"), "{err}");
        let job = "echo '0 0 * * * job'";
        let read = crate::test_binaries::with_command("crontab", job, current_crontab);
        assert_eq!(read.unwrap(), "0 0 * * * job\n");
        let none = "echo 'no crontab for root' >&2; exit 1";
        let read = crate::test_binaries::with_command("crontab", none, current_crontab);
        assert_eq!(read.unwrap(), "");
    }

    /// `node link` does not link while an install, update or source change
    /// holds the update lock, so none of them changes what it checked
    /// before it links; once the lock is free, it links.
    #[cfg(unix)]
    #[test]
    fn link_during_an_update_is_refused() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let bin = custom_release_in(&root, " ");
        let link = root.join("quilibrium-node");
        let lock = root.join(".auto-update.lock");
        let held = lock_node_updates(&lock).unwrap();
        let result = link_startable(&bin, "2.1.0.25", &link, &lock, false, &root_only);
        assert!(
            std::fs::symlink_metadata(&link).is_err(),
            "link_during_update: linked under a run: {result:?}"
        );
        let err = result.unwrap_err().to_string();
        assert!(err.contains("release source change is running"), "{err}");
        drop(held);
        link_startable(&bin, "2.1.0.25", &link, &lock, false, &root_only).unwrap();
        assert_eq!(std::fs::read_link(&link).unwrap(), bin);
    }

    /// A link planted at the lock path is refused, and the file it names is
    /// not created.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_lock_path_is_not_followed() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join(".auto-update.lock");
        let target = tmp.path().join("planted");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let result = lock_node_updates(&path);
        assert!(
            std::fs::symlink_metadata(&target).is_err(),
            "lock_link_followed: {result:?}"
        );
        let err = result.unwrap_err().to_string();
        assert!(err.contains("not a regular file"), "{err}");
    }

    /// Make a FIFO at `path`.
    #[cfg(unix)]
    fn fifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is NUL-terminated for the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    }

    /// Open the FIFO at `path` for reading without waiting for a writer.
    #[cfg(unix)]
    fn read_fifo(path: &Path) -> std::fs::File {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = std::fs::OpenOptions::new();
        options.read(true).custom_flags(libc::O_NONBLOCK);
        options.open(path).unwrap()
    }

    /// A FIFO planted at the lock path, which nothing reads, is refused at
    /// once: waiting on it would stop every update.
    #[cfg(unix)]
    #[test]
    fn a_fifo_at_the_lock_path_is_not_waited_on() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join(".auto-update.lock");
        fifo(&path);
        let (done, result) = std::sync::mpsc::channel();
        let lock = path.clone();
        let run = std::thread::spawn(move || {
            let _ = done.send(lock_node_updates(&lock).map_err(|e| e.to_string()));
        });
        let answer = result.recv_timeout(std::time::Duration::from_secs(20));
        // A reader ends a wait, so the thread ends on failure too.
        let reader = read_fifo(&path);
        run.join().unwrap();
        drop(reader);
        let err = answer
            .expect("lock_waits_on_fifo: no answer in 20 s")
            .unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
    }

    /// A FIFO with a reader opens at once, and is refused too.
    #[cfg(unix)]
    #[test]
    fn a_fifo_with_a_reader_is_no_lock() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join(".auto-update.lock");
        fifo(&path);
        let _reader = read_fifo(&path);
        let result = lock_node_updates(&path);
        assert!(result.is_err(), "fifo_locked: {result:?}");
        let err = result.unwrap_err().to_string();
        assert!(err.contains("not a regular file"), "{err}");
    }

    /// `node link` does not link a release whose binary another account
    /// owns, though it verifies now: that account can change it after.
    #[cfg(unix)]
    #[test]
    fn link_refuses_a_release_another_account_owns() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let bin = custom_release_in(&root, " ");
        let link = root.join("quilibrium-node");
        let lock = root.join(".auto-update.lock");
        let stat = |path: &Path| {
            if path == bin {
                Ok((u32::MAX - 1, 0o100755)) // a uid no process runs as
            } else {
                root_only(path)
            }
        };
        let result = link_startable(&bin, "2.1.0.25", &link, &lock, false, &stat);
        assert!(
            std::fs::symlink_metadata(&link).is_err(),
            "linked_foreign_release: {result:?}"
        );
        let err = result.unwrap_err().to_string();
        let command = "'sudo qclient node install 2.1.0.25 --allow-downgrade'";
        assert!(err.contains(command), "rollback_command_fails: {err}");
    }

    /// `node uninstall` removes nothing while an update runs: the update
    /// would put back what it removed.
    #[test]
    fn uninstall_during_an_update_is_refused() {
        let tmp = tempfile::TempDir::new().unwrap();
        let lock = tmp.path().join(".auto-update.lock");
        let data = tmp.path().join("bin").join("node");
        std::fs::create_dir_all(data.join("2.1.0.25")).unwrap();
        let link = tmp.path().join("quilibrium-node");
        std::fs::write(&link, "").unwrap();
        let stopped = std::cell::Cell::new(0);
        let stop = || {
            stopped.set(stopped.get() + 1);
            Ok(())
        };
        let held = lock_node_updates(&lock).unwrap();
        let result = uninstall_with(&lock, None, &link, &data, &stop);
        assert!(
            data.exists() && link.exists() && stopped.get() == 0,
            "uninstall_during_update: removed under a run: {result:?}"
        );
        assert!(result.is_err());
        drop(held);
        uninstall_with(&lock, None, &link, &data, &stop).unwrap();
        assert!(!data.exists() && !link.exists() && stopped.get() == 1);
    }

    /// An entry from an earlier qclient runs a file outside the install
    /// tree as root: status names it and how to renew it.
    #[test]
    fn status_reports_a_cron_entry_outside_the_install_tree() {
        let dir = Path::new("/opt/quilibrium/bin/qclient");
        let job = "*/10 * * * * /home/op/qclient node update --restart";
        let old = format!("0 1 * * * backup\n{job} # quilibrium-auto-update\n");
        let state = cron_state(&old, dir, &owner_and_mode);
        assert!(
            state.contains("/home/op/qclient as root")
                && state.contains("sudo qclient node auto-update enable"),
            "old_cron_unreported: {state}"
        );
        let now = cron_entry(&dir.join(system::QCLIENT_ROOT_LINK));
        let state = cron_state(&now, dir, &owner_and_mode);
        assert_eq!(state, "Auto-update is ENABLED");
        let none = cron_state("0 1 * * * backup\n", dir, &owner_and_mode);
        assert_eq!(none, "Auto-update is DISABLED");
    }

    /// The job runs a qclient that another account can write, itself or a
    /// directory on the way to it: status and `node update` warn, whatever
    /// wrote the entry.
    #[cfg(unix)]
    #[test]
    fn a_cron_job_running_a_file_others_can_write_is_reported() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap().join("qclient");
        let version = dir.join("2.1.0.25");
        std::fs::create_dir_all(&version).unwrap();
        let file = version.join("qclient-2.1.0.25-linux-amd64");
        std::fs::write(&file, "qclient").unwrap();
        let run = dir.join(system::QCLIENT_ROOT_LINK);
        std::os::unix::fs::symlink(&file, &run).unwrap();
        let links = tmp.path().join("links");
        std::fs::create_dir(&links).unwrap();
        let links = std::fs::canonicalize(links).unwrap();
        let old_run = links.join("qclient");
        std::os::unix::fs::symlink(&file, &old_run).unwrap();

        let roots = |_: &Path| Ok((0, 0o755));
        let job = cron_entry(&run);
        assert_eq!(cron_state(&job, &dir, &roots), "Auto-update is ENABLED");
        assert_eq!(cron_warning(&job, &roots), None);
        for (run, open) in [
            (&run, &file),
            (&run, &version),
            (&run, &dir),
            (&old_run, &links),
        ] {
            let job = cron_entry(run);
            for owner_mode in [(1000, 0o755), (0, 0o775)] {
                let stat = |path: &Path| Ok(if path == open { owner_mode } else { (0, 0o755) });
                let state = cron_state(&job, &dir, &stat);
                let warning = cron_warning(&job, &stat).unwrap_or_default();
                assert!(
                    warning.contains(&format!("runs {}, which", run.display()))
                        && warning.contains("sudo qclient node auto-update enable")
                        && state.contains(&warning),
                    "writable_cron_unreported: {}: {state}",
                    open.display()
                );
            }
        }
    }

    /// The Go client's entry, a commented block without this client's
    /// marker, is auto-update too.
    #[test]
    fn status_reports_the_go_clients_cron_entry() {
        let dir = Path::new("/opt/quilibrium/bin/qclient");
        let job = "*/10 * * * * /home/op/qclient node update --restart > /dev/null 2>&1";
        let go = format!("### qclient-auto-update\n{job}\n### end-qclient-auto-update\n");
        let state = cron_state(&go, dir, &owner_and_mode);
        assert!(
            state.contains("ENABLED") && state.contains("/home/op/qclient as root"),
            "go_cron_unreported: {state}"
        );
    }

    /// Enabling or disabling auto-update replaces the Go client's block and
    /// marked entries, and keeps every other line; a block without its end
    /// is not one.
    #[test]
    fn only_auto_update_lines_leave_the_crontab() {
        let job = "*/10 * * * * /q node update";
        let go = format!("### qclient-auto-update\n{job}\n### end-qclient-auto-update");
        let marked = format!("{job} # quilibrium-auto-update");
        let crontab = format!("MAILTO=op\n{go}\n0 1 * * * backup\n{marked}\n@daily x\n");
        let (ours, others) = split_crontab(&crontab);
        assert_eq!(others, ["MAILTO=op", "0 1 * * * backup", "@daily x"]);
        assert_eq!(ours.len(), 4);
        let open = "### qclient-auto-update\n0 1 * * * backup";
        assert_eq!(split_crontab(open).1.len(), 2);
    }
}
