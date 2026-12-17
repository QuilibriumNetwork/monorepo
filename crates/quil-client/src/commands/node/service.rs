//! `qclient node service <action>` — manage the node system service.
//!
//! Port of `client/cmd/node/service.go`. Wraps `systemctl` (Linux) /
//! `launchctl` (macOS) and generates the systemd unit / launchd plist.
//! Changing the service requires root (invoked via `sudo` unless root
//! already); reading its state does not on Linux.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use quil_config::release_source::{owner_and_mode, Stat};

use crate::system;

const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/quilibrium-node.service";
const LAUNCHD_LABEL: &str = "com.quilibrium.quilibrium-node";

fn launchd_plist_path() -> String {
    format!("/Library/LaunchDaemons/{LAUNCHD_LABEL}.plist")
}

/// The node service's file on `os`: the launchd plist on macOS, else the
/// systemd unit.
pub fn service_file_path(os: &str) -> PathBuf {
    if os == "darwin" {
        PathBuf::from(launchd_plist_path())
    } else {
        PathBuf::from(SYSTEMD_UNIT_PATH)
    }
}

pub fn run(action: &str) -> anyhow::Result<()> {
    match action {
        "start" | "stop" | "restart" | "status" | "enable" | "disable" | "reload" => {
            control(action)
        }
        "install" => install(),
        "update" => install(), // regenerate the unit file
        "uninstall" => uninstall(),
        other => anyhow::bail!(
            "Unknown command: {other}\nAvailable: start, stop, restart, status, \
             enable, disable, reload, install, update, uninstall"
        ),
    }
}

/// The `launchctl` arguments of a lifecycle action. launchctl has no
/// `restart`: `kickstart -k` restarts a running job (or starts it), as
/// for `reload`. enable and disable use `load -w` / `unload -w`, which
/// also record the job as enabled or disabled; `start`, `stop` and `list`
/// take the label.
fn launchctl_args(action: &str) -> Vec<String> {
    match action {
        "enable" => vec!["load".into(), "-w".into(), launchd_plist_path()],
        "disable" => vec!["unload".into(), "-w".into(), launchd_plist_path()],
        "status" => vec!["list".into(), LAUNCHD_LABEL.into()],
        "restart" | "reload" => vec![
            "kickstart".into(),
            "-k".into(),
            format!("system/{LAUNCHD_LABEL}"),
        ],
        a => vec![a.into(), LAUNCHD_LABEL.into()],
    }
}

/// Whether a service command on `os` goes through `sudo`: not as root,
/// and not on Linux when it only reads the service's state (`reads`),
/// which systemctl shows to every user.
fn needs_sudo(os: &str, reads: bool, is_root: bool) -> bool {
    !is_root && (os == "darwin" || !reads)
}

/// The command running `program`, through `sudo` if it [`needs_sudo`].
fn service_command(program: &str, reads: bool) -> Command {
    if needs_sudo(system::os_type(), reads, system::is_root()) {
        let mut command = Command::new("sudo");
        command.arg(program);
        command
    } else {
        Command::new(program)
    }
}

/// Run a simple lifecycle action via the platform service manager.
fn control(action: &str) -> anyhow::Result<()> {
    let reads = action == "status";
    let status = if system::os_type() == "darwin" {
        service_command("launchctl", reads)
            .args(launchctl_args(action))
            .status()
    } else {
        service_command("systemctl", reads)
            .arg(action)
            .arg(system::NODE_SERVICE_NAME)
            .status()
    }
    .map_err(|e| anyhow::anyhow!("run service manager: {e}"))?;
    if !status.success() {
        anyhow::bail!("service {action} failed ({status})");
    }
    Ok(())
}

/// The command that tells whether the node service runs:
/// `systemctl is-active` exits 0 only for an active unit; `launchctl
/// print` fails for a job launchd has not loaded and else shows its state
/// ([`query_shows_running`] reads its exit).
fn running_query_argv(os: &str) -> Vec<String> {
    if os == "darwin" {
        vec![
            "launchctl".into(),
            "print".into(),
            format!("system/{LAUNCHD_LABEL}"),
        ]
    } else {
        vec![
            "systemctl".into(),
            "is-active".into(),
            "--quiet".into(),
            system::NODE_SERVICE_NAME.into(),
        ]
    }
}

/// The state query's exit codes that mean the service is not running:
/// systemctl(1) gives 3 (unit is not active) and 4 (no such unit);
/// launchctl gives 113 ("Could not find specified service") for a job
/// launchd has not loaded.
fn not_running_codes(os: &str) -> &'static [i32] {
    if os == "darwin" {
        &[113]
    } else {
        &[3, 4]
    }
}

/// Whether the state query ([`running_query_argv`]), ended with exit
/// `code` (`None`: by a signal), shows the service running. Only the
/// codes of a stopped or unknown service ([`not_running_codes`]) mean it
/// is not; any other failure (sudo refused, no service manager) is an
/// error, never read as a stopped node.
fn query_shows_running(os: &str, code: Option<i32>) -> anyhow::Result<bool> {
    match code {
        Some(0) => Ok(true),
        Some(c) if not_running_codes(os).contains(&c) => Ok(false),
        Some(c) => anyhow::bail!("service state query failed (exit {c})"),
        None => anyhow::bail!("service state query ended by a signal"),
    }
}

/// What `node update --restart` runs once the state query
/// ([`running_query_argv`]) showed the service `running` or not
/// ([`query_shows_running`]) and printed `stdout`: a restart of a running
/// service, else nothing, so an update never starts a node its operator
/// stopped. systemd's `try-restart` also
/// leaves a unit stopped since the query stopped. launchd has no such
/// verb (`kickstart -k` starts a stopped job), so only a job whose own
/// top-level `state` is `running` is restarted; nested blocks such as
/// endpoints carry `state` lines of their own.
fn restart_plan(os: &str, running: bool, stdout: &str) -> Option<Vec<String>> {
    if !running {
        return None;
    }
    if os != "darwin" {
        return Some(vec![
            "systemctl".into(),
            "try-restart".into(),
            system::NODE_SERVICE_NAME.into(),
        ]);
    }
    (launchd_field(stdout, "state") == Some("running")).then(|| {
        std::iter::once("launchctl".to_string())
            .chain(launchctl_args("restart"))
            .collect()
    })
}

/// The value of the job's own `key = value` line in the `stdout` of
/// `launchctl print`, not one of a nested block.
fn launchd_field<'a>(stdout: &'a str, key: &str) -> Option<&'a str> {
    let mut depth = 0usize;
    for line in stdout.lines().map(str::trim) {
        if line == "}" {
            depth = depth.saturating_sub(1);
        } else if line.ends_with('{') {
            depth += 1;
        } else if depth == 1 {
            if let Some((_, value)) = line.split_once(" = ").filter(|(k, _)| *k == key) {
                return Some(value);
            }
        }
    }
    None
}

/// Run `argv`, a command that only reads the service's state.
fn read_state(argv: &[String]) -> anyhow::Result<Output> {
    service_command(&argv[0], true)
        .args(&argv[1..])
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| anyhow::anyhow!("run service manager: {e}"))
}

/// The state query's output and the restart command ([`restart_plan`]) of
/// a running node service; `None` for a stopped one.
fn running_service(os: &str) -> anyhow::Result<Option<(String, Vec<String>)>> {
    let query = read_state(&running_query_argv(os))?;
    let running = query_shows_running(os, query.status.code())?;
    let stdout = String::from_utf8_lossy(&query.stdout).into_owned();
    Ok(restart_plan(os, running, &stdout).map(|argv| (stdout, argv)))
}

fn run_restart(argv: &[String]) -> anyhow::Result<()> {
    let status = service_command(&argv[0], false)
        .args(&argv[1..])
        .status()
        .map_err(|e| anyhow::anyhow!("run service manager: {e}"))?;
    if !status.success() {
        anyhow::bail!("service restart failed ({status})");
    }
    Ok(())
}

/// What [`restart_if_outdated`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Outdated {
    /// The service is stopped, and stays stopped.
    Stopped,
    /// Its process is the linked release.
    Current,
    /// Its process was another file, named here; it was restarted.
    Restarted(PathBuf),
    /// Its process is another file, named here, and so is what it starts:
    /// a restart would not run the linked release.
    StartsOther(PathBuf),
}

/// Restart the node service if it runs another file than the `linked`
/// release, as after an update whose restart failed. Auto-update asks this
/// every 10 minutes, so a service that would not run `linked` after a
/// restart either (an operator's own unit) is left alone, not restarted on
/// each run.
pub fn restart_if_outdated(linked: &Path) -> anyhow::Result<Outdated> {
    let os = system::os_type();
    let Some((state, restart)) = running_service(os)? else {
        return Ok(Outdated::Stopped);
    };
    let (pid, program) = if os == "darwin" {
        launchd_process(&state)
    } else {
        let show = read_state(&[
            "systemctl".into(),
            "show".into(),
            "--property=MainPID,ExecStart".into(),
            system::NODE_SERVICE_NAME.into(),
        ])?;
        if !show.status.success() {
            anyhow::bail!("service state query failed ({})", show.status);
        }
        systemd_process(&String::from_utf8_lossy(&show.stdout))
    };
    let pid = pid.ok_or_else(|| anyhow::anyhow!("the service manager names no node process"))?;
    let runs = process_executable(pid).map_err(|e| {
        anyhow::anyhow!("read the executable of the node process {pid}: {e} (root required)")
    })?;
    let linked = std::fs::canonicalize(linked)
        .map_err(|e| anyhow::anyhow!("resolve {}: {e}", linked.display()))?;
    if runs == linked {
        return Ok(Outdated::Current);
    }
    let starts = program.and_then(|p| std::fs::canonicalize(p).ok());
    if starts.as_ref() != Some(&linked) {
        return Ok(Outdated::StartsOther(runs));
    }
    run_restart(&restart)?;
    Ok(Outdated::Restarted(runs))
}

/// The main process of the unit and the program it starts, from the
/// `stdout` of `systemctl show`: `MainPID=N` (0: none) and
/// `ExecStart={ path=P ; argv[]=... }`.
fn systemd_process(stdout: &str) -> (Option<u32>, Option<PathBuf>) {
    let value = |key: &str| stdout.lines().find_map(|l| l.strip_prefix(key));
    let pid = value("MainPID=").and_then(|v| v.trim().parse().ok());
    let program = value("ExecStart={ path=").and_then(|v| v.split(" ;").next());
    (pid.filter(|pid| *pid != 0), program.map(PathBuf::from))
}

/// [`systemd_process`] of the launchd job `launchctl print` shows.
fn launchd_process(stdout: &str) -> (Option<u32>, Option<PathBuf>) {
    (
        launchd_field(stdout, "pid").and_then(|v| v.parse().ok()),
        launchd_field(stdout, "program").map(PathBuf::from),
    )
}

/// The file process `pid` runs, links resolved. Linux names one replaced
/// or removed since with a ` (deleted)` suffix, so it equals no release.
#[cfg(not(target_os = "macos"))]
fn process_executable(pid: u32) -> std::io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
}

/// The file process `pid` runs, links resolved.
#[cfg(target_os = "macos")]
fn process_executable(pid: u32) -> std::io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    // PROC_PIDPATHINFO_MAXSIZE
    let mut path = [0u8; 4096];
    // SAFETY: `path` is writable for the size passed with it.
    let len = unsafe {
        libc::proc_pidpath(
            pid as libc::c_int,
            path.as_mut_ptr().cast(),
            path.len() as u32,
        )
    };
    if len <= 0 {
        return Err(std::io::Error::last_os_error());
    }
    let path = std::ffi::OsStr::from_bytes(&path[..len as usize]);
    std::fs::canonicalize(path)
}

/// Restart the node service if it runs (`node update --restart`, which
/// auto-update runs); a stopped service stays stopped. Returns whether
/// it ran.
pub fn restart_if_running() -> anyhow::Result<bool> {
    let Some((_, restart)) = running_service(system::os_type())? else {
        return Ok(false);
    };
    run_restart(&restart)?;
    Ok(true)
}

/// Without root, `sudo tee` writes the environment file into the install
/// root `root` by path, and only root can take that directory back: fail
/// if it exists and another account can write it or one above it (`stat`
/// reads owners and modes).
fn check_root_without_root(root: &Path, stat: Stat) -> anyhow::Result<()> {
    let there = std::fs::symlink_metadata(root).is_ok();
    if there && crate::install_tree::root_only_path(root, stat).is_none() {
        anyhow::bail!(
            "{} must be owned by root and writable only by root, as root writes the service's \
             environment file there; run 'sudo qclient node service install', which takes it back",
            root.display()
        );
    }
    Ok(())
}

fn install() -> anyhow::Result<()> {
    println!(
        "Installing Quilibrium node service for {}...",
        system::os_type()
    );
    // The environment file goes into the install root.
    let root = &system::install_layout().root;
    match crate::install_tree::as_root() {
        Some(access) => crate::install_tree::take_root(root, access)?,
        None => check_root_without_root(root, &owner_and_mode)?,
    }
    if system::os_type() == "darwin" {
        install_launchd()
    } else if system::os_type() == "linux" {
        install_systemd(&system::current_user_name()?)
    } else {
        anyhow::bail!("Unsupported operating system: {}", system::os_type());
    }
}

/// Refuse a systemd unit that runs the node as root: `user` is root when
/// `command` runs from a root shell with no sudo user to run the node as.
fn refuse_root_unit(user: &str, command: &str) -> anyhow::Result<()> {
    if user == "root" {
        anyhow::bail!(
            "the node service would run as root: this is a root shell and no sudo user is \
             known. Run 'sudo qclient {command}' from the operator's account, so the node \
             runs as that user. Nothing was installed; an existing service is unchanged, and \
             'qclient node update' still updates its node"
        );
    }
    Ok(())
}

/// Fail if `node install` could not install the service for this user
/// ([`refuse_root_unit`]), before it changes the installed release.
pub fn check_install_user() -> anyhow::Result<()> {
    if system::os_type() == "linux" {
        refuse_root_unit(&system::current_user_name()?, "node install")?;
    }
    Ok(())
}

/// Install the systemd unit that runs the node as `user`.
pub(super) fn install_systemd(user: &str) -> anyhow::Result<()> {
    refuse_root_unit(user, "node service install")?;
    let config_default = system::node_config_home_dir()?.join("default");
    let env_path = system::node_env_path();
    let node_bin = system::default_node_symlink_path();

    ensure_env_file(&env_path, write_root_file)?;

    let unit = systemd_unit(user, &env_path, &node_bin, &config_default);
    write_root_file(SYSTEMD_UNIT_PATH, &unit)?;

    let _ = service_command("systemctl", false)
        .arg("daemon-reload")
        .status();
    println!(
        "Created systemd service file at {SYSTEMD_UNIT_PATH}: the node runs as {user} \
         with config {}",
        config_default.display()
    );
    Ok(())
}

fn install_launchd() -> anyhow::Result<()> {
    let user = system::current_user_name()?;
    let bin = system::default_node_symlink_path();
    let cfg = system::node_config_home_dir()?.join("default");
    let env_path = system::node_env_path();
    #[cfg(unix)]
    check_daemon_paths(&user, &bin, &cfg, &env_path)?;
    // launchd opens the log files but creates no directory for them.
    let log_dir = system::service_log_dir()?;
    system::ensure_dir_owned_like_parent(&log_dir)?;
    #[cfg(unix)]
    check_log_dir(&user, &log_dir, 0)?;
    // launchd reads no environment file: render the node's into the plist.
    if let Some(dir) = env_path.parent() {
        system::ensure_dir_owned_like_parent(dir)?;
    }
    ensure_env_file(&env_path, write_root_file)?;
    let env = launchd_environment(&env_path)?;
    let plist = launchd_plist(&user, &bin, &cfg, &log_dir, &env);
    write_root_file(&launchd_plist_path(), &plist)?;
    println!(
        "Created launchd plist at {}: the node runs as {user} with config {}, logs to {} \
         and runs with the environment of {}; after editing that file, run 'sudo qclient \
         node service update', then reload the service ('qclient node service disable', \
         then 'enable')",
        launchd_plist_path(),
        cfg.display(),
        log_dir.display(),
        env_path.display()
    );
    Ok(())
}

/// The launchd daemon of the node service. It runs as `user`, as the
/// systemd unit does: without `UserName` launchd runs a daemon as root,
/// which then ran the node from `/usr/local/bin` (another user may own it:
/// Homebrew gives it to the admin user on Intel macOS) with the config in
/// the operator's home, and either lets that user make root run their
/// code.
fn launchd_plist(user: &str, bin: &Path, cfg: &Path, log: &Path, env: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{label}</string>
	<key>UserName</key>
	<string>{user}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{bin}</string>
		<string>--config</string>
		<string>{cfg}</string>
	</array>
{env}	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardErrorPath</key>
	<string>{log}/node.err</string>
	<key>StandardOutPath</key>
	<string>{log}/node.log</string>
</dict>
</plist>
"#,
        label = LAUNCHD_LABEL,
        bin = bin.display(),
        cfg = cfg.display(),
        log = log.display(),
    )
}

/// The plist's `EnvironmentVariables` entry for the environment file
/// `path` ([`env_assignments`]), warning of each line it skips; empty when
/// the file sets nothing.
fn launchd_environment(path: &Path) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()))?;
    let (vars, skipped) = env_assignments(&text);
    for line in skipped {
        eprintln!(
            "warning: {} line {line} is not KEY=VALUE; the service does not get it",
            path.display()
        );
    }
    Ok(launchd_env_dict(&vars))
}

/// The `KEY=VALUE` assignments of an environment file, in the plain form
/// systemd's `EnvironmentFile=` reads: blank lines and lines starting with
/// `#` or `;` are comments, whitespace around keys and values is trimmed,
/// a value wholly in matching single or double quotes loses them, and a
/// later assignment of a key replaces an earlier one. Returns the
/// assignments and the (1-based) numbers of the other lines, which are
/// skipped.
fn env_assignments(text: &str) -> (Vec<(String, String)>, Vec<usize>) {
    let mut vars: Vec<(String, String)> = Vec::new();
    let mut skipped = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            skipped.push(i + 1);
            continue;
        };
        let key = key.trim();
        let valid = key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            skipped.push(i + 1);
            continue;
        }
        let value = value.trim();
        let value = ['"', '\'']
            .iter()
            .find_map(|q| value.strip_prefix(*q).and_then(|v| v.strip_suffix(*q)))
            .unwrap_or(value);
        match vars.iter_mut().find(|(k, _)| k == key) {
            Some(var) => var.1 = value.to_string(),
            None => vars.push((key.to_string(), value.to_string())),
        }
    }
    (vars, skipped)
}

/// The plist `EnvironmentVariables` entry setting `vars`, XML-escaped;
/// empty for none.
fn launchd_env_dict(vars: &[(String, String)]) -> String {
    if vars.is_empty() {
        return String::new();
    }
    let escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    };
    let mut dict = String::from("\t<key>EnvironmentVariables</key>\n\t<dict>\n");
    for (key, value) in vars {
        dict.push_str(&format!(
            "\t\t<key>{}</key>\n\t\t<string>{}</string>\n",
            escape(key),
            escape(value)
        ));
    }
    dict.push_str("\t</dict>\n");
    dict
}

/// Refuse a node service that would let a non-root user make root run
/// their code, or that its user cannot run. As root (`user` is root when
/// qclient runs from a root shell, or cannot resolve the sudo user), every
/// existing directory above the binary `bin`, the config `cfg` and the
/// environment file `env`, which is rendered into the plist, and `cfg` and
/// `env` themselves, must be owned by root and writable only by root. As
/// another user, `cfg` must hold nothing a root-run node left owned by
/// root, which that user could not open.
#[cfg(unix)]
fn check_daemon_paths(user: &str, bin: &Path, cfg: &Path, env: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    check_daemon_paths_with(user, bin, cfg, env, |dir| {
        std::fs::metadata(dir).map(|meta| (meta.uid(), meta.mode()))
    })
}

/// [`check_daemon_paths`], reading the owner uid and mode of a directory
/// through `owner_mode`.
#[cfg(unix)]
fn check_daemon_paths_with(
    user: &str,
    bin: &Path,
    cfg: &Path,
    env: &Path,
    owner_mode: impl Fn(&Path) -> std::io::Result<(u32, u32)>,
) -> anyhow::Result<()> {
    if user == "root" {
        let dirs = bin
            .ancestors()
            .skip(1)
            .chain(cfg.ancestors())
            .chain(env.ancestors());
        for dir in dirs.filter(|d| !d.as_os_str().is_empty()) {
            let (uid, mode) = match owner_mode(dir) {
                Ok(found) => found,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => anyhow::bail!("stat {}: {e}", dir.display()),
            };
            if uid != 0 || mode & 0o022 != 0 {
                anyhow::bail!(
                    "the node service would run as root from {} with config {} and environment \
                     {}, but {} is \
                     owned by uid {} with mode {:o}: whoever can write it could make root run \
                     their code. Run 'sudo qclient node service install' from the operator's \
                     account, so the node runs as that user",
                    bin.display(),
                    cfg.display(),
                    env.display(),
                    dir.display(),
                    uid,
                    mode & 0o7777
                );
            }
        }
        return Ok(());
    }
    let left = entries_owned_by(cfg, 0)?;
    if let Some(first) = left.first() {
        anyhow::bail!(
            "{} and {} other entries in {} are owned by root, as a node run as root leaves \
             them; the service now runs as {user}, who cannot open them. Stop the node, run \
             'sudo chown -R {user} {}', then install the service again",
            first.display(),
            left.len() - 1,
            cfg.display(),
            cfg.display()
        );
    }
    Ok(())
}

/// Refuse a service log directory its user cannot write to: launchd opens
/// the log files for a daemon that runs as `user`, and the `/var` layout's
/// directory, or the logs a root-run node left in it, belong to root
/// (`root_uid`).
#[cfg(unix)]
fn check_log_dir(user: &str, log: &Path, root_uid: u32) -> anyhow::Result<()> {
    if user == "root" {
        return Ok(());
    }
    let left = entries_owned_by(log, root_uid)?;
    if let Some(first) = left.first() {
        anyhow::bail!(
            "{} is owned by root, but the node service runs as {user} and logs to {}. Run \
             'sudo chown -R {user} {}', then install the service again",
            first.display(),
            log.display(),
            log.display()
        );
    }
    Ok(())
}

/// `dir` and its entries (not recursing, not following links) that the
/// user id `uid` owns; none when `dir` does not exist.
#[cfg(unix)]
fn entries_owned_by(dir: &Path, uid: u32) -> anyhow::Result<Vec<std::path::PathBuf>> {
    use std::os::unix::fs::MetadataExt;
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => anyhow::bail!("stat {}: {e}", dir.display()),
    };
    let mut owned = Vec::new();
    if meta.uid() == uid {
        owned.push(dir.to_path_buf());
    }
    if meta.is_dir() {
        let entries =
            std::fs::read_dir(dir).map_err(|e| anyhow::anyhow!("read {}: {e}", dir.display()))?;
        let mut found = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| anyhow::anyhow!("read {}: {e}", dir.display()))?;
            let meta = entry
                .metadata()
                .map_err(|e| anyhow::anyhow!("stat {}: {e}", entry.path().display()))?;
            if meta.uid() == uid {
                found.push(entry.path());
            }
        }
        found.sort();
        owned.extend(found);
    }
    Ok(owned)
}

/// Create the node's environment file `path`, with a comment, through
/// `write` (path, contents) unless it exists: it holds the operator's
/// settings (such as `QUILIBRIUM_SIGNATURE_CHECK`), which a reinstall or a
/// unit update must keep.
fn ensure_env_file(
    path: &Path,
    write: impl FnOnce(&str, &str) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            println!("Keeping the existing environment file {}", path.display());
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let name = path
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("invalid path {}", path.display()))?;
            write(name, "# Quilibrium Node Environment\n")?;
            println!("Created the environment file {}", path.display());
            Ok(())
        }
        Err(e) => anyhow::bail!("stat {}: {e}", path.display()),
    }
}

#[cfg(test)]
mod env_file_tests {
    use super::*;

    fn pairs(vars: &[(&str, &str)]) -> Vec<(String, String)> {
        vars.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// The service gets the assignments systemd reads from the same file:
    /// comments and blank lines are no assignments, quotes are dropped, a
    /// later value wins, and other lines are reported.
    #[test]
    fn env_file_lines_parse_as_systemd_reads_them() {
        let text = "# Quilibrium Node Environment\n\
                    ; old = comment\n\
                    \n\
                    QUIL_A=1\n  \
                    QUIL_B = \"two words\"  \n\
                    QUIL_C='single'\n\
                    QUIL_D=\n\
                    not an assignment\n\
                    9BAD=1\n\
                    QUIL_A=override\n\
                    QUIL_E=\"unbalanced\n\
                    QUIL_F=\"\n";
        let (vars, skipped) = env_assignments(text);
        assert_eq!(
            vars,
            pairs(&[
                ("QUIL_A", "override"),
                ("QUIL_B", "two words"),
                ("QUIL_C", "single"),
                ("QUIL_D", ""),
                ("QUIL_E", "\"unbalanced"),
                ("QUIL_F", "\""),
            ])
        );
        assert_eq!(skipped, [8, 9]);
    }

    /// Keys and values are XML-escaped in the plist.
    #[test]
    fn env_values_are_escaped_in_the_plist() {
        assert_eq!(
            launchd_env_dict(&pairs(&[("QUIL_X", "a&b<c>\"d'e"), ("QUIL_Y", "2")])),
            "\t<key>EnvironmentVariables</key>\n\t<dict>\n\
             \t\t<key>QUIL_X</key>\n\t\t<string>a&amp;b&lt;c&gt;&quot;d&apos;e</string>\n\
             \t\t<key>QUIL_Y</key>\n\t\t<string>2</string>\n\
             \t</dict>\n"
        );
    }

    /// An environment file that sets nothing adds no entry to the plist.
    #[test]
    fn an_env_file_without_assignments_adds_no_entry() {
        let (vars, _) = env_assignments("# Quilibrium Node Environment\n");
        assert_eq!(launchd_env_dict(&vars), "");
    }

    fn write_file(path: &str, contents: &str) -> anyhow::Result<()> {
        Ok(std::fs::write(path, contents)?)
    }

    /// A reinstall keeps the operator's settings; a fresh install creates
    /// the file.
    #[test]
    fn existing_env_file_is_kept() {
        let tmp = tempfile::TempDir::new().unwrap();
        let env = tmp.path().join("quilibrium.env");
        ensure_env_file(&env, write_file).unwrap();
        assert_eq!(
            std::fs::read_to_string(&env).unwrap(),
            "# Quilibrium Node Environment\n"
        );
        let settings = "QUILIBRIUM_SIGNATURE_CHECK=false\n";
        std::fs::write(&env, settings).unwrap();
        ensure_env_file(&env, write_file).unwrap();
        ensure_env_file(&env, write_file).unwrap();
        assert_eq!(std::fs::read_to_string(&env).unwrap(), settings);
    }
}

fn uninstall() -> anyhow::Result<()> {
    if system::os_type() == "darwin" {
        let plist = launchd_plist_path();
        let _ = service_command("launchctl", false)
            .args(["unload", &plist])
            .status();
        let _ = service_command("rm", false).args(["-f", &plist]).status();
        println!("Removed launchd service");
    } else {
        let _ = service_command("systemctl", false)
            .args(["disable", "--now", system::NODE_SERVICE_NAME])
            .status();
        let _ = service_command("rm", false)
            .args(["-f", SYSTEMD_UNIT_PATH])
            .status();
        let _ = service_command("systemctl", false)
            .arg("daemon-reload")
            .status();
        println!("Removed systemd service");
    }
    Ok(())
}

/// Write a file that lives under a root-owned path via `tee`, as root.
fn write_root_file(path: &str, contents: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut child = service_command("tee", false)
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .map_err(|e| anyhow::anyhow!("run tee {path}: {e}"))?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(contents.as_bytes())
        .map_err(|e| anyhow::anyhow!("write {path}: {e}"))?;
    let status = child.wait()?;
    if !status.success() {
        anyhow::bail!("failed writing {path}");
    }
    Ok(())
}

/// The systemd unit of the node service. It runs as `user`, the operator
/// whose `~/.quilibrium` holds the config `cfg`: the installer creates no
/// account for the node.
fn systemd_unit(user: &str, env: &Path, bin: &Path, cfg: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=Quilibrium Node Service\n\
         After=network.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         User={user}\n\
         EnvironmentFile={env}\n\
         ExecStart={bin} --config {cfg}\n\
         Restart=always\n\
         RestartSec=10\n\
         ExecStop=/bin/kill -s SIGINT $MAINPID\n\
         KillSignal=SIGINT\n\
         FinalKillSignal=SIGKILL\n\
         TimeoutStopSec=240\n\
         LimitNOFILE=65535\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        env = env.display(),
        bin = bin.display(),
        cfg = cfg.display(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each action maps to a verb launchctl has: restart (`node service
    /// restart`, and `node update --restart` for a running job only)
    /// kickstarts the job.
    #[test]
    fn launchctl_gets_verbs_it_has() {
        let args = |action| launchctl_args(action).join(" ");
        let label = "com.quilibrium.quilibrium-node";
        let plist = "/Library/LaunchDaemons/com.quilibrium.quilibrium-node.plist";
        assert_eq!(args("restart"), format!("kickstart -k system/{label}"));
        assert_eq!(args("reload"), format!("kickstart -k system/{label}"));
        assert_eq!(args("enable"), format!("load -w {plist}"));
        assert_eq!(args("disable"), format!("unload -w {plist}"));
        assert_eq!(args("status"), format!("list {label}"));
        assert_eq!(args("start"), format!("start {label}"));
        assert_eq!(args("stop"), format!("stop {label}"));
    }

    /// `node update --restart` restarts an active systemd unit with
    /// try-restart, which leaves a unit stopped since the query stopped.
    #[test]
    fn update_restarts_an_active_unit_with_try_restart() {
        assert_eq!(
            running_query_argv("linux").join(" "),
            "systemctl is-active --quiet quilibrium-node"
        );
        let plan = restart_plan("linux", true, "").map(|a| a.join(" "));
        assert_eq!(
            plan.as_deref(),
            Some("systemctl try-restart quilibrium-node"),
            "active_unit_not_try_restarted"
        );
    }

    /// Only root's own commands and, on Linux, reads of the service's
    /// state go without `sudo`.
    #[test]
    fn sudo_only_where_root_is_needed() {
        for os in ["linux", "darwin"] {
            assert!(!needs_sudo(os, false, true), "root_runs_sudo: {os}");
            assert!(needs_sudo(os, false, false), "{os}");
        }
        assert!(!needs_sudo("linux", true, false), "state_read_runs_sudo");
        assert!(needs_sudo("darwin", true, false));
    }

    /// The unit's process and program are read as `systemctl show` prints
    /// them; `MainPID=0` is no process.
    #[test]
    fn systemd_names_the_process_and_its_program() {
        let show = "MainPID=812\nExecStart={ path=/usr/local/bin/quilibrium-node ; \
                    argv[]=/usr/local/bin/quilibrium-node --config /c ; ignore_errors=no }\n";
        let program = Some(PathBuf::from("/usr/local/bin/quilibrium-node"));
        assert_eq!(systemd_process(show), (Some(812), program));
        assert_eq!(systemd_process("MainPID=0\n"), (None, None));
    }

    /// A unit that would run the node as root is refused with the command
    /// to run instead.
    #[test]
    fn a_unit_for_root_is_refused() {
        let err = refuse_root_unit("root", "node service install").expect_err("root_unit_allowed");
        assert!(
            err.to_string()
                .contains("'sudo qclient node service install' from the operator"),
            "{err}"
        );
        refuse_root_unit("op", "node service install").unwrap();
    }

    /// The state query reads as a stopped service only on the exits that
    /// say so: systemctl(1) 3 (unit is not active) and 4 (no such unit),
    /// launchctl 113 (job not loaded). Any other failure, such as sudo
    /// refusing (exit 1), is an error: before, `node update --restart`
    /// reported it as a stopped node and exited 0.
    #[test]
    fn update_reads_only_inactive_or_unknown_as_stopped() {
        let read = |os, code| query_shows_running(os, code).map_err(|e| e.to_string());
        assert_eq!(read("linux", Some(0)), Ok(true));
        assert_eq!(read("linux", Some(3)), Ok(false));
        assert_eq!(read("linux", Some(4)), Ok(false));
        assert_eq!(read("darwin", Some(0)), Ok(true));
        assert_eq!(read("darwin", Some(113)), Ok(false));
        for (os, code) in [
            ("linux", Some(1)),
            ("linux", Some(113)),
            ("darwin", Some(1)),
            ("darwin", Some(3)),
            ("linux", None),
        ] {
            assert!(
                read(os, code).is_err(),
                "failed_query_read_as_stopped: {os} {code:?} gave {:?}",
                read(os, code)
            );
        }
    }

    /// A service the state query does not show running (a stopped unit,
    /// a launchd job not loaded) stays stopped: auto-update runs `node
    /// update --restart` and must not start a node its operator stopped.
    #[test]
    fn update_leaves_a_stopped_service_stopped() {
        assert_eq!(
            restart_plan("linux", false, ""),
            None,
            "stopped_unit_restarted"
        );
        assert_eq!(
            restart_plan("darwin", false, ""),
            None,
            "unloaded_job_restarted"
        );
    }

    /// launchd kickstarts only a job whose own `state` is `running`; a
    /// nested block's `state` line does not count.
    #[test]
    fn update_kickstarts_only_a_running_launchd_job() {
        let label = "com.quilibrium.quilibrium-node";
        assert_eq!(
            running_query_argv("darwin").join(" "),
            format!("launchctl print system/{label}")
        );
        let print = |state: &str| {
            [
                format!("system/{label} = {{"),
                "\tactive count = 1".into(),
                format!("\tstate = {state}"),
                "\tendpoints = {".into(),
                "\t\t\"x\" = {".into(),
                "\t\t\tstate = running".into(),
                "\t\t}".into(),
                "\t}".into(),
                "}".into(),
            ]
            .join("\n")
        };
        let plan = |state: &str| restart_plan("darwin", true, &print(state)).map(|a| a.join(" "));
        assert_eq!(
            plan("running"),
            Some(format!("launchctl kickstart -k system/{label}"))
        );
        assert_eq!(plan("not running"), None, "stopped_job_kickstarted");
        let job = "x = {\n\tsub = {\n\t\tpid = 1\n\t}\n\tprogram = /bin/n\n\tpid = 7\n}";
        let process = (Some(7), Some(PathBuf::from("/bin/n")));
        assert_eq!(launchd_process(job), process);
    }

    /// The launchd daemon runs as the given user, as the systemd unit
    /// does, never as root by default.
    #[test]
    fn launchd_daemon_runs_as_the_given_user() {
        let plist = launchd_plist(
            "op",
            Path::new("/usr/local/bin/quilibrium-node"),
            Path::new("/Users/op/.quilibrium/configs/default"),
            Path::new("/var/log/quilibrium"),
            "\t<key>EnvironmentVariables</key>\n",
        );
        assert!(
            plist.contains("\t<key>UserName</key>\n\t<string>op</string>\n"),
            "{plist}"
        );
        assert!(
            plist.contains(
                "\t\t<string>/usr/local/bin/quilibrium-node</string>\n\t\t<string>--config</string>\n\
                 \t\t<string>/Users/op/.quilibrium/configs/default</string>\n"
            ),
            "{plist}"
        );
        assert!(
            plist.contains("<string>/var/log/quilibrium/node.err</string>"),
            "{plist}"
        );
        assert!(
            plist.contains("</array>\n\t<key>EnvironmentVariables</key>\n\t<key>RunAtLoad</key>"),
            "{plist}"
        );
    }

    /// A node run as root must have a binary and config only root can
    /// write: a directory another user owns or can write is refused. The
    /// owners and modes are faked, so the host's directories do not decide
    /// the outcome.
    #[cfg(unix)]
    #[test]
    fn root_node_service_needs_root_only_paths() {
        use std::os::unix::fs::PermissionsExt;
        /// A tree of root-owned 0755 directories, but for `odd`, a
        /// directory with the given owner and mode; nothing else exists.
        fn tree(
            odd: Option<(&str, u32, u32)>,
        ) -> impl Fn(&Path) -> std::io::Result<(u32, u32)> + '_ {
            move |dir: &Path| match (dir.to_str().unwrap(), odd) {
                (dir, Some((path, uid, mode))) if dir == path => Ok((uid, mode)),
                ("/" | "/opt" | "/opt/quil" | "/opt/quil/bin" | "/opt/quil/configs", _) => {
                    Ok((0, 0o40755))
                }
                _ => Err(std::io::ErrorKind::NotFound.into()),
            }
        }
        let bin = Path::new("/opt/quil/bin/quilibrium-node");
        let cfg = Path::new("/opt/quil/configs/default");
        let env = Path::new("/opt/quil-env/quilibrium.env");

        check_daemon_paths_with("root", bin, cfg, env, tree(None)).unwrap();
        for (dir, uid, mode) in [
            ("/opt/quil/configs", 0, 0o40777),
            ("/opt/quil/bin", 0, 0o40775),
            ("/opt/quil/configs/default", 0, 0o40757),
            ("/opt", 501, 0o40755),
            // The environment file is rendered into the root daemon's plist.
            ("/opt/quil-env", 501, 0o40755),
            ("/opt/quil-env/quilibrium.env", 501, 0o100644),
        ] {
            let err = check_daemon_paths_with("root", bin, cfg, env, tree(Some((dir, uid, mode))))
                .unwrap_err()
                .to_string();
            assert!(
                err.starts_with(&format!(
                    "the node service would run as root from {} with config {} and environment \
                     {}, but {dir} is \
                     owned by uid {uid} with mode {:o}: ",
                    bin.display(),
                    cfg.display(),
                    env.display(),
                    mode & 0o7777
                )),
                "{err}"
            );
        }

        // The real lookup: a directory anyone can write, whatever is above it.
        let tmp = tempfile::TempDir::new().unwrap();
        let open = tmp.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = check_daemon_paths(
            "root",
            &open.join("quilibrium-node"),
            &open.join("default"),
            &open.join("quilibrium.env"),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains(&format!(", but {} is owned by uid ", open.display()))
                && err.contains(" with mode 777: "),
            "{err}"
        );
    }

    /// A log directory, or a log in it, that belongs to root is refused
    /// with the command that fixes it, before a plist naming it is
    /// rendered for a user who could not open it; root's own daemon and a
    /// directory free of root's files pass, and the plist then logs there.
    /// The directory's real owner stands in for root.
    #[cfg(unix)]
    #[test]
    fn root_owned_log_dir_is_refused_for_a_user_daemon() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let log = tmp.path().join("quilibrium");
        std::fs::create_dir(&log).unwrap();
        let owner = std::fs::metadata(&log).unwrap().uid();

        let err = check_log_dir("op", &log, owner).unwrap_err().to_string();
        assert!(
            err.contains(&format!("'sudo chown -R op {}'", log.display())),
            "{err}"
        );
        check_log_dir("root", &log, owner).unwrap();

        check_log_dir("op", &log, owner + 1).unwrap();
        let plist = launchd_plist(
            "op",
            Path::new("/usr/local/bin/quilibrium-node"),
            Path::new("/Users/op/.quilibrium/configs/default"),
            &log,
            "",
        );
        assert!(
            plist.contains("\t<key>UserName</key>\n\t<string>op</string>\n")
                && plist.contains(&format!("<string>{}/node.log</string>", log.display())),
            "{plist}"
        );
    }

    /// Files a root-run node left in the config are found, so the
    /// service is not moved to a user who cannot open them.
    #[cfg(unix)]
    #[test]
    fn entries_a_root_node_left_are_found() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let cfg = tmp.path().join("default");
        std::fs::create_dir_all(cfg.join("store")).unwrap();
        std::fs::write(cfg.join("config.yml"), b"").unwrap();
        let uid = std::fs::metadata(&cfg).unwrap().uid();

        assert_eq!(
            entries_owned_by(&cfg, uid).unwrap(),
            [cfg.clone(), cfg.join("config.yml"), cfg.join("store")]
        );
        assert!(entries_owned_by(&cfg, uid + 1).unwrap().is_empty());
        assert!(entries_owned_by(&tmp.path().join("none"), uid)
            .unwrap()
            .is_empty());
    }

    /// The unit runs as the given user, whose config it names: systemd
    /// refuses to start a unit whose user does not exist.
    #[test]
    fn unit_runs_as_the_given_user() {
        let unit = systemd_unit(
            "op",
            Path::new("/var/quilibrium/quilibrium.env"),
            Path::new("/usr/local/bin/quilibrium-node"),
            Path::new("/home/op/.quilibrium/configs/default"),
        );
        let lines: Vec<&str> = unit.lines().collect();
        let users: Vec<&&str> = lines.iter().filter(|l| l.starts_with("User=")).collect();
        assert_eq!(users, [&"User=op"], "{unit}");
        assert!(
            lines.contains(
                &"ExecStart=/usr/local/bin/quilibrium-node --config \
                  /home/op/.quilibrium/configs/default"
            ),
            "{unit}"
        );
        assert!(
            lines.contains(&"EnvironmentFile=/var/quilibrium/quilibrium.env"),
            "{unit}"
        );
    }

    /// Without root, `node service install` writes nothing as root into an
    /// install root that another account can write; one not made yet, or
    /// root's, passes.
    #[cfg(unix)]
    #[test]
    fn service_install_without_root_needs_a_root_owned_tree() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let foreign = |path: &Path| Ok((u32::from(path == root), 0o755));
        let result = check_root_without_root(&root, &foreign);
        assert!(result.is_err(), "foreign_root_written");
        let err = result.unwrap_err().to_string();
        assert!(err.contains("sudo qclient node service install"), "{err}");
        check_root_without_root(&root, &|_| Ok((0, 0o755))).unwrap();
        check_root_without_root(&root.join("none"), &foreign).unwrap();
    }
}
