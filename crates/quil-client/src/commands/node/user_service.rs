//! The node service and the auto-update timer of an account's own install,
//! run by the account's own systemd (`systemctl --user`) with no root.
//!
//! That systemd runs only while the account is logged in, unless lingering
//! is on for it. Without lingering the node would stop at logout and not
//! start at boot, so no service is installed until it is on
//! ([`ensure_linger`]). Most hosts let an account turn it on for itself,
//! through polkit; one without polkit takes one command by root.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::service::{self, Manager};
use crate::bounded_command::{output_within, COMMAND_LIMIT};
use crate::system;

/// Where the account's systemd reads units, in its home.
const UNIT_DIR: &str = ".config/systemd/user";
/// The name of the auto-update timer and its service.
const TIMER: &str = "quilibrium-auto-update";
/// The launchd job of auto-update.
const LAUNCHD_TIMER: &str = "com.quilibrium.quilibrium-auto-update";

/// The unit `name` of the account whose home is `home`.
pub(super) fn unit_path(home: &Path, name: &str) -> PathBuf {
    home.join(UNIT_DIR).join(name)
}

/// The launchd job `label` of the account whose home is `home`.
pub(super) fn agent_path(home: &Path, label: &str) -> PathBuf {
    home.join("Library/LaunchAgents")
        .join(format!("{label}.plist"))
}

/// Whether systemd runs this host.
pub(super) fn systemd_runs() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

/// `path` as one word of a unit's command line: quoted, and with systemd's
/// own `%` doubled.
fn unit_word(path: &Path) -> String {
    let path = path.display().to_string();
    let text = path
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    if text == path && !text.contains(char::is_whitespace) {
        return text;
    }
    format!("\"{text}\"")
}

/// The unit of the node in the account's own systemd. The account's systemd
/// runs it as that account, sets the open file limit and has no network
/// target to wait for. Under memory pressure the node goes after the login
/// session's own programs do, and systemd-oomd is asked to leave it.
pub(super) fn node_unit(env: &Path, bin: &Path, cfg: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=Quilibrium Node Service\n\n\
         [Service]\n\
         Type=simple\n\
         EnvironmentFile={env}\n\
         ExecStart={bin} --config {cfg}\n\
         Restart=always\n\
         RestartSec=10\n\
         KillSignal=SIGINT\n\
         TimeoutStopSec=240\n\
         OOMScoreAdjust=100\n\
         ManagedOOMPreference=omit\n\n\
         [Install]\n\
         WantedBy=default.target\n",
        env = env.display().to_string().replace('%', "%%"),
        bin = unit_word(bin),
        // systemd expands variables in arguments, not in the program.
        cfg = unit_word(cfg).replace('$', "$$"),
    )
}

/// The unit that runs `qclient node update --restart` once.
fn update_unit(qclient: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=Quilibrium node auto-update\n\n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={} node update --restart\n",
        unit_word(qclient)
    )
}

/// The timer that runs [`update_unit`] every 10 minutes.
const UPDATE_TIMER: &str = "[Unit]\n\
     Description=Quilibrium node auto-update, every 10 minutes\n\n\
     [Timer]\n\
     OnCalendar=*:0/10\n\n\
     [Install]\n\
     WantedBy=timers.target\n";

/// The launchd job that runs `qclient node update --restart` every 10
/// minutes, logging to `log`.
fn update_agent(qclient: &Path, log: &Path) -> String {
    let (qclient, log) = (
        service::xml(&qclient.display().to_string()),
        service::xml(&log.display().to_string()),
    );
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{LAUNCHD_TIMER}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{qclient}</string>
		<string>node</string>
		<string>update</string>
		<string>--restart</string>
	</array>
	<key>StartInterval</key>
	<integer>600</integer>
	<key>StandardErrorPath</key>
	<string>{log}</string>
	<key>StandardOutPath</key>
	<string>{log}</string>
</dict>
</plist>
"#
    )
}

/// Write `contents` to `path` (0644) as this account, making its
/// directories.
pub(super) fn write_own_file(path: &Path, contents: &str) -> anyhow::Result<()> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        anyhow::bail!("invalid path {}", path.display());
    };
    system::ensure_install_dir(dir)?;
    crate::release::write_atomic(dir, name, contents.as_bytes(), 0o644).map(|_| ())
}

/// Run `program` of the service manager with `args`; an error
/// unless it succeeds.
pub(super) fn run(manager: &Manager, program: &str, args: &[&str]) -> anyhow::Result<()> {
    let status = manager
        .command(program, false)
        .args(args)
        .status()
        .map_err(|e| anyhow::anyhow!("run {program}: {e}"))?;
    if !status.success() {
        anyhow::bail!("'{program} {}' failed ({status})", args.join(" "));
    }
    Ok(())
}

/// Whether lingering is on for the account `user`. loginctl fails for an
/// account that is neither logged in nor lingering.
pub(super) fn lingers(user: &str) -> anyhow::Result<bool> {
    let mut show = Command::new("loginctl");
    show.args(["show-user", user, "--property=Linger"]);
    let output = output_within(&mut show, COMMAND_LIMIT)
        .map_err(|e| anyhow::anyhow!("run loginctl: {e}"))?;
    Ok(output.is_some_and(|o| {
        o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "Linger=yes"
    }))
}

/// Turn lingering on for the account `user`, unless it is. Where that takes
/// root, fail with the one command root runs.
pub(super) fn ensure_linger(user: &str) -> anyhow::Result<()> {
    if lingers(user)? {
        return Ok(());
    }
    let mut enable = Command::new("loginctl");
    enable.args(["enable-linger", user, "--no-ask-password"]);
    let _ = output_within(&mut enable, COMMAND_LIMIT);
    if lingers(user)? {
        println!(
            "Turned lingering on for {user}: your services start at boot and run while you are \
             logged out"
        );
        return Ok(());
    }
    anyhow::bail!(
        "lingering is off for {user}, so the node would stop when you log out and not start at \
         boot, and this host lets only root turn it on. Run 'sudo loginctl enable-linger {user}' \
         once, then this command again. No service was installed"
    )
}

/// Wait until the account's systemd answers: lingering has just started it.
fn await_manager(manager: &Manager) -> anyhow::Result<()> {
    const TRIES: u32 = 50;
    let mut show = manager.command("systemctl", true);
    show.args(["show", "--property=Version"]);
    for _ in 0..TRIES {
        if let Ok(Some(output)) = output_within(&mut show, COMMAND_LIMIT) {
            if output.status.success() {
                return Ok(());
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    anyhow::bail!(
        "your account's systemd does not answer 'systemctl --user'; log in again (not through \
         su or sudo) and retry"
    )
}

/// Write the units `files` (name, contents) of the account whose home is
/// `home` and have its systemd read them, once lingering is on for `user`.
pub(super) fn install_units(
    manager: &Manager,
    home: &Path,
    user: &str,
    files: &[(&str, &str)],
) -> anyhow::Result<()> {
    ensure_linger(user)?;
    await_manager(manager)?;
    for (name, contents) in files {
        write_own_file(&unit_path(home, name), contents)?;
    }
    run(manager, "systemctl", &["daemon-reload"])
}

/// Whether the service manager's state query `argv` on `os` shows its
/// service there ([`service::query_shows_running`]); a query that fails is
/// an error with what it said. No time limit, as for the commands around
/// it: `sudo` may ask for a password.
fn shows_running(manager: &Manager, os: &str, argv: &[&str]) -> anyhow::Result<bool> {
    let output = manager
        .command(argv[0], true)
        .args(&argv[1..])
        .output()
        .map_err(|e| anyhow::anyhow!("run {}: {e}", argv[0]))?;
    service::query_shows_running(os, output.status.code()).map_err(|e| {
        let said = String::from_utf8_lossy(&output.stderr);
        anyhow::anyhow!("'{}': {e}: {}", argv.join(" "), said.trim())
    })
}

/// Whether launchd has the job `label` loaded.
pub(super) fn job_loaded(manager: &Manager, label: &str) -> anyhow::Result<bool> {
    let job = format!("{}/{label}", manager.launchd_domain());
    shows_running(manager, "darwin", &["launchctl", "print", &job])
}

/// Stop the unit `name`, disable it if its file is `installed`, and check
/// that it is inactive. `disable --now` would not do: it succeeds even
/// where the stop is refused.
fn stop_unit(manager: &Manager, name: &str, installed: bool) -> anyhow::Result<()> {
    run(manager, "systemctl", &["stop", name])?;
    if installed {
        run(manager, "systemctl", &["disable", name])?;
    }
    if shows_running(
        manager,
        "linux",
        &["systemctl", "is-active", "--quiet", name],
    )? {
        anyhow::bail!("{name} is still active");
    }
    Ok(())
}

/// Stop and disable the unit of the file `unit` and remove that file and
/// `others`; false when there is no such unit, neither a file nor one that
/// runs without its file. Unless the unit is known to be stopped, all files
/// are kept, so that the command, run again, finds it again. Where `systemd`
/// does not run the host nothing runs the unit, and only the files go.
pub(super) fn remove_units(
    manager: &Manager,
    systemd: bool,
    unit: &Path,
    others: &[&Path],
) -> anyhow::Result<bool> {
    let Some(name) = unit.file_name().and_then(|n| n.to_str()) else {
        anyhow::bail!("invalid path {}", unit.display());
    };
    let installed = unit.exists();
    let is_active = ["systemctl", "is-active", "--quiet", name];
    // Without a file, a systemd that does not answer runs none of ours.
    let runs = || matches!(shows_running(manager, "linux", &is_active), Ok(true));
    let found = installed || (systemd && runs());
    if !found {
        return Ok(false);
    }
    if systemd {
        stop_unit(manager, name, installed).map_err(|e| {
            anyhow::anyhow!(
                "{e}, so {name} may still run and its files are kept. Run '{} stop {name}' to \
                 see why, then this command again",
                manager.systemctl()
            )
        })?;
    }
    for file in std::iter::once(unit).chain(others.iter().copied()) {
        manager.remove_file(file)?;
    }
    if systemd {
        run(manager, "systemctl", &["daemon-reload"])?;
    }
    Ok(true)
}

/// Unload the launchd job `label` of the file `agent` and remove that file;
/// false when there is neither. Unless the job is known to be unloaded, the
/// file is kept.
pub(super) fn remove_agent(manager: &Manager, agent: &Path, label: &str) -> anyhow::Result<bool> {
    let installed = agent.exists();
    if installed {
        // Its exit does not tell a job that was not loaded from one that
        // stays.
        let file = agent.display().to_string();
        let _ = run(manager, "launchctl", &["unload", &file]);
    }
    let why = match job_loaded(manager, label) {
        Ok(false) => None,
        Ok(true) => Some("it is still loaded".to_string()),
        Err(e) => installed.then(|| e.to_string()),
    };
    if let Some(why) = why {
        let job = format!("{}/{label}", manager.launchd_domain());
        anyhow::bail!(
            "{job} may still run ({why}), so its files are kept. Run '{}launchctl bootout \
             {job}', then this command again",
            manager.sudo()
        );
    }
    if installed {
        manager.remove_file(agent)?;
    }
    Ok(installed)
}

fn timer_names() -> (String, String) {
    (format!("{TIMER}.service"), format!("{TIMER}.timer"))
}

/// Fail, changing no file, where [`enable_timer`] could not run auto-update
/// through `qclient`, naming what to do instead; `systemd` tells whether
/// systemd runs the host.
pub(super) fn check_timer(
    manager: &Manager,
    os: &str,
    systemd: bool,
    user: &str,
    qclient: &Path,
) -> anyhow::Result<()> {
    std::fs::metadata(qclient).map_err(|e| {
        anyhow::anyhow!(
            "{}: {e}; auto-update runs the installed qclient: install it with 'qclient update' \
             first",
            qclient.display()
        )
    })?;
    if os == "darwin" {
        return Ok(());
    }
    if !systemd {
        anyhow::bail!(
            "systemd does not run this host, so auto-update has no timer here, and nothing was \
             changed. If cron runs, add this line with 'crontab -e':\n\
             */10 * * * * {} node update\n\
             It links each new release, which the node runs from its next start. A release \
             source of your own is stored by install-qclient.sh --release-source",
            crate::install_tree::shell_word(qclient)
        );
    }
    ensure_linger(user)?;
    await_manager(manager)
}

/// Run auto-update every 10 minutes through `qclient`, the one that
/// `qclient update` or install-qclient.sh put into the account's own
/// install, once [`check_timer`] passed.
pub(super) fn enable_timer(
    manager: &Manager,
    os: &str,
    home: &Path,
    user: &str,
    qclient: &Path,
) -> anyhow::Result<()> {
    if os == "darwin" {
        let agent = agent_path(home, LAUNCHD_TIMER);
        let log = home.join("Library/Logs/quilibrium-auto-update.log");
        write_own_file(&agent, &update_agent(qclient, &log))?;
        let agent = agent.display().to_string();
        let _ = run(manager, "launchctl", &["unload", &agent]);
        run(manager, "launchctl", &["load", "-w", &agent])?;
        // `load` succeeds even where launchd refuses the job.
        if !job_loaded(manager, LAUNCHD_TIMER)? {
            anyhow::bail!("launchd did not load {agent}, so auto-update does not run");
        }
        return Ok(());
    }
    let (job, timer) = timer_names();
    let files = [
        (job.as_str(), update_unit(qclient)),
        (timer.as_str(), UPDATE_TIMER.to_string()),
    ];
    let files: Vec<(&str, &str)> = files.iter().map(|(n, c)| (*n, c.as_str())).collect();
    install_units(manager, home, user, &files)?;
    run(manager, "systemctl", &["enable", "--now", &timer])
}

/// Whether the auto-update job of the account whose home is `home` is
/// installed.
pub(super) fn timer_enabled(os: &str, home: &Path) -> bool {
    match os {
        "darwin" => agent_path(home, LAUNCHD_TIMER).exists(),
        _ => unit_path(home, &timer_names().1).exists(),
    }
}

/// Stop auto-update and remove its files; false when it is not enabled.
/// `systemd` tells whether systemd runs the host.
pub(super) fn disable_timer(
    manager: &Manager,
    os: &str,
    systemd: bool,
    home: &Path,
) -> anyhow::Result<bool> {
    if os == "darwin" {
        return remove_agent(manager, &agent_path(home, LAUNCHD_TIMER), LAUNCHD_TIMER);
    }
    let (job, timer) = timer_names();
    let (job, timer) = (unit_path(home, &job), unit_path(home, &timer));
    remove_units(manager, systemd, &timer, &[&job])
}

/// What `auto-update status` says of the account's own job.
pub(super) fn timer_state(manager: &Manager, os: &str, home: &Path) -> &'static str {
    if !timer_enabled(os, home) {
        return "Auto-update is DISABLED";
    }
    let (_, timer) = timer_names();
    if os != "darwin" && run(manager, "systemctl", &["is-active", "--quiet", &timer]).is_err() {
        return "Auto-update is ENABLED, but its timer does not run; 'qclient node auto-update \
                enable' starts it";
    }
    "Auto-update is ENABLED"
}

#[cfg(all(test, unix))]
pub(super) mod tests {
    use super::*;
    use crate::test_binaries::with_path;

    /// `loginctl`, `systemctl`, `launchctl` and `sudo` stubs in `dir`, the
    /// calls of the middle two logged to `<dir>/log`. Lingering is on once
    /// `<dir>/linger` exists; `enable-linger` makes it if `polkit`. A file
    /// `<dir>/<verb>` holds the exit code of that verb of the service
    /// managers ([`OwnHost::exits`]). launchd's `load` and `unload` always
    /// succeed, as the real ones, and do nothing while `<dir>/refuse`
    /// exists.
    fn stubs(dir: &Path, polkit: bool) {
        use std::os::unix::fs::PermissionsExt;
        let at = dir.display();
        let enable = if polkit {
            format!(": > '{at}/linger'")
        } else {
            "exit 1".into()
        };
        let loginctl = format!(
            "case $1 in\n\
             show-user) [ -e '{at}/linger' ] && echo Linger=yes || echo Linger=no ;;\n\
             enable-linger) {enable} ;;\n\
             esac"
        );
        let code = format!(
            "echo \"$*\" >> '{at}/log'\n\
             code() {{ if [ -e \"{at}/$1\" ]; then cat \"{at}/$1\"; else echo \"$2\"; fi; }}\n"
        );
        let systemctl = format!(
            "{code}[ \"$1\" != --user ] || shift\n\
             case $1 in\n\
             is-active) exit \"$(code is-active 3)\" ;;\n\
             *) exit \"$(code \"$1\" 0)\" ;;\n\
             esac"
        );
        let launchctl = format!(
            "{code}case $1 in\n\
             load) [ -e '{at}/refuse' ] || echo 0 > '{at}/print' ;;\n\
             unload) [ -e '{at}/refuse' ] || echo 113 > '{at}/print' ;;\n\
             print|kickstart) exit \"$(code print 113)\" ;;\n\
             esac"
        );
        for (name, body) in [
            ("loginctl", loginctl),
            ("systemctl", systemctl),
            ("launchctl", launchctl),
            ("sudo", "exec \"$@\"".into()),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    /// An account `op` with an empty home, whose service manager and
    /// `loginctl` are stubs; only root turns its lingering on.
    pub(in crate::commands::node) struct OwnHost {
        dir: tempfile::TempDir,
        pub(in crate::commands::node) home: PathBuf,
        pub(in crate::commands::node) manager: Manager,
    }

    impl OwnHost {
        pub(in crate::commands::node) fn new() -> Self {
            // Beside the test binary: a temporary directory may be noexec.
            let exe = std::env::current_exe().unwrap();
            let dir = tempfile::TempDir::new_in(exe.parent().unwrap()).unwrap();
            stubs(dir.path(), false);
            let home = dir.path().join("home");
            std::fs::create_dir(&home).unwrap();
            let manager = Manager::Own {
                home: home.clone(),
                uid: 1000,
            };
            Self { dir, home, manager }
        }

        /// Lingering is on, as after `sudo loginctl enable-linger op`.
        pub(in crate::commands::node) fn allow_linger(&self) {
            std::fs::write(self.dir.path().join("linger"), "").unwrap();
        }

        /// The service managers' `verb` exits with `code` from now on.
        pub(in crate::commands::node) fn exits(&self, verb: &str, code: i32) {
            std::fs::write(self.dir.path().join(verb), code.to_string()).unwrap();
        }

        /// Whether launchd refuses to load and unload jobs.
        pub(in crate::commands::node) fn refuse(&self, refuse: bool) {
            let file = self.dir.path().join("refuse");
            if refuse {
                std::fs::write(file, "").unwrap();
            } else {
                std::fs::remove_file(file).unwrap();
            }
        }

        pub(in crate::commands::node) fn node(&self) -> service::OwnNode {
            service::OwnNode {
                user: "op".into(),
                env: self.home.join("q/quilibrium.env"),
                bin: self.home.join(".local/bin/quilibrium-node"),
                config: self.home.join("config"),
                log_dir: self.home.join("logs"),
            }
        }

        /// Run `step` with the stubs on PATH.
        pub(in crate::commands::node) fn run<T>(&self, step: impl FnOnce() -> T) -> T {
            with_path(self.dir.path(), step)
        }

        /// The service manager's calls so far, one per line.
        pub(in crate::commands::node) fn log(&self) -> String {
            std::fs::read_to_string(self.dir.path().join("log")).unwrap_or_default()
        }
    }

    /// A unit not known to be stopped keeps its file, the host's as an
    /// account's own, and the error names the command that stops it: its
    /// stop is refused, be the unit active or between two starts, it is
    /// active after all, or systemd does not tell. Run again once it stops,
    /// it is removed. One that is gone already is no failure.
    #[test]
    fn a_unit_that_does_not_stop_is_kept() {
        for (host, stop) in [
            (false, "'systemctl --user stop x.service'"),
            (true, "'sudo systemctl stop x.service'"),
        ] {
            let own = OwnHost::new();
            let manager = if host { &Manager::Host } else { &own.manager };
            let unit = unit_path(&own.home, "x.service");
            write_own_file(&unit, "[Unit]\n").unwrap();
            let remove = || own.run(|| remove_units(manager, true, &unit, &[]));
            for (refused, active, case) in [
                (4, 0, "running_unit_removed"),
                (4, 3, "restarting_unit_removed"),
                (0, 0, "active_unit_removed"),
                (0, 1, "unknown_unit_removed"),
            ] {
                own.exits("stop", refused);
                own.exits("is-active", active);
                let err = remove().expect_err(case).to_string();
                assert!(err.contains(stop), "{case}: {err}");
                assert!(unit.exists(), "{case}");
            }
            own.exits("is-active", 3);
            assert!(remove().unwrap());
            assert!(!unit.exists());
            assert!(!remove().unwrap(), "a unit that is gone is no failure");
        }
    }

    /// Where systemd does not run the host, a unit left there goes without
    /// it: systemctl would fail every uninstall.
    #[test]
    fn a_unit_goes_where_systemd_does_not_run() {
        let own = OwnHost::new();
        own.exits("stop", 1);
        own.exits("is-active", 1);
        let (unit, job) = (own.home.join("x.timer"), own.home.join("x.service"));
        for file in [&unit, &job] {
            std::fs::write(file, "").unwrap();
        }
        let removed = own.run(|| remove_units(&own.manager, false, &unit, &[&job]));
        assert!(
            matches!(removed, Ok(true)),
            "left_unit_refused: {removed:?}"
        );
        assert!(!unit.exists() && !job.exists());
        assert_eq!(own.log(), "");
    }

    /// A unit that runs although its file is gone is stopped, not passed
    /// over.
    #[test]
    fn a_unit_running_without_its_file_is_stopped() {
        let own = OwnHost::new();
        let unit = own.home.join("x.service");
        own.exits("is-active", 0);
        own.exits("stop", 4);
        let removed = own.run(|| remove_units(&own.manager, true, &unit, &[]));
        let err = removed.expect_err("fileless_unit_passed_over").to_string();
        assert!(err.contains("'systemctl --user stop x.service'"), "{err}");
    }

    /// A launchd job not known to be unloaded keeps its file, and the error
    /// names the command that ends it: it stays loaded, or launchd does not
    /// tell. Only launchd's "no such service" is an unloaded job.
    #[test]
    fn an_agent_that_stays_loaded_is_kept() {
        let own = OwnHost::new();
        let agent = agent_path(&own.home, "x");
        write_own_file(&agent, "").unwrap();
        let remove = || own.run(|| remove_agent(&own.manager, &agent, "x"));
        own.refuse(true);
        for (code, case) in [(0, "loaded_agent_removed"), (125, "unknown_agent_removed")] {
            own.exits("print", code);
            let err = remove().expect_err(case).to_string();
            assert!(err.contains("'launchctl bootout gui/1000/x'"), "{err}");
            assert!(agent.exists(), "{case}");
        }
        own.refuse(false);
        assert!(remove().unwrap());
        assert!(!agent.exists());
        assert!(!remove().unwrap());
    }

    /// `launchctl load` succeeds even where launchd refuses the job:
    /// auto-update is on only once launchd has it.
    #[test]
    fn a_timer_launchd_refuses_is_not_enabled() {
        let own = OwnHost::new();
        let enable =
            || own.run(|| enable_timer(&own.manager, "darwin", &own.home, "op", Path::new("/q")));
        own.refuse(true);
        let err = enable().expect_err("unloaded_timer_enabled").to_string();
        assert!(err.contains("did not load"), "{err}");
        own.refuse(false);
        enable().unwrap();
    }

    /// [`install_units`] of one unit, with lingering off and `polkit`
    /// letting the account turn it on or not: its result, whether the unit
    /// was written and what systemctl was called with.
    fn install(polkit: bool) -> (anyhow::Result<()>, bool, String) {
        // Beside the test binary: a temporary directory may be noexec.
        let exe = std::env::current_exe().unwrap();
        let tmp = tempfile::TempDir::new_in(exe.parent().unwrap()).unwrap();
        stubs(tmp.path(), polkit);
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let manager = Manager::Own {
            home: home.clone(),
            uid: 1000,
        };
        let done = with_path(tmp.path(), || {
            install_units(&manager, &home, "op", &[("x.service", "[Unit]\n")])
        });
        let written = unit_path(&home, "x.service").exists();
        let log = std::fs::read_to_string(tmp.path().join("log")).unwrap_or_default();
        (done, written, log)
    }

    /// Where only root turns lingering on, the service is not installed and
    /// the error is the one command that fixes it: without it the node
    /// would stop at logout.
    #[test]
    fn lingering_off_installs_nothing_and_names_the_fix() {
        let (done, written, log) = install(false);
        let err = match done {
            Ok(()) => panic!("linger_off_silent: installed, systemctl ran {log:?}"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("'sudo loginctl enable-linger op'"),
            "linger_off_silent: {err}"
        );
        assert!(!written, "linger_off_silent: the unit was written");
        assert_eq!(log, "", "linger_off_silent");
    }

    /// An account that may turn lingering on gets it, then its unit, and its
    /// own systemd reads it.
    #[test]
    fn lingering_is_turned_on_before_the_unit_is_written() {
        let (done, written, log) = install(true);
        done.unwrap();
        assert!(written, "unit_not_written");
        assert!(log.ends_with("--user daemon-reload\n"), "{log}");
    }

    /// The unit stops the node as the host's does (its grace is longer than
    /// systemd's default), names no user and passes odd paths whole.
    #[test]
    fn the_own_unit_runs_and_stops_the_node_like_the_hosts() {
        let unit = node_unit(
            Path::new("/h/q/quilibrium.env"),
            Path::new("/h/.local/bin/quilibrium-node"),
            Path::new("/h/a b/50%/$x"),
        );
        for line in [
            "KillSignal=SIGINT",
            "TimeoutStopSec=240",
            "Restart=always",
            "WantedBy=default.target",
            "ExecStart=/h/.local/bin/quilibrium-node --config \"/h/a b/50%%/$$x\"",
        ] {
            assert!(
                unit.lines().any(|l| l == line),
                "own_unit_wrong: {line}: {unit}"
            );
        }
        for key in ["User=", "LimitNOFILE", "network-online"] {
            assert!(!unit.contains(key), "own_unit_wrong: {key}: {unit}");
        }
    }
}
