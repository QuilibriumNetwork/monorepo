//! `qclient node …` — node management.
//!
//! The `manage` TUI, the `prover` subgroup (status/lifecycle) and the
//! install/update/service/config/log subcommands (OS plumbing).

use std::path::{Path, PathBuf};

use clap::Subcommand;
use quil_config::release_source::{owner_and_mode, Stat};

use crate::context::GlobalArgs;
use crate::release_source::ReleaseSourceArgs;

pub mod archive;
pub mod diagnostics;
pub mod diagnostics_dial;
pub mod diagnostics_grants;
pub mod diagnostics_logs;
pub mod doctor;
mod hold;
pub mod lifecycle;
pub mod log;
pub mod nodeconfig;
pub mod prover;
pub mod service;
mod user_service;

#[derive(Debug, Subcommand)]
pub enum NodeCommand {
    /// Interactive node management TUI; `node prover manage` opens the same.
    Manage(prover::ManageArgs),
    /// Prover management.
    Prover {
        #[command(subcommand)]
        command: prover::ProverCommand,
    },
    /// Node config management.
    Config {
        #[command(subcommand)]
        command: nodeconfig::ConfigCommand,
    },
    /// Archive peers the node reads from.
    Archive {
        #[command(subcommand)]
        command: archive::ArchiveCommand,
    },
    /// Opt-in diagnostics from other nodes: their health reports and their
    /// redacted logs, as their operators allow.
    Diagnostics {
        #[command(subcommand)]
        command: diagnostics::DiagnosticsCommand,
    },
    /// Check whether peers can dial this node, and say what to change if
    /// they cannot.
    ///
    /// Asks this node over its local RPC for its p2p listeners, AutoNAT's
    /// view of it (status, confirmed external addresses, failing probes)
    /// and the addresses its PeerInfo announces, and gives one verdict per
    /// address family (IPv4, and IPv6 when the node has an IPv6 address)
    /// and transport (TCP, QUIC): reachable when an AutoNAT server dialed
    /// the node back on it; not reachable when servers on distinct IPs
    /// could not, when AutoNAT holds the node private without a confirmed
    /// address, or when the host's address is behind carrier-grade NAT;
    /// unknown otherwise. For a family that is not reachable it advises by
    /// the host's address: forward the ports on the router (private),
    /// get a public IP address or a VPS (carrier-grade NAT), or open the
    /// ports, with ufw, nftables and firewalld commands (public). It only
    /// reads: it never enables UPnP and never changes a firewall.
    ///
    /// Exit status: 0 reachable, 1 not reachable, 2 unknown (also when the
    /// node cannot be asked).
    Doctor(doctor::DoctorArgs),
    /// Node log management.
    Log {
        #[command(subcommand)]
        command: log::LogCommand,
    },
    /// Print node info (runs the node binary's `--node-info`).
    ///
    /// The node binary is `quilibrium-node` on PATH, as `qclient node link`
    /// sets it up; else the release file beside this qclient, named like it
    /// (`qclient-2.1.0.25-linux-amd64` runs `node-2.1.0.25-linux-amd64`);
    /// else the one `node-<version>-<os>-<arch>` file in the current
    /// directory. Run it from the node directory when the node runs from
    /// there.
    Info {
        /// Config name (defaults to the resolved default config).
        config: Option<String>,
    },
    /// Manage the node service (start/stop/status/install/…): the host's,
    /// through sudo, or that of your account's own install, without.
    ///
    /// Your own service runs under `systemctl --user`. To start at boot
    /// and run while you are logged out it needs lingering, which install
    /// turns on, or names the command root runs once where the host lets
    /// only root do that. install also sets it to start at boot (on macOS,
    /// when you log in); start starts it now.
    ///
    /// The service runs with the environment of quilibrium.env in the
    /// install root. systemd reads the file at each start; launchd (macOS)
    /// reads none, so install and update write its KEY=VALUE lines into
    /// the plist: after editing the file on macOS, run update, then reload
    /// the service (disable, then enable).
    Service {
        /// One of: start, stop, restart, status, enable, disable, reload,
        /// install, update, uninstall.
        action: String,
    },
    /// Remove old logs and/or old node binary versions.
    Clean {
        /// Remove both old logs and old node versions.
        #[arg(long)]
        all: bool,
        /// Remove old logs.
        #[arg(long)]
        logs: bool,
        /// Remove old node binary versions (keeps the current one).
        #[arg(long)]
        node: bool,
    },
    /// Download, verify, and install the node binary (+ service).
    ///
    /// Run by an account other than root, installs to
    /// ~/.local/share/quilibrium/bin/node/<version> and links
    /// ~/.local/bin/quilibrium-node to it, with no root; except that where
    /// the host has an install and the account has none, the host's is
    /// used, unless --user is given.
    ///
    /// Run by root, installs to /var/quilibrium/bin/node/<version> on Linux and
    /// /opt/quilibrium/bin/node/<version> on macOS (/var/quilibrium while
    /// an earlier install there exists and /opt/quilibrium does not), and
    /// links /usr/local/bin/quilibrium-node to it. On macOS the service
    /// writes node.log and node.err beside the node's own logs, in
    /// ~/.quilibrium/configs/default/.log (/var/log/quilibrium with the
    /// /var/quilibrium root). Configs stay in ~/.quilibrium/configs.
    Install {
        version: Option<String>,
        /// Make an install of your own account, though the host has one.
        #[arg(long)]
        user: bool,
        #[command(flatten)]
        overrides: crate::release::Overrides,
        #[command(flatten)]
        source: ReleaseSourceArgs,
    },
    /// Download and verify a node release into a directory, installing
    /// nothing.
    ///
    /// Fetches node-<version>-<os>-<arch>, its .dgst and .dgst.sig.N
    /// files from the release source (--release-source, else the stored
    /// one, else the official one) and writes them into the --out
    /// directory, each by atomic rename, only once the binary matches the
    /// digest, the digest names the binary and the source's quorum signed
    /// it. Writes nothing outside --out, needs no root, takes no lock and
    /// touches no link or service. Prints one line, `VERIFIED <path>
    /// <sha256>`: the binary's absolute path and SHA-256. Progress goes to
    /// stderr.
    ///
    /// Exit status: 0 verified; 1 verification refused (the binary does not
    /// match its digest, the digest is signed for another file or a
    /// signature is invalid); 2 usage (invalid arguments, version or
    /// directory); 3 an error a retry cannot clear (this binary's own
    /// check, the platform, the stored release source, the disk, or an
    /// HTTP 4xx other than 404 on the release list, binary or .dgst); 75
    /// an error a retry may clear (network, timeout, a server error, HTTP
    /// 404 on the release list, binary or .dgst: not published yet, or a
    /// quorum not met yet: each signature served verifies, but too few
    /// are served).
    Download(crate::commands::release_cmds::DownloadArgs),
    /// Install a newer node version (optionally restarting the service).
    Update {
        version: Option<String>,
        /// Restart the node service if it runs; a stopped one stays stopped.
        #[arg(short = 'r', long)]
        restart: bool,
        #[command(flatten)]
        overrides: crate::release::Overrides,
        #[command(flatten)]
        source: ReleaseSourceArgs,
    },
    /// Point the quilibrium-node link at an installed version.
    ///
    /// Going back to an older version also holds the newer one: auto-update
    /// links nothing until a release newer than it is out. Restart the
    /// service to run the linked version. On Linux auto-update holds a
    /// version that keeps crashing the same way.
    Link {
        version: Option<String>,
        /// Link the release even if this system seems to lack a shared
        /// library it needs, which ldd may misreport under an unusual
        /// loader.
        #[arg(long)]
        skip_library_check: bool,
    },
    /// Stop the service and remove node binaries (configs preserved).
    Uninstall,
    /// Manage the job that updates the node every 10 minutes
    /// (enable|disable|status): in root's crontab for the host's install,
    /// a timer of your own account for its own.
    ///
    /// `enable --release-source URL --release-key HEX` makes the job, and
    /// every later install naming no source, install from that source,
    /// trusting its keys alone; `enable --release-source official` returns
    /// to the official one. The source is kept in release-source.yaml in
    /// the install root.
    AutoUpdate {
        action: String,
        #[command(flatten)]
        source: ReleaseSourceArgs,
    },
}

pub async fn run(global: GlobalArgs, cmd: &NodeCommand) -> anyhow::Result<()> {
    match cmd {
        NodeCommand::Manage(args) => prover::manage_command(global, args).await,
        NodeCommand::Prover { command } => prover::run(global, command).await,
        NodeCommand::Config { command } => nodeconfig::run(global, command),
        NodeCommand::Doctor(args) => doctor::run(global, args).await,
        NodeCommand::Log { command } => log::run(global, command),
        NodeCommand::Archive { command } => archive::run(global, command).await,
        NodeCommand::Diagnostics { command } => diagnostics::run(global, command).await,
        NodeCommand::Info { config } => info(global, config.as_deref()),
        NodeCommand::Service { action } => service::run(action),
        NodeCommand::Clean { all, logs, node } => clean(&global, *all, *logs, *node),
        NodeCommand::Install {
            version,
            user,
            overrides,
            source,
        } => {
            if *user {
                crate::system::use_own_install()?;
            }
            lifecycle::install(version.as_deref(), *overrides, source).await
        }
        NodeCommand::Update {
            version,
            restart,
            overrides,
            source,
        } => lifecycle::update(version.as_deref(), *restart, *overrides, source).await,
        NodeCommand::Download(args) => {
            crate::commands::release_cmds::download(crate::system::RELEASE_TYPE_NODE, args).await
        }
        NodeCommand::Link {
            version,
            skip_library_check,
        } => lifecycle::link(version.as_deref(), *skip_library_check),
        NodeCommand::Uninstall => lifecycle::uninstall(),
        NodeCommand::AutoUpdate { action, source } => lifecycle::auto_update(action, source),
    }
}

/// `qclient node clean` — remove old logs / old node versions.
fn clean(global: &GlobalArgs, all: bool, logs: bool, node: bool) -> anyhow::Result<()> {
    if !all && !logs && !node {
        anyhow::bail!("specify --all, --logs, and/or --node");
    }
    if all || logs {
        // Without a resolvable node config there are no log files to find.
        if let Err(e) = log::clean(global) {
            eprintln!("skipping logs: {e}");
        }
    }
    if all || node {
        let data = crate::system::node_data_path();
        // No install or update may run while versions are removed.
        let _lock = data.exists().then(lifecycle::lock_host_tree).transpose()?;
        // Keep the version the current symlink points into.
        let current = std::fs::read_link(crate::system::default_node_symlink_path()).ok();
        let removed = match data.exists() {
            true => remove_old_versions(&data, current.as_deref())?,
            false => 0,
        };
        println!("Removed {removed} old version(s) from {}", data.display());
    }
    Ok(())
}

/// Remove the release versions in `data`, and what interrupted installs
/// left of one, but that of the linked binary `current`; returns how many.
/// Anything else stays: `data` may be a link to a directory that holds
/// more than releases.
fn remove_old_versions(data: &Path, current: Option<&Path>) -> anyhow::Result<usize> {
    let mut removed = 0;
    for entry in std::fs::read_dir(data)? {
        let entry = entry?;
        let path = entry.path();
        let is_release = entry.file_name().to_str().is_some_and(|name| {
            let staged = name.strip_prefix('.').and_then(|n| n.split_once(".stage-"));
            crate::release::is_release_version(staged.map_or(name, |(version, _)| version))
        });
        let is_current = current.is_some_and(|c| c.starts_with(&path));
        if is_release && !is_current && std::fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

/// The file that root runs for the node binary `node`, links resolved;
/// refused if another account can write it or a directory above it (`stat`
/// reads owners and modes), as that account could make root run its own.
fn check_root_runs(node: &Path, stat: Stat) -> anyhow::Result<PathBuf> {
    crate::install_tree::root_only_path(node, stat).ok_or_else(|| {
        anyhow::anyhow!(
            "not running {} as root: another account can replace it; run 'qclient node info' \
             without sudo, or install the node with 'sudo qclient node install'",
            node.display()
        )
    })
}

/// `qclient node info [config]` — shell out to the node binary's
/// `--node-info` (port of `client/cmd/node/info.go`).
fn info(global: GlobalArgs, config: Option<&str>) -> anyhow::Result<()> {
    let network = global.network.as_deref().filter(|s| !s.is_empty());
    let dir = match config {
        Some(name) if name != "default" => crate::system::node_config_home_dir()?.join(name),
        _ => crate::nodeconfig::default_node_config_dir(network)?,
    };
    let mut node = crate::system::node_binary()?;
    if crate::system::is_root() {
        node = check_root_runs(&node, &owner_and_mode)?;
    }
    let output = std::process::Command::new(&node)
        .arg("--node-info")
        .arg("--config")
        .arg(&dir)
        .output()
        .map_err(|e| anyhow::anyhow!("run {}: {e}", node.display()))?;
    std::io::Write::write_all(&mut std::io::stdout(), &output.stdout)?;
    if !output.status.success() {
        std::io::Write::write_all(&mut std::io::stderr(), &output.stderr)?;
        anyhow::bail!("node --node-info exited with {}", output.status);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// `node clean` removes old releases and what interrupted installs left
    /// of one, and keeps the linked release and every other directory.
    #[test]
    fn clean_removes_only_releases() {
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path();
        let old = ["2.1.0.23", "2.1.0.24", ".2.1.0.25.stage-00ff"];
        for name in old.iter().chain(&["2.1.0.25", "photos", ".git"]) {
            std::fs::create_dir(data.join(name)).unwrap();
        }
        let current = data.join("2.1.0.25/node-2.1.0.25-linux-amd64");
        let removed = remove_old_versions(data, Some(&current)).unwrap();
        assert!(data.join("photos").exists(), "other_directory_removed");
        assert!(data.join(".git").exists() && data.join("2.1.0.25").exists());
        assert_eq!(removed, old.len());
        assert!(old.iter().all(|name| !data.join(name).exists()));
    }

    /// `sudo qclient node info` runs no file that another account can
    /// replace, itself or through a directory above it, and runs the file
    /// it checked, not the link to it.
    #[test]
    fn root_runs_only_a_node_of_its_own() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap();
        let node = dir.join("node");
        std::fs::write(&node, "node").unwrap();
        let link = dir.join("quilibrium-node");
        std::os::unix::fs::symlink(&node, &link).unwrap();
        for foreign in [&node, &dir] {
            let stat = |path: &Path| Ok((u32::from(path == foreign), 0o755));
            let err = check_root_runs(&link, &stat);
            assert!(err.is_err(), "foreign_node_run_as_root: {err:?}");
            let err = err.unwrap_err().to_string();
            assert!(err.contains("without sudo"), "{err}");
        }
        assert_eq!(check_root_runs(&link, &|_| Ok((0, 0o755))).unwrap(), node);
    }
}
