//! qclient's command-line definition: the root parser, its global flags
//! and its subcommands. The binary parses with it; tests and tools run the
//! real parser through it.

use clap::{Args, Parser, Subcommand};

use crate::commands;
use crate::context::GlobalArgs;

/// Global (persistent) flags present on every command, mirroring the Go
/// root command's persistent flags.
#[derive(Debug, Args)]
pub struct GlobalFlags {
    /// Network config to use (e.g. mainnet, testnet, devnet) — loads from
    /// `~/.quilibrium/configs/{name}/`.
    #[arg(long, global = true, env = "QUILIBRIUM_NETWORK")]
    pub network: Option<String>,

    /// Enable or disable signature validation (default true, override
    /// with `QUILIBRIUM_SIGNATURE_CHECK=false` or
    /// `--signature-check=false`). Both flag and env must be set with
    /// an explicit value — bare `--signature-check` is not accepted.
    #[arg(
        long,
        global = true,
        env = "QUILIBRIUM_SIGNATURE_CHECK",
        default_value_t = true,
        action = clap::ArgAction::Set,
    )]
    pub signature_check: bool,

    /// Auto-approve prompts.
    #[arg(short = 'y', long = "yes", global = true, default_value_t = false)]
    pub yes: bool,

    /// Also print how each result was derived (frames, sizes, margins,
    /// page counts, timings, base units), as a bug report needs.
    #[arg(short = 'v', long = "verbose", global = true, default_value_t = false)]
    pub verbose: bool,
}

impl From<&GlobalFlags> for GlobalArgs {
    fn from(f: &GlobalFlags) -> Self {
        GlobalArgs {
            network: f.network.clone(),
            yes: f.yes,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "qclient",
    about = "Quilibrium client",
    long_about = "Quilibrium client is a command-line tool for managing Quilibrium nodes.\n\
                  It provides commands for installing, updating, and managing Quilibrium nodes.",
    version = quil_config::display_version()
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalFlags,

    #[command(subcommand)]
    pub command: Commands,
}

// Moved unchanged from main.rs; boxing a variant would change how every
// match arm binds it, which this move deliberately avoids.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Performs a token operation.
    Token(commands::token::TokenArgs),
    /// Performs a QClient configuration operation.
    Config {
        #[command(subcommand)]
        command: commands::config::ConfigCommand,
    },
    /// Node management (prover status/lifecycle, install/service, …).
    Node {
        #[command(subcommand)]
        command: commands::node::NodeCommand,
    },
    /// Manage address aliases.
    Alias {
        #[command(subcommand)]
        command: commands::alias::AliasCommand,
    },
    /// Hypergraph operations.
    Hypergraph {
        #[command(subcommand)]
        command: commands::hypergraph::HypergraphCommand,
    },
    /// Key management operations.
    Key {
        #[command(subcommand)]
        command: commands::key::KeyCommand,
    },
    /// Messaging operations.
    Message(commands::message::MessageArgs),
    /// Deploy schemas, tokens, and compute intrinsics.
    Deploy {
        #[command(subcommand)]
        command: commands::deploy::DeployCommand,
    },
    /// Compute operations.
    Compute(commands::compute::ComputeArgs),
    /// Download and install the latest (or a specific) qclient release.
    ///
    /// Installs to ~/.local/share/quilibrium/bin/qclient/<version> and links
    /// ~/.local/bin/qclient to it. As root, or where the host already has an
    /// install and your account none, it installs to
    /// /var/quilibrium/bin/qclient/<version> on Linux and
    /// /opt/quilibrium/bin/qclient/<version> on macOS (/var/quilibrium while
    /// an earlier install there exists and /opt/quilibrium does not), and
    /// links /usr/local/bin/qclient to it.
    Update {
        version: Option<String>,
        #[command(flatten)]
        overrides: crate::release::Overrides,
        #[command(flatten)]
        source: crate::release_source::ReleaseSourceArgs,
    },
    /// Download and verify a qclient release into a directory, installing
    /// nothing.
    ///
    /// Fetches qclient-<version>-<os>-<arch>, its .dgst and .dgst.sig.N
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
    Download(commands::release_cmds::DownloadArgs),
    /// Download the release signature files for the qclient binary.
    DownloadSignatures {
        #[arg(long)]
        version: Option<String>,
    },
    /// Link qclient in ~/.local/bin, or for the host's install in
    /// /usr/local/bin (requires sudo).
    Link,
    /// Diagnostics identities: ask other nodes for diagnostics without
    /// revealing this node's identity.
    Diagnostics {
        #[command(subcommand)]
        command: commands::node::diagnostics_logs::IdentityCommand,
    },
}
