//! Top-level `update`, `download` and `download-signatures` commands.
//!
//! Port of `client/cmd/update.go` + `client/cmd/download-signatures.go`.
//! `download` (and `node download`) only fetches and verifies a release
//! into a directory ([`release::download_verified`]).
//! Download the qclient release + its signatory signatures, verify the
//! quorum, install to `<root>/bin/qclient/{version}`, and link `qclient`
//! to it. Root and links are the host's, which take root, or the account's
//! own ([`system::InstallLayout`]). Nothing reaches the install path before it verifies.

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::release_source::{self, ReleaseSource, ReleaseSourceArgs};
use crate::{release, system};

/// Where `download-signatures` writes: beside the running binary when it is
/// the release `base`, where its self-check reads them; else `install_dir`.
fn signature_dir(exe: Option<&Path>, base: &str, install_dir: &Path) -> PathBuf {
    exe.and_then(|exe| std::fs::canonicalize(exe).ok())
        .filter(|exe| exe.file_name().is_some_and(|name| name == base))
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| install_dir.to_path_buf())
}

/// Point `<install_root>/current` ([`system::QCLIENT_ROOT_LINK`]) at
/// `installed`, the release `qclient update` verified: the auto-update job
/// runs that link, so an update reaches it as it reaches the `qclient` on
/// `PATH`.
fn link_root_qclient(installed: &Path, install_root: &Path) -> anyhow::Result<PathBuf> {
    let link = install_root.join(system::QCLIENT_ROOT_LINK);
    release::switch_symlink(installed, &link)?;
    Ok(link)
}

/// The version `download-signatures` fetches: the running one unless named,
/// since the files feed this binary's self-check.
fn signature_version(requested: Option<&str>) -> &str {
    match requested {
        Some(v) if !v.is_empty() => v,
        _ => quil_config::VERSION_STRING,
    }
}

/// `qclient download-signatures [--version V]`.
pub async fn download_signatures(version: Option<&str>) -> anyhow::Result<()> {
    let version = signature_version(version).to_string();
    let base = release::release_filename(system::RELEASE_TYPE_QCLIENT, &version)?;
    let exe = std::env::current_exe().ok();
    let install_dir = system::client_data_path().join(&version);
    let dest = signature_dir(exe.as_deref(), &base, &install_dir);
    println!("Downloading signatures for qclient {version}...");
    let (digest, sigs) = release::fetch_signatures(
        &ReleaseSource::official(),
        system::RELEASE_TYPE_QCLIENT,
        &version,
    )
    .await?;
    let count = release::verify_quorum(&digest, &sigs)?;
    let quorum = quil_config::signatory_quorum();
    println!("{count}/{} signatures valid (quorum {quorum})", sigs.len());
    if count < quorum {
        anyhow::bail!(
            "signature quorum not met; nothing written to {}",
            dest.display()
        );
    }
    release::check_digest_label(&digest, &base)?;
    // Into an install only under its lock, and as root only into a tree
    // no other account can write.
    let in_tree = [
        Some(install_dir.clone()),
        std::fs::canonicalize(&install_dir).ok(),
    ]
    .contains(&Some(dest.clone()));
    let own = system::install_layout().user_home.is_some();
    let _lock = (in_tree && (own || system::is_root()))
        .then(crate::commands::node::lifecycle::lock_host_tree)
        .transpose()?;
    release::write_signature_files(&dest, &base, &digest, &sigs)
        .map_err(|e| release::root_required(e, &dest))?;
    println!("Wrote the signature files to {}", dest.display());
    Ok(())
}

/// The arguments of `qclient download` and `qclient node download`.
#[derive(Debug, clap::Args)]
pub struct DownloadArgs {
    /// The release version (default: the source's latest).
    pub version: Option<String>,
    /// The existing directory to write the release into.
    #[arg(long, value_name = "DIR")]
    pub out: PathBuf,
    #[command(flatten)]
    pub source: ReleaseSourceArgs,
}

/// `qclient download` (`release_type` qclient) and `qclient node
/// download` (node): download and verify a release into `--out` from the
/// source the flags name (else the stored or official one), then print its
/// `VERIFIED <path> <sha256>` line, the only line on stdout. Each error is
/// a [`release::DownloadError`].
pub async fn download(release_type: &str, args: &DownloadArgs) -> anyhow::Result<()> {
    use release::{DownloadError, DownloadFailure};
    let named = args
        .source
        .named()
        .map_err(|e| DownloadError::new(DownloadFailure::Usage, e))?;
    let source = release_source::resolve(named, release_source::load_stored)
        .map_err(|e| DownloadError::new(DownloadFailure::Failed, e))?;
    let downloaded =
        release::download_verified(&source, release_type, args.version.as_deref(), &args.out)
            .await?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{}", downloaded.line())
        .and_then(|()| stdout.flush())
        .map_err(|e| {
            DownloadError::new(
                DownloadFailure::Failed,
                anyhow::anyhow!("write stdout: {e}"),
            )
        })?;
    Ok(())
}

/// `qclient update [version]`, with the refusals `overrides` turn off,
/// from the release source `source` names (else the stored or official one), under the update lock
/// node installs and release source changes take. An older version than
/// the linked one needs `--allow-downgrade`.
pub async fn update(
    version: Option<&str>,
    overrides: release::Overrides,
    source: &ReleaseSourceArgs,
) -> anyhow::Result<()> {
    source.named()?; // refuse flags that name no source before the tree is touched
    let _lock = crate::commands::node::lifecycle::lock_host_tree()?;
    let source = release_source::active(source)?;
    let (os, arch) = system::system_info()?;
    let version = match version {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => release::get_latest_version(&source, system::RELEASE_TYPE_QCLIENT).await?,
    };
    println!("Updating qclient for {os}-{arch}, version: {version}");
    let installed = release::download_and_install(
        &source,
        system::RELEASE_TYPE_QCLIENT,
        &version,
        &system::default_qclient_symlink_path(),
        overrides,
    )
    .await?;
    link_root_qclient(&installed.path, &system::client_data_path())?;
    if installed.fresh {
        println!(
            "Updated qclient to {version} at {}",
            installed.path.display()
        );
    } else {
        println!("qclient {version} is already installed; nothing to update");
    }
    system::print_path_note();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_default_to_the_running_version() {
        assert_eq!(signature_version(None), quil_config::VERSION_STRING);
        assert_eq!(signature_version(Some("")), quil_config::VERSION_STRING);
        assert_eq!(signature_version(Some("2.1.0.9")), "2.1.0.9");
    }

    /// A manually downloaded release gets its signature files beside it, so
    /// its self-check passes; any other binary leaves them in the install
    /// directory.
    #[test]
    fn signatures_go_beside_the_running_release() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap();
        let base = "qclient-2.1.0.25-linux-amd64";
        let release = dir.join(base);
        std::fs::write(&release, b"release").unwrap();
        let other = dir.join("qclient");
        std::fs::write(&other, b"build").unwrap();
        let install = Path::new("/var/quilibrium/bin/qclient/2.1.0.25");

        assert_eq!(signature_dir(Some(&release), base, install), dir);
        assert_eq!(signature_dir(Some(&other), base, install), install);
        assert_eq!(signature_dir(None, base, install), install);
        let older = "qclient-2.1.0.24-linux-amd64";
        assert_eq!(signature_dir(Some(&release), older, install), install);
    }

    /// Each update points the link root's cron entry runs at the release
    /// it installed, replacing the last one.
    #[cfg(unix)]
    #[test]
    fn update_links_root_cron_to_the_installed_release() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        let link = root.join(system::QCLIENT_ROOT_LINK);
        for version in ["2.1.0.24", "2.1.0.25"] {
            let dir = root.join(version);
            std::fs::create_dir(&dir).unwrap();
            let bin = dir.join(format!("qclient-{version}-linux-amd64"));
            std::fs::write(&bin, b"release").unwrap();
            assert_eq!(link_root_qclient(&bin, root).unwrap(), link);
            assert_eq!(std::fs::read_link(&link).unwrap(), bin);
        }
    }
}
