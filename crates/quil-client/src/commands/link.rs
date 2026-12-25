//! `qclient link` — symlink the qclient binary into the install's link
//! directory so it can be run from anywhere. Port of `client/cmd/link.go`.
//!
//! The host's, `/usr/local/bin`, takes sudo; an account's own does not.
//! Unlike the Go
//! version we do not offer to relocate the binary into the standard data path;
//! we symlink the executable wherever it currently lives.

use crate::system;

pub fn run() -> anyhow::Result<()> {
    let exec_path = std::env::current_exe()
        .map_err(|e| anyhow::anyhow!("failed to get executable path: {e}"))?;
    // Resolve symlinks so we point at the real binary, not another symlink.
    let exec_path = std::fs::canonicalize(&exec_path).unwrap_or(exec_path);

    let link = system::default_qclient_symlink_path();
    if let Some(dir) = link.parent() {
        system::ensure_install_dir(dir)?;
    }

    // Replace an existing link/file at the target (CreateSymlink semantics).
    if link.exists() || std::fs::symlink_metadata(&link).is_ok() {
        std::fs::remove_file(&link).map_err(|e| {
            anyhow::anyhow!(
                "failed to remove existing {}: {e}{}",
                link.display(),
                system::root_hint(&link)
            )
        })?;
    }

    std::os::unix::fs::symlink(&exec_path, &link).map_err(|e| {
        anyhow::anyhow!(
            "failed to create symlink {}: {e}{}",
            link.display(),
            system::root_hint(&link)
        )
    })?;

    println!(
        "Symlink created at {} → {}",
        link.display(),
        exec_path.display()
    );
    system::print_path_note();
    Ok(())
}
