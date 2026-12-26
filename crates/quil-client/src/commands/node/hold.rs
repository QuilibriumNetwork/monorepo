//! The version hold: the node version that auto-update does not link again.
//!
//! Auto-update runs `node update --restart` every 10 minutes, which links
//! the latest release. A version the operator rolled back from, or one that
//! systemd keeps restarting after crashes (launchd's restarts are not
//! counted), is held in `<install root>/.held-version`: an update that
//! names no version leaves it, and any older one, alone until a newer
//! release is out. Naming a version from the held one up, or `node install`,
//! lifts the hold. qclient never rolls a crashing node back by itself: an
//! older node may not read the store the newer one wrote.

use std::path::{Path, PathBuf};

use crate::{release, system};

/// The restarts by the service manager, since the service was last started
/// or restarted by hand or by an update, that make a version one that keeps
/// crashing.
const CRASH_RESTARTS: u32 = 3;

/// The hold file of the install whose update lock is `lock`; it changes
/// under that lock.
pub(super) fn path(lock: &Path) -> PathBuf {
    lock.with_file_name(".held-version")
}

/// The held version in `file`; `None` when nothing is held.
pub(super) fn held(file: &Path) -> anyhow::Result<Option<String>> {
    let text = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => anyhow::bail!("read {}: {e}", file.display()),
    };
    let version = text.trim();
    if !release::is_release_version(version) {
        anyhow::bail!(
            "{} holds {version:?}, not a node version; remove it, or run '{}qclient node link \
             <version>' for the version to stay on",
            file.display(),
            system::sudo_for(file)
        );
    }
    Ok(Some(version.to_string()))
}

/// Whether version `a` is newer than `b`.
fn newer(a: &str, b: &str) -> bool {
    release::compare_versions(a, b).is_gt()
}

fn write(file: &Path, version: &str) -> anyhow::Result<()> {
    let (Some(dir), Some(name)) = (file.parent(), file.file_name().and_then(|n| n.to_str())) else {
        anyhow::bail!("invalid hold file {}", file.display());
    };
    release::write_atomic(dir, name, format!("{version}\n").as_bytes(), 0o644)
        .map(|_| ())
        .map_err(|e| release::root_required(e, file))
}

pub(super) fn lift(file: &Path) -> anyhow::Result<()> {
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(release::root_required(
            anyhow::anyhow!("remove {}: {e}", file.display()),
            file,
        )),
        _ => Ok(()),
    }
}

/// Record the link change from version `from` (`None`: nothing linked) to
/// `to`: a rollback holds `from`, a version from the held one up lifts the
/// hold, but the held one itself only when the operator `asked` for it. An
/// unreadable hold is replaced.
pub(super) fn note_change(
    file: &Path,
    from: Option<&str>,
    to: &str,
    asked: bool,
) -> anyhow::Result<()> {
    let held = held(file).unwrap_or(None);
    if let Some(from) = from.filter(|from| newer(from, to)) {
        return match held {
            Some(held) if !newer(from, &held) => Ok(()),
            _ => write(file, from),
        };
    }
    match held {
        Some(held) if newer(&held, to) || (held == to && !asked) => Ok(()),
        _ => lift(file),
    }
}

/// Why an update to `latest` that names no version leaves the linked
/// version `linked` alone on `os`; `None` when it does not. A command to
/// this install starts with `sudo`.
pub(super) fn skips(
    os: &str,
    sudo: &str,
    held: Option<&str>,
    linked: Option<&str>,
    latest: &str,
) -> Option<String> {
    let held = held.filter(|held| !newer(latest, held))?;
    if linked == Some(latest) {
        return None; // nothing to link: the update checks the service
    }
    let why = match os {
        "darwin" => "was rolled back", // crashes are not counted there
        _ => "was rolled back or keeps crashing",
    };
    Some(format!(
        "Node {held} {why}: staying on {} until a newer release. '{sudo}qclient node update \
         {held}' takes it again",
        linked.unwrap_or("no node")
    ))
}

/// Hold the `linked` version once the service manager restarted it
/// `restarts` times by itself. Returns what to tell the operator, when that
/// is new.
pub(super) fn note_crashes(
    file: &Path,
    linked: &str,
    restarts: u32,
) -> anyhow::Result<Option<String>> {
    if restarts < CRASH_RESTARTS || held(file)?.is_some_and(|held| !newer(linked, &held)) {
        return Ok(None);
    }
    write(file, linked)?;
    let sudo = system::sudo_for(file);
    Ok(Some(format!(
        "Warning: the node service restarted {restarts} times on node {linked}. Its log says \
         why: 'qclient node log print'. To go back, run '{sudo}qclient node link <earlier \
         version>' and 'qclient node service restart'; auto-update then does not link {linked} again"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::TempDir::new().unwrap();
        let file = path(&tmp.path().join(".auto-update.lock"));
        (tmp, file)
    }

    /// A rollback holds the version left, an older one does not lower the
    /// hold, and only the held version asked for, or a newer one, lifts it.
    #[test]
    fn a_rollback_holds_the_version_left() {
        let (_tmp, file) = file();
        let now = || held(&file).unwrap();
        note_change(&file, Some("2.1.0.25"), "2.1.0.26", false).unwrap();
        assert_eq!(now(), None);
        note_change(&file, Some("2.1.0.26"), "2.1.0.25", true).unwrap();
        assert_eq!(now().as_deref(), Some("2.1.0.26"), "rollback_not_held");
        note_change(&file, Some("2.1.0.25"), "2.1.0.24", true).unwrap();
        assert_eq!(now().as_deref(), Some("2.1.0.26"), "hold_lowered");
        note_change(&file, Some("2.1.0.24"), "2.1.0.25", true).unwrap();
        assert_eq!(now().as_deref(), Some("2.1.0.26"));
        note_change(&file, Some("2.1.0.26"), "2.1.0.26", false).unwrap();
        assert_eq!(now().as_deref(), Some("2.1.0.26"), "tick_lifted_hold");
        note_change(&file, Some("2.1.0.25"), "2.1.0.26", true).unwrap();
        assert_eq!(now(), None, "hold_stays_when_asked_for");
        note_change(&file, Some("2.1.0.26"), "2.1.0.25", true).unwrap();
        note_change(&file, Some("2.1.0.25"), "2.1.0.27", false).unwrap();
        assert_eq!(now(), None, "newer_release_kept_hold");
    }

    /// The hold survives a tick: an update naming no version does not link
    /// the held version or an older one, and links a newer one. With the
    /// held version linked there is nothing to skip.
    #[test]
    fn a_held_version_survives_a_tick() {
        let held = Some("2.1.0.26");
        for latest in ["2.1.0.26", "2.1.0.25"] {
            let line =
                skips("linux", "", held, Some("2.1.0.24"), latest).expect("tick_relinks_held");
            assert!(line.contains("staying on 2.1.0.24"), "{line}");
        }
        let skips = |held, linked, latest| skips("linux", "", held, Some(linked), latest);
        assert_eq!(skips(held, "2.1.0.24", "2.1.0.27"), None);
        assert_eq!(skips(held, "2.1.0.26", "2.1.0.26"), None);
        assert_eq!(skips(None, "2.1.0.24", "2.1.0.26"), None);
    }

    /// The reason given is one the host can have: nothing counts crashes on
    /// macOS. The command given takes `sudo` where the install does.
    #[test]
    fn a_held_version_names_a_reason_the_host_can_have() {
        let line = |os, sudo| skips(os, sudo, Some("2.1.0.26"), Some("2.1.0.25"), "2.1.0.26");
        let mac = line("darwin", "").unwrap();
        assert!(!mac.contains("crash"), "macos_names_crashes: {mac}");
        let linux = line("linux", "sudo ").unwrap();
        assert!(
            linux.contains("keeps crashing")
                && linux.contains("'sudo qclient node update 2.1.0.26'"),
            "{linux}"
        );
    }

    /// A version that keeps crashing is held, and said once.
    #[test]
    fn a_crashing_version_is_held() {
        let (_tmp, file) = file();
        assert_eq!(note_crashes(&file, "2.1.0.26", 2).unwrap(), None);
        assert_eq!(held(&file).unwrap(), None);
        let line = note_crashes(&file, "2.1.0.26", 3).unwrap();
        assert!(line.is_some_and(|l| l.contains("2.1.0.26")), "crash_unsaid");
        assert_eq!(held(&file).unwrap().as_deref(), Some("2.1.0.26"));
        assert_eq!(note_crashes(&file, "2.1.0.26", 9).unwrap(), None);
    }

    /// A hold file that names no version stops the update, naming the file.
    #[test]
    fn an_unreadable_hold_is_an_error() {
        let (_tmp, file) = file();
        std::fs::write(&file, "latest\n").unwrap();
        let err = held(&file).expect_err("bad_hold_read_as_none").to_string();
        assert!(err.contains(".held-version"), "{err}");
    }
}
