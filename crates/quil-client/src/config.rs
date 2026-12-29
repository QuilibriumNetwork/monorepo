//! Client-side configuration (`~/.quilibrium/qclient-config.yaml`).
//!
//! Port of `client/utils/types.go` (`ClientConfig`) and
//! `client/utils/clientConfig.go` (load/save/create-default).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::file_lock::{lock_beside, LOCK_WAIT};
use crate::system::{self, InstallLayout};

/// `client/utils/types.go:3` — the qclient config, serialized as YAML with
/// camelCase keys.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientConfig {
    /// Kept for the file format the Go client shares; qclient takes its
    /// paths from [`system::install_layout`], never from this key.
    #[serde(rename = "dataDir", default)]
    pub data_dir: String,
    /// Kept for the file format, like `data_dir`; not read.
    #[serde(rename = "symlinkPath", default)]
    pub symlink_path: String,
    #[serde(rename = "publicRpc", default)]
    pub public_rpc: bool,
    #[serde(rename = "customRpc", default)]
    pub custom_rpc: String,
    #[serde(rename = "nodeSymlinkName", default)]
    pub node_symlink_name: String,
    /// `noActionLog: true` turns off the private action log of wallet
    /// actions (`<node config dir>/wallet/actions.jsonl`); written only
    /// when set.
    #[serde(
        rename = "noActionLog",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub no_action_log: bool,
}

impl ClientConfig {
    /// The default written by `CreateDefaultConfig`
    /// (`client/utils/clientConfig.go:15`).
    pub fn default_for_create() -> Self {
        Self::default_for_create_in(system::install_layout())
    }

    /// [`Self::default_for_create`] under `layout`.
    fn default_for_create_in(layout: &InstallLayout) -> Self {
        Self {
            data_dir: layout.client_data_path().to_string_lossy().into_owned(),
            symlink_path: layout
                .link_dir()
                .join(system::RELEASE_TYPE_QCLIENT)
                .to_string_lossy()
                .into_owned(),
            public_rpc: false,
            custom_rpc: String::new(),
            node_symlink_name: String::new(),
            no_action_log: false,
        }
    }

    /// The default auto-created by `LoadClientConfig` when the file is
    /// missing (`client/utils/clientConfig.go:37`). Differs from
    /// `default_for_create` only in `symlink_path` (`<dataDir>/current`).
    fn default_for_load() -> Self {
        Self::default_for_load_in(system::install_layout())
    }

    /// [`Self::default_for_load`] under `layout`.
    fn default_for_load_in(layout: &InstallLayout) -> Self {
        Self {
            symlink_path: layout
                .client_data_path()
                .join(system::QCLIENT_ROOT_LINK)
                .to_string_lossy()
                .into_owned(),
            ..Self::default_for_create_in(layout)
        }
    }
}

/// `~/.quilibrium/qclient-config.yaml` (`client/utils/client.go`).
pub fn config_path() -> anyhow::Result<PathBuf> {
    Ok(
        system::user_quilibrium_dir()?
            .join(format!("{}-config.yaml", system::RELEASE_TYPE_QCLIENT)),
    )
}

/// `~/.quilibrium` (`GetConfigDir`).
pub fn config_dir() -> anyhow::Result<PathBuf> {
    system::user_quilibrium_dir()
}

/// Load the client config, auto-creating a default if the file is missing.
/// Port of `LoadClientConfig` (`client/utils/clientConfig.go:31`).
pub fn load() -> anyhow::Result<ClientConfig> {
    let path = config_path()?;
    if !path.exists() {
        return update_at(&path, |_| Ok(()));
    }
    read(&path)
}

fn read(path: &Path) -> anyhow::Result<ClientConfig> {
    Ok(serde_yaml::from_str(&std::fs::read_to_string(path)?)?)
}

/// Let `change` change the client config, or the default if the file is
/// missing, and save it unless `change` refuses. The file's lock is held
/// from the read to the write, so two qclient processes never lose each
/// other's change. Returns the config saved.
pub fn update(
    change: impl FnOnce(&mut ClientConfig) -> anyhow::Result<()>,
) -> anyhow::Result<ClientConfig> {
    update_at(&config_path()?, change)
}

fn update_at(
    path: &Path,
    change: impl FnOnce(&mut ClientConfig) -> anyhow::Result<()>,
) -> anyhow::Result<ClientConfig> {
    let _lock = lock(path)?;
    let mut cfg = if path.exists() {
        read(path)?
    } else {
        ClientConfig::default_for_load()
    };
    change(&mut cfg)?;
    save(path, &cfg)?;
    Ok(cfg)
}

/// The lock on the client config at `path`, its directory created (0755) if
/// missing.
fn lock(path: &Path) -> anyhow::Result<crate::file_lock::FileLock> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    lock_beside(path, LOCK_WAIT)
}

/// Save the client config (0644); the caller holds its [`lock`]. Port of
/// `SaveClientConfig`.
fn save(path: &Path, cfg: &ClientConfig) -> anyhow::Result<()> {
    let data = serde_yaml::to_string(cfg)?;
    quil_config::atomic_write(path, data.as_bytes(), 0o644)?;
    Ok(())
}

/// Write the create-default config. Port of `CreateDefaultConfig`.
pub fn create_default() -> anyhow::Result<()> {
    let path = config_path()?;
    println!("Creating default config: {}", path.display());
    let _lock = lock(&path)?;
    save(&path, &ClientConfig::default_for_create())
}

/// Whether the qclient config turns the private action log off; read
/// without creating the file.
pub fn action_log_off() -> bool {
    config_path()
        .ok()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|data| serde_yaml::from_str::<ClientConfig>(&data).ok())
        .is_some_and(|cfg| cfg.no_action_log)
}

/// Whether the client config file exists.
pub fn is_configured() -> bool {
    config_path().map(|p| p.exists()).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_yaml_with_camelcase_keys() {
        let cfg = ClientConfig::default_for_create();
        let yaml = serde_yaml::to_string(&cfg).unwrap();
        assert!(yaml.contains("dataDir:"));
        assert!(!yaml.contains("signatureCheck"));
        assert!(yaml.contains("publicRpc: false"));
        assert!(!yaml.contains("noActionLog"), "{yaml}");
        let back: ClientConfig = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(cfg, back);
        let off = ClientConfig {
            no_action_log: true,
            ..cfg
        };
        let yaml = serde_yaml::to_string(&off).unwrap();
        assert!(yaml.contains("noActionLog: true"), "{yaml}");
        assert_eq!(serde_yaml::from_str::<ClientConfig>(&yaml).unwrap(), off);
    }

    #[test]
    fn parses_go_written_yaml() {
        // A config as the Go client would emit it. Its signatureCheck key,
        // which nothing reads, is ignored.
        let go_yaml = "dataDir: /var/quilibrium/bin/qclient\n\
                       symlinkPath: /usr/local/bin/qclient\n\
                       signatureCheck: true\n\
                       publicRpc: true\n\
                       customRpc: \"example.com:8337\"\n\
                       nodeSymlinkName: \"\"\n";
        let cfg: ClientConfig = serde_yaml::from_str(go_yaml).unwrap();
        assert!(cfg.public_rpc);
        assert_eq!(cfg.custom_rpc, "example.com:8337");
    }

    /// A new config names the layout's qclient directory: /opt on macOS,
    /// /var on macOS while only an earlier /var install exists, /var on
    /// Linux.
    #[test]
    fn new_config_paths_follow_the_install_layout() {
        fn check(case: &str, layout: &InstallLayout, dir: &str) {
            let load = ClientConfig::default_for_load_in(layout);
            assert_eq!(load.data_dir, dir, "LAYOUT-PATH load dataDir, {case}");
            assert_eq!(
                load.symlink_path,
                format!("{dir}/current"),
                "LAYOUT-PATH load symlinkPath, {case}"
            );
            let create = ClientConfig::default_for_create_in(layout);
            assert_eq!(create.data_dir, dir, "LAYOUT-PATH create dataDir, {case}");
            assert_eq!(
                create.symlink_path, "/usr/local/bin/qclient",
                "LAYOUT-PATH create symlinkPath, {case}"
            );
        }
        let var_only = |p: &std::path::Path| p == std::path::Path::new(system::VAR_ROOT_PATH);
        check(
            "macOS",
            &InstallLayout::for_os("darwin", &|_| false),
            "/opt/quilibrium/bin/qclient",
        );
        check(
            "macOS with only /var",
            &InstallLayout::for_os("darwin", &var_only),
            "/var/quilibrium/bin/qclient",
        );
        check(
            "Linux",
            &InstallLayout::for_os("linux", &|_| true),
            "/var/quilibrium/bin/qclient",
        );
    }

    #[test]
    fn missing_fields_default_sensibly() {
        // Partial config still loads.
        let cfg: ClientConfig = serde_yaml::from_str("publicRpc: true\n").unwrap();
        assert!(cfg.public_rpc);
        assert!(cfg.custom_rpc.is_empty());
    }

    /// Two commands changing the client config at once each keep their
    /// change: one setting's command writes the whole file back.
    #[test]
    fn concurrent_updates_lose_no_setting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("made").join("qclient-config.yaml");
        let mut lost = 0;
        for round in 0..30 {
            let wanted = format!("round-{round}");
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                let (path, start, wanted) = (&path, &start, &wanted);
                scope.spawn(move || {
                    start.wait();
                    update_at(path, |cfg| {
                        cfg.custom_rpc = wanted.clone();
                        Ok(())
                    })
                    .unwrap();
                });
                scope.spawn(move || {
                    start.wait();
                    update_at(path, |cfg| {
                        cfg.data_dir = wanted.clone();
                        Ok(())
                    })
                    .unwrap();
                });
            });
            let cfg = read(&path).unwrap();
            lost += usize::from(cfg.custom_rpc != wanted);
            lost += usize::from(cfg.data_dir != wanted);
        }
        assert_eq!(lost, 0, "concurrent updates lost client settings");
        assert!(update_at(&path, |_| anyhow::bail!("refused")).is_err());
        assert_eq!(read(&path).unwrap().custom_rpc, "round-29");
    }

    /// Where no lock can be had, a setting is still written, with one warning.
    #[test]
    fn a_setting_is_written_without_a_lock() {
        crate::file_lock::seam::writes_without_lock("qclient-config.yaml", || {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("qclient-config.yaml");
            for wanted in ["one", "two"] {
                update_at(&path, |cfg| {
                    cfg.custom_rpc = wanted.into();
                    Ok(())
                })
                .unwrap();
                assert_eq!(read(&path).unwrap().custom_rpc, wanted);
            }
        });
    }
}
