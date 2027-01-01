use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbConfig {
    #[serde(default)]
    pub path: String,
    /// Record the optional Coin change feed; disabled by default.
    #[serde(default)]
    pub coin_changes_enabled: bool,
    #[serde(default = "default_worker_path_prefix")]
    pub worker_path_prefix: String,
    #[serde(default)]
    pub worker_paths: Vec<String>,
    #[serde(default = "default_notice_pct")]
    pub notice_percentage: i32,
    #[serde(default = "default_warn_pct")]
    pub warn_percentage: i32,
    #[serde(default = "default_terminate_pct")]
    pub terminate_percentage: i32,
    /// GiB of free space storage labels leave on their filesystem, in
    /// place of a tenth of it (`storageLabelsFloorGiB`); unset or 0 keeps
    /// the tenth, and below 8 GiB counts as 8 GiB. Below the floor labels
    /// kept as a cache are released and labelling ahead waits; the
    /// sectors' labels stay.
    #[serde(
        default,
        rename = "storageLabelsFloorGiB",
        skip_serializing_if = "Option::is_none"
    )]
    pub storage_labels_floor_gib: Option<u64>,
    /// MiB of coin bodies a node that forwards wallet scans keeps between
    /// them, in a store of its own beside the node's (`coinBodyCacheMiB`);
    /// unset is 2048, about 140,000 coins, and 0 keeps none.
    #[serde(
        default,
        rename = "coinBodyCacheMiB",
        skip_serializing_if = "Option::is_none"
    )]
    pub coin_body_cache_mib: Option<u64>,
}

fn default_worker_path_prefix() -> String {
    "worker-store/%d".into()
}
fn default_notice_pct() -> i32 {
    70
}
fn default_warn_pct() -> i32 {
    90
}
fn default_terminate_pct() -> i32 {
    95
}

impl Default for DbConfig {
    fn default() -> Self {
        serde_yaml::from_str("{}").unwrap()
    }
}

impl DbConfig {
    /// The storage labels' floor the operator set, in bytes; `None` when
    /// unset or 0.
    pub fn storage_labels_floor_bytes(&self) -> Option<u64> {
        self.storage_labels_floor_gib
            .filter(|&gib| gib > 0)
            .map(|gib| gib.saturating_mul(1 << 30))
    }

    /// The most bytes of coin bodies kept between forwarded scans; 0 for none.
    pub fn coin_body_cache_bytes(&self) -> u64 {
        self.coin_body_cache_mib
            .unwrap_or(2048)
            .saturating_mul(1 << 20)
    }

    pub fn apply_defaults(&mut self) {
        if self.worker_path_prefix.is_empty() {
            self.worker_path_prefix = default_worker_path_prefix();
        }
        if self.notice_percentage == 0 {
            self.notice_percentage = default_notice_pct();
        }
        if self.warn_percentage == 0 {
            self.warn_percentage = default_warn_pct();
        }
        if self.terminate_percentage == 0 {
            self.terminate_percentage = default_terminate_pct();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DbConfig;

    #[test]
    fn coin_changes_disabled_by_default() {
        assert!(!DbConfig::default().coin_changes_enabled);
        let config: DbConfig = serde_yaml::from_str("path: store\n").unwrap();
        assert!(!config.coin_changes_enabled);
    }

    #[test]
    fn coin_changes_enabled_yaml_round_trip() {
        for enabled in [false, true] {
            let config: DbConfig =
                serde_yaml::from_str(&format!("coinChangesEnabled: {enabled}\n")).unwrap();
            assert_eq!(config.coin_changes_enabled, enabled);
            let yaml = serde_yaml::to_string(&config).unwrap();
            assert!(yaml.contains(&format!("coinChangesEnabled: {enabled}")));
            let decoded: DbConfig = serde_yaml::from_str(&yaml).unwrap();
            assert_eq!(decoded.coin_changes_enabled, enabled);
        }
    }

    #[test]
    fn the_storage_labels_floor_is_read_in_gib_and_unset_by_default() {
        assert_eq!(DbConfig::default().storage_labels_floor_bytes(), None);
        let yaml = serde_yaml::to_string(&DbConfig::default()).unwrap();
        assert!(!yaml.contains("storageLabelsFloorGiB"), "{yaml}");
        for (set, bytes) in [("0", None), ("20", Some(20u64 << 30))] {
            let config: DbConfig =
                serde_yaml::from_str(&format!("storageLabelsFloorGiB: {set}\n")).unwrap();
            assert_eq!(
                config.storage_labels_floor_bytes(),
                bytes,
                "the floor read from storageLabelsFloorGiB, set to {set}"
            );
            let yaml = serde_yaml::to_string(&config).unwrap();
            let decoded: DbConfig = serde_yaml::from_str(&yaml).unwrap();
            assert_eq!(decoded.storage_labels_floor_bytes(), bytes);
        }
    }

    #[test]
    fn the_coin_body_cache_is_2_gib_unless_set_and_0_is_none() {
        let read = |yaml: &str| serde_yaml::from_str::<DbConfig>(yaml).unwrap();
        assert_eq!(read("{}").coin_body_cache_bytes(), 2 << 30);
        assert_eq!(read("coinBodyCacheMiB: 0\n").coin_body_cache_bytes(), 0);
        let set = read("coinBodyCacheMiB: 64\n");
        assert_eq!(set.coin_body_cache_bytes(), 64 << 20);
        let yaml = serde_yaml::to_string(&set).unwrap();
        assert_eq!(read(&yaml).coin_body_cache_bytes(), 64 << 20);
    }
}
