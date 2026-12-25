mod clean;
mod config;
mod db;
mod diagnostics;
mod engine;
mod explorer;
mod health_report_edit;
mod keys;
mod logger;
#[cfg(unix)]
mod make_dir;
mod p2p;
mod private_files;
mod proof_worker;
pub mod release_source;
mod signatories;
mod unused_keys;
mod version;

pub use clean::*;
pub use config::*;
pub use db::*;
pub use diagnostics::*;
pub use engine::*;
pub use explorer::*;
pub use health_report_edit::*;
pub use keys::*;
pub use logger::*;
#[cfg(unix)]
pub use make_dir::*;
pub use p2p::*;
pub use private_files::*;
pub use proof_worker::*;
pub use signatories::*;
pub use unused_keys::*;
pub use version::*;

use serde::{Deserialize, Deserializer};
use std::path::Path;

/// Deserialize a field that may be `null` in YAML as `Default::default()`.
pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

/// Deserialize a Go `time.Duration` value into milliseconds (u64).
///
/// Go's YAML marshaler writes durations as strings like `"0s"`, `"100ms"`,
/// `"700ms"`, `"1s"`, `"60s"`, `"10m0s"`. This deserializer accepts:
/// - Go duration strings: `"0s"`, `"100ms"`, `"1s"`, `"60s"`, `"5m0s"`, `"10s"`
/// - Raw nanosecond integers (Go's internal representation): `100000000` → 100ms
/// - Raw millisecond integers (Rust format): `100`
/// - Zero/null → 0 (use default)
pub(crate) fn deserialize_go_duration_ms<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum DurationValue {
        Str(String),
        Int(u64),
    }

    match Option::<DurationValue>::deserialize(deserializer)? {
        None => Ok(0),
        Some(DurationValue::Int(v)) => {
            // Heuristic: if value > 1_000_000, it's likely nanoseconds (Go internal)
            // 1_000_000 ns = 1 ms. Any millisecond value < 1s is < 1000.
            if v > 1_000_000 {
                Ok(v / 1_000_000) // nanoseconds → milliseconds
            } else {
                Ok(v) // already milliseconds
            }
        }
        Some(DurationValue::Str(s)) => parse_go_duration_ms(&s).map_err(de::Error::custom),
    }
}

/// Parse a Go duration string like "100ms", "1s", "60s", "5m0s", "0s" into ms.
fn parse_go_duration_ms(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() || s == "0" || s == "0s" {
        return Ok(0);
    }

    let mut total_ms: u64 = 0;
    let mut remaining = s;

    while !remaining.is_empty() {
        // Find the end of the numeric part
        let num_end = remaining
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(remaining.len());

        if num_end == 0 {
            return Err(format!("invalid duration: {}", s));
        }

        let num_str = &remaining[..num_end];
        let after_num = &remaining[num_end..];

        // Find the unit suffix
        let unit_end = after_num
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(after_num.len());
        let unit = &after_num[..unit_end];
        remaining = &after_num[unit_end..];

        let value: f64 = num_str
            .parse()
            .map_err(|_| format!("invalid number in duration: {}", s))?;

        let ms = match unit {
            "ns" => value / 1_000_000.0,
            "us" | "µs" => value / 1_000.0,
            "ms" => value,
            "s" => value * 1_000.0,
            "m" => value * 60_000.0,
            "h" => value * 3_600_000.0,
            "" => {
                // No unit — treat as nanoseconds if large, ms otherwise
                if value > 1_000_000.0 {
                    value / 1_000_000.0
                } else {
                    value
                }
            }
            _ => return Err(format!("unknown duration unit '{}' in: {}", unit, s)),
        };

        total_ms += ms as u64;
    }

    Ok(total_ms)
}
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("yaml parse error: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("config error: {0}")]
    Other(String),
}

/// What the operator should know about how the node read its config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigNotices {
    /// Keys of the config that the node does not use.
    pub unused_keys: Vec<UnusedKey>,
    /// Configured `p2p.bootstrapPeers` entries that the built-in mainnet
    /// list replaced ([`replaced_mainnet_bootstrap_peers`]).
    pub replaced_bootstrap_peers: Option<usize>,
}

impl ConfigNotices {
    /// The warning naming the keys the node does not know, if any.
    pub fn unknown_keys_line(&self) -> Option<String> {
        unknown_keys_warning(&self.unused_keys)
    }

    /// The notice naming the settings of earlier releases, if any.
    pub fn retired_keys_line(&self) -> Option<String> {
        retired_keys_notice(&self.unused_keys)
    }

    /// The notice that mainnet replaced the configured bootstrap peers.
    pub fn bootstrap_peers_line(&self) -> Option<String> {
        self.replaced_bootstrap_peers.map(|configured| {
            format!(
                "mainnet uses its {} built-in bootstrap peers instead of the {configured} configured in p2p.bootstrapPeers, which differ; the setting has no effect on mainnet: no action needed, remove p2p.bootstrapPeers to silence this, list peers to add in p2p.extraBootstrapPeers",
                p2p::mainnet_bootstrap_archive_count()
            )
        })
    }
}

/// Load a config from the given directory, applying defaults.
pub fn load_config(config_dir: &Path) -> Result<Config, ConfigError> {
    load_config_with_notices(config_dir).map(|(config, _)| config)
}

/// [`load_config`], also returning what the operator should know about
/// the config file: keys the node does not use and replaced settings.
/// A config generated on first run has nothing to report.
pub fn load_config_with_notices(config_dir: &Path) -> Result<(Config, ConfigNotices), ConfigError> {
    let config_path = config_dir.join("config.yml");

    if !config_path.exists() {
        // First run — create config directory and generate defaults,
        // matching Go's LoadConfig behavior (a directory of mode 0700).
        create_private_dir_all(config_dir)?;

        let mut config = Config::default();
        config.apply_defaults();

        // Set keys path to <config_dir>/keys.yml (matching Go)
        config.key.key_store_file.path = config_dir.join("keys.yml").to_string_lossy().to_string();

        // Generate random encryption key (matching Go)
        let mut key_bytes = [0u8; 32];
        use std::io::Read;
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut key_bytes))
            .map_err(|e| ConfigError::Io(e))?;
        config.key.key_store_file.encryption_key = hex::encode(key_bytes);
        config.key.key_store_file.create_if_missing = true;

        // Set DB paths (matching Go's `config/config.go:285-286`).
        // Both `path` and `worker_path_prefix` live INSIDE the config
        // directory — without this the worker stores leak to cwd.
        config.db.path = config_dir.join("store").to_string_lossy().to_string();
        config.db.worker_path_prefix = config_dir
            .join("worker-store")
            .join("%d")
            .to_string_lossy()
            .to_string();

        // Save config.yml
        save_config(config_dir, &config)?;

        return Ok((config, ConfigNotices::default()));
    }

    let contents = std::fs::read_to_string(&config_path)?;
    let mut config: Config = serde_yaml::from_str(&contents)?;
    let configured_bootstrap_peers = config.p2p.bootstrap_peers.clone();
    config.apply_defaults();
    let notices = ConfigNotices {
        unused_keys: unused_keys(&contents),
        replaced_bootstrap_peers: replaced_mainnet_bootstrap_peers(
            config.p2p.network,
            &configured_bootstrap_peers,
        ),
    };

    // Fill in defaults for keys path if empty (matching Go)
    if config.key.key_store_file.path.is_empty() {
        config.key.key_store_file.path = config_dir.join("keys.yml").to_string_lossy().to_string();
    }
    if config.db.path.is_empty() {
        config.db.path = config_dir.join("store").to_string_lossy().to_string();
    }
    // `apply_defaults` set worker_path_prefix to the bare
    // `"worker-store/%d"` literal if it was missing from the YAML.
    // That value is cwd-relative and lands worker stores outside the
    // config dir. Promote it to `<config_dir>/worker-store/%d` so it
    // mirrors Go's `LoadConfig` write-time default.
    if config.db.worker_path_prefix.is_empty() || config.db.worker_path_prefix == "worker-store/%d"
    {
        config.db.worker_path_prefix = config_dir
            .join("worker-store")
            .join("%d")
            .to_string_lossy()
            .to_string();
    }

    Ok((config, notices))
}

/// Save a config to the given directory. The config holds private keys:
/// the file is written readable by its owner only, and a directory this
/// creates is accessible by its owner only.
pub fn save_config(config_dir: &Path, config: &Config) -> Result<(), ConfigError> {
    create_private_dir_all(config_dir)?;
    let config_path = config_dir.join("config.yml");
    let contents = serde_yaml::to_string(config)?;
    write_private_file(&config_path, contents.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    // Unique temp dir per test — process id + counter keeps parallel
    // test runs from stepping on each other.
    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);
    fn tempdir(test_name: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "quil-config-test-{}-{}-{}",
            test_name,
            std::process::id(),
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn cleanup(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    // =================================================================
    // Default construction
    // =================================================================

    #[test]
    fn default_config_constructs_without_panic() {
        let _c = Config::default();
    }

    #[test]
    fn default_config_listens_for_grpc_locally_only() {
        let c = Config::default();
        assert_eq!(c.listen_grpc_multiaddr, DEFAULT_LISTEN_GRPC_MULTIADDR);
    }

    #[test]
    fn an_empty_grpc_listener_means_the_local_default() {
        let mut c = Config::default();
        c.listen_grpc_multiaddr.clear();
        assert_eq!(
            c.effective_listen_grpc_multiaddr(),
            "/ip4/127.0.0.1/tcp/8337"
        );
        c.listen_grpc_multiaddr = "/ip4/0.0.0.0/tcp/8337".into();
        assert_eq!(c.effective_listen_grpc_multiaddr(), "/ip4/0.0.0.0/tcp/8337");
    }

    #[test]
    fn engine_config_defaults_populated_via_yaml_empty_object() {
        let e = EngineConfig::default();
        assert_eq!(e.data_worker_base_p2p_port, 25000);
        assert_eq!(e.data_worker_base_stream_port, 32500);
        assert_eq!(e.archive_blacklist_ttl_secs, 60);
        assert_eq!(e.reward_strategy, "reward-greedy");
    }

    #[test]
    fn p2p_config_defaults_populated_via_yaml_empty_object() {
        let p = P2PConfig::default();
        assert_eq!(p.stream_listen_multiaddr, "/ip4/0.0.0.0/tcp/8340");
        assert_eq!(p.d_lo, 0);
        assert_eq!(p.heartbeat_interval_ms, 0);
    }

    #[test]
    fn db_config_defaults_populated_via_yaml_empty_object() {
        let d = DbConfig::default();
        assert_eq!(d.worker_path_prefix, "worker-store/%d");
        assert_eq!(d.notice_percentage, 70);
        assert_eq!(d.warn_percentage, 90);
        assert_eq!(d.terminate_percentage, 95);
    }

    // =================================================================
    // apply_defaults
    // =================================================================

    #[test]
    fn apply_defaults_populates_zero_engine_fields() {
        let yaml = r#"
archiveBlacklistTtl: 0
rewardStrategy: ""
"#;
        let mut e: EngineConfig = serde_yaml::from_str(yaml).unwrap();
        e.apply_defaults();
        assert_eq!(e.archive_blacklist_ttl_secs, 60);
        assert_eq!(e.reward_strategy, "reward-greedy");
    }

    /// `archiveBlacklistTtl` is special: `-1` means "disabled" and must
    /// survive `apply_defaults`, while `0`/absent fall back to the 60s
    /// default like every other engine field.
    #[test]
    fn apply_defaults_handles_archive_blacklist_ttl() {
        // Absent → default.
        let mut absent: EngineConfig = serde_yaml::from_str("{}").unwrap();
        absent.apply_defaults();
        assert_eq!(absent.archive_blacklist_ttl_secs, 60);

        // Explicit 0 → default.
        let mut zero: EngineConfig = serde_yaml::from_str("archiveBlacklistTtl: 0").unwrap();
        zero.apply_defaults();
        assert_eq!(zero.archive_blacklist_ttl_secs, 60);

        // -1 (disabled) → preserved.
        let mut disabled: EngineConfig = serde_yaml::from_str("archiveBlacklistTtl: -1").unwrap();
        disabled.apply_defaults();
        assert_eq!(disabled.archive_blacklist_ttl_secs, -1);

        // Positive value → preserved.
        let mut custom: EngineConfig = serde_yaml::from_str("archiveBlacklistTtl: 30").unwrap();
        custom.apply_defaults();
        assert_eq!(custom.archive_blacklist_ttl_secs, 30);
    }

    #[test]
    fn apply_defaults_preserves_non_zero_fields() {
        let yaml = r#"
archiveBlacklistTtl: 42
rewardStrategy: "custom-strategy"
"#;
        let mut e: EngineConfig = serde_yaml::from_str(yaml).unwrap();
        e.apply_defaults();
        assert_eq!(e.archive_blacklist_ttl_secs, 42);
        assert_eq!(e.reward_strategy, "custom-strategy");
    }

    #[test]
    fn apply_defaults_populates_db_fields() {
        let mut d = DbConfig::default();
        d.worker_path_prefix = String::new();
        d.notice_percentage = 0;
        d.warn_percentage = 0;
        d.terminate_percentage = 0;
        d.apply_defaults();
        assert_eq!(d.worker_path_prefix, "worker-store/%d");
        assert_eq!(d.notice_percentage, 70);
        assert_eq!(d.warn_percentage, 90);
        assert_eq!(d.terminate_percentage, 95);
    }

    #[test]
    fn additional_listen_multiaddrs_are_optional_and_stay_out_of_saved_configs() {
        let p: P2PConfig = serde_yaml::from_str("{}").unwrap();
        assert!(p.additional_listen_multiaddrs.is_empty());
        assert!(!serde_yaml::to_string(&p)
            .unwrap()
            .contains("additionalListenMultiaddrs"));
        let p: P2PConfig = serde_yaml::from_str(
            "listenMultiaddr: /ip4/0.0.0.0/udp/8336/quic-v1\n\
             additionalListenMultiaddrs:\n\
             - /ip6/::/udp/8336/quic-v1\n",
        )
        .unwrap();
        assert_eq!(p.additional_listen_multiaddrs, ["/ip6/::/udp/8336/quic-v1"]);
    }

    #[test]
    fn scan_pacing_counts_by_default_and_reads_its_bare_words() {
        let p: P2PConfig = serde_yaml::from_str("{}").unwrap();
        assert_eq!(p.stream_scan_pacing, ScanPacing::Count);
        assert_eq!(p.stream_scan_burst_bytes, 0);
        for (word, mode) in [
            ("off", ScanPacing::Off),
            ("count", ScanPacing::Count),
            ("on", ScanPacing::On),
        ] {
            let p: P2PConfig = serde_yaml::from_str(&format!(
                "streamScanPacing: {word}\nstreamScanBurstBytes: 5\nstreamScanBytesPerHour: 7\n"
            ))
            .unwrap();
            let saved = serde_yaml::to_string(&p).unwrap();
            for p in [p, serde_yaml::from_str(&saved).unwrap()] {
                assert_eq!(p.stream_scan_pacing, mode, "{word}");
                assert_eq!(
                    (p.stream_scan_burst_bytes, p.stream_scan_bytes_per_hour),
                    (5, 7)
                );
            }
        }
    }

    #[test]
    fn apply_defaults_populates_p2p_stream_addr_when_empty() {
        let mut p = P2PConfig::default();
        p.stream_listen_multiaddr = String::new();
        p.apply_defaults();
        assert_eq!(p.stream_listen_multiaddr, "/ip4/0.0.0.0/tcp/8340");
        assert_eq!(p.d_lo, 6);
        assert_eq!(p.heartbeat_interval_ms, 700);
    }

    #[test]
    fn top_level_apply_defaults_cascades_to_subconfigs() {
        let mut c = Config::default();
        c.engine.archive_blacklist_ttl_secs = 0;
        c.db.notice_percentage = 0;
        c.p2p.d_lo = 0;

        c.apply_defaults();

        assert_eq!(c.engine.archive_blacklist_ttl_secs, 60);
        assert_eq!(c.db.notice_percentage, 70);
        assert_eq!(c.p2p.d_lo, 6);
    }

    // =================================================================
    // YAML round-trip
    // =================================================================

    #[test]
    fn yaml_round_trip_preserves_scalar_fields() {
        let mut c = Config::default();
        c.engine.data_worker_count = 17;
        c.p2p.heartbeat_interval_ms = 5555;
        c.engine.archive_mode = true;
        c.engine.delegate_address = "delegate-xyz".into();
        c.db.path = "/data/store".into();
        c.db.notice_percentage = 42;
        c.p2p.network = 7;

        let yaml = serde_yaml::to_string(&c).unwrap();
        let c2: Config = serde_yaml::from_str(&yaml).unwrap();

        assert_eq!(c2.engine.data_worker_count, 17);
        assert_eq!(c2.p2p.heartbeat_interval_ms, 5555);
        assert!(c2.engine.archive_mode);
        assert_eq!(c2.engine.delegate_address, "delegate-xyz");
        assert_eq!(c2.db.path, "/data/store");
        assert_eq!(c2.db.notice_percentage, 42);
        assert_eq!(c2.p2p.network, 7);
    }

    #[test]
    fn yaml_round_trip_preserves_vec_fields() {
        let mut c = Config::default();
        c.engine.data_worker_filters = vec!["shard-a".into(), "shard-b".into(), "shard-c".into()];
        c.p2p.bootstrap_peers = vec!["/ip4/1.2.3.4/tcp/100".into(), "/ip4/5.6.7.8/tcp/200".into()];

        let yaml = serde_yaml::to_string(&c).unwrap();
        let c2: Config = serde_yaml::from_str(&yaml).unwrap();

        assert_eq!(c2.engine.data_worker_filters.len(), 3);
        assert_eq!(c2.engine.data_worker_filters[0], "shard-a");
        assert_eq!(c2.p2p.bootstrap_peers.len(), 2);
        assert_eq!(c2.p2p.bootstrap_peers[0], "/ip4/1.2.3.4/tcp/100");
    }

    /// On mainnet (network 0) the hardcoded archive bootstrap list
    /// UNCONDITIONALLY supersedes the config (even a non-empty, non-old-domain
    /// list) — the archives are the DHT bootstraps and their Falcon peer IDs
    /// must be dialed, not stale `Qm…` ones. Non-mainnet keeps its own list.
    #[test]
    fn mainnet_forces_archive_bootstrap_peers() {
        let mut c = Config::default();
        c.p2p.network = 0;
        // A stale config list that the OLD heuristic would have KEPT.
        c.p2p.bootstrap_peers = vec![
            "/dns4/quinoa.quilibrium.com/udp/8336/quic-v1/p2p/QmP9NNzAzRjCL8gdQBkKHwyBCWJGVb3jPrQzTveYdU24kH".into(),
        ];
        c.apply_defaults();
        let expected: Vec<String> = crate::MAINNET_BOOTSTRAP_PEERS
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            c.p2p.bootstrap_peers, expected,
            "mainnet must force the archive list"
        );
        assert!(
            c.p2p
                .bootstrap_peers
                .iter()
                .any(|p| p.contains("QmRECrGL6yDoMgSydFDN5bhnnpJLAByKVuieAbwmmAiodC")),
            "must contain the Falcon archive peer IDs"
        );
        assert!(
            !c.p2p
                .bootstrap_peers
                .iter()
                .any(|p| p.contains("quinoa.quilibrium.com")),
            "the stale quinoa/qualia hosts must be gone"
        );

        // Non-mainnet keeps its configured list (never inject mainnet archives).
        let mut t = Config::default();
        t.p2p.network = 7;
        t.p2p.bootstrap_peers = vec!["/ip4/10.0.0.1/udp/8336/quic-v1/p2p/QmTest".into()];
        t.apply_defaults();
        assert_eq!(
            t.p2p.bootstrap_peers,
            vec!["/ip4/10.0.0.1/udp/8336/quic-v1/p2p/QmTest".to_string()]
        );
    }

    #[test]
    fn yaml_field_names_use_camel_case() {
        let mut c = Config::default();
        c.engine.data_worker_count = 5;
        let yaml = serde_yaml::to_string(&c).unwrap();
        assert!(
            yaml.contains("dataWorkerCount"),
            "yaml missing camelCase field: {}",
            yaml
        );
        assert!(
            !yaml.contains("data_worker_count"),
            "yaml has snake_case field: {}",
            yaml
        );
    }

    #[test]
    fn parse_yaml_with_unknown_fields_ignores_them() {
        let yaml = r#"
engine:
  dataWorkerCount: 5
  unknownFutureField: "ignored"
"#;
        let result: std::result::Result<Config, _> = serde_yaml::from_str(yaml);
        assert!(
            result.is_ok(),
            "unknown fields should be ignored, got: {:?}",
            result.err()
        );
        let c = result.unwrap();
        assert_eq!(c.engine.data_worker_count, 5);
    }

    // =================================================================
    // load_config / save_config
    // =================================================================

    #[test]
    fn load_config_from_missing_dir_creates_defaults() {
        let dir = tempdir("missing_dir_creates");
        let _ = std::fs::remove_dir_all(&dir);
        let c = load_config(&dir).unwrap();
        // Creates config directory and config.yml (matching Go's LoadConfig)
        assert!(dir.exists());
        assert!(dir.join("config.yml").exists());
        // Generates a random encryption key
        assert!(!c.key.key_store_file.encryption_key.is_empty());
        assert_eq!(c.key.key_store_file.encryption_key.len(), 64); // 32 bytes hex
                                                                   // Sets keys path
        assert!(c.key.key_store_file.path.contains("keys.yml"));
        // Sets DB path
        assert!(c.db.path.contains("store"));
        cleanup(&dir);
    }

    #[test]
    fn load_config_parses_real_yaml_file() {
        let dir = tempdir("parse_real_yaml");
        let yaml = r#"
engine:
  dataWorkerCount: 5
  rewardStrategy: "custom"
  archiveMode: true
db:
  path: "/var/quil-db"
  noticePercentage: 50
p2p:
  network: 42
  bootstrapPeers:
    - "/ip4/1.1.1.1/tcp/8000"
"#;
        let mut f = std::fs::File::create(dir.join("config.yml")).unwrap();
        f.write_all(yaml.as_bytes()).unwrap();
        drop(f);

        let c = load_config(&dir).unwrap();
        assert_eq!(c.engine.data_worker_count, 5);
        assert_eq!(c.engine.reward_strategy, "custom");
        assert!(c.engine.archive_mode);
        assert_eq!(c.db.path, "/var/quil-db");
        assert_eq!(c.db.notice_percentage, 50);
        assert_eq!(c.p2p.network, 42);
        assert_eq!(
            c.p2p.bootstrap_peers,
            vec!["/ip4/1.1.1.1/tcp/8000".to_string()]
        );

        cleanup(&dir);
    }

    #[test]
    fn load_config_applies_defaults_after_parse() {
        let dir = tempdir("apply_defaults_after_parse");
        let yaml = r#"
engine:
  archiveMode: true
"#;
        std::fs::write(dir.join("config.yml"), yaml).unwrap();
        let c = load_config(&dir).unwrap();
        assert!(c.engine.archive_mode);
        assert_eq!(c.engine.archive_blacklist_ttl_secs, 60);
        assert_eq!(c.p2p.heartbeat_interval_ms, 700);

        cleanup(&dir);
    }

    #[test]
    fn save_config_creates_dir_and_writes_yaml() {
        let dir = tempdir("save_creates_dir");
        let nested = dir.join("subdir");
        assert!(!nested.exists());

        let mut c = Config::default();
        c.engine.data_worker_count = 99;

        save_config(&nested, &c).unwrap();
        assert!(nested.exists());
        assert!(nested.join("config.yml").exists());

        let loaded = load_config(&nested).unwrap();
        assert_eq!(loaded.engine.data_worker_count, 99);

        cleanup(&dir);
    }

    #[test]
    fn save_then_load_round_trip_preserves_config() {
        let dir = tempdir("save_load_round_trip");
        let mut c = Config::default();
        c.engine.data_worker_count = 25;
        c.engine.archive_mode = true;
        c.engine.delegate_address = "delegate-abc".into();
        c.db.path = "/nested/path".into();
        c.listen_grpc_multiaddr = "/ip4/0.0.0.0/tcp/8337".into();

        save_config(&dir, &c).unwrap();
        let loaded = load_config(&dir).unwrap();

        assert_eq!(loaded.engine.data_worker_count, 25);
        assert!(loaded.engine.archive_mode);
        assert_eq!(loaded.engine.delegate_address, "delegate-abc");
        assert_eq!(loaded.db.path, "/nested/path");
        assert_eq!(loaded.listen_grpc_multiaddr, "/ip4/0.0.0.0/tcp/8337");

        cleanup(&dir);
    }

    #[test]
    fn load_config_invalid_yaml_returns_error() {
        let dir = tempdir("invalid_yaml");
        std::fs::write(dir.join("config.yml"), "not: [valid: yaml").unwrap();
        let err = load_config(&dir).unwrap_err();
        assert!(matches!(err, ConfigError::Yaml(_)));
        cleanup(&dir);
    }

    #[test]
    fn parse_go_duration_strings() {
        assert_eq!(parse_go_duration_ms("0s").unwrap(), 0);
        assert_eq!(parse_go_duration_ms("100ms").unwrap(), 100);
        assert_eq!(parse_go_duration_ms("700ms").unwrap(), 700);
        assert_eq!(parse_go_duration_ms("1s").unwrap(), 1_000);
        assert_eq!(parse_go_duration_ms("10s").unwrap(), 10_000);
        assert_eq!(parse_go_duration_ms("30s").unwrap(), 30_000);
        assert_eq!(parse_go_duration_ms("60s").unwrap(), 60_000);
        assert_eq!(parse_go_duration_ms("5m0s").unwrap(), 300_000);
        assert_eq!(parse_go_duration_ms("1h0m0s").unwrap(), 3_600_000);
        assert_eq!(parse_go_duration_ms("").unwrap(), 0);
        assert_eq!(parse_go_duration_ms("0").unwrap(), 0);
    }

    #[test]
    fn go_config_yaml_loads_with_duration_strings() {
        let yaml = r#"
p2p:
  heartbeatInitialDelay: 100ms
  heartbeatInterval: 700ms
  fanoutTTL: 60s
  pruneBackoff: 60s
  unsubscribeBackoff: 10s
  iWantFollowupTime: 3s
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.p2p.heartbeat_initial_delay_ms, 100);
        assert_eq!(config.p2p.heartbeat_interval_ms, 700);
        assert_eq!(config.p2p.fanout_ttl_ms, 60_000);
        assert_eq!(config.p2p.prune_backoff_ms, 60_000);
        assert_eq!(config.p2p.unsubscribe_backoff_ms, 10_000);
        assert_eq!(config.p2p.iwant_followup_time_ms, 3_000);
    }

    #[test]
    fn go_config_yaml_loads_with_zero_durations() {
        // Go's default config has "0s" for all durations (meaning "use defaults")
        let yaml = r#"
p2p:
  heartbeatInitialDelay: 0s
  heartbeatInterval: 0s
  fanoutTTL: 0s
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.p2p.heartbeat_initial_delay_ms, 0);
        assert_eq!(config.p2p.heartbeat_interval_ms, 0);
        assert_eq!(config.p2p.fanout_ttl_ms, 0);
    }

    #[test]
    fn loads_actual_go_config_file() {
        // Test loading the real Go-generated config at node/.config-rust/
        let config_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("quil-node")
            .join("..")
            .join("..")
            .join("node")
            .join(".config-rust");
        if config_path.join("config.yml").exists() {
            let result = load_config(&config_path);
            assert!(
                result.is_ok(),
                "failed to load Go config: {:?}",
                result.err()
            );
            let config = result.unwrap();
            // Verify it loaded meaningful data
            assert!(
                !config.p2p.peer_priv_key.is_empty(),
                "peer key should be set"
            );
            assert!(
                !config.p2p.bootstrap_peers.is_empty(),
                "bootstrap peers should be set"
            );
        }
    }

    // =================================================================
    // Notices
    // =================================================================

    /// `p2p.extraBootstrapPeers` stays out of `bootstrapPeers`: a config
    /// saved after loading keeps the list as written, and on mainnet a
    /// reload of it reports no replaced bootstrap list.
    #[test]
    fn extra_bootstrap_peers_stay_out_of_a_saved_config() {
        let extra = "/ip6/2001:db8::1/udp/8336/quic-v1/p2p/QmExtra".to_string();
        let own = "/dns/boot/udp/8336/quic-v1/p2p/QmBoot".to_string();
        let saved = |dir: &Path| -> Config {
            serde_yaml::from_str(&std::fs::read_to_string(dir.join("config.yml")).unwrap()).unwrap()
        };
        let dir = tempdir("extra_bootstrap_saved");
        std::fs::write(
            dir.join("config.yml"),
            format!("p2p:\n  network: 2\n  bootstrapPeers:\n    - {own}\n  extraBootstrapPeers:\n    - {extra}\n"),
        )
        .unwrap();
        for round in 0..2 {
            let (config, _) = load_config_with_notices(&dir).unwrap();
            save_config(&dir, &config).unwrap();
            let on_disk = saved(&dir).p2p;
            assert_eq!(
                on_disk.bootstrap_peers,
                [own.clone()],
                "extra peers saved into bootstrapPeers (round {round})"
            );
            assert_eq!(on_disk.extra_bootstrap_peers, [extra.clone()]);
        }

        let built_in: Vec<String> = MAINNET_BOOTSTRAP_PEERS
            .iter()
            .map(|peer| peer.to_string())
            .collect();
        std::fs::write(
            dir.join("config.yml"),
            format!("p2p:\n  network: 0\n  extraBootstrapPeers:\n    - {extra}\n"),
        )
        .unwrap();
        for round in 0..2 {
            let (config, notices) = load_config_with_notices(&dir).unwrap();
            assert_eq!(
                notices.bootstrap_peers_line(),
                None,
                "a saved mainnet config reports a replaced bootstrap list (round {round})"
            );
            save_config(&dir, &config).unwrap();
            assert_eq!(saved(&dir).p2p.bootstrap_peers, built_in);
        }
        cleanup(&dir);
        assert!(!serde_yaml::to_string(&crate::P2PConfig::default())
            .unwrap()
            .contains("extraBootstrapPeers"));
    }

    /// A config naming no listen address listens on the default IPv4 address
    /// and its IPv6 counterpart, and the peer gRPC port on both families; a
    /// named listen address, additional listen addresses or a named stream
    /// address stay as configured.
    #[test]
    fn a_config_naming_no_listen_address_listens_on_both_families() {
        let mut p = crate::P2PConfig::default();
        p.apply_defaults();
        assert_eq!(
            p.listen_multiaddrs(),
            (
                "/ip4/0.0.0.0/udp/8336/quic-v1".to_string(),
                vec!["/ip6/::/udp/8336/quic-v1".to_string()]
            ),
            "no IPv6 counterpart of the default listen address"
        );
        assert!(p.stream_listens_on_both_families());

        let mut named = p.clone();
        named.listen_multiaddr = "/ip4/0.0.0.0/udp/8336/quic-v1".into();
        assert_eq!(
            named.listen_multiaddrs(),
            ("/ip4/0.0.0.0/udp/8336/quic-v1".to_string(), Vec::new())
        );
        assert!(!named.stream_listens_on_both_families());

        let mut additional = p.clone();
        additional.additional_listen_multiaddrs = vec!["/ip6/2001:db8::1/udp/8336/quic-v1".into()];
        assert_eq!(
            additional.listen_multiaddrs(),
            (
                "/ip4/0.0.0.0/udp/8336/quic-v1".to_string(),
                vec!["/ip6/2001:db8::1/udp/8336/quic-v1".to_string()]
            )
        );
        assert!(!additional.stream_listens_on_both_families());

        let mut stream = p.clone();
        stream.stream_listen_multiaddr = "/ip4/0.0.0.0/tcp/8341".into();
        assert!(!stream.stream_listens_on_both_families());
        assert_eq!(stream.listen_multiaddrs(), p.listen_multiaddrs());
    }

    /// Mainnet's replacement of the configured bootstrap peers is reported
    /// only when a non-empty configured list differs from the built-in one.
    #[test]
    fn a_replaced_mainnet_bootstrap_list_is_reported_when_it_differs() {
        let built_in: Vec<String> = MAINNET_BOOTSTRAP_PEERS
            .iter()
            .map(|peer| peer.to_string())
            .collect();
        let stale = vec![
            "/ip4/192.0.2.1/udp/8336/quic-v1/p2p/QmStale".to_string(),
            built_in[0].clone(),
        ];
        assert_eq!(replaced_mainnet_bootstrap_peers(0, &stale), Some(2));
        // Dropping one entry still names every archive: one per family.
        let archives = built_in.iter().filter(|e| e.starts_with("/ip4/")).count();
        assert_eq!(
            replaced_mainnet_bootstrap_peers(0, &built_in[1..]),
            Some(archives)
        );
        assert_eq!(replaced_mainnet_bootstrap_peers(0, &[]), None);
        assert_eq!(replaced_mainnet_bootstrap_peers(0, &built_in), None);
        let mut reordered = built_in.clone();
        reordered.reverse();
        assert_eq!(replaced_mainnet_bootstrap_peers(0, &reordered), None);
        assert_eq!(replaced_mainnet_bootstrap_peers(1, &stale), None);

        let dir = tempdir("bootstrap_notice");
        std::fs::write(dir.join("config.yml"), "p2p:\n  network: 0\n  bootstrapPeers:\n    - /ip4/192.0.2.1/udp/8336/quic-v1/p2p/QmStale\n").unwrap();
        let (config, notices) = load_config_with_notices(&dir).unwrap();
        assert_eq!(config.p2p.bootstrap_peers, built_in);
        assert_eq!(notices.replaced_bootstrap_peers, Some(1));
        assert_eq!(
            notices.bootstrap_peers_line().unwrap(),
            format!(
                "mainnet uses its {} built-in bootstrap peers instead of the 1 configured in p2p.bootstrapPeers, which differ; the setting has no effect on mainnet: no action needed, remove p2p.bootstrapPeers to silence this, list peers to add in p2p.extraBootstrapPeers",
                p2p::mainnet_bootstrap_archive_count()
            )
        );
        assert_eq!(
            (notices.unknown_keys_line(), notices.retired_keys_line()),
            (None, None)
        );
        std::fs::write(dir.join("config.yml"), "p2p:\n  network: 2\n  bootstrapPeers:\n    - /ip4/192.0.2.1/udp/8336/quic-v1/p2p/QmStale\n").unwrap();
        let (_, notices) = load_config_with_notices(&dir).unwrap();
        assert_eq!(notices, ConfigNotices::default());
        cleanup(&dir);
    }

    /// The replaced-list notice counts the built-in archives, not their
    /// entries: the list names each archive once per address family.
    #[test]
    fn the_bootstrap_notice_counts_archives_not_entries() {
        let archives: std::collections::BTreeSet<&str> = MAINNET_BOOTSTRAP_PEERS
            .iter()
            .map(|entry| entry.rsplit('/').next().unwrap())
            .collect();
        assert!(
            archives.len() < MAINNET_BOOTSTRAP_PEERS.len(),
            "premise: an archive listed at more than one address"
        );
        let notices = ConfigNotices {
            replaced_bootstrap_peers: Some(1),
            ..ConfigNotices::default()
        };
        let line = notices.bootstrap_peers_line().unwrap();
        let expected = format!(
            "mainnet uses its {} built-in bootstrap peers instead of the 1 configured",
            archives.len()
        );
        assert!(line.starts_with(&expected), "{line}");
    }

    /// The loader reports the unused keys of the file it read; a config it
    /// generates has none.
    #[test]
    fn load_config_reports_unused_keys() {
        let dir = tempdir("unused_keys_notice");
        std::fs::write(
            dir.join("config.yml"),
            "p2p:\n  network: 1\n  d: 8\n  dLo: 6\nengine:\n  archiveMod: true\n",
        )
        .unwrap();
        let (_, notices) = load_config_with_notices(&dir).unwrap();
        assert_eq!(
            notices.unused_keys,
            vec![
                UnusedKey::Retired("p2p.d".into()),
                UnusedKey::Unknown("engine.archiveMod".into())
            ]
        );
        assert_eq!(
            notices.unknown_keys_line().unwrap(),
            "1 config key is not a known setting (typo?): engine.archiveMod"
        );
        assert_eq!(
            notices.retired_keys_line().unwrap(),
            "1 setting of an earlier release has no effect in this node; remove it from config.yml when convenient: p2p.d; run `qclient node config clean` to comment it out"
        );
        let generated = tempdir("unused_keys_generated");
        let _ = std::fs::remove_dir_all(&generated);
        assert_eq!(
            load_config_with_notices(&generated).unwrap().1,
            ConfigNotices::default()
        );
        assert_eq!(
            load_config_with_notices(&generated).unwrap().1,
            ConfigNotices::default()
        );
        cleanup(&dir);
        cleanup(&generated);
    }

    /// A config directory created on first run is accessible by its owner
    /// only.
    #[cfg(unix)]
    #[test]
    fn first_run_creates_a_private_config_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir("private_config_dir");
        let generated = dir.join("node").join(".config");
        load_config(&generated).unwrap();
        for created in [&generated, &dir.join("node")] {
            assert_eq!(
                std::fs::metadata(created).unwrap().permissions().mode() & 0o777,
                0o700,
                "{}",
                created.display()
            );
        }
        cleanup(&dir);
    }

    /// The devnet configs load and use every key they set.
    #[test]
    fn devnet_configs_use_every_key() {
        let configs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../devnet/config");
        let mut loaded = 0;
        for node in [
            "archive-1",
            "archive-2",
            "archive-3",
            "archive-4",
            "client-1",
            "proxy",
        ] {
            let contents =
                std::fs::read_to_string(configs.join(format!("{node}-config/config.yml"))).unwrap();
            serde_yaml::from_str::<Config>(&contents).unwrap_or_else(|e| panic!("{node}: {e}"));
            assert_eq!(unused_keys(&contents), Vec::new(), "{node}");
            loaded += 1;
        }
        assert_eq!(loaded, 6);
    }

    /// The config holds the keystore's encryption key and the Ed448 peer
    /// key: whether generated on first run or saved over an operator's
    /// file, it is readable by its owner only.
    #[cfg(unix)]
    #[test]
    fn reproduces_world_readable_config() {
        use std::os::unix::fs::PermissionsExt;
        let check = |path: &Path| {
            let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                let whom = if mode & 0o004 != 0 {
                    "world-readable"
                } else {
                    "group-readable"
                };
                panic!("config.yml written with mode {mode:04o} ({whom})");
            }
        };
        let dir = tempdir("private_config");
        let generated = dir.join("generated");
        let config = load_config(&generated).unwrap();
        assert!(!config.key.key_store_file.encryption_key.is_empty());
        check(&generated.join("config.yml"));

        let existing = dir.join("existing");
        std::fs::create_dir_all(&existing).unwrap();
        let path = existing.join("config.yml");
        std::fs::write(&path, "p2p:\n  network: 1\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        save_config(&existing, &config).unwrap();
        check(&path);
        let reloaded = load_config(&existing).unwrap();
        assert_eq!(
            reloaded.key.key_store_file.encryption_key,
            config.key.key_store_file.encryption_key
        );
        cleanup(&dir);
    }
}
