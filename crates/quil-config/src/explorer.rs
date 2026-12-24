use serde::{Deserialize, Serialize};

/// Configuration for the in-process explorer REST service.
///
/// The explorer serves a read-only JSON API (chain frames, certified state,
/// hypergraph atoms, peers, provers, key registry) over the node's LIVE
/// stores — it does NOT open a second database or run its own sync, unlike
/// the standalone Go `node/explorer` binary it replaces.
///
/// It is only started on archive nodes (which hold the complete frame +
/// hypergraph history) and only when `enabled` is true.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplorerConfig {
    /// Enable the explorer REST service. Off by default.
    #[serde(default)]
    pub enabled: bool,
    /// Address to bind the REST server to. Mirrors the Go explorer's
    /// `:6600` (all interfaces).
    #[serde(default = "default_explorer_listen_addr")]
    pub listen_addr: String,
    /// The percentage of the explorer's connections and response memory one
    /// client source (an IPv4 address or an IPv6 /48) may hold, 1 to 100; 0
    /// takes the default, 50. Clients behind one reverse proxy are one source
    /// to the explorer: when it is served through one, set 100.
    #[serde(default = "default_max_source_share_percent")]
    pub max_source_share_percent: u32,
}

const fn default_max_source_share_percent() -> u32 {
    50
}

fn default_explorer_listen_addr() -> String {
    "0.0.0.0:6600".to_string()
}

impl Default for ExplorerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: default_explorer_listen_addr(),
            max_source_share_percent: default_max_source_share_percent(),
        }
    }
}

impl ExplorerConfig {
    /// Populate empty fields with defaults (mirrors the other sub-configs'
    /// `apply_defaults`).
    pub fn apply_defaults(&mut self) {
        if self.listen_addr.is_empty() {
            self.listen_addr = default_explorer_listen_addr();
        }
        if self.max_source_share_percent == 0 {
            self.max_source_share_percent = default_max_source_share_percent();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_source_share_defaults_to_half_and_is_kept_when_set() {
        let read = |yaml: &str| {
            let mut config: ExplorerConfig = serde_yaml::from_str(yaml).unwrap();
            config.apply_defaults();
            config.max_source_share_percent
        };
        assert_eq!(read("enabled: true"), 50);
        assert_eq!(read("maxSourceSharePercent: 0"), 50);
        assert_eq!(read("maxSourceSharePercent: 100"), 100);
    }
}
