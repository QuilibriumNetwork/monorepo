use serde::{Deserialize, Serialize};

/// The node's file key store (`keys.yml`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyStoreFileConfig {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub create_if_missing: bool,
    #[serde(default)]
    pub encryption_key: String,
}

/// Every setting but the key that encrypts the keystore, which shows only
/// whether it is set: a config printed with `{:?}` (a log line, a panic, an
/// error chain) must not carry it.
impl std::fmt::Debug for KeyStoreFileConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field fails to compile until it is listed.
        let Self {
            path,
            create_if_missing,
            encryption_key,
        } = self;
        let encryption_key = if encryption_key.is_empty() {
            "unset"
        } else {
            "redacted"
        };
        f.debug_struct("KeyStoreFileConfig")
            .field("path", path)
            .field("create_if_missing", create_if_missing)
            .field("encryption_key", &encryption_key)
            .finish()
    }
}

impl Default for KeyStoreFileConfig {
    fn default() -> Self {
        Self {
            path: String::new(),
            create_if_missing: true,
            encryption_key: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyConfig {
    #[serde(default, rename = "keyManagerFile")]
    pub key_store_file: KeyStoreFileConfig,
}

#[cfg(test)]
mod tests {
    /// A config printed with `{:?}` (a log line, a panic, an error chain)
    /// never shows the key that encrypts the keystore, only whether it is
    /// set.
    #[test]
    fn the_keystore_encryption_key_never_reaches_debug_output() {
        let mut config = crate::Config::default();
        let without_key = format!("{config:?}");
        config.key.key_store_file.path = "store/keys.yml".into();
        config.key.key_store_file.encryption_key = "5eed".repeat(16);
        let shown = format!("{config:?}");
        if shown.contains(&config.key.key_store_file.encryption_key) {
            panic!("VULNERABLE: the keystore encryption key is printed by Debug");
        }
        assert!(
            shown.contains("path: \"store/keys.yml\", create_if_missing: true"),
            "Debug no longer shows the other settings: {shown}"
        );
        assert!(
            without_key.contains("encryption_key: \"unset\""),
            "Debug hides that no keystore encryption key is set"
        );
    }
}
