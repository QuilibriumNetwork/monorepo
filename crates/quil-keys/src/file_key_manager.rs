use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};

use quil_types::crypto::{BlsConstructor, KeyType, Signer};
use quil_types::error::{QuilError, Result};

use crate::KeyManager;

/// A key entry in the YAML keystore file.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredKey {
    pub id: String,
    /// Key type: 0=Ed448, 1=X448, 2=BLS48581G1, 3=BLS48581G2, 4=Decaf448
    #[serde(rename = "type")]
    pub key_type: u8,
    /// Hex-encoded public key (plaintext).
    #[serde(rename = "publicKey")]
    pub public_key: String,
    /// Hex-encoded encrypted private key: [12-byte IV][AES-GCM ciphertext].
    #[serde(rename = "privateKey")]
    pub private_key: String,
}

/// Every field but the private key: with no encryption key configured it is
/// encrypted under a publicly known one.
impl std::fmt::Debug for StoredKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field fails to compile until it is listed.
        let Self {
            id,
            key_type,
            public_key,
            private_key: _,
        } = self;
        f.debug_struct("StoredKey")
            .field("id", id)
            .field("key_type", key_type)
            .field("public_key", public_key)
            .field("private_key", &"redacted")
            .finish()
    }
}

/// The keystore entry that holds the node's Falcon prover identity; it alone
/// fills the type-keyed `signers[Falcon512]` slot.
const PROVER_KEY_ID: &str = "q-prover-key";

/// How long a keystore write waits for another process (qclient or a node
/// sharing the keystore) to release `<keystore>.lock`.
#[cfg(not(test))]
const KEYSTORE_LOCK_WAIT: Duration = Duration::from_secs(10);
#[cfg(test)]
const KEYSTORE_LOCK_WAIT: Duration = Duration::from_millis(300);

/// Short type name for the `-legacy-<type>` suffix used when a keystore
/// entry's type is upgraded (see [`FileKeyManager::ensure_key_type`]).
fn key_type_name(t: u8) -> &'static str {
    match t {
        0 => "ed448",
        1 => "x448",
        2 => "bls48581",
        3 => "bls48581g2",
        4 => "decaf448",
        8 => "falcon512",
        9 => "sntrup761",
        _ => "unknown",
    }
}

/// Parse keystore YAML. An empty file and an entry without a body, such as
/// the `null:` placeholder written before a node's first start, hold no key;
/// they are skipped, so saving the keystore drops them.
fn parse_keystore(
    contents: &str,
) -> std::result::Result<HashMap<String, StoredKey>, serde_yaml::Error> {
    use serde::de::Error as _;

    let mut keys = HashMap::new();
    if contents.trim().is_empty() {
        return Ok(keys);
    }
    let entries = match serde_yaml::from_str::<serde_yaml::Value>(contents)? {
        serde_yaml::Value::Mapping(entries) => entries,
        serde_yaml::Value::Null => return Ok(keys),
        _ => {
            return Err(serde_yaml::Error::custom(
                "the keystore is not a mapping of keys",
            ))
        }
    };
    for (id, entry) in entries {
        if entry.is_null() {
            continue;
        }
        let id: String = serde_yaml::from_value(id)?;
        keys.insert(id, serde_yaml::from_value(entry)?);
    }
    Ok(keys)
}

/// The prover address of the `q-prover-key` stored in the keystore at
/// `path`, read from its plaintext public key, or `None` when the file or
/// the entry is missing.
pub fn stored_prover_address(path: &Path) -> Result<Option<[u8; 32]>> {
    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let keys = parse_keystore(&contents).map_err(|e| {
        QuilError::Crypto(format!("failed to parse keystore {}: {e}", path.display()))
    })?;
    let Some(stored) = keys.get(PROVER_KEY_ID) else {
        return Ok(None);
    };
    let public_key = hex::decode(&stored.public_key)
        .map_err(|e| QuilError::Crypto(format!("invalid public key hex: {e}")))?;
    quil_crypto::poseidon::hash_bytes_to_32(&public_key).map(Some)
}

/// What [`FileKeyManager::ensure_standard_keys`] would do to the prover key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProverKeyChange {
    Create,
    Replace { old_type: u8 },
}

/// A keystore entry summary returned by [`FileKeyManager::list_keys`].
#[derive(Debug, Clone)]
pub struct KeyEntry {
    pub id: String,
    pub key_type: u8,
    pub public_key: Vec<u8>,
}

/// File-based key manager that stores AES-GCM encrypted keys in YAML.
pub struct FileKeyManager {
    keys_path: PathBuf,
    encryption_key: Vec<u8>,
    proving_key_id: String,
    stored_keys: RwLock<HashMap<String, StoredKey>>,
    /// Ids this manager created, replaced or deleted since its last save:
    /// the only entries its save writes over the keystore file (lock order:
    /// `stored_keys`, then this).
    changed: Mutex<HashSet<String>>,
    signers: RwLock<HashMap<KeyType, Box<dyn Signer>>>,
    /// Signers of keys a keystore write created, held until its save
    /// succeeds ([`Self::write_keystore`]), then put in `signers`.
    staged_signers: Mutex<Vec<(KeyType, Box<dyn Signer>)>>,
    bls_constructor: Box<dyn BlsConstructor>,
    /// Hex-encoded `config.p2p.peer_priv_key`. Go's
    /// `FileKeyManager.GetSigningKey("q-peer-key")` special-cases this
    /// id and constructs the Ed448 signer from this config field
    /// rather than reading `keys.yml`. Mirroring that lets a Go-style
    /// config (where keys.yml has no `q-peer-key` entry) still serve
    /// the Send RPC and other peer-key consumers.
    peer_priv_key_hex: RwLock<Option<String>>,
}

impl FileKeyManager {
    pub fn new(
        keys_path: PathBuf,
        encryption_key_hex: &str,
        proving_key_id: String,
        bls_constructor: Box<dyn BlsConstructor>,
    ) -> Result<Self> {
        let encryption_key = if encryption_key_hex.is_empty() {
            // SECURITY: with no configured key the keystore is AES-GCM-"encrypted"
            // under a publicly-known all-zero key — i.e. every private key in
            // keys.yml (Falcon prover/consensus, Ed448 peer, sntrup/decaf agreement
            // keys) is effectively stored in PLAINTEXT. Anyone who reads the file
            // off disk or a backup recovers all secrets. Loudly warn so an operator
            // running in production notices; set `keyManagerFile.encryptionKey`
            // (32-byte hex) to enable real at-rest encryption.
            tracing::warn!(
                "keystore encryption DISABLED: keyManagerFile.encryptionKey is unset, so \
                 private keys are stored under a known all-zero key (effectively plaintext). \
                 Set a 32-byte hex encryptionKey to protect keys at rest."
            );
            vec![0u8; 32]
        } else {
            hex::decode(encryption_key_hex)
                .map_err(|e| QuilError::Crypto(format!("invalid encryption key hex: {}", e)))?
        };

        if encryption_key.len() != 32 {
            return Err(QuilError::Crypto(format!(
                "encryption key must be 32 bytes, got {}",
                encryption_key.len()
            )));
        }

        // Also warn if an operator explicitly configured an all-zero key (32 zero
        // bytes in hex) — same plaintext-at-rest exposure as the unset default,
        // which the empty-string check above would otherwise miss.
        if !encryption_key_hex.is_empty() && encryption_key.iter().all(|&b| b == 0) {
            tracing::warn!(
                "keystore encryption key is all-zero: private keys are effectively \
                 stored in plaintext. Configure a non-zero 32-byte hex encryptionKey."
            );
        }

        let mut manager = Self {
            keys_path,
            encryption_key,
            proving_key_id,
            stored_keys: RwLock::new(HashMap::new()),
            changed: Mutex::new(HashSet::new()),
            signers: RwLock::new(HashMap::new()),
            staged_signers: Mutex::new(Vec::new()),
            bls_constructor,
            peer_priv_key_hex: RwLock::new(None),
        };

        // Load existing keys from disk
        if manager.keys_path.exists() {
            manager.load_from_file()?;
        }

        Ok(manager)
    }

    /// Load keys from the YAML keystore file.
    fn load_from_file(&mut self) -> Result<()> {
        let contents = std::fs::read_to_string(&self.keys_path)
            .map_err(|e| QuilError::Crypto(format!("failed to read keystore: {}", e)))?;

        let keys = parse_keystore(&contents).map_err(|e| {
            QuilError::Crypto(format!(
                "failed to parse keystore {}: {}",
                self.keys_path.display(),
                e
            ))
        })?;

        tracing::info!(
            count = keys.len(),
            path = %self.keys_path.display(),
            "loaded keystore"
        );

        // Decrypt and populate signers
        for (id, stored) in &keys {
            if let Err(e) = self.load_signer(stored) {
                // Legacy keys.yml from Go nodes can carry an entry
                // with `id: ""` and no payload (an old bootstrap
                // bug). Drop the warn for that one — it's expected
                // and otherwise spams every startup.
                if id.is_empty() {
                    tracing::debug!(error = %e, "skipping empty-id legacy key entry");
                } else {
                    tracing::warn!(key_id = %id, error = %e, "failed to load key");
                }
            }
        }

        *self.stored_keys.write().unwrap() = keys;
        Ok(())
    }

    /// Decrypt a stored key and create a signer.
    fn load_signer(&self, stored: &StoredKey) -> Result<()> {
        let private_bytes = self.decrypt_private_key(&stored.private_key)?;
        let public_bytes = hex::decode(&stored.public_key)
            .map_err(|e| QuilError::Crypto(format!("invalid public key hex: {}", e)))?;

        let key_type = match stored.key_type {
            0 => KeyType::Ed448,
            1 => KeyType::X448,
            2 => KeyType::Bls48581G1,
            3 => KeyType::Bls48581G2,
            4 => KeyType::Decaf448,
            8 => KeyType::Falcon512,
            9 => KeyType::Sntrup761,
            _ => {
                return Err(QuilError::Crypto(format!(
                    "unknown key type: {}",
                    stored.key_type
                )))
            }
        };

        match key_type {
            // Go uses BLS48581G1 (type 2) for prover keys, Rust uses
            // BLS48581G2 (type 3). Both map to the same underlying
            // BLS48-581 implementation. Store the signer under both
            // variants so callers find it regardless of which enum
            // value they request.
            KeyType::Bls48581G1 | KeyType::Bls48581G2 => {
                let signer_g1 = self
                    .bls_constructor
                    .from_bytes(&private_bytes, &public_bytes)?;
                let signer_g2 = self
                    .bls_constructor
                    .from_bytes(&private_bytes, &public_bytes)?;
                let mut signers = self.signers.write().unwrap();
                signers.insert(KeyType::Bls48581G1, signer_g1);
                signers.insert(KeyType::Bls48581G2, signer_g2);
                tracing::info!(key_id = %stored.id, key_type = ?key_type, "loaded BLS48581 key");
            }
            KeyType::Ed448 => {
                // Ed448 peer key used for KeyRegistry cross-signatures
                // and (derived → Ed25519) for the quil mTLS cert.
                // Keystore may carry a 57-byte seed without the matching
                // public half; derive it if the stored value is empty.
                let pk = if public_bytes.is_empty() {
                    quil_crypto::Ed448Signer::derive_public(&private_bytes)?
                } else {
                    public_bytes
                };
                let signer = quil_crypto::Ed448Signer::from_bytes(&private_bytes, &pk)?;
                let mut signers = self.signers.write().unwrap();
                signers.insert(KeyType::Ed448, Box::new(signer));
                tracing::info!(key_id = %stored.id, "loaded Ed448 key");
            }
            KeyType::X448 | KeyType::Decaf448 | KeyType::Sntrup761 => {
                // Agreement / KEM keys (onion / view / spend). These are
                // stored for KeyRegistry publication but don't need a
                // Signer trait — they produce shared secrets, not
                // signatures. Keep them in the raw-bytes table only.
                tracing::debug!(
                    key_id = %stored.id,
                    key_type = ?key_type,
                    "loaded agreement key (signing not applicable)"
                );
            }
            KeyType::Ed25519 => {
                let pk = if public_bytes.is_empty() {
                    quil_crypto::Ed25519Signer::derive_public(&private_bytes)?
                } else {
                    public_bytes
                };
                let signer = quil_crypto::Ed25519Signer::from_bytes(&private_bytes, &pk)?;
                let mut signers = self.signers.write().unwrap();
                signers.insert(KeyType::Ed25519, Box::new(signer));
                tracing::info!(key_id = %stored.id, "loaded Ed25519 key");
            }
            KeyType::Secp256k1Sha256 => {
                let pk = if public_bytes.is_empty() {
                    quil_crypto::Secp256k1Signer::derive_public(&private_bytes)?
                } else {
                    public_bytes
                };
                let signer = quil_crypto::Secp256k1Signer::sha256(&private_bytes, &pk)?;
                let mut signers = self.signers.write().unwrap();
                signers.insert(KeyType::Secp256k1Sha256, Box::new(signer));
                tracing::info!(key_id = %stored.id, "loaded Secp256k1Sha256 key");
            }
            KeyType::Secp256k1Sha3 => {
                let pk = if public_bytes.is_empty() {
                    quil_crypto::Secp256k1Signer::derive_public(&private_bytes)?
                } else {
                    public_bytes
                };
                let signer = quil_crypto::Secp256k1Signer::sha3(&private_bytes, &pk)?;
                let mut signers = self.signers.write().unwrap();
                signers.insert(KeyType::Secp256k1Sha3, Box::new(signer));
                tracing::info!(key_id = %stored.id, "loaded Secp256k1Sha3 key");
            }
            KeyType::Falcon512 => {
                // Post-quantum signing key. The `q-prover-key` is the node's
                // single Falcon identity (proving + consensus), so it owns the
                // type-keyed `signers[Falcon512]` slot.
                //
                // Only that entry fills the slot. Any other type-8 entry (a
                // `-legacy` copy, an old `q-consensus-key`, a key made with
                // `qclient key create`) stays stored and reachable by id; as
                // `load_from_file` walks a HashMap, letting it in would pick
                // the node's signer and prover address by chance.
                if stored.id != PROVER_KEY_ID {
                    tracing::info!(
                        key_id = %stored.id,
                        "kept a Falcon512 key by id; only q-prover-key is the node signer"
                    );
                    return Ok(());
                }
                //
                // VALIDATE the bytes actually decode as an fn-dsa Falcon-512
                // signing key (1281 B). `ensure_standard_keys` trusts the stored
                // key_type LABEL, and `from_bytes` below just wraps the bytes — so
                // a legacy/mis-migrated `q-prover-key` (labeled type-8 but holding
                // wrong bytes, e.g. a pre-cutover BLS key) loads silently and only
                // fails later at the :8340 PQNoise handshake with the MISLEADING
                // "cargo feature `falcon` is not enabled". Surface the real cause +
                // length LOUDLY at startup so it's diagnosable.
                if quil_crypto::falcon_public_from_signing_key(&private_bytes).is_none() {
                    tracing::error!(
                        key_id = %stored.id,
                        len = private_bytes.len(),
                        "q-prover-key is labeled Falcon512 but its signing key does NOT decode as \
                         fn-dsa Falcon-512 (expected 1281 bytes) — the :8340 PQNoise transport \
                         WILL fail to connect. Restore the correct Falcon key, or delete this \
                         q-prover-key entry to regenerate a fresh one (changes the node identity)."
                    );
                }
                let signer = quil_crypto::FalconSigner::from_bytes(&private_bytes, &public_bytes);
                let mut signers = self.signers.write().unwrap();
                signers.insert(KeyType::Falcon512, Box::new(signer));
                tracing::info!(key_id = %stored.id, "loaded Falcon512 key");
            }
        }

        Ok(())
    }

    /// Decrypt a hex-encoded encrypted private key.
    /// Format: [12-byte IV][AES-256-GCM ciphertext], all hex-encoded.
    fn decrypt_private_key(&self, encrypted_hex: &str) -> Result<Vec<u8>> {
        let encrypted = hex::decode(encrypted_hex)
            .map_err(|e| QuilError::Crypto(format!("invalid encrypted key hex: {}", e)))?;

        if encrypted.len() < 12 {
            return Err(QuilError::Crypto("encrypted key too short".into()));
        }

        let (iv_bytes, ciphertext) = encrypted.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(&self.encryption_key)
            .map_err(|e| QuilError::Crypto(format!("invalid AES key: {}", e)))?;
        let nonce = Nonce::from_slice(iv_bytes);

        cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| QuilError::Crypto(format!("decryption failed: {}", e)))
    }

    /// Encrypt a private key and return hex-encoded [IV][ciphertext].
    fn encrypt_private_key(&self, plaintext: &[u8]) -> Result<String> {
        let cipher = Aes256Gcm::new_from_slice(&self.encryption_key)
            .map_err(|e| QuilError::Crypto(format!("invalid AES key: {}", e)))?;

        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext)
            .map_err(|e| QuilError::Crypto(format!("encryption failed: {}", e)))?;

        let mut result = nonce.to_vec();
        result.extend_from_slice(&ciphertext);
        Ok(hex::encode(result))
    }

    /// Hold `stored` in this manager as a key it changed, for the next save
    /// to write.
    fn put_key(&self, stored: StoredKey) {
        let mut keys = self.stored_keys.write().unwrap();
        self.changed.lock().unwrap().insert(stored.id.clone());
        keys.insert(stored.id.clone(), stored);
    }

    /// `<keystore>.lock`, beside the keystore.
    fn lock_path(&self) -> PathBuf {
        let mut name = self
            .keys_path
            .file_name()
            .unwrap_or_default()
            .to_os_string();
        name.push(".lock");
        self.keys_path.with_file_name(name)
    }

    /// Take the exclusive lock on `<keystore>.lock` that every keystore
    /// write holds, waiting at most [`KEYSTORE_LOCK_WAIT`] for another
    /// process to release it; released when the returned file drops.
    fn lock_keystore(&self) -> Result<std::fs::File> {
        let lock_path = self.lock_path();
        if let Some(parent) = self.keys_path.parent() {
            quil_config::create_private_dir_all(parent).map_err(|e| {
                QuilError::Crypto(format!("failed to create keystore directory: {e}"))
            })?;
        }
        // A link planted in its place is refused (see open_private_create).
        let file = quil_config::open_private_create(&lock_path, quil_config::PrivateCreate::Lock)
            .map_err(|e| QuilError::Crypto(format!("lock {}: {e}", lock_path.display())))?;
        let start = Instant::now();
        let mut waiting = false;
        loop {
            match file.try_lock() {
                Ok(()) => {
                    if waiting {
                        tracing::info!(
                            path = %lock_path.display(),
                            waited_ms = start.elapsed().as_millis() as u64,
                            "keystore lock released by the other process; writing the keystore"
                        );
                    }
                    return Ok(file);
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    if start.elapsed() >= KEYSTORE_LOCK_WAIT {
                        return Err(QuilError::Crypto(format!(
                            "keystore lock {} still held by another process after {}ms: let the \
                             qclient or node using this keystore finish (a suspended one holds \
                             it until resumed or stopped), then retry",
                            lock_path.display(),
                            KEYSTORE_LOCK_WAIT.as_millis()
                        )));
                    }
                    if !waiting {
                        waiting = true;
                        tracing::info!(
                            path = %lock_path.display(),
                            wait_ms = KEYSTORE_LOCK_WAIT.as_millis() as u64,
                            "keystore lock held by another process; waiting for it"
                        );
                        #[cfg(test)]
                        tests::on_first_lock_wait();
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(QuilError::Crypto(format!(
                        "lock {}: {e}",
                        lock_path.display()
                    )));
                }
            }
        }
    }

    /// The keys the keystore file holds now, or `None` when there is no file.
    fn read_keystore_file(&self) -> Result<Option<HashMap<String, StoredKey>>> {
        if !self.keys_path.exists() {
            return Ok(None);
        }
        let contents = std::fs::read_to_string(&self.keys_path)
            .map_err(|e| QuilError::Crypto(format!("failed to read keystore: {e}")))?;
        parse_keystore(&contents).map(Some).map_err(|e| {
            QuilError::Crypto(format!(
                "failed to parse keystore {}: {e}",
                self.keys_path.display()
            ))
        })
    }

    /// The one way a keystore writer changes keys: take the keystore lock,
    /// then let `change` change this manager's keys (it gets the held lock),
    /// then save them ([`Self::save_locked`]). A writer that cannot take the
    /// lock (another process holds it past the wait, or the keystore cannot
    /// be written) so leaves this manager as it was, and no later save
    /// writes a key it never stored. So does one whose change or save
    /// fails (a full disk, an unreadable file): each key it changed is put
    /// back as it was, and the signers of keys it created are dropped, so
    /// this process never uses a key the keystore does not hold.
    fn write_keystore<T>(&self, change: impl FnOnce(&std::fs::File) -> Result<T>) -> Result<T> {
        let lock = self.lock_keystore()?;
        let keys_before = self.stored_keys.read().unwrap().clone();
        let changed_before = self.changed.lock().unwrap().clone();
        let written = change(&lock).and_then(|out| self.save_locked(&lock).map(|()| out));
        let staged = std::mem::take(&mut *self.staged_signers.lock().unwrap());
        match written {
            Ok(out) => {
                self.signers.write().unwrap().extend(staged);
                Ok(out)
            }
            Err(e) => {
                let mut keys = self.stored_keys.write().unwrap();
                let mut changed = self.changed.lock().unwrap();
                for id in changed.iter() {
                    match keys_before.get(id) {
                        Some(key) => keys.insert(id.clone(), key.clone()),
                        None => keys.remove(id),
                    };
                }
                *changed = changed_before;
                Err(e)
            }
        }
    }

    /// Hold `signer` for the slot `key_type` until the keystore write that
    /// created its key saves it ([`Self::write_keystore`]).
    fn stage_signer(&self, key_type: KeyType, signer: Box<dyn Signer>) {
        self.staged_signers.lock().unwrap().push((key_type, signer));
    }

    /// Save the keystore while holding `_lock`. Another process sharing the
    /// keystore (qclient, a node) may have written it since this manager
    /// loaded it, so the file is read again and only the ids this manager
    /// changed are written over it: a key created or deleted there is kept
    /// or stays deleted, and a key replaced there is not reverted. Without a
    /// file, every key this manager holds is written. Nothing changed,
    /// nothing is written.
    fn save_locked(&self, _lock: &std::fs::File) -> Result<()> {
        #[cfg(test)]
        tests::in_locked_section(&self.lock_path());
        if self.changed.lock().unwrap().is_empty() {
            return Ok(());
        }
        let on_disk = self.read_keystore_file()?;
        let keys = self.stored_keys.read().unwrap();
        let mut changed = self.changed.lock().unwrap();
        let merged = match on_disk {
            None => keys.clone(),
            Some(mut file) => {
                for id in changed.iter() {
                    match keys.get(id) {
                        Some(key) => file.insert(id.clone(), key.clone()),
                        None => file.remove(id),
                    };
                }
                file
            }
        };
        let contents = serde_yaml::to_string(&merged)
            .map_err(|e| QuilError::Crypto(format!("failed to serialize keystore: {}", e)))?;

        // Ensure parent directory exists (owner-only when created here)
        if let Some(parent) = self.keys_path.parent() {
            quil_config::create_private_dir_all(parent).map_err(|e| {
                QuilError::Crypto(format!("failed to create keystore directory: {}", e))
            })?;
        }

        #[cfg(test)]
        tests::before_keystore_write()?;
        // Replaced atomically through a temporary file of its own, readable
        // by its owner only, so the keystore never is by others.
        quil_config::write_private_file(&self.keys_path, contents.as_bytes())
            .map_err(|e| QuilError::Crypto(format!("failed to write keystore: {}", e)))?;
        changed.clear();

        Ok(())
    }

    /// Create a new BLS key pair, encrypt, and save to disk.
    pub fn create_bls_key(&self, key_id: &str) -> Result<Vec<u8>> {
        let public_key = self.write_keystore(|_| {
            let (signer, public_key) = self.bls_constructor.new_key()?;
            let private_key = signer.private_key().to_vec();
            let pub_bytes = signer.public_key().to_vec();

            let encrypted = self.encrypt_private_key(&private_key)?;
            let signer_g1 = self.bls_constructor.from_bytes(&private_key, &pub_bytes)?;
            let stored = StoredKey {
                id: key_id.to_string(),
                key_type: 2, // BLS48581G1 — matches Go's file.go:102
                public_key: hex::encode(&public_key),
                private_key: encrypted,
            };
            self.put_key(stored);

            // Store signer under both G1 and G2 so callers find it
            // regardless of which variant they request.
            self.stage_signer(KeyType::Bls48581G2, signer);
            self.stage_signer(KeyType::Bls48581G1, signer_g1);
            Ok(public_key)
        })?;
        tracing::info!(key_id, "created and saved new BLS key");

        Ok(public_key)
    }

    /// Create the post-quantum Falcon-512 proving key — the node's single
    /// Falcon identity (proving + commonware-simplex consensus). Replaces the
    /// pre-cutover BLS proving key; the Ed448 peer key (which carries seniority)
    /// is retained separately. Signing key 1281 B, public key 897 B,
    /// `key_type = 8`.
    pub fn create_falcon_key(&self, key_id: &str) -> Result<Vec<u8>> {
        self.write_keystore(|lock| self.create_falcon_key_locked(key_id, lock))
    }

    /// [`Self::create_falcon_key`] in this manager, while holding the
    /// keystore lock `_lock`; [`Self::write_keystore`] saves it.
    fn create_falcon_key_locked(&self, key_id: &str, _lock: &std::fs::File) -> Result<Vec<u8>> {
        let signer = quil_crypto::FalconSigner::generate();
        let private_key = signer.private_key().to_vec();
        let public_key = signer.public_key().to_vec();

        let encrypted = self.encrypt_private_key(&private_key)?;
        let stored = StoredKey {
            id: key_id.to_string(),
            key_type: 8, // Falcon512
            public_key: hex::encode(&public_key),
            private_key: encrypted,
        };
        self.put_key(stored);
        // Another Falcon key stays reachable by id only (see `load_signer`).
        if key_id == PROVER_KEY_ID {
            self.stage_signer(
                KeyType::Falcon512,
                Box::new(quil_crypto::FalconSigner::from_bytes(
                    &private_key,
                    &public_key,
                )),
            );
        }
        tracing::info!(key_id, "created new Falcon512 consensus key");
        Ok(public_key)
    }

    /// Create a key pair for agreement-type keys (X448, Decaf448).
    /// Generates a random scalar and derives the public key via
    /// elliptic curve point multiplication.
    ///
    /// Key formats match what qclient/Go expects:
    /// - key_type=1 (X448): 57-byte seed → 57-byte Ed448-shaped pubkey
    ///   (X448 isn't yet used by qclient read paths; Ed448 shape
    ///   is adequate for storage and future port).
    /// - key_type=4 (Decaf448): 56-byte scalar → 56-byte compressed
    ///   Decaf448 point. Go qclient's `Concat(vk.Public(), sk.Public())`
    ///   produces a 112-byte token-address prefix that Rust's
    ///   `GetTokensByAccount` validates against.
    pub fn create_agreement_key(&self, key_id: &str, key_type: u8) -> Result<()> {
        self.write_keystore(|lock| self.create_agreement_key_locked(key_id, key_type, lock))
    }

    /// [`Self::create_agreement_key`] in this manager, while holding the
    /// keystore lock `_lock`; [`Self::write_keystore`] saves it.
    fn create_agreement_key_locked(
        &self,
        key_id: &str,
        key_type: u8,
        _lock: &std::fs::File,
    ) -> Result<()> {
        use ed448_goldilocks_plus::{DecafPoint, Scalar};
        use rand::RngCore;

        let (public_key, private_key) = match key_type {
            9 => {
                // sntrup761 (Streamlined NTRU Prime) KEM — post-quantum key
                // agreement (onion routing). Public key 1158 B, secret 1763 B.
                let kp = quil_crypto::Sntrup761KeyPair::generate();
                (kp.public, kp.secret)
            }
            4 => {
                // Decaf448: 56-byte compressed point public key,
                // 57-byte RFC 8032 private scalar (matches qclient).
                let mut wide = [0u8; 114];
                rand::thread_rng().fill_bytes(&mut wide);
                let scalar = Scalar::from_bytes_mod_order_wide(
                    &ed448_goldilocks_plus::WideScalarBytes::clone_from_slice(&wide),
                );
                let point = DecafPoint::GENERATOR * scalar;
                let compressed = point.compress();
                let pubkey = compressed.0.to_vec(); // 56 bytes
                let scalar_buf = scalar.to_bytes_rfc_8032().to_vec(); // 57 bytes
                (pubkey, scalar_buf)
            }
            _ => {
                // X448 / other: keep existing Ed448-shape derivation.
                let mut seed = [0u8; 57];
                rand::thread_rng().fill_bytes(&mut seed);
                let ed_priv = ed448_rust::PrivateKey::from(seed);
                let ed_pub = ed448_rust::PublicKey::from(&ed_priv);
                (ed_pub.as_byte().to_vec(), seed.to_vec())
            }
        };

        let encrypted = self.encrypt_private_key(&private_key)?;
        let stored = StoredKey {
            id: key_id.to_string(),
            key_type,
            public_key: hex::encode(&public_key),
            private_key: encrypted,
        };
        self.put_key(stored);
        tracing::info!(
            key_id,
            key_type,
            pubkey_len = public_key.len(),
            "created agreement key"
        );
        Ok(())
    }

    /// Create the agreement key `key_id` unless the keystore holds one
    /// already; true when this call created it. Two processes sharing a
    /// keystore (two qclient runs, or qclient and a node) may each have
    /// loaded it before either created the key, so the check reads the file
    /// again under the keystore lock, and a key found there is taken into
    /// this manager rather than created a second time.
    pub fn create_agreement_key_once(&self, key_id: &str, key_type: u8) -> Result<bool> {
        self.write_keystore(|lock| {
            let unsaved = self.changed.lock().unwrap().contains(key_id);
            let on_disk = if unsaved {
                None
            } else {
                self.read_keystore_file()?
            };
            let held = match on_disk {
                Some(file) => file
                    .get(key_id)
                    .inspect(|key| self.take_key_from_file(key))
                    .is_some(),
                None => self.stored_keys.read().unwrap().contains_key(key_id),
            };
            if held {
                return Ok(false);
            }
            self.create_agreement_key_locked(key_id, key_type, lock)?;
            Ok(true)
        })
    }

    /// Ensure all standard keys exist AND have the expected key type,
    /// creating (or type-upgrading) any that are missing or stale.
    ///
    /// Migration note: older keystores carry a
    /// **BLS48581** `q-prover-key` (type 2), but the proving key is now
    /// **Falcon-512** (type 8). A presence-only check would leave the old
    /// BLS key in place and the Falcon signer slot empty (the node then
    /// can't sign as a prover). So this is type-aware: when a standard key
    /// exists but has the wrong type, the old entry is PRESERVED under a
    /// `-legacy-<type>` id (never deleted — key material is never lost) and
    /// a fresh correct-type key is generated. The Ed448 `q-peer-key`
    /// (the seniority root) is not in this set and is never touched.
    pub fn ensure_standard_keys(&self) -> Result<()> {
        // Falcon-512 proving key (was BLS48581 pre-cutover — upgraded here).
        // This is the node's SINGLE Falcon identity: it is both the proving
        // key AND the commonware-simplex consensus committee identity (the
        // `Set<FalconPublicKey>` member key). There is no separate
        // `q-consensus-key` — consensus reads this same key (see
        // `master_node/archive_sync.rs`). Legacy keystores may still contain a
        // distinct `q-consensus-key`; it is left untouched (never deleted) but
        // is no longer consulted.
        // The new identity is announced once its key is saved: a save that
        // fails leaves the identity as it was.
        let created_prover = std::cell::RefCell::new(None);
        self.ensure_key_type("q-prover-key", 8, &|s, lock| {
            *created_prover.borrow_mut() = Some(s.create_falcon_key_locked("q-prover-key", lock)?);
            Ok(())
        })?;
        if let Some(public_key) = created_prover.take() {
            self.warn_new_prover_identity(&public_key);
        }
        // sntrup761 (post-quantum KEM) onion-routing key.
        self.ensure_key_type("q-onion-key", 9, &|s, lock| {
            s.create_agreement_key_locked("q-onion-key", 9, lock)
        })?;
        // Decaf448 agreement keys (unchanged across the cutover).
        self.ensure_key_type("q-view-key", 4, &|s, lock| {
            s.create_agreement_key_locked("q-view-key", 4, lock)
        })?;
        self.ensure_key_type("q-spend-key", 4, &|s, lock| {
            s.create_agreement_key_locked("q-spend-key", 4, lock)
        })?;
        self.ensure_key_type("q-device-key", 4, &|s, lock| {
            s.create_agreement_key_locked("q-device-key", 4, lock)
        })?;
        self.ensure_key_type("q-device-pre-key", 4, &|s, lock| {
            s.create_agreement_key_locked("q-device-pre-key", 4, lock)
        })?;
        Ok(())
    }

    /// What [`Self::ensure_standard_keys`] would do to the prover key: nothing
    /// for a usable key, and for one that does not decrypt, which it refuses.
    pub(crate) fn prover_key_change(&self) -> Option<ProverKeyChange> {
        let existing = self.stored_keys.read().unwrap().get(PROVER_KEY_ID).cloned();
        let Some(key) = existing else {
            return Some(ProverKeyChange::Create);
        };
        if self.decrypt_private_key(&key.private_key).is_err()
            || (key.key_type == 8 && self.stored_key_is_usable(&key))
        {
            return None;
        }
        Some(ProverKeyChange::Replace {
            old_type: key.key_type,
        })
    }

    /// An entry an earlier replacement of the prover key preserved, if any.
    pub(crate) fn replaced_prover_key_entry(&self) -> Option<String> {
        let prefix = format!("{PROVER_KEY_ID}-legacy-");
        let keys = self.stored_keys.read().unwrap();
        let mut ids: Vec<_> = keys.keys().filter(|id| id.starts_with(&prefix)).collect();
        ids.sort();
        ids.first().map(|id| id.to_string())
    }

    /// The prover address of the stored prover key.
    pub(crate) fn prover_address_hex(&self) -> Option<String> {
        let public_key = self.public_key_by_id(PROVER_KEY_ID).ok()??;
        let address = quil_crypto::poseidon::hash_bytes_to_32(&public_key).ok()?;
        Some(hex::encode(address))
    }

    pub(crate) fn keys_path(&self) -> &Path {
        &self.keys_path
    }

    /// Warn once per created `q-prover-key`: the node now signs as a new
    /// prover, so an operator whose keystore lives elsewhere must notice
    /// before the old identity's seniority is left behind.
    fn warn_new_prover_identity(&self, public_key: &[u8]) {
        let prover_address = quil_crypto::poseidon::hash_bytes_to_32(public_key)
            .map(hex::encode)
            .unwrap_or_else(|e| format!("unavailable ({e})"));
        tracing::warn!(
            path = %self.keys_path.display(),
            prover_address,
            "created a new prover key: this node now has a new prover identity (prover_address); \
             seniority earned by a previous prover key stays on that key's address. If this \
             node already had a keystore, stop it and set key.keyManagerFile.path to that keys.yml"
        );
    }

    /// Whether the loaded key for a type-keyed slot is actually USABLE (decodes).
    /// Falcon-512 only: the `:8340` transport decodes the `q-prover-key` via fn-dsa
    /// `SigningKeyStandard`, so a labeled-but-invalid key (partial/legacy migration)
    /// passes the `key_type` check yet fails at the handshake with the misleading
    /// "falcon feature not enabled". Validate with the SAME decoder the transport
    /// uses, so a working key ALWAYS passes — no false positives, healthy nodes and
    /// archives are never rotated. Non-Falcon types are trusted by label (unchanged).
    /// The entry itself is decrypted and decoded, not whichever key holds the
    /// shared signer slot.
    fn stored_key_is_usable(&self, stored: &StoredKey) -> bool {
        if stored.key_type != 8 {
            return true;
        }
        self.decrypt_private_key(&stored.private_key)
            .is_ok_and(|private| quil_crypto::falcon_public_from_signing_key(&private).is_some())
    }

    /// Hold `key`, read from the keystore file, in place of this manager's
    /// copy when that differs (another process wrote it since the load), and
    /// its signer as a load would.
    fn take_key_from_file(&self, key: &StoredKey) {
        let same = self
            .stored_keys
            .read()
            .unwrap()
            .get(&key.id)
            .is_some_and(|held| {
                (held.key_type, &held.public_key, &held.private_key)
                    == (key.key_type, &key.public_key, &key.private_key)
            });
        if same {
            return;
        }
        if let Err(e) = self.load_signer(key) {
            tracing::warn!(key_id = %key.id, error = %e, "failed to load key");
        }
        tracing::info!(
            key_id = %key.id,
            path = %self.keys_path.display(),
            "keystore key changed by another process since this one loaded it; using the file's"
        );
        self.stored_keys
            .write()
            .unwrap()
            .insert(key.id.clone(), key.clone());
    }

    /// Ensure a single standard key exists with `expected_type`. Missing →
    /// create via `create`. Present with the right type AND usable → no-op.
    /// Present with the WRONG type (or right type but undecodable bytes) → move the
    /// old entry to `<id>-legacy-<oldtype>` (preserved, not deleted) and generate a
    /// fresh correct-type key. Present but not decryptable → error, never replaced.
    ///
    /// A key this manager holds usable is kept with no lock or write, so a
    /// node starts on a keystore it may not write. Otherwise another process
    /// sharing the keystore (a node, qclient) may have created, replaced or
    /// upgraded the key, or kept a legacy entry, since this manager loaded
    /// it: so the decision, the legacy id and the new key are all made
    /// under the keystore lock, from the file read again (unless this
    /// manager holds an unsaved change of `id`), and a key found there is
    /// taken into this manager. `create` writes under that lock.
    fn ensure_key_type(
        &self,
        id: &str,
        expected_type: u8,
        create: &dyn Fn(&Self, &std::fs::File) -> Result<()>,
    ) -> Result<()> {
        let held = self.stored_keys.read().unwrap().get(id).cloned();
        if held.is_some_and(|k| k.key_type == expected_type && self.stored_key_is_usable(&k)) {
            return Ok(());
        }
        self.write_keystore(|lock| self.ensure_key_type_locked(id, expected_type, create, lock))
    }

    /// [`Self::ensure_key_type`]'s decision and change, while holding the
    /// keystore lock `lock`; [`Self::write_keystore`] saves it.
    fn ensure_key_type_locked(
        &self,
        id: &str,
        expected_type: u8,
        create: &dyn Fn(&Self, &std::fs::File) -> Result<()>,
        lock: &std::fs::File,
    ) -> Result<()> {
        let unsaved = self.changed.lock().unwrap().contains(id);
        let on_disk = if unsaved {
            None
        } else {
            self.read_keystore_file()?
        };
        let existing = match &on_disk {
            Some(file) => {
                let found = file.get(id).cloned();
                if let Some(key) = &found {
                    self.take_key_from_file(key);
                }
                found
            }
            None => self.stored_keys.read().unwrap().get(id).cloned(),
        };
        match existing {
            None => create(self, lock)?,
            // Right type AND the bytes are actually USABLE. The usability check is
            // Falcon-only (see `stored_key_is_usable`): a `q-prover-key` labeled
            // type-8 but holding wrong bytes (a partial/legacy migration) would
            // otherwise be kept and only fail later at the :8340 PQNoise handshake.
            // A key that doesn't decode falls through to the wrong-type arm below,
            // which preserves it as `-legacy` and regenerates a fresh one.
            Some(k) if k.key_type == expected_type && self.stored_key_is_usable(&k) => {}
            Some(k) => {
                // Replace only a key this keystore can read. A key that does
                // not decrypt (most often a changed encryptionKey) is still the
                // node's identity, not stale material: replacing it would
                // rotate the identity and save the new key under that key.
                if let Err(e) = self.decrypt_private_key(&k.private_key) {
                    return Err(QuilError::Crypto(format!(
                        "keystore {}: {id} does not decrypt ({e}). Refusing to replace it, \
                         which would give the node a new identity: check \
                         key.keyManagerFile.encryptionKey, or remove the {id} entry to create \
                         a new key",
                        self.keys_path.display()
                    )));
                }
                if k.key_type == expected_type {
                    tracing::warn!(
                        id,
                        key_type = expected_type,
                        "existing key is labeled the correct type but its bytes do NOT decode \
                         (stale/mis-migrated) — preserving it as -legacy and regenerating a fresh \
                         key (this CHANGES the node identity)"
                    );
                }
                let legacy_id = {
                    let mut w = self.stored_keys.write().unwrap();
                    // Never clobber a legacy entry preserved by an earlier run,
                    // this process or another one (the file read under the
                    // lock): keep this key under the first free `-<n>` suffix,
                    // unless that run already preserved this very entry.
                    let base = format!("{}-legacy-{}", id, key_type_name(k.key_type));
                    let taken = |candidate: &str| {
                        let in_file = on_disk.as_ref().and_then(|file| file.get(candidate));
                        [w.get(candidate), in_file]
                            .into_iter()
                            .flatten()
                            .any(|e| e.private_key != k.private_key)
                    };
                    let mut legacy_id = base.clone();
                    let mut n = 2;
                    while taken(&legacy_id) {
                        legacy_id = format!("{base}-{n}");
                        n += 1;
                    }
                    let mut legacy = k.clone();
                    legacy.id = legacy_id.clone();
                    w.insert(legacy_id.clone(), legacy);
                    // Drop the stale primary entry so `create` writes the new
                    // key cleanly under `id` (the old key survives as legacy).
                    w.remove(id);
                    let mut changed = self.changed.lock().unwrap();
                    changed.insert(legacy_id.clone());
                    changed.insert(id.to_string());
                    legacy_id
                };
                tracing::warn!(
                    key_id = id,
                    old_type = k.key_type,
                    expected_type,
                    legacy_id = %legacy_id,
                    "keystore key has outdated type; preserved old key as a legacy \
                     entry and generating a replacement"
                );
                create(self, lock)?;
            }
        }
        Ok(())
    }

    /// Wire up the hex `config.p2p.peer_priv_key`. After this is
    /// called, `q-peer-key` lookups (`get_signer_by_id`, `get_peer_key`,
    /// `get_peer_id`) resolve from the config field, mirroring Go's
    /// `FileKeyManager.GetSigningKey("q-peer-key")` special case.
    /// Empty input is treated as "unset".
    pub fn set_peer_priv_key_hex(&self, hex_str: &str) {
        let mut guard = self.peer_priv_key_hex.write().unwrap();
        *guard = if hex_str.is_empty() {
            None
        } else {
            Some(hex_str.to_string())
        };
    }

    /// Decode `config.p2p.peer_priv_key` into the canonical
    /// `(seed[57], pubkey[57])` pair. Mirrors Go's `GetSigningKey`
    /// at `node/keys/file.go:306-315`: the hex blob is `seed || pubkey`
    /// (114 bytes total), and the seed is what we pass to the Ed448
    /// signer constructor. Returns `None` when no peer key has been
    /// wired up.
    fn decoded_peer_priv_key(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let guard = self.peer_priv_key_hex.read().unwrap();
        let Some(hex_str) = guard.as_deref() else {
            return Ok(None);
        };
        let bytes = hex::decode(hex_str)
            .map_err(|e| QuilError::Crypto(format!("peer_priv_key invalid hex: {}", e)))?;
        if bytes.len() < 114 {
            return Err(QuilError::Crypto(format!(
                "peer_priv_key too short: {} bytes, expected ≥114",
                bytes.len()
            )));
        }
        let seed = bytes[..57].to_vec();
        let pub_key = bytes[57..114].to_vec();
        Ok(Some((seed, pub_key)))
    }

    /// Return the stored public key bytes for a key id, if present.
    ///
    /// Used by the client to read agreement-key publics (e.g.
    /// `q-view-key` / `q-spend-key`) without materializing a signer.
    pub fn public_key_by_id(&self, id: &str) -> Result<Option<Vec<u8>>> {
        let keys = self.stored_keys.read().unwrap();
        match keys.get(id) {
            Some(stored) => {
                let pk = hex::decode(&stored.public_key).map_err(|e| {
                    QuilError::Crypto(format!("invalid public key hex for {id}: {e}"))
                })?;
                Ok(Some(pk))
            }
            None => Ok(None),
        }
    }

    /// Enumerate the keystore entries (id, type, public key). Port of
    /// `KeyManager.ListKeys` for the `qclient key list` command.
    pub fn list_keys(&self) -> Vec<KeyEntry> {
        let keys = self.stored_keys.read().unwrap();
        let mut out: Vec<KeyEntry> = keys
            .values()
            .filter(|k| !k.id.is_empty())
            .map(|k| KeyEntry {
                id: k.id.clone(),
                key_type: k.key_type,
                public_key: hex::decode(&k.public_key).unwrap_or_default(),
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Verify a `signature` over `message` under `domain` for the given
    /// `key_type` and `public_key` — the exact primitive the node's verify path
    /// uses, so `qclient`-produced signatures (prover leave/pause/update) can be
    /// checked against it. Mirrors `quil_crypto`'s `KeyManager::validate_signature`
    /// (Ed448 signs `concat(domain, message)` with an empty RFC-8032 ctx;
    /// Falcon-512 uses `domain` as the FN-DSA context).
    pub fn validate_signature(
        &self,
        key_type: KeyType,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
        domain: &[u8],
    ) -> Result<bool> {
        match key_type {
            KeyType::Ed448 => {
                if public_key.len() != 57 {
                    return Err(QuilError::InvalidArgument(format!(
                        "Ed448: invalid public key length {}",
                        public_key.len()
                    )));
                }
                if signature.len() != 114 {
                    return Err(QuilError::InvalidArgument(format!(
                        "Ed448: invalid signature length {}",
                        signature.len()
                    )));
                }
                let pk = ed448_rust::PublicKey::try_from(public_key)
                    .map_err(|e| QuilError::Internal(format!("Ed448 key decode: {:?}", e)))?;
                let mut digest = Vec::with_capacity(domain.len() + message.len());
                digest.extend_from_slice(domain);
                digest.extend_from_slice(message);
                match pk.verify(&digest, signature, None) {
                    Ok(()) => Ok(true),
                    Err(_) => Ok(false),
                }
            }
            KeyType::Falcon512 => Ok(quil_crypto::falcon_verify(
                public_key, signature, message, domain,
            )),
            other => Err(QuilError::InvalidArgument(format!(
                "KeyManager: unsupported key type {:?} for signature verification",
                other
            ))),
        }
    }

    /// Delete a key by id, returning whether it existed. Port of
    /// `KeyManager.DeleteKey`.
    pub fn delete_key(&self, id: &str) -> Result<bool> {
        self.write_keystore(|_| {
            let mut keys = self.stored_keys.write().unwrap();
            let removed = keys.remove(id).is_some();
            if removed {
                self.changed.lock().unwrap().insert(id.to_string());
            }
            Ok(removed)
        })
    }

    /// Create a signing key of the given type, returning its public key.
    /// Port of `KeyManager.CreateSigningKey` (the proof-of-possession is
    /// not surfaced here — BLS/Falcon PoP is computed on demand elsewhere).
    pub fn create_signing_key(&self, id: &str, key_type: u8) -> Result<Vec<u8>> {
        match key_type {
            0 => self.create_ed448_key(id),
            1 | 4 => {
                self.create_agreement_key(id, key_type)?;
                self.public_key_by_id(id)?
                    .ok_or_else(|| QuilError::Crypto(format!("no public key for {id}")))
            }
            2 | 3 => self.create_bls_key(id),
            8 => self.create_falcon_key(id),
            _ => Err(QuilError::Crypto(format!(
                "unsupported key type for create: {key_type}"
            ))),
        }
    }

    /// Create an Ed448 signing key.
    fn create_ed448_key(&self, id: &str) -> Result<Vec<u8>> {
        use rand::RngCore;
        let mut seed = [0u8; 57];
        rand::thread_rng().fill_bytes(&mut seed);
        let public_key = quil_crypto::Ed448Signer::derive_public(&seed)?;

        let encrypted = self.encrypt_private_key(&seed)?;
        let stored = StoredKey {
            id: id.to_string(),
            key_type: 0,
            public_key: hex::encode(&public_key),
            private_key: encrypted,
        };
        self.write_keystore(|_| {
            self.put_key(stored);
            Ok(())
        })?;
        Ok(public_key)
    }

    /// Import a raw private key of the given type, deriving and returning
    /// the public key where possible (empty when derivation isn't
    /// available for that type). Port of `KeyManager.PutRawKey`.
    pub fn import_signing_key(
        &self,
        id: &str,
        key_type: u8,
        private_key: &[u8],
    ) -> Result<Vec<u8>> {
        // Derive the public key for types with a clean private→public map.
        let public_key: Vec<u8> = match key_type {
            0 => quil_crypto::Ed448Signer::derive_public(private_key)?,
            _ => Vec::new(),
        };

        let encrypted = self.encrypt_private_key(private_key)?;
        let stored = StoredKey {
            id: id.to_string(),
            key_type,
            public_key: hex::encode(&public_key),
            private_key: encrypted,
        };
        self.write_keystore(|_| {
            self.put_key(stored);
            Ok(())
        })?;
        Ok(public_key)
    }

    /// Get the peer private key bytes for P2P identity (Ed448).
    pub fn get_peer_key(&self) -> Result<Vec<u8>> {
        if let Some((seed, _)) = self.decoded_peer_priv_key()? {
            return Ok(seed);
        }
        let keys = self.stored_keys.read().unwrap();
        let stored = keys
            .get("q-peer-key")
            .ok_or_else(|| QuilError::NotFound("q-peer-key not found".into()))?;
        self.decrypt_private_key(&stored.private_key)
    }

    /// Return the raw public-key bytes for a key id from the keystore (e.g. the
    /// `q-onion-key` sntrup761 public key). Used to PUBLISH the onion key in the
    /// signed PeerInfo so peers can authenticate it before building circuits.
    pub fn get_public_key_bytes_by_id(&self, id: &str) -> Result<Vec<u8>> {
        let map = self.stored_keys.read().unwrap();
        let stored = map
            .get(id)
            .ok_or_else(|| QuilError::NotFound(format!("no key with id {:?}", id)))?;
        hex::decode(&stored.public_key)
            .map_err(|e| QuilError::Crypto(format!("invalid public key hex: {}", e)))
    }

    /// Decrypt and return the raw secret-key bytes for an agreement / KEM key id
    /// (e.g. `q-onion-key`, an sntrup761 key with no `Signer`). Used by the onion
    /// relay to decapsulate CREATE cells with its onion secret.
    pub fn get_secret_key_bytes_by_id(&self, id: &str) -> Result<Vec<u8>> {
        let stored = {
            let map = self.stored_keys.read().unwrap();
            map.get(id)
                .cloned()
                .ok_or_else(|| QuilError::NotFound(format!("no key with id {:?}", id)))?
        };
        self.decrypt_private_key(&stored.private_key)
    }

    /// Decrypt and return a signer for a specific key id from the
    /// keystore. Disambiguates entries that share a `KeyType` (e.g.
    /// multiple Ed448 keys), which `get_signer(KeyType)` cannot.
    pub fn get_signer_by_id(&self, id: &str) -> Result<Box<dyn Signer>> {
        // Special case: "q-peer-key" comes from config.p2p.peer_priv_key,
        // not the keystore. Mirrors Go's `FileKeyManager.GetSigningKey`
        // at node/keys/file.go:306. Fall back to the keystore lookup
        // only if the config field hasn't been wired up.
        if id == "q-peer-key" {
            if let Some((seed, pub_key)) = self.decoded_peer_priv_key()? {
                let signer = quil_crypto::Ed448Signer::from_bytes(&seed, &pub_key)?;
                return Ok(Box::new(signer));
            }
        }

        let stored = {
            let map = self.stored_keys.read().unwrap();
            map.get(id)
                .cloned()
                .ok_or_else(|| QuilError::NotFound(format!("no key with id {:?}", id)))?
        };

        let private_bytes = self.decrypt_private_key(&stored.private_key)?;
        let public_bytes = hex::decode(&stored.public_key)
            .map_err(|e| QuilError::Crypto(format!("invalid public key hex: {}", e)))?;

        let key_type = match stored.key_type {
            0 => KeyType::Ed448,
            1 => KeyType::X448,
            2 => KeyType::Bls48581G1,
            3 => KeyType::Bls48581G2,
            4 => KeyType::Decaf448,
            8 => KeyType::Falcon512,
            9 => KeyType::Sntrup761,
            _ => {
                return Err(QuilError::Crypto(format!(
                    "unknown key type for id {:?}: {}",
                    id, stored.key_type
                )))
            }
        };

        match key_type {
            KeyType::Bls48581G1 | KeyType::Bls48581G2 => self
                .bls_constructor
                .from_bytes(&private_bytes, &public_bytes),
            KeyType::Ed448 => {
                let pk = if public_bytes.is_empty() {
                    quil_crypto::Ed448Signer::derive_public(&private_bytes)?
                } else {
                    public_bytes
                };
                Ok(Box::new(quil_crypto::Ed448Signer::from_bytes(
                    &private_bytes,
                    &pk,
                )?))
            }
            KeyType::Ed25519 => Ok(Box::new(quil_crypto::Ed25519Signer::from_bytes(
                &private_bytes,
                &public_bytes,
            )?)),
            KeyType::Secp256k1Sha256 => Ok(Box::new(quil_crypto::Secp256k1Signer::sha256(
                &private_bytes,
                &public_bytes,
            )?)),
            KeyType::Secp256k1Sha3 => Ok(Box::new(quil_crypto::Secp256k1Signer::sha3(
                &private_bytes,
                &public_bytes,
            )?)),
            KeyType::Falcon512 => Ok(Box::new(quil_crypto::FalconSigner::from_bytes(
                &private_bytes,
                &public_bytes,
            ))),
            KeyType::X448 | KeyType::Decaf448 | KeyType::Sntrup761 => Err(QuilError::Crypto(
                format!("no signer for agreement-only key type {:?}", key_type),
            )),
        }
    }
}

impl KeyManager for FileKeyManager {
    fn get_proving_key_id(&self) -> &str {
        &self.proving_key_id
    }

    fn get_signer(&self, key_type: KeyType) -> Result<Box<dyn Signer>> {
        let signers = self.signers.read().unwrap();
        match signers.get(&key_type) {
            Some(signer) => {
                let private = signer.private_key().to_vec();
                let public = signer.public_key().to_vec();
                match key_type {
                    KeyType::Bls48581G1 | KeyType::Bls48581G2 => {
                        self.bls_constructor.from_bytes(&private, &public)
                    }
                    KeyType::Ed448 => {
                        let s = quil_crypto::Ed448Signer::from_bytes(&private, &public)?;
                        Ok(Box::new(s))
                    }
                    KeyType::Ed25519 => {
                        let s = quil_crypto::Ed25519Signer::from_bytes(&private, &public)?;
                        Ok(Box::new(s))
                    }
                    KeyType::Secp256k1Sha256 => {
                        let s = quil_crypto::Secp256k1Signer::sha256(&private, &public)?;
                        Ok(Box::new(s))
                    }
                    KeyType::Secp256k1Sha3 => {
                        let s = quil_crypto::Secp256k1Signer::sha3(&private, &public)?;
                        Ok(Box::new(s))
                    }
                    KeyType::Falcon512 => Ok(Box::new(quil_crypto::FalconSigner::from_bytes(
                        &private, &public,
                    ))),
                    KeyType::X448 | KeyType::Decaf448 | KeyType::Sntrup761 => {
                        Err(QuilError::Crypto(format!(
                            "no signer for agreement-only key type {:?}",
                            key_type
                        )))
                    }
                }
            }
            None => Err(QuilError::NotFound(format!(
                "no key loaded for type {:?}",
                key_type
            ))),
        }
    }

    fn get_public_key(&self, key_type: KeyType) -> Result<Vec<u8>> {
        let signers = self.signers.read().unwrap();
        signers
            .get(&key_type)
            .map(|s| s.public_key().to_vec())
            .ok_or_else(|| QuilError::NotFound(format!("no key for {:?}", key_type)))
    }

    fn get_private_key(&self, key_type: KeyType) -> Result<Vec<u8>> {
        let signers = self.signers.read().unwrap();
        signers
            .get(&key_type)
            .map(|s| s.private_key().to_vec())
            .ok_or_else(|| QuilError::NotFound(format!("no key for {:?}", key_type)))
    }

    fn get_peer_id(&self) -> Result<Vec<u8>> {
        if let Some((_, pub_key)) = self.decoded_peer_priv_key()? {
            return Ok(peer_id_from_ed448(&pub_key));
        }
        let keys = self.stored_keys.read().unwrap();
        let stored = keys
            .get("q-peer-key")
            .ok_or_else(|| QuilError::NotFound("q-peer-key not found".into()))?;
        let public_bytes = hex::decode(&stored.public_key)
            .map_err(|e| QuilError::Crypto(format!("invalid public key: {}", e)))?;
        Ok(peer_id_from_ed448(&public_bytes))
    }
}

/// Derive a peer ID from Ed448 public key bytes (for use without P2P crate).
fn peer_id_from_ed448(public_key: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    // Protobuf: field 1 (varint, tag=0x08, value=4), field 2 (bytes, tag=0x12, len, data)
    let mut proto = Vec::with_capacity(64);
    proto.push(0x08);
    proto.push(4); // KeyType::Ed448
    proto.push(0x12);
    proto.push(public_key.len() as u8);
    proto.extend_from_slice(public_key);

    let hash = Sha256::digest(&proto);

    let mut multihash = Vec::with_capacity(34);
    multihash.push(0x12); // SHA2-256
    multihash.push(0x20); // 32 bytes
    multihash.extend_from_slice(&hash);
    multihash
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use quil_crypto::FalconKeyConstructor;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn tempdir(name: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "quil-keys-test-{}-{}-{}",
            name,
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

    /// Test encryption key: 32 bytes encoded as hex.
    const TEST_KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn bls_constructor() -> Box<dyn BlsConstructor> {
        Box::new(FalconKeyConstructor)
    }

    fn make_manager(name: &str) -> (FileKeyManager, PathBuf) {
        let dir = tempdir(name);
        let keys_path = dir.join("keys.yml");
        let m = FileKeyManager::new(
            keys_path,
            TEST_KEY_HEX,
            "test-key-id".into(),
            bls_constructor(),
        )
        .unwrap();
        (m, dir)
    }

    // =================================================================
    // Constructor
    // =================================================================

    #[test]
    fn constructor_with_empty_path_and_default_key() {
        let dir = tempdir("empty_path_default_key");
        let m = FileKeyManager::new(
            dir.join("nonexistent.yml"),
            "",
            "default".into(),
            bls_constructor(),
        );
        assert!(m.is_ok(), "constructor failed: {:?}", m.err());
        cleanup(&dir);
    }

    #[test]
    fn constructor_with_invalid_hex_is_error() {
        let dir = tempdir("invalid_hex");
        let m = FileKeyManager::new(
            dir.join("keys.yml"),
            "not-valid-hex",
            "id".into(),
            bls_constructor(),
        );
        assert!(m.is_err());
        cleanup(&dir);
    }

    #[test]
    fn constructor_with_wrong_length_key_is_error() {
        let dir = tempdir("wrong_length_key");
        let m = FileKeyManager::new(
            dir.join("keys.yml"),
            "0102030405060708090a0b0c0d0e0f10", // 16 bytes, not 32
            "id".into(),
            bls_constructor(),
        );
        assert!(m.is_err());
        cleanup(&dir);
    }

    #[test]
    fn constructor_stores_proving_key_id() {
        let (m, dir) = make_manager("stores_id");
        assert_eq!(m.get_proving_key_id(), "test-key-id");
        cleanup(&dir);
    }

    /// Records the fields (message included) of every event at its level.
    struct LevelRecorder(
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        tracing::Level,
    );

    impl tracing::Subscriber for LevelRecorder {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Fields(String);
            impl tracing::field::Visit for Fields {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0.push_str(&format!("{}={:?} ", field.name(), value));
                }
            }
            if *event.metadata().level() != self.1 {
                return;
            }
            let mut fields = Fields(String::new());
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields.0);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    pub(crate) fn warns_of(run: impl FnOnce()) -> Vec<String> {
        events_of(tracing::Level::WARN, run)
    }

    fn events_of(level: tracing::Level, run: impl FnOnce()) -> Vec<String> {
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        tracing::subscriber::with_default(LevelRecorder(events.clone(), level), run);
        let recorded = events.lock().unwrap().clone();
        recorded
    }

    /// Two processes share a keystore holding no `q-wallet-key`, each
    /// loaded before either creates it: the first creates it, the second
    /// keeps that key instead of saving one of its own over it.
    #[test]
    fn a_key_another_process_created_is_kept_not_replaced() {
        let (first, dir) = make_manager("agreement_key_once");
        let open = || {
            FileKeyManager::new(
                dir.join("keys.yml"),
                TEST_KEY_HEX,
                "test-key-id".into(),
                bls_constructor(),
            )
            .unwrap()
        };
        let second = open();
        assert!(first.create_agreement_key_once("q-wallet-key", 9).unwrap());
        let created = first.get_public_key_bytes_by_id("q-wallet-key").unwrap();
        let second_created = second.create_agreement_key_once("q-wallet-key", 9).unwrap();
        let held = |m: &FileKeyManager| m.get_public_key_bytes_by_id("q-wallet-key").unwrap();
        assert!(
            !second_created && held(&second) == created && held(&open()) == created,
            "LOST: a second process created q-wallet-key over the first one's"
        );
        // Neither call replaces a key once created.
        assert!(!first.create_agreement_key_once("q-wallet-key", 9).unwrap());
        assert_eq!(held(&open()), created);
    }

    thread_local! {
        /// Set by a test to record, at each keystore write, whether its lock
        /// was held then (see [`in_locked_section`]).
        static LOCK_PROBE: std::cell::RefCell<Option<Vec<bool>>> =
            const { std::cell::RefCell::new(None) };
    }

    thread_local! {
        /// Set by a test to run once where a keystore write first finds the
        /// lock held (see [`on_first_lock_wait`]).
        static LOCK_WAIT_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    thread_local! {
        /// Set by a test to fail each keystore save just before it writes
        /// the file, as a full disk would (see [`before_keystore_write`]).
        static SAVE_FAULT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Called by `save_locked` just before it writes the keystore: fails
    /// the save while [`SAVE_FAULT`] is set.
    pub(crate) fn before_keystore_write() -> Result<()> {
        match SAVE_FAULT.with(|fault| fault.get()) {
            true => Err(QuilError::Crypto(
                "failed to write keystore: no space left (injected)".into(),
            )),
            false => Ok(()),
        }
    }

    /// Called by `lock_keystore` when it first finds the lock held.
    pub(crate) fn on_first_lock_wait() {
        if let Some(hook) = LOCK_WAIT_HOOK.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
    }

    /// Called by `save_locked` before it reads the keystore again: records
    /// whether another open of `lock_path` finds the lock taken.
    pub(crate) fn in_locked_section(lock_path: &Path) {
        LOCK_PROBE.with(|probe| {
            if let Some(seen) = probe.borrow_mut().as_mut() {
                let held = std::fs::File::open(lock_path)
                    .map(|f| matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)))
                    .unwrap_or(false);
                seen.push(held);
            }
        });
    }

    /// qclient creates `q-wallet-key` in a keystore a node (or another
    /// qclient run) loaded earlier; that process then creates and deletes
    /// a key of its own. Its saves keep the wallet key, and its deletion
    /// holds.
    #[test]
    fn a_save_keeps_a_key_another_process_created_since_the_load() {
        let (wallet, dir) = make_manager("save_keeps_other_key");
        let node = reopen(&dir);
        assert!(
            node.public_key_by_id("q-wallet-key").unwrap().is_none(),
            "premise: the second process loaded before q-wallet-key existed"
        );
        wallet.create_agreement_key("q-wallet-key", 9).unwrap();
        let created = wallet.get_public_key_bytes_by_id("q-wallet-key").unwrap();
        node.create_signing_key("q-extra-key", 4).unwrap();
        node.delete_key("q-extra-key").unwrap();
        let on_disk = reopen(&dir);
        assert_eq!(
            on_disk.public_key_by_id("q-wallet-key").unwrap(),
            Some(created),
            "LOST: a process that loaded the keystore earlier saved over q-wallet-key"
        );
        assert!(
            on_disk.public_key_by_id("q-extra-key").unwrap().is_none(),
            "a deleted key stays deleted"
        );
        cleanup(&dir);
    }

    /// A key another process replaced after this one loaded (a prover-key
    /// upgrade, a wallet key deleted and created again) is never reverted
    /// by this process's save, nor taken back from its own stale copy.
    #[test]
    fn a_save_never_reverts_a_key_another_process_replaced() {
        let (first, dir) = make_manager("save_never_reverts");
        first.create_agreement_key("q-wallet-key", 9).unwrap();
        let stale = reopen(&dir);
        first.delete_key("q-wallet-key").unwrap();
        first.create_agreement_key("q-wallet-key", 9).unwrap();
        let replaced = first.get_public_key_bytes_by_id("q-wallet-key").unwrap();
        assert_ne!(
            stale.get_public_key_bytes_by_id("q-wallet-key").unwrap(),
            replaced,
            "premise: the second process holds the earlier key"
        );
        stale.create_signing_key("q-extra-key", 4).unwrap();
        assert_eq!(
            reopen(&dir)
                .get_public_key_bytes_by_id("q-wallet-key")
                .unwrap(),
            replaced,
            "LOST: a save wrote back a stale copy of a key another process replaced"
        );
        assert!(!stale.create_agreement_key_once("q-wallet-key", 9).unwrap());
        assert_eq!(
            stale.get_public_key_bytes_by_id("q-wallet-key").unwrap(),
            replaced,
            "LOST: the check kept its stale copy over the keystore's key"
        );
        cleanup(&dir);
    }

    /// While another process holds the keystore lock (a suspended qclient,
    /// for one), a write waits a bounded time, then fails naming the lock
    /// and leaves the keystore as it was.
    #[test]
    fn a_held_keystore_lock_bounds_the_wait_and_names_its_path() {
        let (m, dir) = make_manager("held_keystore_lock");
        m.create_agreement_key("q-view-key", 4).unwrap();
        let lock_path = dir.join("keys.yml.lock");
        let holder = std::fs::File::open(&lock_path).unwrap();
        holder.lock().unwrap();
        let before = std::fs::read(dir.join("keys.yml")).unwrap();
        let started = Instant::now();
        let result = m.create_signing_key("q-extra-key", 4);
        let waited = started.elapsed();
        let error = match result {
            Ok(_) => panic!("UNLOCKED: a keystore write went ahead under another process's lock"),
            Err(e) => e.to_string(),
        };
        assert!(error.contains(lock_path.to_str().unwrap()), "{error}");
        assert!(waited >= KEYSTORE_LOCK_WAIT, "gave up after {waited:?}");
        assert_eq!(std::fs::read(dir.join("keys.yml")).unwrap(), before);
        drop(holder);
        m.create_signing_key("q-extra-key", 4).unwrap();
        assert!(reopen(&dir)
            .public_key_by_id("q-extra-key")
            .unwrap()
            .is_some());
        cleanup(&dir);
    }

    /// A write that cannot take the keystore lock (another process holds
    /// it past the wait) changes nothing in this manager: its keys and
    /// signers stay those it had, and a later save writes none of what the
    /// refused writes would have.
    #[test]
    fn a_write_refused_the_keystore_lock_changes_no_key() {
        let (m, dir) = make_manager("refused_lock_changes_nothing");
        let kept = m.create_signing_key("q-kept-key", 0).unwrap();
        let ids = |m: &FileKeyManager| {
            let mut ids: Vec<_> = m.list_keys().into_iter().map(|k| k.id).collect();
            ids.sort();
            ids
        };
        let before = ids(&m);
        let holder = std::fs::File::open(dir.join("keys.yml.lock")).unwrap();
        holder.lock().unwrap();
        let refused = [
            ("create_bls_key", m.create_bls_key("q-bls-key").map(drop)),
            (
                "an Ed448 create",
                m.create_signing_key("q-ed-key", 0).map(drop),
            ),
            (
                "import_signing_key",
                m.import_signing_key("q-kept-key", 0, &[7u8; 57]).map(drop),
            ),
            ("delete_key", m.delete_key("q-kept-key").map(drop)),
        ];
        drop(holder);
        for (name, result) in refused {
            assert!(result.is_err(), "premise: {name} waited out the held lock");
        }
        let held = (
            ids(&m),
            m.public_key_by_id("q-kept-key").unwrap(),
            m.get_signer(KeyType::Bls48581G1).is_ok(),
        );
        assert_eq!(
            held,
            (before, Some(kept.clone()), false),
            "DIVERGED: writes refused the keystore lock changed this manager's keys"
        );
        m.create_agreement_key("q-view-key", 4).unwrap();
        let file = reopen(&dir);
        assert_eq!(
            (ids(&file), file.public_key_by_id("q-kept-key").unwrap(),),
            (
                vec!["q-kept-key".to_string(), "q-view-key".to_string()],
                Some(kept)
            ),
            "DIVERGED: a later save wrote what writes refused the lock had changed"
        );
        cleanup(&dir);
    }

    /// A write whose save fails after it took the lock and changed this
    /// manager's keys (a full disk) changes nothing in this manager: no key
    /// it created, replaced, upgraded or deleted, nor a signer it made, is
    /// used afterwards, and a later save writes none of them.
    #[test]
    fn a_write_whose_save_fails_changes_no_key() {
        let (m, dir) = make_manager("failed_save_changes_nothing");
        let kept = m.create_signing_key("q-kept-key", 0).unwrap();
        // A prover key of an earlier release, which ensure_standard_keys
        // upgrades.
        m.import_signing_key(PROVER_KEY_ID, 2, &[5; 32]).unwrap();
        let state = |m: &FileKeyManager| {
            m.list_keys()
                .into_iter()
                .map(|k| (k.id, k.key_type, k.public_key))
                .collect::<Vec<_>>()
        };
        let signers = |m: &FileKeyManager| {
            (
                m.get_signer(KeyType::Bls48581G1).is_ok(),
                m.get_public_key(KeyType::Falcon512).is_ok(),
            )
        };
        let before = state(&m);
        assert_eq!(
            signers(&m),
            (false, false),
            "premise: no BLS or Falcon signer"
        );
        SAVE_FAULT.with(|fault| fault.set(true));
        let failed = [
            (
                "create_agreement_key_once",
                m.create_agreement_key_once("q-wallet-key", 9).map(drop),
            ),
            ("create_bls_key", m.create_bls_key("q-bls-key").map(drop)),
            (
                "an Ed448 create",
                m.create_signing_key("q-ed-key", 0).map(drop),
            ),
            (
                "import_signing_key",
                m.import_signing_key("q-kept-key", 0, &[7u8; 57]).map(drop),
            ),
            ("delete_key", m.delete_key("q-kept-key").map(drop)),
            ("the prover key upgrade", m.ensure_standard_keys()),
        ];
        SAVE_FAULT.with(|fault| fault.set(false));
        for (name, result) in &failed {
            assert!(result.is_err(), "premise: the save of {name} failed");
        }
        assert_eq!(
            (state(&m), signers(&m)),
            (before.clone(), (false, false)),
            "UNSAVED: writes whose save failed changed this manager's keys or signers"
        );
        m.create_agreement_key("q-view-key", 4).unwrap();
        let mut expected: Vec<String> = before.iter().map(|k| k.0.clone()).collect();
        expected.push("q-view-key".into());
        expected.sort();
        let file = reopen(&dir);
        let ids: Vec<String> = state(&file).into_iter().map(|k| k.0).collect();
        assert_eq!(
            (ids, file.public_key_by_id("q-kept-key").unwrap()),
            (expected, Some(kept)),
            "UNSAVED: a later save wrote what writes whose save failed had changed"
        );
        cleanup(&dir);
    }

    /// Every write path holds the keystore lock while it reads the file
    /// again, merges and writes it.
    #[test]
    fn every_keystore_write_holds_its_lock() {
        let (m, dir) = make_manager("writes_hold_lock");
        LOCK_PROBE.with(|probe| *probe.borrow_mut() = Some(Vec::new()));
        m.ensure_standard_keys().unwrap();
        m.create_bls_key("bls-key").unwrap();
        m.create_falcon_key("falcon-key").unwrap();
        m.create_agreement_key("agreement-key", 4).unwrap();
        assert!(m.create_agreement_key_once("q-wallet-key", 9).unwrap());
        m.create_signing_key("ed448-key", 0).unwrap();
        m.import_signing_key("imported-key", 0, &[7u8; 57]).unwrap();
        assert!(m.delete_key("imported-key").unwrap());
        let seen = LOCK_PROBE.with(|probe| probe.borrow_mut().take().unwrap());
        assert_eq!(seen.len(), 13, "keystore writes seen");
        assert!(
            seen.iter().all(|&held| held),
            "UNLOCKED: {} of {} keystore writes ran without the lock",
            seen.iter().filter(|&&held| !held).count(),
            seen.len()
        );
        cleanup(&dir);
    }

    /// A write that finds the keystore lock held waits; once the other
    /// process releases it, the write goes ahead and logs that it waited.
    #[test]
    fn a_write_waiting_on_the_keystore_lock_goes_ahead_once_it_is_released() {
        let (m, dir) = make_manager("released_keystore_lock");
        m.create_agreement_key("q-view-key", 4).unwrap();
        let holder = std::fs::File::open(dir.join("keys.yml.lock")).unwrap();
        holder.lock().unwrap();
        LOCK_WAIT_HOOK.with(|hook| *hook.borrow_mut() = Some(Box::new(move || drop(holder))));
        let mut result = None;
        let infos = events_of(tracing::Level::INFO, || {
            result = Some(m.create_signing_key("q-extra-key", 4));
        });
        let released = LOCK_WAIT_HOOK.with(|hook| hook.borrow_mut().take().is_none());
        assert!(
            released,
            "UNLOCKED: the write never waited on the lock another process held"
        );
        result.unwrap().unwrap();
        assert!(
            infos
                .iter()
                .any(|i| i.contains("keystore lock released by the other process")),
            "{infos:?}"
        );
        assert!(reopen(&dir)
            .public_key_by_id("q-extra-key")
            .unwrap()
            .is_some());
        cleanup(&dir);
    }

    /// Two processes load a keystore whose prover key is of the older BLS
    /// type, and the first upgrades it. The second, upgrading after, takes
    /// the first one's new key instead of replacing it with its own.
    #[test]
    fn a_key_another_process_upgraded_since_the_load_is_not_upgraded_again() {
        let (first, dir) = make_manager("upgraded_by_another");
        first.create_bls_key("q-prover-key").unwrap();
        let second = reopen(&dir);
        first.ensure_standard_keys().unwrap();
        let upgraded = first.get_public_key_bytes_by_id("q-prover-key").unwrap();
        let loaded = second.list_keys();
        assert!(
            loaded
                .iter()
                .any(|k| k.id == "q-prover-key" && k.key_type == 2),
            "premise: the second process loaded the BLS key"
        );
        second.ensure_standard_keys().unwrap();
        let on_disk = reopen(&dir);
        assert_eq!(
            on_disk.get_public_key_bytes_by_id("q-prover-key").unwrap(),
            upgraded,
            "LOST: a process that loaded the keystore earlier upgraded the prover key \
             again, replacing the other one's"
        );
        assert_eq!(
            second.get_public_key(KeyType::Falcon512).unwrap(),
            upgraded,
            "the second process signs with the keystore's prover key"
        );
        assert!(
            on_disk
                .public_key_by_id("q-prover-key-legacy-bls48581-2")
                .unwrap()
                .is_none(),
            "the old key is kept once"
        );
        cleanup(&dir);
    }

    /// While this process held the keystore loaded, another one kept a
    /// legacy entry under the id this process's upgrade would take first.
    /// The upgrade keeps that entry and keeps its own old key under the
    /// next free id.
    #[test]
    fn an_upgrade_keeps_a_legacy_key_another_process_saved_since_the_load() {
        let (first, dir) = make_manager("legacy_saved_by_another");
        first.create_bls_key("q-prover-key").unwrap();
        let ours = first.get_public_key_bytes_by_id("q-prover-key").unwrap();
        let second = reopen(&dir);
        first
            .create_bls_key("q-prover-key-legacy-bls48581")
            .unwrap();
        let theirs = first
            .get_public_key_bytes_by_id("q-prover-key-legacy-bls48581")
            .unwrap();
        assert!(
            second
                .public_key_by_id("q-prover-key-legacy-bls48581")
                .unwrap()
                .is_none(),
            "premise: the second process loaded before the legacy entry existed"
        );
        second.ensure_standard_keys().unwrap();
        let on_disk = reopen(&dir);
        assert_eq!(
            on_disk
                .public_key_by_id("q-prover-key-legacy-bls48581")
                .unwrap(),
            Some(theirs),
            "LOST: an upgrade saved over a legacy key another process kept"
        );
        assert_eq!(
            on_disk
                .public_key_by_id("q-prover-key-legacy-bls48581-2")
                .unwrap(),
            Some(ours),
            "the upgraded key is kept under the next free id"
        );
        cleanup(&dir);
    }

    /// Whether this process runs as root, read from a file it creates in
    /// `dir`.
    #[cfg(unix)]
    fn running_as_root(dir: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        let probe = dir.join("probe");
        std::fs::write(&probe, b"").unwrap();
        let root = std::fs::metadata(&probe).unwrap().uid() == 0;
        std::fs::remove_file(&probe).unwrap();
        root
    }

    /// `sudo qclient token ...` on the node's keystore: the keystore lock a
    /// root save creates there is the node user's, as the keystore stays
    /// theirs, so the node and a plain qclient can still write it.
    #[cfg(unix)]
    #[test]
    fn a_root_save_leaves_the_keystore_lock_its_directorys_owners() {
        use std::os::unix::fs::{chown, MetadataExt};
        const NOBODY: u32 = 65_534;
        let (node, dir) = make_manager("root_save_lock_owner");
        if !running_as_root(&dir) {
            println!("skipped: only root can give a file another owner");
            cleanup(&dir);
            return;
        }
        println!("REACH root-owner keystore-lock");
        node.create_agreement_key("q-view-key", 4).unwrap();
        std::fs::remove_file(dir.join("keys.yml.lock")).unwrap();
        chown(&dir, Some(NOBODY), Some(NOBODY)).unwrap();
        chown(dir.join("keys.yml"), Some(NOBODY), Some(NOBODY)).unwrap();
        let qclient = reopen(&dir);
        assert!(qclient
            .create_agreement_key_once("q-wallet-key", 9)
            .unwrap());
        let owner = |name: &str| {
            let meta = std::fs::metadata(dir.join(name)).unwrap();
            (meta.uid(), meta.gid())
        };
        assert_eq!(
            owner("keys.yml.lock"),
            (NOBODY, NOBODY),
            "OWNER: a root save left keys.yml.lock root's, refusing the node user"
        );
        assert_eq!(owner("keys.yml"), (NOBODY, NOBODY));
        cleanup(&dir);
    }

    #[test]
    fn creating_the_prover_key_warns_of_a_new_prover_identity() {
        let (m, dir) = make_manager("new_prover_identity_warn");
        let keys_path = dir.join("keys.yml");

        let warns = warns_of(|| m.ensure_standard_keys().unwrap());
        let new_identity: Vec<_> = warns
            .iter()
            .filter(|w| w.contains("new prover identity"))
            .collect();
        assert_eq!(
            new_identity.len(),
            1,
            "one warn per created prover key: {warns:?}"
        );
        assert!(
            new_identity[0].contains(&keys_path.display().to_string()),
            "{warns:?}"
        );
        assert!(new_identity[0].contains("seniority"), "{warns:?}");

        // Reloading the keystore keeps the identity and stays silent.
        let reloaded = FileKeyManager::new(
            keys_path,
            TEST_KEY_HEX,
            "test-key-id".into(),
            bls_constructor(),
        )
        .unwrap();
        let warns = warns_of(|| reloaded.ensure_standard_keys().unwrap());
        assert!(
            !warns.iter().any(|w| w.contains("new prover identity")),
            "a loaded prover key is no new identity: {warns:?}"
        );
        cleanup(&dir);
    }

    /// A prover key whose save fails is no new identity: nothing warns of
    /// one until a save holds it, and then once.
    #[test]
    fn a_prover_key_whose_save_fails_warns_of_no_new_identity() {
        let (m, dir) = make_manager("unsaved_prover_identity");
        let new_identity = |warns: &[String]| {
            warns
                .iter()
                .filter(|w| w.contains("new prover identity"))
                .count()
        };
        SAVE_FAULT.with(|fault| fault.set(true));
        let mut failed = None;
        let warns = warns_of(|| failed = Some(m.ensure_standard_keys()));
        SAVE_FAULT.with(|fault| fault.set(false));
        assert!(
            failed.is_some_and(|result| result.is_err()),
            "premise: the prover key's save failed"
        );
        assert_eq!(
            new_identity(&warns),
            0,
            "WARNED: a prover key whose save failed was announced as a new identity: {warns:?}"
        );
        let warns = warns_of(|| m.ensure_standard_keys().unwrap());
        assert_eq!(new_identity(&warns), 1, "{warns:?}");
        cleanup(&dir);
    }

    #[test]
    fn ensure_standard_keys_upgrades_stale_bls_prover_key_to_falcon() {
        let (m, dir) = make_manager("prover_key_type_upgrade");

        // Simulate an old keystore: a type-2 (BLS48581) `q-prover-key`.
        m.create_bls_key("q-prover-key").unwrap();
        let old = m
            .list_keys()
            .into_iter()
            .find(|k| k.id == "q-prover-key")
            .unwrap();
        assert_eq!(
            old.key_type, 2,
            "precondition: old prover key is BLS type 2"
        );
        let old_pub = old.public_key.clone();

        // Type-aware migration.
        m.ensure_standard_keys().unwrap();
        let after = m.list_keys();

        // 1. `q-prover-key` is upgraded to Falcon-512 (type 8), fresh material.
        let prover = after.iter().find(|k| k.id == "q-prover-key").unwrap();
        assert_eq!(prover.key_type, 8, "prover key upgraded to Falcon-512");
        assert_ne!(
            prover.public_key, old_pub,
            "a fresh Falcon key was generated"
        );

        // 2. The old BLS key is PRESERVED, never lost.
        let legacy = after
            .iter()
            .find(|k| k.id == "q-prover-key-legacy-bls48581")
            .expect("old BLS key preserved as legacy entry");
        assert_eq!(legacy.key_type, 2);
        assert_eq!(legacy.public_key, old_pub, "legacy key material unchanged");

        // 3. The Falcon prover signer slot is now populated (the bug this fixes:
        //    presence-only checks left it empty and the node couldn't sign).
        assert!(
            m.get_public_key(KeyType::Falcon512).is_ok(),
            "Falcon prover signer must be available after migration"
        );

        // 4. Idempotent: a second run neither duplicates the legacy entry nor
        //    rotates the prover key again.
        m.ensure_standard_keys().unwrap();
        let again = m.list_keys();
        let legacy_count = again
            .iter()
            .filter(|k| k.id.starts_with("q-prover-key-legacy"))
            .count();
        assert_eq!(
            legacy_count, 1,
            "re-run must not duplicate the legacy entry"
        );
        let prover2 = again.iter().find(|k| k.id == "q-prover-key").unwrap();
        assert_eq!(prover2.key_type, 8);
        assert_eq!(
            prover2.public_key, prover.public_key,
            "prover key must be stable across re-runs"
        );

        cleanup(&dir);
    }

    // =================================================================
    // AES-GCM round-trip
    // =================================================================

    #[test]
    fn encrypt_decrypt_round_trip_short_payload() {
        let (m, dir) = make_manager("round_trip_short");
        let plaintext = b"hello world";
        let encrypted_hex = m.encrypt_private_key(plaintext).unwrap();
        let encrypted_bytes = hex::decode(&encrypted_hex).unwrap();
        // At minimum: 12-byte IV + plaintext + 16-byte AES-GCM tag.
        assert!(
            encrypted_bytes.len() >= 12 + plaintext.len() + 16,
            "encrypted output too short: {} bytes",
            encrypted_bytes.len()
        );
        let decrypted = m.decrypt_private_key(&encrypted_hex).unwrap();
        assert_eq!(decrypted, plaintext);
        cleanup(&dir);
    }

    #[test]
    fn encrypt_decrypt_round_trip_large_payload() {
        let (m, dir) = make_manager("round_trip_large");
        let plaintext: Vec<u8> = (0..=255u8).collect();
        let encrypted_hex = m.encrypt_private_key(&plaintext).unwrap();
        let decrypted = m.decrypt_private_key(&encrypted_hex).unwrap();
        assert_eq!(decrypted, plaintext);
        cleanup(&dir);
    }

    #[test]
    fn encrypt_twice_produces_different_ciphertexts_due_to_random_nonce() {
        let (m, dir) = make_manager("random_nonce");
        let plaintext = b"same-input";
        let c1 = m.encrypt_private_key(plaintext).unwrap();
        let c2 = m.encrypt_private_key(plaintext).unwrap();
        assert_ne!(c1, c2);
        assert_eq!(m.decrypt_private_key(&c1).unwrap(), plaintext);
        assert_eq!(m.decrypt_private_key(&c2).unwrap(), plaintext);
        cleanup(&dir);
    }

    #[test]
    fn decrypt_with_invalid_hex_errors() {
        let (m, dir) = make_manager("decrypt_invalid_hex");
        let err = m.decrypt_private_key("not-hex").unwrap_err();
        assert!(matches!(err, QuilError::Crypto(_)));
        cleanup(&dir);
    }

    #[test]
    fn decrypt_too_short_errors() {
        let (m, dir) = make_manager("decrypt_too_short");
        let err = m.decrypt_private_key("0102030405060708").unwrap_err();
        assert!(matches!(err, QuilError::Crypto(_)));
        cleanup(&dir);
    }

    #[test]
    fn decrypt_with_wrong_key_errors() {
        let dir = tempdir("wrong_key_decrypt");
        let m_a = FileKeyManager::new(
            dir.join("a.yml"),
            TEST_KEY_HEX,
            "a".into(),
            bls_constructor(),
        )
        .unwrap();
        let other_key = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
        let m_b = FileKeyManager::new(dir.join("b.yml"), other_key, "b".into(), bls_constructor())
            .unwrap();

        let plaintext = b"confidential";
        let encrypted = m_a.encrypt_private_key(plaintext).unwrap();
        let err = m_b.decrypt_private_key(&encrypted).unwrap_err();
        assert!(matches!(err, QuilError::Crypto(_)));
        cleanup(&dir);
    }

    // =================================================================
    // BLS key creation and persistence
    // =================================================================

    #[test]
    fn create_bls_key_persists_to_disk() {
        let (m, dir) = make_manager("create_bls_persists");
        let pubkey = m.create_bls_key("my-bls-key").unwrap();
        assert!(!pubkey.is_empty());
        assert!(m.keys_path.exists());

        let loaded_pub = m.get_public_key(KeyType::Bls48581G2).unwrap();
        assert_eq!(loaded_pub, pubkey);

        cleanup(&dir);
    }

    #[test]
    fn consensus_identity_is_the_prover_key() {
        let (m, dir) = make_manager("consensus_is_prover");
        m.ensure_standard_keys().unwrap();

        // Prover and consensus roles share ONE Falcon-512 key: there is no
        // separate `q-consensus-key`, and the type-keyed Falcon slot resolves
        // to the proving key.
        let prover = m
            .get_signer_by_id("q-prover-key")
            .unwrap()
            .public_key()
            .to_vec();
        assert_eq!(prover.len(), 897);
        assert!(
            m.get_signer_by_id("q-consensus-key").is_err(),
            "no separate consensus key must be generated"
        );
        let type_pub = m.get_public_key(KeyType::Falcon512).unwrap();
        assert_eq!(
            type_pub, prover,
            "consensus identity (Falcon slot) == prover key"
        );

        // Survives a reload from disk deterministically.
        let m2 = FileKeyManager::new(
            m.keys_path.clone(),
            TEST_KEY_HEX,
            "test-key-id".into(),
            bls_constructor(),
        )
        .unwrap();
        assert_eq!(m2.get_public_key(KeyType::Falcon512).unwrap(), prover);

        cleanup(&dir);
    }

    #[test]
    fn create_bls_key_and_reload_from_disk_preserves_identity() {
        let dir = tempdir("reload_from_disk");
        let keys_path = dir.join("keys.yml");

        let pubkey = {
            let m = FileKeyManager::new(
                keys_path.clone(),
                TEST_KEY_HEX,
                "reload-test".into(),
                bls_constructor(),
            )
            .unwrap();
            m.create_bls_key("my-bls-key").unwrap()
        };

        let m2 = FileKeyManager::new(
            keys_path,
            TEST_KEY_HEX,
            "reload-test".into(),
            bls_constructor(),
        )
        .unwrap();
        let pubkey2 = m2.get_public_key(KeyType::Bls48581G2).unwrap();
        assert_eq!(pubkey, pubkey2, "reloaded public key must match");

        let priv_bytes = m2.get_private_key(KeyType::Bls48581G2).unwrap();
        assert!(!priv_bytes.is_empty());

        cleanup(&dir);
    }

    #[test]
    fn get_signer_returns_functional_signer_after_create() {
        let (m, dir) = make_manager("functional_signer");
        m.create_bls_key("sign-test").unwrap();
        let signer = m.get_signer(KeyType::Bls48581G2).unwrap();
        let sig = signer.sign_with_domain(b"test-message", b"domain").unwrap();
        assert!(!sig.is_empty());
        cleanup(&dir);
    }

    #[test]
    fn get_signer_for_missing_key_type_errors() {
        let (m, dir) = make_manager("missing_key_type");
        match m.get_signer(KeyType::Ed448) {
            Ok(_) => panic!("expected NotFound for missing key"),
            Err(QuilError::NotFound(_)) => {}
            Err(e) => panic!("expected NotFound, got {:?}", e),
        }
        cleanup(&dir);
    }

    #[test]
    fn create_bls_key_writes_atomically_via_tmp_rename() {
        let (m, dir) = make_manager("atomic_write");
        m.create_bls_key("atomic").unwrap();
        let tmp_path = m.keys_path.with_extension("tmp");
        assert!(
            !tmp_path.exists(),
            "temp file should have been renamed away"
        );
        assert!(m.keys_path.exists());
        cleanup(&dir);
    }

    /// A keystore directory created by a save is accessible by its owner
    /// only.
    #[cfg(unix)]
    #[test]
    fn a_created_keystore_dir_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir("private_keystore_dir");
        let keys_path = dir.join("node").join("keys.yml");
        let m = FileKeyManager::new(
            keys_path.clone(),
            TEST_KEY_HEX,
            "test-key-id".into(),
            bls_constructor(),
        )
        .unwrap();
        m.ensure_standard_keys().unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.join("node")), 0o700);
        assert_eq!(mode(&keys_path), 0o600);
        cleanup(&dir);
    }

    #[test]
    fn create_bls_key_produces_valid_signatures_cross_verified() {
        let (m, dir) = make_manager("cross_verify");
        let pubkey = m.create_bls_key("verify-test").unwrap();
        let signer = m.get_signer(KeyType::Bls48581G2).unwrap();
        let message = b"cross-verification-message";
        let domain = b"test-domain";
        let sig = signer.sign_with_domain(message, domain).unwrap();

        let verifier = FalconKeyConstructor;
        assert!(verifier.verify_signature_raw(&pubkey, &sig, message, domain));
        assert!(!verifier.verify_signature_raw(&pubkey, &sig, b"tampered", domain));

        cleanup(&dir);
    }

    // =================================================================
    // Keystore loading edge cases
    // =================================================================

    #[test]
    fn load_corrupted_yaml_returns_error() {
        let dir = tempdir("corrupted_yaml");
        let keys_path = dir.join("keys.yml");
        std::fs::write(&keys_path, "this: is: not: valid: yaml:").unwrap();
        let result = FileKeyManager::new(keys_path, TEST_KEY_HEX, "id".into(), bls_constructor());
        assert!(result.is_err());
        cleanup(&dir);
    }

    // =================================================================
    // Peer ID derivation
    // =================================================================

    #[test]
    fn peer_id_from_ed448_is_34_bytes_multihash() {
        let fake_pub = vec![0xAAu8; 57];
        let pid = peer_id_from_ed448(&fake_pub);
        assert_eq!(pid.len(), 34);
        assert_eq!(pid[0], 0x12); // SHA2-256 multihash code
        assert_eq!(pid[1], 0x20); // 32-byte digest length
    }

    #[test]
    fn peer_id_from_ed448_is_deterministic() {
        let pub_key = vec![0x42u8; 57];
        let pid1 = peer_id_from_ed448(&pub_key);
        let pid2 = peer_id_from_ed448(&pub_key);
        assert_eq!(pid1, pid2);
    }

    #[test]
    fn peer_id_from_ed448_different_inputs_yield_different_outputs() {
        let a = vec![0x01u8; 57];
        let b = vec![0x02u8; 57];
        assert_ne!(peer_id_from_ed448(&a), peer_id_from_ed448(&b));
    }

    #[test]
    fn peer_id_from_ed448_handles_empty_public_key() {
        let pid = peer_id_from_ed448(&[]);
        assert_eq!(pid.len(), 34);
    }

    #[test]
    fn get_peer_id_without_q_peer_key_errors() {
        let (m, dir) = make_manager("no_peer_key");
        let err = m.get_peer_id().unwrap_err();
        assert!(matches!(err, QuilError::NotFound(_)));
        cleanup(&dir);
    }

    // =================================================================
    // Stored key serialization
    // =================================================================

    #[test]
    fn stored_key_yaml_round_trip() {
        let original = StoredKey {
            id: "test-id".into(),
            key_type: 3,
            public_key: "deadbeef".into(),
            private_key: "cafebabe".into(),
        };
        let yaml = serde_yaml::to_string(&original).unwrap();
        let parsed: StoredKey = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(parsed.id, original.id);
        assert_eq!(parsed.key_type, original.key_type);
        assert_eq!(parsed.public_key, original.public_key);
        assert_eq!(parsed.private_key, original.private_key);
    }

    /// A stored private key is never printed: without a configured
    /// encryption key it is encrypted under a publicly known one.
    #[test]
    fn a_stored_private_key_never_reaches_debug_output() {
        let key = StoredKey {
            id: "q-prover-key".into(),
            key_type: 8,
            public_key: "deadbeef".into(),
            private_key: "5eed".repeat(16),
        };
        let shown = format!("{key:?}");
        if shown.contains(&key.private_key) {
            panic!("VULNERABLE: a stored private key is printed by Debug");
        }
        assert!(
            shown.contains("q-prover-key") && shown.contains("deadbeef"),
            "Debug no longer shows the other fields: {shown}"
        );
    }

    #[test]
    fn stored_key_uses_serde_renames_for_compat() {
        let k = StoredKey {
            id: "x".into(),
            key_type: 3,
            public_key: "pk".into(),
            private_key: "sk".into(),
        };
        let yaml = serde_yaml::to_string(&k).unwrap();
        // Match Go's JSON field shapes.
        assert!(yaml.contains("publicKey"), "yaml: {}", yaml);
        assert!(yaml.contains("privateKey"), "yaml: {}", yaml);
        assert!(yaml.contains("type:"), "yaml: {}", yaml);
    }

    // =================================================================
    // Go keys.yml compatibility
    // =================================================================

    /// Test that the Rust FileKeyManager can load a keys.yml file
    /// produced by the Go node.
    ///
    /// Go creates prover keys with KeyTypeBLS48581G1 (type: 2) while
    /// Rust historically used KeyTypeBLS48581G2 (type: 3). Both map
    /// to the same underlying BLS48-581 implementation.
    ///
    /// The Go YAML format (from gopkg.in/yaml.v2 serializing
    /// map[string]keys.Key with ByteString hex encoding) looks like:
    ///
    /// ```yaml
    /// q-prover-key:
    /// id: q-prover-key
    /// type: 2
    /// privateKey: <hex of [12-byte IV][AES-GCM ciphertext]>
    /// publicKey: <hex of raw public key>
    /// ```
    #[test]
    fn load_go_format_keys_yml_with_bls_g1_type() {
        // Step 1: Generate a real BLS key pair and encrypt the private
        // key using Rust (the AES-256-GCM scheme is identical).
        let bls = FalconKeyConstructor;
        let (signer, _pop_key) = bls.new_key().unwrap();
        let private_bytes = signer.private_key().to_vec();
        let public_bytes = signer.public_key().to_vec();

        let dir = tempdir("go_compat");
        let keys_path = dir.join("keys.yml");

        // We need a temporary manager just to access encrypt_private_key.
        let tmp_mgr = FileKeyManager::new(
            dir.join("tmp.yml"),
            TEST_KEY_HEX,
            "tmp".into(),
            bls_constructor(),
        )
        .unwrap();

        let encrypted_hex = tmp_mgr.encrypt_private_key(&private_bytes).unwrap();
        let public_hex = hex::encode(&public_bytes);

        // Step 2: Write a Go-formatted keys.yml.
        //
        // Go's yaml.v2 serializes map[string]Key as:
        //   <map-key>:
        //     id: <string>
        //     type: <int>
        //     privateKey: <hex>
        //     publicKey: <hex>
        //
        // Critical difference: type is 2 (BLS48581G1), not 3.
        let go_yaml = format!(
            r#"q-prover-key:
  id: q-prover-key
  type: 2
  privateKey: {encrypted}
  publicKey: {public}
"#,
            encrypted = encrypted_hex,
            public = public_hex,
        );

        std::fs::write(&keys_path, &go_yaml).unwrap();

        // Step 3: Load the file with a fresh FileKeyManager.
        let mgr = FileKeyManager::new(
            keys_path,
            TEST_KEY_HEX,
            "q-prover-key".into(),
            bls_constructor(),
        )
        .unwrap();

        // Step 4: Verify the key is accessible via BOTH G1 and G2.
        let loaded_pub_g1 = mgr.get_public_key(KeyType::Bls48581G1).unwrap();
        assert_eq!(
            loaded_pub_g1, public_bytes,
            "public key via Bls48581G1 must match"
        );

        let loaded_pub_g2 = mgr.get_public_key(KeyType::Bls48581G2).unwrap();
        assert_eq!(
            loaded_pub_g2, public_bytes,
            "public key via Bls48581G2 must match"
        );

        // Step 5: Verify the signer works (can sign and verify).
        let signer_g2 = mgr.get_signer(KeyType::Bls48581G2).unwrap();
        let message = b"go-compat-test-message";
        let domain = b"test-domain";
        let sig = signer_g2.sign_with_domain(message, domain).unwrap();
        assert!(
            bls.verify_signature_raw(&public_bytes, &sig, message, domain),
            "signature from Go-loaded key must verify"
        );

        let signer_g1 = mgr.get_signer(KeyType::Bls48581G1).unwrap();
        let sig_g1 = signer_g1.sign_with_domain(message, domain).unwrap();
        assert!(
            bls.verify_signature_raw(&public_bytes, &sig_g1, message, domain),
            "signature from Go-loaded key via G1 must verify"
        );

        cleanup(&dir);
    }

    /// Test that a Go-formatted keystore with multiple keys (prover +
    /// agreement keys) can be loaded. Go creates:
    /// - q-prover-key with type 2 (BLS48581G1)
    /// - q-onion-key with type 1 (X448)
    /// - q-view-key with type 4 (Decaf448)
    #[test]
    fn load_go_format_multi_key_keystore() {
        let dir = tempdir("go_multi_key");
        let keys_path = dir.join("keys.yml");

        let tmp_mgr = FileKeyManager::new(
            dir.join("tmp.yml"),
            TEST_KEY_HEX,
            "tmp".into(),
            bls_constructor(),
        )
        .unwrap();

        // Generate a BLS key for the prover entry.
        let bls = FalconKeyConstructor;
        let (signer, _) = bls.new_key().unwrap();
        let prover_priv_enc = tmp_mgr.encrypt_private_key(signer.private_key()).unwrap();
        let prover_pub = hex::encode(signer.public_key());

        // Fake agreement keys (we just need valid encrypted blobs).
        let fake_priv = vec![0xABu8; 57];
        let fake_pub = hex::encode(&vec![0xCDu8; 57]);
        let onion_enc = tmp_mgr.encrypt_private_key(&fake_priv).unwrap();
        let view_enc = tmp_mgr.encrypt_private_key(&fake_priv).unwrap();

        let go_yaml = format!(
            r#"q-onion-key:
  id: q-onion-key
  type: 1
  privateKey: {onion_enc}
  publicKey: {fake_pub}
q-prover-key:
  id: q-prover-key
  type: 2
  privateKey: {prover_enc}
  publicKey: {prover_pub}
q-view-key:
  id: q-view-key
  type: 4
  privateKey: {view_enc}
  publicKey: {fake_pub}
"#,
            onion_enc = onion_enc,
            prover_enc = prover_priv_enc,
            prover_pub = prover_pub,
            view_enc = view_enc,
            fake_pub = fake_pub,
        );

        std::fs::write(&keys_path, &go_yaml).unwrap();

        let mgr = FileKeyManager::new(
            keys_path,
            TEST_KEY_HEX,
            "q-prover-key".into(),
            bls_constructor(),
        )
        .unwrap();

        // The prover key (type 2) must be loadable.
        let pub_bytes = mgr.get_public_key(KeyType::Bls48581G2).unwrap();
        assert_eq!(pub_bytes, signer.public_key());

        // Non-BLS keys are skipped by load_signer (expected), but the
        // stored_keys map should contain all three entries.
        let keys = mgr.stored_keys.read().unwrap();
        assert!(keys.contains_key("q-prover-key"), "missing q-prover-key");
        assert!(keys.contains_key("q-onion-key"), "missing q-onion-key");
        assert!(keys.contains_key("q-view-key"), "missing q-view-key");

        cleanup(&dir);
    }

    // =================================================================
    // Keys that do not decrypt
    // =================================================================

    /// A second, different keystore encryption key.
    const OTHER_KEY_HEX: &str = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";

    #[test]
    fn a_prover_key_that_does_not_decrypt_is_not_replaced() {
        let (m, dir) = make_manager("undecryptable_prover_key");
        let keys_path = dir.join("keys.yml");
        m.ensure_standard_keys().unwrap();
        let before = std::fs::read(&keys_path).unwrap();

        // The same keystore opened with a changed encryptionKey.
        let reopened = FileKeyManager::new(
            keys_path.clone(),
            OTHER_KEY_HEX,
            "test-key-id".into(),
            bls_constructor(),
        )
        .unwrap();
        let err = reopened
            .ensure_standard_keys()
            .expect_err("an undecryptable prover key must not be replaced")
            .to_string();

        assert!(err.contains("q-prover-key does not decrypt"), "{err}");
        assert!(err.contains(&keys_path.display().to_string()), "{err}");
        assert_eq!(
            std::fs::read(&keys_path).unwrap(),
            before,
            "keystore left unchanged"
        );
        assert!(
            !reopened
                .list_keys()
                .iter()
                .any(|k| k.id.starts_with("q-prover-key-legacy")),
            "no legacy entry for a key that was not replaced"
        );
        cleanup(&dir);
    }

    #[test]
    fn a_prover_key_that_decrypts_but_does_not_decode_is_regenerated() {
        let (m, dir) = make_manager("undecodable_prover_key");
        let keys_path = dir.join("keys.yml");
        let private_key = m.encrypt_private_key(&[7u8; 64]).unwrap();
        std::fs::write(
            &keys_path,
            format!(
                "q-prover-key:\n  id: q-prover-key\n  type: 8\n  publicKey: {}\n  \
                 privateKey: {}\n",
                hex::encode([9u8; 897]),
                private_key
            ),
        )
        .unwrap();

        let reopened = FileKeyManager::new(
            keys_path,
            TEST_KEY_HEX,
            "test-key-id".into(),
            bls_constructor(),
        )
        .unwrap();
        reopened.ensure_standard_keys().unwrap();

        let keys = reopened.list_keys();
        let prover = keys.iter().find(|k| k.id == "q-prover-key").unwrap();
        assert_eq!(prover.key_type, 8);
        assert_ne!(
            prover.public_key,
            vec![9u8; 897],
            "a fresh Falcon key was generated"
        );
        assert!(
            keys.iter().any(|k| k.id == "q-prover-key-legacy-falcon512"),
            "the undecodable key is preserved as a legacy entry"
        );
        cleanup(&dir);
    }

    // =================================================================
    // The node signer is the q-prover-key entry
    // =================================================================

    fn reopen(dir: &Path) -> FileKeyManager {
        FileKeyManager::new(
            dir.join("keys.yml"),
            TEST_KEY_HEX,
            "test-key-id".into(),
            bls_constructor(),
        )
        .unwrap()
    }

    /// A type-8 entry that decrypts but does not decode as a Falcon key.
    fn undecodable_falcon_entry(m: &FileKeyManager, id: &str, seed: u8) -> StoredKey {
        StoredKey {
            id: id.to_string(),
            key_type: 8,
            public_key: hex::encode([seed; 897]),
            private_key: m.encrypt_private_key(&[seed; 64]).unwrap(),
        }
    }

    fn store(m: &FileKeyManager, entries: &[StoredKey]) {
        m.write_keystore(|_| {
            for entry in entries {
                m.put_key(entry.clone());
            }
            Ok(())
        })
        .unwrap();
    }

    // `load_from_file` walks a HashMap whose order changes from one load to
    // the next, so each check below repeats the load: an order-dependent
    // signer slot fails at least one of the 32 loads.
    const LOADS: usize = 32;

    #[test]
    fn an_undecodable_legacy_entry_never_displaces_the_prover_key() {
        let (m, dir) = make_manager("legacy_beside_prover");
        let prover_pub = m.create_falcon_key("q-prover-key").unwrap();
        store(
            &m,
            &[undecodable_falcon_entry(
                &m,
                "q-prover-key-legacy-falcon512",
                9,
            )],
        );

        for load in 0..LOADS {
            let loaded = reopen(&dir);
            assert_eq!(
                loaded.get_public_key(KeyType::Falcon512).unwrap(),
                prover_pub,
                "load {load}: the signer must be the q-prover-key"
            );
            loaded.ensure_standard_keys().unwrap();
            assert_eq!(
                loaded.get_public_key(KeyType::Falcon512).unwrap(),
                prover_pub,
                "load {load}: a usable q-prover-key must never be replaced"
            );
        }
        cleanup(&dir);
    }

    #[test]
    fn a_second_falcon_key_never_becomes_the_node_signer() {
        let (m, dir) = make_manager("second_falcon_key");
        let prover_pub = m.create_falcon_key("q-prover-key").unwrap();
        let other_pub = m.create_signing_key("operator-falcon", 8).unwrap();
        assert_ne!(other_pub, prover_pub);
        assert_eq!(
            m.get_public_key(KeyType::Falcon512).unwrap(),
            prover_pub,
            "creating another Falcon key keeps the node signer"
        );

        for load in 0..LOADS {
            let loaded = reopen(&dir);
            assert_eq!(
                loaded.get_public_key(KeyType::Falcon512).unwrap(),
                prover_pub,
                "load {load}: the signer must be the q-prover-key"
            );
        }
        let by_id = reopen(&dir).get_signer_by_id("operator-falcon").unwrap();
        assert_eq!(
            by_id.public_key().to_vec(),
            other_pub,
            "the other key stays usable by id"
        );
        cleanup(&dir);
    }

    #[test]
    fn an_existing_legacy_entry_never_drops_the_replaced_prover_key() {
        let (m, dir) = make_manager("legacy_id_taken");
        let earlier = undecodable_falcon_entry(&m, "q-prover-key-legacy-falcon512", 5);
        let undecodable = undecodable_falcon_entry(&m, "q-prover-key", 9);
        store(&m, &[earlier.clone(), undecodable.clone()]);

        let loaded = reopen(&dir);
        loaded.ensure_standard_keys().unwrap();

        let on_disk = reopen(&dir);
        let keys = on_disk.stored_keys.read().unwrap();
        assert_eq!(
            keys["q-prover-key-legacy-falcon512"].private_key, earlier.private_key,
            "the earlier legacy entry is untouched"
        );
        let preserved = keys
            .get("q-prover-key-legacy-falcon512-2")
            .expect("the replaced prover key is preserved under a free legacy id");
        assert_eq!(preserved.private_key, undecodable.private_key);
        assert_ne!(keys["q-prover-key"].private_key, undecodable.private_key);
        cleanup(&dir);
    }

    /// The keystore holds every private key of the node: it is written
    /// readable by its owner only, also over a keystore others could read,
    /// and leaves no temporary file.
    #[cfg(unix)]
    #[test]
    fn reproduces_world_readable_keystore() {
        use std::os::unix::fs::PermissionsExt;
        let check = |path: &Path| {
            let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                let whom = if mode & 0o004 != 0 {
                    "world-readable"
                } else {
                    "group-readable"
                };
                panic!("keys.yml written with mode {mode:04o} ({whom})");
            }
        };
        let (m, dir) = make_manager("private_keystore");
        m.ensure_standard_keys().unwrap();
        check(&m.keys_path);

        std::fs::set_permissions(&m.keys_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        m.create_falcon_key("another-key").unwrap();
        check(&m.keys_path);
        let names: Vec<_> = std::fs::read_dir(m.keys_path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(names.is_empty(), "no temporary file is left: {names:?}");
        cleanup(&dir);
    }
}
