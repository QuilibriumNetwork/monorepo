//! Shared test utilities for crates that depend on `quil-hypergraph`.
//!
//! Gated behind the `test-utils` feature. Downstream crates enable it via:
//!
//! ```toml
//! [dev-dependencies]
//! quil-hypergraph = { path = "../quil-hypergraph", features = ["test-utils"] }
//! ```

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use quil_types::crypto::{InclusionProver, Multiproof};
use quil_types::error::{QuilError, Result};
use quil_types::store::{
    ChangeRecord, HypergraphStore, Iterator as KvIterator, ShardKey, Transaction,
};

/// A [`quil_forest::BatchTreeReader`] over a source CRDT's forest, calling
/// its `serve_forest_*` methods directly: a sync's source without gRPC
/// (mirrors `quil_rpc::RemoteTreeReader`).
pub struct CrdtTreeReader {
    pub source: Arc<crate::HypergraphCrdt>,
    pub shard_id: Vec<u8>,
    pub phase: usize,
}

impl quil_forest::BatchTreeReader for CrdtTreeReader {}

impl jmt::storage::TreeReader for CrdtTreeReader {
    fn get_node_option(
        &self,
        node_key: &jmt::storage::NodeKey,
    ) -> anyhow::Result<Option<jmt::storage::Node>> {
        let key = borsh::to_vec(node_key)?;
        match self
            .source
            .serve_forest_node(&self.shard_id, self.phase, &key)
        {
            Some(bytes) => Ok(Some(borsh::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    fn get_value_option(
        &self,
        max_version: jmt::Version,
        key_hash: jmt::KeyHash,
    ) -> anyhow::Result<Option<jmt::OwnedValue>> {
        Ok(self
            .source
            .serve_forest_value(&self.shard_id, self.phase, max_version, key_hash.0))
    }

    fn get_rightmost_leaf(
        &self,
    ) -> anyhow::Result<Option<(jmt::storage::NodeKey, jmt::storage::LeafNode)>> {
        // The Merkle-diff sync addresses nodes explicitly.
        Ok(None)
    }
}

/// A no-op transaction that accepts all writes and returns nothing.
pub struct NoopTxn;

impl Transaction for NoopTxn {
    fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn set(&self, _: &[u8], _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn commit(self: Box<Self>) -> Result<()> {
        Ok(())
    }
    fn delete(&self, _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn abort(self: Box<Self>) -> Result<()> {
        Ok(())
    }
    fn new_iter(&self, _: &[u8], _: &[u8]) -> Result<Box<dyn KvIterator>> {
        Err(QuilError::Internal(
            "iterator not supported on in-memory state".into(),
        ))
    }
    fn delete_range(&self, _: &[u8], _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// A write-THROUGH transaction over [`MemStore`]'s shared kv map — so plain
/// key/value writes (`set`/`get`/`delete`), e.g. the persisted size-bucket cache
/// (`SIZE_BUCKETS_KEY`), survive across CRDT instances built on the same store
/// (a simulated restart). Writes land immediately; `commit`/`abort` are no-ops.
pub struct MemTxn {
    kv: Arc<Mutex<HashMap<Vec<u8>, Vec<u8>>>>,
}

impl Transaction for MemTxn {
    fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.kv.lock().unwrap().get(k).cloned())
    }
    fn set(&self, k: &[u8], v: &[u8]) -> Result<()> {
        self.kv.lock().unwrap().insert(k.to_vec(), v.to_vec());
        Ok(())
    }
    fn commit(self: Box<Self>) -> Result<()> {
        Ok(())
    }
    fn delete(&self, k: &[u8]) -> Result<()> {
        self.kv.lock().unwrap().remove(k);
        Ok(())
    }
    fn abort(self: Box<Self>) -> Result<()> {
        Ok(())
    }
    fn new_iter(&self, _: &[u8], _: &[u8]) -> Result<Box<dyn KvIterator>> {
        Err(QuilError::Internal(
            "iterator not supported on in-memory state".into(),
        ))
    }
    fn delete_range(&self, lo: &[u8], hi: &[u8]) -> Result<()> {
        self.kv
            .lock()
            .unwrap()
            .retain(|k, _| k.as_slice() < lo || k.as_slice() >= hi);
        Ok(())
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Minimal in-memory `HypergraphStore` for tests. Stores node and root
/// data in hash maps; all other operations are no-ops.
pub struct MemStore {
    coin_change_resets: Mutex<usize>,
    coin_change_installing: Mutex<std::collections::HashSet<Vec<u8>>>,
    phase_root_clear_failure: Mutex<bool>,
    read_failure_phase: Mutex<Option<String>>,
    read_failure_filter: Mutex<Option<ReadFailure>>,
    commit_setup_failures: Mutex<(bool, bool)>,
    nodes: Mutex<HashMap<String, Vec<u8>>>,
    roots: Mutex<HashMap<String, Vec<u8>>>,
    /// Per-vertex underlying-data keyed by `(scope_prefix, vk)` so
    /// `for_each_vertex_underlying` can hand back the exact original
    /// `vk` bytes without round-tripping them through the debug-format
    /// string keys used by `nodes`.
    per_vertex: Mutex<HashMap<(String, Vec<u8>), Vec<u8>>>,
    /// Plain kv keyspace (the `Transaction` get/set surface), shared so a
    /// transaction and successive CRDT instances on the same store see the same
    /// data — needed to exercise the persisted size-bucket cache.
    kv: Arc<Mutex<HashMap<Vec<u8>, Vec<u8>>>>,
    /// Captures of [`HypergraphStore::capture_tree_snapshot`], counted once
    /// [`Self::capture_snapshots`] turned them on.
    snapshots: Mutex<Option<usize>>,
    /// Takes the captures instead, once [`Self::capture_from`] set it.
    capture_source: Mutex<Option<CaptureSource>>,
}

/// Picks, by key, the underlying-blob reads [`MemStore`] fails.
pub type ReadFailure = Box<dyn FnMut(&[u8]) -> bool + Send>;

type CaptureSource =
    Arc<dyn Fn() -> Result<Option<Arc<dyn quil_types::store::SnapshotReadable>>> + Send + Sync>;

/// A copy of [`MemStore`]'s kv map at its capture.
struct MemSnapshot(HashMap<Vec<u8>, Vec<u8>>);

impl quil_types::store::SnapshotReadable for MemSnapshot {
    fn read_record(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.0.get(key).cloned())
    }

    /// It copies only the kv map: tree blobs read as absent.
    fn load_tree_blob(&self, _: &str, _: &str, _: &ShardKey) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

impl MemStore {
    pub fn new() -> Self {
        Self {
            coin_change_resets: Mutex::new(0),
            coin_change_installing: Mutex::new(std::collections::HashSet::new()),
            phase_root_clear_failure: Mutex::new(false),
            snapshots: Mutex::new(None),
            capture_source: Mutex::new(None),
            read_failure_phase: Mutex::new(None),
            read_failure_filter: Mutex::new(None),
            commit_setup_failures: Mutex::new((false, false)),
            nodes: Mutex::new(HashMap::new()),
            roots: Mutex::new(HashMap::new()),
            per_vertex: Mutex::new(HashMap::new()),
            kv: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn coin_change_resets(&self) -> usize {
        *self.coin_change_resets.lock().unwrap()
    }

    pub fn coin_change_installing(&self) -> bool {
        !self.coin_change_installing.lock().unwrap().is_empty()
    }

    pub fn fail_phase_root_clear(&self, fail: bool) {
        *self.phase_root_clear_failure.lock().unwrap() = fail;
    }

    /// Capture committed snapshots of the kv map; test utility only (a plain
    /// `MemStore` has none, which its other users rely on).
    pub fn capture_snapshots(&self) {
        *self.snapshots.lock().unwrap() = Some(0);
    }

    /// Answer every capture with `source`'s, such as a database's whose
    /// reads the test watches; test utility only.
    pub fn capture_from(
        &self,
        source: impl Fn() -> Result<Option<Arc<dyn quil_types::store::SnapshotReadable>>>
            + Send
            + Sync
            + 'static,
    ) {
        *self.capture_source.lock().unwrap() = Some(Arc::new(source));
    }

    /// Snapshots captured since [`Self::capture_snapshots`].
    pub fn snapshots_captured(&self) -> usize {
        self.snapshots.lock().unwrap().unwrap_or(0)
    }

    /// Inject underlying-blob I/O failures for one phase; test utility only.
    pub fn fail_vertex_reads(&self, phase: Option<&str>) {
        *self.read_failure_phase.lock().unwrap() = phase.map(str::to_owned);
    }

    /// Inject underlying-blob I/O failures for the reads `fail` picks by
    /// key, in either phase, such as only the first of one key; test
    /// utility only.
    pub fn fail_vertex_reads_where(&self, fail: Option<ReadFailure>) {
        *self.read_failure_filter.lock().unwrap() = fail;
    }

    /// Inject transaction-creation or root-read failures before commit staging.
    pub fn fail_commit_setup(&self, transaction: bool, roots: bool) {
        *self.commit_setup_failures.lock().unwrap() = (transaction, roots);
    }

    fn node_key(set: &str, phase: &str, shard: &ShardKey, key: &[u8]) -> String {
        format!("{}/{}/{:?}{:?}/{:?}", set, phase, shard.l1, shard.l2, key)
    }

    fn root_key(set: &str, phase: &str, shard: &ShardKey) -> String {
        format!("root/{}/{}/{:?}{:?}", set, phase, shard.l1, shard.l2)
    }

    fn vertex_scope(set: &str, phase: &str, shard: &ShardKey) -> String {
        format!("{}/{}/{:?}{:?}", set, phase, shard.l1, shard.l2)
    }

    /// Number of tree nodes written to the store (test introspection).
    pub fn node_count(&self) -> usize {
        self.nodes.lock().unwrap().len()
    }

    /// Number of per-vertex underlying blobs written (test introspection).
    pub fn per_vertex_count(&self) -> usize {
        self.per_vertex.lock().unwrap().len()
    }
}

impl HypergraphStore for MemStore {
    fn clear_phase_root_versions(&self, _: &str, _: &str, _: &[u8]) -> Result<usize> {
        if *self.phase_root_clear_failure.lock().unwrap() {
            return Err(QuilError::Store(
                "injected phase index clear failure".into(),
            ));
        }
        Ok(0)
    }

    fn invalidate_coin_changes(&self) -> Result<()> {
        *self.coin_change_resets.lock().unwrap() += 1;
        Ok(())
    }

    fn set_coin_changes_installing(&self, scope: &[u8], installing: bool) -> Result<()> {
        let mut scopes = self.coin_change_installing.lock().unwrap();
        let changed = if installing {
            scopes.insert(scope.to_vec())
        } else {
            scopes.remove(scope)
        };
        if changed {
            self.invalidate_coin_changes()?;
        }
        Ok(())
    }

    fn is_coin_changes_installing(&self, scope: &[u8]) -> Result<bool> {
        Ok(self.coin_change_installing.lock().unwrap().contains(scope))
    }

    fn capture_tree_snapshot(
        &self,
    ) -> Result<Option<Arc<dyn quil_types::store::SnapshotReadable>>> {
        let source = self.capture_source.lock().unwrap().clone();
        if let Some(source) = source {
            return source();
        }
        let mut snapshots = self.snapshots.lock().unwrap();
        let Some(count) = snapshots.as_mut() else {
            return Ok(None);
        };
        *count += 1;
        Ok(Some(Arc::new(MemSnapshot(self.kv.lock().unwrap().clone()))))
    }

    fn new_transaction(&self, _: bool) -> Result<Box<dyn Transaction>> {
        if self.commit_setup_failures.lock().unwrap().0 {
            return Err(QuilError::Store(
                "injected transaction creation failure".into(),
            ));
        }
        Ok(Box::new(MemTxn {
            kv: self.kv.clone(),
        }))
    }
    fn get_node_by_key(
        &self,
        set: &str,
        phase: &str,
        shard: &ShardKey,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let k = Self::node_key(set, phase, shard, key);
        Ok(self.nodes.lock().unwrap().get(&k).cloned())
    }
    fn get_node_by_path(
        &self,
        _: &str,
        _: &str,
        _: &ShardKey,
        _: &[i32],
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn insert_node(
        &self,
        _: &dyn Transaction,
        set: &str,
        phase: &str,
        shard: &ShardKey,
        key: &[u8],
        _: &[i32],
        data: &[u8],
    ) -> Result<()> {
        let k = Self::node_key(set, phase, shard, key);
        self.nodes.lock().unwrap().insert(k, data.to_vec());
        // Non-root inserts also land in the per-vertex map so
        // iteration can recover the original vk bytes.
        if key != [0xFFu8; 32] {
            let scope = Self::vertex_scope(set, phase, shard);
            self.per_vertex
                .lock()
                .unwrap()
                .insert((scope, key.to_vec()), data.to_vec());
        }
        Ok(())
    }
    fn save_root(
        &self,
        _: &dyn Transaction,
        set: &str,
        phase: &str,
        shard: &ShardKey,
        data: &[u8],
    ) -> Result<()> {
        let k = Self::root_key(set, phase, shard);
        self.roots.lock().unwrap().insert(k, data.to_vec());
        Ok(())
    }
    fn delete_node(
        &self,
        _: &dyn Transaction,
        _: &str,
        _: &str,
        _: &ShardKey,
        _: &[u8],
        _: &[i32],
    ) -> Result<()> {
        Ok(())
    }
    fn set_covered_prefix(&self, _: &[i32]) -> Result<()> {
        Ok(())
    }
    fn set_shard_commit(
        &self,
        _: &dyn Transaction,
        _: u64,
        _: &str,
        _: &str,
        _: &[u8],
        _: &[u8],
    ) -> Result<()> {
        Ok(())
    }
    fn get_shard_commit(&self, _: u64, _: &str, _: &str, _: &[u8]) -> Result<Vec<u8>> {
        Ok(vec![])
    }
    fn get_root_commits(&self, _: u64) -> Result<HashMap<ShardKey, Vec<Vec<u8>>>> {
        if self.commit_setup_failures.lock().unwrap().1 {
            return Err(QuilError::Store("injected root read failure".into()));
        }
        Ok(HashMap::new())
    }
    fn load_vertex_underlying_raw(
        &self,
        set: &str,
        phase: &str,
        shard: &ShardKey,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        if self.read_failure_phase.lock().unwrap().as_deref() == Some(phase)
            || self
                .read_failure_filter
                .lock()
                .unwrap()
                .as_mut()
                .is_some_and(|fail| fail(key))
        {
            return Err(QuilError::Store(
                "injected underlying-blob read failure".into(),
            ));
        }
        let k = Self::node_key(set, phase, shard, key);
        Ok(self.nodes.lock().unwrap().get(&k).cloned())
    }
    fn save_vertex_underlying(
        &self,
        _txn: &dyn quil_types::store::Transaction,
        set: &str,
        phase: &str,
        shard: &ShardKey,
        key: &[u8],
        data: &[u8],
    ) -> Result<()> {
        let k = Self::node_key(set, phase, shard, key);
        self.nodes.lock().unwrap().insert(k, data.to_vec());
        let scope = Self::vertex_scope(set, phase, shard);
        self.per_vertex
            .lock()
            .unwrap()
            .insert((scope, key.to_vec()), data.to_vec());
        Ok(())
    }
    /// Only the latest blob is kept, so only a deletion of every version applies.
    fn delete_vertex_underlying_versions_from(
        &self,
        _txn: &dyn Transaction,
        set: &str,
        phase: &str,
        shard: &ShardKey,
        key: &[u8],
        first: u64,
    ) -> Result<()> {
        if first != 0 {
            return Err(QuilError::Internal(
                "this store keeps no blob versions to delete".into(),
            ));
        }
        self.nodes
            .lock()
            .unwrap()
            .remove(&Self::node_key(set, phase, shard, key));
        self.per_vertex
            .lock()
            .unwrap()
            .remove(&(Self::vertex_scope(set, phase, shard), key.to_vec()));
        Ok(())
    }
    fn page_vertex_underlying_fixed(
        &self,
        set: &str,
        phase: &str,
        shard: &ShardKey,
        domain: &[u8; 32],
        after: Option<&[u8; 32]>,
        limits: quil_types::store::VertexPageLimits,
    ) -> Result<quil_types::store::VertexDataPage> {
        let invalid = || {
            quil_types::error::QuilError::InvalidArgument("invalid or oversized vertex page".into())
        };
        if limits.max_entries == 0 || limits.max_bytes < 64 {
            return Err(invalid());
        }
        let retained = limits.max_entries.checked_add(1).ok_or_else(invalid)?;
        let scope = Self::vertex_scope(set, phase, shard);
        let values = self.per_vertex.lock().unwrap();
        let mut selected = std::collections::BTreeMap::new();
        for ((s, key), value) in values.iter() {
            if s != &scope || key.len() != 64 || &key[..32] != domain {
                continue;
            }
            let address: [u8; 32] = key[32..].try_into().unwrap();
            if after.is_some_and(|after| address <= *after) {
                continue;
            }
            selected.insert(address, value);
            if selected.len() > retained {
                selected.pop_last();
            }
        }
        let mut page = quil_types::store::VertexDataPage {
            entries: Vec::new(),
            has_more: false,
        };
        let mut used: usize = 0;
        for (address, value) in selected {
            if page.entries.len() == limits.max_entries {
                page.has_more = true;
                break;
            }
            let next = value
                .len()
                .checked_add(64)
                .and_then(|n| used.checked_add(n));
            if next.is_none_or(|n| n > limits.max_bytes) {
                if page.entries.is_empty() {
                    return Err(invalid());
                }
                page.has_more = true;
                break;
            }
            used = next.unwrap();
            page.entries.push((address, value.clone()));
        }
        Ok(page)
    }

    fn for_each_vertex_underlying(
        &self,
        set: &str,
        phase: &str,
        shard: &ShardKey,
        callback: &mut dyn FnMut(Vec<u8>, Vec<u8>),
    ) -> Result<usize> {
        let scope = Self::vertex_scope(set, phase, shard);
        let mut count = 0usize;
        for ((s, vk), v) in self.per_vertex.lock().unwrap().iter() {
            if s == &scope {
                callback(vk.clone(), v.clone());
                count += 1;
            }
        }
        Ok(count)
    }
    fn apply_snapshot(&self, _: &str) -> Result<()> {
        Ok(())
    }
    fn set_alt_shard_commit(
        &self,
        _: &dyn Transaction,
        _: u64,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<()> {
        Ok(())
    }
    fn get_latest_alt_shard_commit(
        &self,
        _: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
        Ok((vec![], vec![], vec![], vec![]))
    }
    fn range_alt_shard_addresses(&self) -> Result<Vec<Vec<u8>>> {
        Ok(vec![])
    }
    fn reap_old_changesets(&self, _: &dyn Transaction, _: u64) -> Result<()> {
        Ok(())
    }
    fn track_change(
        &self,
        _: &dyn Transaction,
        _: &[u8],
        _: Option<&[u8]>,
        _: u64,
        _: &str,
        _: &str,
        _: &ShardKey,
    ) -> Result<()> {
        Ok(())
    }
    fn get_changes(
        &self,
        _: u64,
        _: u64,
        _: &str,
        _: &str,
        _: &ShardKey,
    ) -> Result<Vec<ChangeRecord>> {
        Ok(vec![])
    }
    fn untrack_change(
        &self,
        _: &dyn Transaction,
        _: &[u8],
        _: u64,
        _: &str,
        _: &str,
        _: &ShardKey,
    ) -> Result<()> {
        Ok(())
    }
}

/// Minimal `InclusionProver` for tests that need a deterministic
/// 64-byte commitment over arbitrary input bytes. Uses the standard
/// library's `DefaultHasher` so the result is stable within a process
/// run; the leading 8 bytes are the hash, the rest is zero-padded.
pub struct StubProver;

impl InclusionProver for StubProver {
    fn commit_raw(&self, data: &[u8], _: u64) -> Result<Vec<u8>> {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();
        data.hash(&mut h);
        let hash = h.finish().to_be_bytes();
        let mut out = vec![0u8; 64];
        out[..8].copy_from_slice(&hash);
        Ok(out)
    }
    fn prove_raw(&self, _: &[u8], _: u64, _: u64) -> Result<Vec<u8>> {
        Ok(vec![0u8; 64])
    }
    fn verify_raw(&self, _: &[u8], _: &[u8], _: u64, _: &[u8], _: u64) -> Result<bool> {
        Ok(true)
    }
    fn prove_multiple(
        &self,
        _: &[&[u8]],
        _: &[&[u8]],
        _: &[u64],
        _: u64,
    ) -> Result<Box<dyn Multiproof>> {
        Err(QuilError::Internal(
            "batch multiproof generation not supported".into(),
        ))
    }
    fn verify_multiple(
        &self,
        _: &[&[u8]],
        _: &[&[u8]],
        _: &[u64],
        _: u64,
        _: &[u8],
        _: &[u8],
    ) -> bool {
        true
    }
}

#[cfg(test)]
mod fixed_vertex_page_tests {
    use super::*;
    #[test]
    fn crdt_fixed_vertex_page_forwarding_preserves_cursor_and_limits() {
        let store = std::sync::Arc::new(MemStore::new());
        let domain = [7; 32];
        let shard = crate::addressing::shard_key_for_location(&crate::addressing::Location {
            app_address: domain,
            data_address: [0; 32],
        });
        let txn = store.new_transaction(false).unwrap();
        for i in (0..3).rev() {
            let mut key = domain.to_vec();
            key.extend_from_slice(&[i; 32]);
            store
                .save_vertex_underlying(txn.as_ref(), "vertex", "adds", &shard, &key, b"row")
                .unwrap();
        }
        let crdt = crate::HypergraphCrdt::new(
            store,
            std::sync::Arc::new(quil_types::crypto::NoopInclusionProver),
        );
        let limits = quil_types::store::VertexPageLimits {
            max_entries: 2,
            max_bytes: 134,
        };
        let first = crdt
            .page_committed_vertex_adds(&domain, None, limits)
            .unwrap();
        assert_eq!(
            first.entries,
            vec![([0; 32], b"row".to_vec()), ([1; 32], b"row".to_vec())]
        );
        assert!(first.has_more);
        let last = crdt
            .page_committed_vertex_adds(&domain, Some(&[1; 32]), limits)
            .unwrap();
        assert_eq!(last.entries, vec![([2; 32], b"row".to_vec())]);
        assert!(!last.has_more);
    }
}
