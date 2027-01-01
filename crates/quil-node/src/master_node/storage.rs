use std::path::PathBuf;
use std::sync::Arc;

use tracing::{info, warn};

pub(crate) struct StorageHandles {
    #[allow(dead_code)]
    pub db_path: PathBuf,
    pub db_arc: Arc<quil_store::RocksDb>,
    pub clock_store: Arc<quil_store::RocksClockStore>,
    pub key_store: Arc<quil_store::RocksKeyStore>,
    pub shards_store: Arc<dyn quil_types::store::ShardsStore>,
    pub hg_store: Arc<quil_store::RocksHypergraphStore>,
}

/// Where the node's store is.
pub(super) fn db_path(config: &quil_config::Config) -> PathBuf {
    if config.db.path.is_empty() {
        PathBuf::from(".config/store")
    } else {
        PathBuf::from(&config.db.path)
    }
}

pub(crate) fn init(
    config: &quil_config::Config,
    archive_mode: bool,
) -> anyhow::Result<StorageHandles> {
    // ---------------------------------------------------------------
    // 1. Open database
    // ---------------------------------------------------------------
    let db_path = db_path(config);

    // Detect the on-disk store format BEFORE we let RocksDB touch the
    // path. The Go node wrote Pebble; the Rust node writes RocksDB.
    // Opening a Pebble dir with RocksDB produces a confusing
    // "Corruption" error far from the real cause.
    //
    // Policy:
    //   - non-archive nodes: wipe & let RocksDB recreate. State is
    //     recoverable from peers via hypersync.
    //   - archive nodes: refuse to wipe — that store is the canonical
    //     copy and must be migrated, not deleted or synced again.
    //     Tell the user how to convert it: `--import-db` copies the
    //     records and builds no forest, so `--migrate-db` follows.
    match quil_store::detect_store_format(&db_path) {
        quil_store::StoreFormat::Pebble => {
            if archive_mode {
                return Err(anyhow::anyhow!(
                    "detected Go-Pebble store at {} but this node is in archive mode — \
                     refusing to open or wipe it. Keep this directory: it is the archive's \
                     canonical copy. Convert it into a new, empty store directory: (1) run a Go \
                     node that has `--export-db` on this store; (2) set this node's `db.path` to the \
                     new directory and run it with `--import-db` on the export; (3) run it with \
                     `--migrate-db` on the new directory, which builds the state forest the import \
                     does not; (4) start it.",
                    db_path.display()
                ));
            }
            warn!(
                path = %db_path.display(),
                "detected legacy Go-Pebble store; wiping for fresh RocksDB init \
                 (non-archive node — state will be re-synced from peers)"
            );
            std::fs::remove_dir_all(&db_path).map_err(|e| {
                anyhow::anyhow!(
                    "failed to wipe legacy Pebble store at {}: {}",
                    db_path.display(),
                    e
                )
            })?;
        }
        quil_store::StoreFormat::Unknown => {
            return Err(anyhow::anyhow!(
                "store path {} exists but is neither RocksDB nor Pebble — \
                 refusing to touch it. Move it aside if you want a clean start.",
                db_path.display()
            ));
        }
        quil_store::StoreFormat::RocksDb | quil_store::StoreFormat::Empty => { /* OK */ }
    }

    std::fs::create_dir_all(&db_path)?;
    let class = quil_store::write_stats::StoreClass::Master;
    let db = if archive_mode {
        quil_store::RocksDb::open_archive_counted_with_coin_changes(
            &db_path,
            class,
            config.db.coin_changes_enabled,
        )?
    } else {
        quil_store::RocksDb::open_counted_with_coin_changes(
            &db_path,
            class,
            config.db.coin_changes_enabled,
        )?
    };
    let db_arc = Arc::new(db);
    db_arc
        .inner()
        .register_store(quil_forest::StoreRole::Master);
    // Off every lock the commit path takes: a canary read a second.
    quil_forest::store_io::start_master(&db_arc.inner());
    quil_store::large_vertex_index::start(&db_arc.inner(), "master".into());
    info!(
        path = %db_path.display(),
        block_cache_mb = db_arc.health().block_cache_capacity / (1024 * 1024),
        "opened database"
    );

    // ---------------------------------------------------------------
    // 2. Create stores
    // ---------------------------------------------------------------
    let clock_store = Arc::new(quil_store::RocksClockStore::new(db_arc.inner()));
    let key_store: Arc<quil_store::RocksKeyStore> =
        Arc::new(quil_store::RocksKeyStore::new(db_arc.inner()));
    // Trait-object handle so the shard_info refresh task (lower in
    // this fn) can hold a `&dyn ShardsStore` for enumerating
    // shard_keys against archives. A second `Arc<dyn ShardsStore>`
    // is built later for the gRPC server's `GetAppShards` handler;
    // both share the same underlying RocksDB column family.
    let shards_store_concrete = quil_store::RocksShardsStore::new(db_arc.inner());
    compact_pending_changes_at_boot(&shards_store_concrete);
    let shards_store: Arc<dyn quil_types::store::ShardsStore> = Arc::new(shards_store_concrete);
    let hg_store = Arc::new(quil_store::RocksHypergraphStore::new(db_arc.inner()));

    // Check latest stored frame
    match clock_store.get_latest_global_frame() {
        Ok(frame) => {
            let frame_num = frame.header.as_ref().map(|h| h.frame_number).unwrap_or(0);
            info!(frame = frame_num, "resuming from stored state");
        }
        Err(_) => {
            info!("no stored frames — will sync from network");
        }
    }

    Ok(StorageHandles {
        db_path,
        db_arc,
        clock_store,
        key_store,
        shards_store,
        hg_store,
    })
}

/// One-time boot compaction of the pending-shard-change keyspace: drop the
/// deletion tombstones accumulated over the chain's life (create+delete of a
/// pending change on every split/merge/leave at E+2, plus reset/fork churn).
/// `all_pending_shard_changes` range-scans this prefix EVERY frame on the
/// materialize hot path, and the uncompacted tombstones make it cost seconds
/// even with 0 live entries. Cheap (2-byte prefix).
///
/// It only speeds that scan: a failed compaction leaves every record as it
/// was, and a read meeting a damaged block fails naming it, never returning
/// a wrong record. So a failure, which the next start meets again where a
/// block is damaged, warns once and the node starts without it. Where the
/// compacted files hold a damaged block, the compaction reads them first
/// and does not start, so the store still writes.
fn compact_pending_changes_at_boot(store: &quil_store::RocksShardsStore) {
    let Err(error) = store.compact_pending_changes() else {
        return;
    };
    let error = quil_forest::storage_health::redact_paths(&error.to_string());
    let shard_filter = "every shard's (the whole pending shard change key range)";
    if quil_forest::storage_health::store_damaged(quil_forest::StoreRole::Master) {
        warn!(
            scope = "this node",
            store = "master",
            shard_filter,
            %error,
            action = "the store block damaged line before this one names the damaged file and the \
                      next step; until then a read of that block fails naming it",
            "boot compaction of the pending shard changes skipped: the master store holds a damaged \
             block, which the compaction would have read and then stopped every write; the node \
             starts with the store writing"
        );
        return;
    }
    warn!(
        scope = "this node",
        store = "master",
        shard_filter,
        %error,
        action = "check the store's health and this node's disk space; where RocksDB stopped the \
                  store, its next write fails naming the cause; otherwise the next start compacts \
                  again",
        "boot compaction of the pending shard changes failed: the node starts without it, and each \
         frame's scan of them stays slow until a compaction succeeds"
    );
}

#[cfg(test)]
mod tests {
    /// An archive's Pebble store is the canonical copy: the refusal leaves it
    /// untouched and names its conversion, never a new sync in its place.
    #[test]
    fn an_archive_is_told_to_convert_its_pebble_store() {
        let dir = tempfile::tempdir().unwrap();
        let options = dir.path().join("OPTIONS-000001");
        std::fs::write(&options, "[Version]\n  pebble_version=0.1\n").unwrap();
        let mut config = quil_config::Config::default();
        config.db.path = dir.path().to_str().unwrap().to_owned();
        let Err(refusal) = super::init(&config, true) else {
            panic!("an archive opened a Pebble store");
        };
        assert!(options.exists(), "the store was touched");
        let refusal = refusal.to_string().replace(&config.db.path, "");
        for advice in ["aside", "sync", "wipe it and"] {
            assert!(
                !refusal.contains(advice),
                "PEBBLE-ADVICE: an archive is told to {advice}: {refusal}"
            );
        }
        let mut rest = refusal.as_str();
        for step in [
            "Keep this directory",
            "--export-db",
            "--import-db",
            "--migrate-db",
            "start it",
        ] {
            let Some((_, after)) = rest.split_once(step) else {
                panic!("PEBBLE-ADVICE: no {step}, or not in its order: {refusal}");
            };
            rest = after;
        }
    }

    use quil_forest::table_damage::{damage_table_file, table_files};
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    const PENDING: u32 = 2_000;

    /// The `n`th pending shard change key ([`super::compact_pending_changes_at_boot`]'s range).
    fn pending_key(n: u32) -> Vec<u8> {
        let mut key = vec![0x0a, 0x01];
        key.extend_from_slice(&n.to_be_bytes());
        key
    }

    /// 100 bytes that do not compress, so the first data block starts the
    /// table file.
    fn value(n: u32) -> Vec<u8> {
        let mut state = u64::from(n).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..100)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    /// A master store at `dir` whose pending shard changes sit in a table
    /// file of their own with a damaged first block, and in a second file
    /// overlapping it, so the boot compaction reads that block.
    fn damaged_pending_changes(dir: &Path) {
        let open = || {
            quil_store::RocksDb::open_counted_with_coin_changes(
                dir,
                quil_store::write_stats::StoreClass::Master,
                false,
            )
            .unwrap()
        };
        let store = open();
        // What the open wrote goes to a file left sound.
        store.inner().flush().unwrap();
        let sound = table_files(dir);
        for n in 0..PENDING {
            store.inner().put(pending_key(n), value(n)).unwrap();
        }
        store.inner().flush().unwrap();
        drop(store);
        let damaged: Vec<_> = table_files(dir)
            .into_iter()
            .filter(|file| !sound.contains(file))
            .collect();
        assert_eq!(damaged.len(), 1, "one file holds the pending changes");
        damage_table_file(&damaged[0]);
        let store = open();
        for n in (0..PENDING).step_by(7) {
            store.inner().put(pending_key(n), b"new").unwrap();
        }
        store.inner().flush().unwrap();
    }

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// The boot compaction of the pending shard changes meets a damaged
    /// block, which every later start meets again: the node skips it, warns
    /// once, naming the error, the range and where to look, and starts with
    /// a master store that still writes.
    #[test]
    fn a_failed_boot_compaction_warns_once_and_the_node_starts() {
        let dir = tempfile::tempdir().unwrap();
        damaged_pending_changes(dir.path());
        let mut config = quil_config::Config::default();
        config.db.path = dir.path().to_str().unwrap().to_owned();
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let started = tracing::subscriber::with_default(subscriber, || super::init(&config, false));
        let lines = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        let handles = match started {
            Ok(handles) => handles,
            Err(error) => panic!("the node starts without the boot compaction: {error:#}"),
        };
        handles
            .db_arc
            .inner()
            .put(pending_key(1), b"after the boot")
            .expect("the master store still writes after the boot");
        assert!(
            quil_forest::storage_health::store_damaged(quil_forest::StoreRole::Master),
            "the damaged block is told: {lines}"
        );
        let warned: Vec<_> = lines
            .lines()
            .filter(|line| line.contains("boot compaction of the pending shard changes skipped"))
            .collect();
        assert!(
            warned.len() == 1
                && [
                    "Corruption",
                    "shard_filter",
                    "damaged block",
                    "store block damaged line"
                ]
                .iter()
                .all(|part| warned[0].contains(part)),
            "the boot warns once, naming the error, the range and where to look: {lines}"
        );
    }
}
