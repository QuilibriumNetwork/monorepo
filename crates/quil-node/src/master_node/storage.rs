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

pub(crate) fn init(
    config: &quil_config::Config,
    archive_mode: bool,
) -> anyhow::Result<StorageHandles> {
    // ---------------------------------------------------------------
    // 1. Open database
    // ---------------------------------------------------------------
    let db_path = if config.db.path.is_empty() {
        PathBuf::from(".config/store")
    } else {
        PathBuf::from(&config.db.path)
    };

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
    // One-time boot compaction of the pending-shard-change keyspace: drop the
    // deletion tombstones accumulated over the chain's life (create+delete of a
    // pending change on every split/merge/leave at E+2, plus reset/fork churn).
    // `all_pending_shard_changes` range-scans this prefix EVERY frame on the
    // materialize hot path, and the uncompacted tombstones make it cost seconds
    // even with 0 live entries. Cheap (2-byte prefix). A damaged block it
    // reads stops the store's writes, so the node does not start on it.
    shards_store_concrete.compact_pending_changes()?;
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
}
