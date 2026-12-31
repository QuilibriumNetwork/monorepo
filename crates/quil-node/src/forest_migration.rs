//! `--migrate-db`: convert the node's existing KZG state into the JMT
//! forest **in place** — the forest is written into the same RocksDB under
//! `quil_store::FOREST_NAMESPACE` (a reserved prefix disjoint from every
//! hypergraph key), so the migrated DB carries both the legacy data and the
//! forest. The runtime then gates the forest commitment path on
//! `RocksHypergraphStore::has_forest_data()`, so only a migrated DB switches
//! off KZG. The heavy lifting lives in `quil_forest_migrate`; this is the CLI
//! glue that opens the stores, guards against a double migration, and reports.

use std::path::Path;

use quil_types::store::ClockStore;

#[cfg(test)]
mod tests;

/// Migrate the DB at `target` (empty → `config.db.path`) in place by adding
/// the JMT forest under `FOREST_NAMESPACE`.
pub fn run_migrate_db(target: &Path, config: &quil_config::Config) -> anyhow::Result<()> {
    let path = if target.as_os_str().is_empty() {
        config.db.path.clone()
    } else {
        target.to_string_lossy().into_owned()
    };
    if path.is_empty() {
        anyhow::bail!("no database path given and config.db.path is empty");
    }

    ensure_store_exists(Path::new(&path))?;
    println!("=== Migrating KZG state → JMT forest (in place) ===");
    println!("database (rocksdb): {path}");

    let db = quil_store::RocksDb::open(Path::new(&path))
        .map_err(|e| anyhow::anyhow!("open rocksdb {path}: {e}"))?;
    let inner = db.inner();
    let clock = quil_store::RocksClockStore::new(inner.clone());
    let hg = quil_store::RocksHypergraphStore::new(inner.clone());
    // Source each app's shard set from the shards store so a DB whose apps have
    // already split (non-uniformly) migrates onto the correct sub-shard structure
    // — not the hardcoded QUIL=64/else=1 default.
    let shards_store = quil_store::RocksShardsStore::new(inner.clone());

    // Idempotency guard: a DB that already carries forest data is already
    // migrated — re-running would double-commit at fresh versions. One a killed
    // run left is a part of a forest: it goes, and the store is converted anew.
    if hg.forest_conversion_unfinished()? {
        println!("an earlier run did not finish: removing its partial forest and converting again");
        hg.clear_forest_data()?;
    } else if hg.has_forest_data() {
        println!("forest data already present — DB is already migrated; nothing to do");
        return Ok(());
    }

    let head_n = clock
        .get_latest_global_clock_frame()
        .ok()
        .and_then(|f| f.header.as_ref().map(|h| h.frame_number))
        .unwrap_or(0);
    println!("head frame: {head_n}");

    let worker = is_worker_store(&inner, &clock)?;
    if worker {
        println!("this is a worker's store: its shards are read from its state rows");
        crate::legacy_migration::remove_worker_receipt(&db)?;
    }
    if crate::master_node::worker_manager::holds_hypergraph_state(&inner) {
        convert_state(&db, &hg, &shards_store, worker, head_n, config)?;
    } else {
        // Nothing to convert, and a receipt alone would be state without a
        // forest.
        println!("the store holds no hypergraph state — nothing to convert");
    }

    // Seed the durable GLOBAL materialized cursor to the head the forest was
    // built at. The migrated forest reflects state THROUGH `head_n`; without
    // recording the cursor it stays at 0, and the in-order materializer then asks
    // for frame 1 — which a mid-chain-migrated archive no longer holds — and
    // stalls forever at the fork, freezing the prover root and every downstream
    // frame. (The state-jump used to set this as a side effect, but archives stop
    // state-jumping once head passes `STATE_JUMP_MAX_FRAME`.) Monotonic — a no-op
    // if a higher cursor is already recorded.
    if head_n > 0 {
        clock
            .put_global_materialized_cursor(head_n)
            .map_err(|e| anyhow::anyhow!("seed materialized cursor: {e}"))?;
        println!("materialized cursor seeded to head frame {head_n}");
    }
    hg.finish_forest_conversion()?;

    println!("=== migration complete ===");
    Ok(())
}

/// Fail unless `path` holds a store. Opening a path that holds none, as a
/// mistyped one, creates an empty store there, on which a one-time command
/// finds nothing to do and reports success.
pub(crate) fn ensure_store_exists(path: &Path) -> anyhow::Result<()> {
    // Every RocksDB store has this file from its creation on.
    anyhow::ensure!(
        path.join("CURRENT").is_file(),
        "no store at {}: nothing was changed; check the path",
        path.display()
    );
    Ok(())
}

/// Fail a node's start on a store whose conversion was stopped midway: it
/// would commit GLOBAL state to a forest that lacks part of it.
pub(crate) fn ensure_conversion_finished(
    hg: &quil_store::RocksHypergraphStore,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !hg.forest_conversion_unfinished()?,
        "a --migrate-db run on this store did not finish, so its state forest is incomplete; run \
         --migrate-db on the store again, which starts the conversion over, then start the node"
    );
    Ok(())
}

/// `--discard-worker-state`: drop the application state of the worker's store
/// at `path` when `--migrate-db` refuses it. The worker keeps its frames, its
/// cursors and its votes, and each shard is recorded as one whose state was
/// dropped, which its engine takes again from the shard's committee.
pub fn run_discard_worker_state(path: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        !path.as_os_str().is_empty(),
        "name the worker's store: --discard-worker-state <path>"
    );
    ensure_store_exists(path)?;
    let db = quil_store::RocksDb::open(path)
        .map_err(|e| anyhow::anyhow!("open rocksdb {}: {e}", path.display()))?;
    let inner = db.inner();
    let hg = quil_store::RocksHypergraphStore::new(inner.clone());
    anyhow::ensure!(
        is_worker_store(&inner, &quil_store::RocksClockStore::new(inner.clone()))?,
        "nothing discarded: this is a master's store, or a worker's that does not say so"
    );
    anyhow::ensure!(
        !hg.has_forest_data(),
        "nothing discarded: this store has its state forest, so its worker can use it"
    );
    if !crate::master_node::worker_manager::holds_hypergraph_state(&inner) {
        println!("the store holds no application state; nothing to discard");
        return Ok(());
    }
    let lineages = quil_engine::worker_payload_eviction::lineages(&inner)?;
    let records: Vec<_> = lineages
        .iter()
        .map(|(filter, cursor)| {
            (
                quil_store::encoding::app_lineage_dropped_key(filter),
                cursor.to_be_bytes().to_vec(),
            )
        })
        .collect();
    hg.discard_application_state(&records)?;
    println!(
        "discarded the application state of {} shards; the worker takes it again from each \
         shard's committee when it starts",
        lineages.len()
    );
    Ok(())
}

/// Whether this is a worker's own store, not a master's: a worker process
/// marks its store as keeping GLOBAL headers only when it opens it, and a
/// thread worker's store holds no GLOBAL frame.
fn is_worker_store(
    db: &quil_forest::CoordinatedDb,
    clock: &quil_store::RocksClockStore,
) -> anyhow::Result<bool> {
    // Unread, it would have a worker's store converted as a master's.
    let boundary = clock
        .global_requests_boundary()
        .map_err(|e| anyhow::anyhow!("read which GLOBAL request bodies the store keeps: {e}"))?;
    if boundary == Some(u64::MAX) {
        return Ok(true);
    }
    for index in [
        quil_store::encoding::clock_global_latest_index(),
        quil_store::encoding::clock_global_earliest_index(),
    ] {
        if db
            .get(index)
            .map_err(|e| anyhow::anyhow!("read the GLOBAL frame index: {e}"))?
            .is_some()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Convert the coins and build the forest of a store that holds state and has
/// no forest. A conversion that fails, or that converts nothing, leaves no
/// forest row: the store would read as migrated, and its node would run on an
/// empty forest.
fn convert_state(
    db: &quil_store::RocksDb,
    hg: &quil_store::RocksHypergraphStore,
    shards_store: &quil_store::RocksShardsStore,
    worker: bool,
    head_n: u64,
    config: &quil_config::Config,
) -> anyhow::Result<()> {
    if !worker {
        // Before any write: this may be a worker's store that does not say so.
        let indexed = quil_forest_migrate::indexed_shard_keys(hg, head_n)?;
        let held = hg
            .state_shard_keys()
            .map_err(|e| anyhow::anyhow!("list the shards with state: {e}"))?;
        let missed = held.iter().filter(|key| !indexed.contains(key)).count();
        if missed == held.len() {
            anyhow::bail!(
                "NOT migrated: the store holds state, but its GLOBAL frames up to {head_n} name \
                 no shard of it. If it is a worker's store, start that worker once with this \
                 version, which marks the store as a worker's, stop it, and run --migrate-db again"
            );
        }
        if missed > 0 {
            println!(
                "WARNING: {missed} of {} applications with state are named by no GLOBAL frame up \
                 to {head_n} and are not converted",
                held.len()
            );
        }
    }

    // Step 1 — legacy coins FIRST. The forest is content-addressed over the live
    // vertex set, so the verenc→transparent conversion (which also removes the
    // verenc originals) MUST run before the tree is built, or the forest would
    // encode the old blobs and double-count. Idempotent: a no-op if already done.
    println!("--- converting legacy verenc coins → transparent (pre-forest) ---");
    let converted = if worker {
        Some(crate::legacy_migration::convert_worker_legacy_coins_in_place(db)?)
    } else {
        crate::legacy_migration::convert_legacy_coins_in_place(db)?
    };
    match converted {
        Some(summary) => println!(
            "converted {} legacy verenc coins → transparent entries (total value moved: {})",
            summary.migrated, summary.total_amount
        ),
        None => println!("legacy coins already converted (shadow root present) — skipping"),
    }

    // Step 2 — build the JMT forest over the now-transparent state.
    println!("--- building JMT forest ---");
    hg.begin_forest_conversion()?;
    let report = if worker {
        quil_forest_migrate::run_worker_conversion_in_place(
            hg,
            config.p2p.network == 0,
            |done, total| {
                println!("  applications: {done} of {total}");
                #[cfg(test)]
                tests::converted(done);
            },
        )
    } else {
        quil_forest_migrate::run_conversion_in_place_with_shards(hg, shards_store, 0, head_n)
    }
    .map_err(|e| anyhow::anyhow!("forest conversion failed: {e}"))
    .and_then(|report| {
        anyhow::ensure!(
            report.shards > 0,
            "NOT migrated: the store holds hypergraph rows but no vertex to convert, so its \
             state is incomplete; restore it from a backup"
        );
        Ok(report)
    });
    let report = match report {
        Ok(report) => report,
        Err(error) => {
            hg.clear_forest_data()
                .and_then(|()| hg.finish_forest_conversion())
                .map_err(|e| anyhow::anyhow!("{error}; its partial forest was not removed: {e}"))?;
            return Err(error);
        }
    };

    println!(
        "converted {} shards across {} apps; {} global trees written",
        report.shards,
        report.apps,
        report.global_roots.len()
    );
    for (idx, root) in &report.global_roots {
        println!("  global[{idx:#04x}] root = {}", hex::encode(root));
    }
    Ok(())
}
