mod activation_wait;
mod archive_ingest_queue;
#[cfg(test)]
mod archive_verify_tests;
#[cfg(test)]
mod engine_start_tests;
mod frame_observations;
pub(crate) mod gossip_frame_store;
mod peer_info_bounds;
mod peer_info_file;
mod seat_certificates;
use std::sync::Arc;

use tracing::{debug, info, warn};

use quil_lifecycle::{ShutdownReason, Supervisor};

pub(crate) mod allocator_and_lifecycle;
pub(crate) mod archive_sync;
#[cfg(feature = "confidential-tokens")]
mod coin_changes;
mod committee_builds;
mod committee_peer_policy;
pub(crate) mod consensus_intake;
mod cw_publish;
pub(crate) mod direct_delivery;
mod disk_writes;
mod drain_raise_watch;
pub(crate) mod engines;
pub(crate) mod frame_pipeline;
pub(crate) mod global_execution;
pub(crate) mod grpc;
pub(crate) mod historical_committees;
mod inline_frames;
#[cfg(test)]
mod inline_frames_tests;
pub(crate) mod keys;
pub(crate) mod message_loop;
pub(crate) mod networking;
pub(crate) mod peer_info_publisher;
pub(crate) mod remote_reads;
pub(crate) mod reward_proofs;
pub(crate) mod runtime_state;
mod seat_concentration;
mod shard_cw_lane;
mod shard_sender;
pub(crate) mod stall_watch;
pub(crate) mod storage;
mod store_latency;
pub(crate) mod worker_manager;

/// How long shutdown waits for the worker threads to stop before the
/// process arms its forced-exit watchdog.
const WORKER_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(15);

/// How often startup asks again for noted snapshots still waiting.
const NOTED_SNAPSHOT_RETRY: std::time::Duration = std::time::Duration::from_secs(5);

/// Request the storage snapshots noted encoding before this start
/// (`ProverPipeline::request_noted_snapshots`) at the frame projected from
/// the stored GLOBAL head, and again as worker stores open, for at most
/// `noted_snapshot_window`; after that each seat's renewal asks as before.
/// Nothing is requested when the stored head is older than a settle period.
async fn request_noted_snapshots(
    pipeline: Arc<quil_engine::prover_pipeline::ProverPipeline>,
    clock: Arc<quil_store::RocksClockStore>,
    token: tokio_util::sync::CancellationToken,
) {
    let deadline =
        tokio::time::Instant::now() + quil_engine::prover_pipeline::noted_snapshot_window();
    let mut requested = std::collections::HashSet::new();
    loop {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as u64);
        let head = clock
            .get_latest_global_frame()
            .ok()
            .and_then(|stored| stored.header);
        let Some(frame) = head.as_ref().and_then(|header| {
            quil_engine::prover_pipeline::startup_frame(
                header.frame_number,
                u64::try_from(header.timestamp).unwrap_or(0),
                now_ms,
            )
        }) else {
            let reason = if head.is_some() {
                "the stored GLOBAL head is older than a settle period"
            } else {
                "no stored GLOBAL head"
            };
            info!(head = head.map_or(0, |header| header.frame_number), reason,
                requested = requested.len(), scope = "local",
                "storage snapshots noted encoding before this start are not requested at the registry \
                 load: each remaining seat's renewal asks for its snapshot as before");
            return;
        };
        let asking = pipeline.clone();
        let done = match tokio::task::spawn_blocking(move || asking.request_noted_snapshots(frame))
            .await
        {
            Ok(done) => done,
            Err(error) => {
                warn!(frame, %error, scope = "local",
                    "storage snapshot requests noted before this start failed: each seat's renewal asks \
                     for its snapshot as before");
                return;
            }
        };
        let new: Vec<String> = done
            .requested
            .iter()
            .filter(|filter| requested.insert((*filter).clone()))
            .map(hex::encode)
            .collect();
        if !new.is_empty() {
            info!(frame, epoch = done.epoch, seats = ?new, waiting = done.waiting.len(), scope = "local",
                reason = "noted encoding before this start",
                "storage snapshots requested at the registry load: their encodes resume now, not at each \
                 seat's first renewal after the start");
        }
        if done.waiting.is_empty() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            info!(frame, epoch = done.epoch, seats = ?done.waiting.iter().map(hex::encode).collect::<Vec<_>>(),
                scope = "local",
                "storage snapshots noted encoding before this start still wait for their worker's store \
                 or GLOBAL's snapshot record: each seat's renewal asks for its snapshot as before");
            return;
        }
        tokio::select! {
            _ = token.cancelled() => return,
            _ = tokio::time::sleep(NOTED_SNAPSHOT_RETRY) => {}
        }
    }
}

/// Whether this node takes part in GLOBAL consensus: archives, and on a
/// localnet every node. Any other node proposes no GLOBAL frames.
pub(crate) fn global_consensus_participant(archive_mode: bool, network: u8) -> bool {
    archive_mode || network == 99
}

/// Pin each mainnet genesis archive's static endpoint (`ip:8340`, an IPv6
/// address bracketed) to the archive's peer id, and return the endpoints.
/// The genesis archive at that address presents this identity on `:8340`
/// as on the mesh; a dial reaching anyone else fails. The pins are per
/// process: the master and each cluster worker process set their own.
pub(crate) fn pin_genesis_archive_endpoints() -> Vec<String> {
    let mut endpoints = Vec::new();
    for (peer_id, ip) in quil_engine::genesis::genesis_archive_static_ips() {
        let Some(endpoint) = crate::util::multiaddr::genesis_archive_endpoint(&ip) else {
            tracing::warn!(
                peer = %peer_id,
                %ip,
                "genesis archive address does not parse; that archive is not dialed"
            );
            continue;
        };
        match peer_id.parse::<quil_p2p::PeerId>() {
            Ok(peer) => {
                if let Err(held) = quil_rpc::archive_client::pin_archive_peer(&endpoint, peer) {
                    tracing::warn!(
                        peer = %peer_id,
                        %endpoint,
                        pinned_to = %held,
                        "genesis archive endpoint is already pinned to another peer; that pin stays"
                    );
                }
            }
            Err(error) => tracing::warn!(
                peer = %peer_id,
                %endpoint,
                %error,
                "genesis archive endpoint has an unreadable peer id; dialed unpinned"
            ),
        }
        endpoints.push(endpoint);
    }
    endpoints
}

/// The archive endpoints this process dials before it learns others: the
/// `configured` ones (`engine.archiveEndpoints`) and, on mainnet, every
/// genesis archive's static endpoint after them. The configured list adds
/// to the built-in one, never replaces it: a node whose own archives fail or
/// lag still reaches the archives the network relies on. An endpoint whose
/// peer is known is pinned to it, the genesis ones first, so no configured
/// entry repoints a genesis archive's endpoint to another peer.
pub(crate) fn seed_archive_endpoints(configured: &[String], network: u8) -> Vec<String> {
    let built_in = if network == 0 {
        pin_genesis_archive_endpoints()
    } else {
        Vec::new()
    };
    let mut endpoints: Vec<String> = Vec::new();
    for raw in configured {
        let Some(endpoint) = crate::util::multiaddr::archive_multiaddr_to_host_port(raw, network)
        else {
            tracing::warn!(
                multiaddr = %raw,
                "skipping invalid engine.archiveEndpoints entry (expected /ip4|ip6|dns4|dns6|dns/.../tcp/PORT)"
            );
            continue;
        };
        // An endpoint that names its peer must answer as that peer.
        if let Some(peer) = crate::util::multiaddr::archive_multiaddr_peer(raw) {
            if let Err(held) = quil_rpc::archive_client::pin_archive_peer(&endpoint, peer) {
                tracing::warn!(
                    multiaddr = %raw,
                    %endpoint,
                    pinned_to = %held,
                    "engine.archiveEndpoints names another peer for an endpoint a built-in archive or an earlier entry pinned; the earlier pin stays"
                );
            }
        }
        if !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    let configured_endpoints = endpoints.len();
    for endpoint in built_in {
        if !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    if !configured.is_empty() {
        info!(
            configured = configured_endpoints,
            built_in = endpoints.len() - configured_endpoints,
            "archive endpoints: engine.archiveEndpoints first, then the network's built-in ones"
        );
    }
    endpoints
}

/// Fill `pool` with [`seed_archive_endpoints`], in that order.
async fn seed_archive_pool(
    pool: &quil_rpc::ArchiveEndpointPool,
    configured: &[String],
    network: u8,
) {
    for endpoint in seed_archive_endpoints(configured, network) {
        pool.add(endpoint).await;
    }
}

pub(crate) async fn start(
    mut sup: Supervisor<anyhow::Error>,
    config: &quil_config::Config,
    config_dir: &std::path::Path,
    archive_mode: bool,
    network: u8,
    metrics_handle: Option<metrics_exporter_prometheus::PrometheusHandle>,
) -> anyhow::Result<ShutdownReason<anyhow::Error>> {
    // Cloneable spawner for fire-and-forget tasks that can't await
    // inline (sync trait impls, gRPC handlers, drain loops). Tasks
    // submitted via this handle surface panics/errors to the
    // supervisor instead of being silently swallowed by bare
    // `tokio::spawn`.
    let detached_spawner = sup.detached_spawner();

    // Pin the epoch length from the network id BEFORE genesis (frame 0) or any
    // frame evaluation. Mainnet keeps 720; testnet/devnet use a short epoch so
    // the join→confirm→activate lifecycle runs in minutes. Every epoch timing
    // rule reads `epoch_length_frames()`, so this one call scales them all.
    crate::consensus_settings::initialize(network);
    if archive_mode {
        quil_execution::enable_archive_execution();
    }
    if network != 0 {
        info!(
            network,
            epoch_length_frames = quil_types::consensus::epoch_length_frames(),
            "testnet epoch length pinned",
        );
    }

    // Check executable readiness before opening stores. All managers clone
    // this client; separate node processes also share its admission file.
    #[cfg(feature = "native-proof")]
    let proof_worker = crate::proof_worker::build_node_worker_as(config, archive_mode)?;
    let storage = storage::init(config, archive_mode)?;
    // Thread workers register their stores with this process's watch too.
    crate::storage_watch::start(&config.db);
    // A master store that stopped writing is reopened by a restart of the
    // process once its disk has room again, or five minutes after a corrupt
    // block (storage_watch::exit_when_store_reopenable).
    sup.run_until_cancelled("store-reopen", |_token| {
        crate::storage_watch::exit_when_store_reopenable(quil_forest::StoreRole::Master)
    });
    let db_arc = storage.db_arc.clone();
    let clock_store = storage.clock_store.clone();
    // Before anything writes a frame.
    if crate::clock_retention::stores_global_headers_only(
        archive_mode,
        network,
        std::env::var("QUIL_STORE_GLOBAL_REQUESTS").ok().as_deref(),
    ) {
        clock_store.strip_global_requests();
    }
    let key_store = storage.key_store.clone();
    let shards_store = storage.shards_store.clone();
    let hg_store = storage.hg_store.clone();
    // The grid is local and in no committed root: log it, so an operator can
    // compare it with other archives' and see a store rewritten while down.
    // Archives only: a regular node executes no GLOBAL frames after genesis,
    // so its stored grid stays the genesis grid and would invite a false
    // comparison.
    if archive_mode {
        quil_execution::global_intrinsic::intrinsic::log_local_shard_grid(
            shards_store.as_ref(),
            None,
        );
    }

    // NOTE: the boot-time `normalize_quil_token_grid` (force QUIL to 64-way) was
    // REMOVED. It was a one-time pebble->rocksdb migration escape (legacy 4096
    // grid → 64), but it ran on EVERY mainnet boot and — exactly as its own doc
    // warned for testnet — clobbered legitimate dynamic splits every restart: the
    // local grid was forced back to 64-way while the CRDT-synced allocations kept
    // their depth-7/10 children, so archives rejected proofs for the (real) deep
    // shards ("address not in current valid-shard set") and provers were evicted.
    // The 4096→64 migration is long done; the coordinated prover resets own the
    // clean baseline now. The grid tracks splits via `apply_due_shard_changes`.

    // Earlier releases left the config and keystore readable by other
    // accounts; restrict them before anything writes new keys into them.
    keys::restrict_key_files(config, config_dir);

    // Fresh-config peer key: on first run `config.p2p.peer_priv_key` is
    // empty. Generate + persist the Ed448 identity HERE, before anything
    // reads it — `keys::init` derives `prover_address` from this key, and
    // `P2PNode::new` would otherwise generate its own copy that the
    // already-built `FileKeyManager` never sees. That gap was the
    // "q-peer-key not found" failure on the first run that vanished on
    // the second (once the key had been persisted to the config file).
    // Shadow `config` with the filled-in version so the entire startup —
    // keys, networking, prover address, downstream peer-key reads — is
    // consistent on the very first run.
    let store_evidence = keys::store_evidence(&hg_store, clock_store.as_ref());
    let owned_config;
    let config: &quil_config::Config = if config.p2p.peer_priv_key.is_empty() {
        quil_keys::refuse_new_peer_key(config_dir, store_evidence)?;
        let key_hex = quil_p2p::ed448_identity::Ed448Identity::generate()
            .map_err(|e| anyhow::anyhow!("failed to generate Ed448 peer key: {}", e))?
            .to_config_hex();
        let mut c = config.clone();
        c.p2p.peer_priv_key = key_hex;
        match quil_config::save_config(config_dir, &c) {
            Ok(()) => info!("generated and persisted new Ed448 peer key (stable identity)"),
            Err(e) => {
                warn!(error = %e, "failed to persist generated peer key to config (continuing with in-memory key)")
            }
        }
        owned_config = c;
        &owned_config
    } else {
        config
    };

    let keys = keys::init(config, config_dir, store_evidence)?;
    let file_key_manager = keys.file_key_manager.clone();
    let bls_pubkey = keys.bls_pubkey.clone();
    let prover_address = keys.prover_address;

    // Raw Falcon-512 signing key (q-prover-key) — the libp2p network identity.
    let falcon_signing_key = {
        use quil_keys::KeyManager as _;
        file_key_manager
            .get_private_key(quil_types::crypto::KeyType::Falcon512)
            .map_err(|e| anyhow::anyhow!("load Falcon network identity key: {e}"))?
    };

    let engines = engines::init_engines(
        &storage,
        network,
        archive_mode,
        #[cfg(feature = "native-proof")]
        proof_worker.as_ref(),
    )?;
    // Only a regular node drops old request bodies unasked: an archive
    // executes GLOBAL frames and serves their history, and prunes it only
    // where its operator set QUIL_ARCHIVE_PRUNE_FRAMES.
    let archive_frame_prune = archive_mode
        .then(|| crate::clock_retention::archive_frame_prune(network))
        .flatten();
    if !archive_mode {
        crate::clock_retention::spawn_request_pruner(&storage.clock_store, "master".into());
    } else if let Some(plan) = archive_frame_prune {
        crate::clock_retention::spawn_archive_request_pruner(
            &storage.clock_store,
            plan,
            "master".into(),
        );
    }
    let inclusion_prover = engines.inclusion_prover.clone();
    // Rebuilds legacy app committees from authenticated GLOBAL state; built by
    // the archive sync (which holds the frame verifier), used by every engine.
    let historical_committees: Arc<
        std::sync::OnceLock<Arc<historical_committees::HistoricalCommittees>>,
    > = Default::default();
    let crdt = engines.crdt.clone();
    let exec_manager = engines.exec_manager.clone();
    engines::bootstrap_genesis(network, config, &storage, &engines, &bls_pubkey)?;
    // Genesis may CREATE shards (seeded QUIL data, registered token sub-shards)
    // that `init_engines` primed before they existed. Re-prime + eagerly commit
    // now so their committed phase roots are deterministic from frame 1 — else
    // the seeded shard root materializes lazily/non-deterministically and the
    // app-shard leader proposes a stale-zero `state_roots` that verifiers reject
    // (view-churn + journal memory leak). See `reprime_after_genesis`.
    engines::reprime_after_genesis(crdt.as_ref(), storage.shards_store.as_ref())?;

    // Unified-tree cutover, applied ONCE ON BOOT (not frame-gated): the whole
    // flag-day sequence (consolidate + QUIL grid → genesis + prover-tree wipe/
    // rebuild from the genesis committee + unified flip) runs here, before
    // consensus, so the node comes up already in the reset state. Idempotent via
    // a persisted marker; deterministic across nodes (reseed uses the fixed
    // cutover frame, not the local head). The frame-gated paths check
    // `boot_reset_applied` and no-op once this has run.
    if std::env::var("QUIL_DISABLE_UNIFIED").is_err() {
        use crate::unified_consolidation::retry_boot_step;
        retry_boot_step("cutover reset", &std::thread::sleep, || {
            crate::unified_consolidation::boot_apply_cutover_reset(
                &hg_store,
                &crdt,
                shards_store.as_ref(),
                db_arc.as_ref(),
                clock_store.as_ref(),
                network,
                &config.engine.genesis_seed,
            )
        })?;
        // Consolidation-only re-run. The full reset above is gated by its own
        // marker and now SKIPS (already applied), but it only ever set the
        // BOOT_RESET marker — never the CONSOLIDATION marker — so `is_consolidated`
        // is still false. This path (success-gated on its own marker, and it does
        // NOT touch the prover tree) re-runs the fold. Its enumeration now includes
        // every GRID app, so QUIL's historical sub-shard data finally folds into
        // its unified app tree — the empty-app-tree bug that made splits impossible.
        retry_boot_step(
            "application tree consolidation",
            &std::thread::sleep,
            || {
                crate::unified_consolidation::boot_consolidate_and_gate(
                    &hg_store,
                    shards_store.as_ref(),
                    clock_store.as_ref(),
                    &crdt,
                )
            },
        )?;
        // v5 catch-up: a node that state-jumped past frame 759_000 never ran the
        // v5 grid reseed (the grid is LOCAL and doesn't sync), so its stale grid
        // blocks `ProposeJoin` and it can't refill the shards. Reseed the local
        // grid to sentinel genesis on boot if past v5 and the marker is unset.
        retry_boot_step("shard grid reset", &std::thread::sleep, || {
            crate::unified_consolidation::boot_apply_v5_grid_reset(
                &hg_store,
                shards_store.as_ref(),
                db_arc.as_ref(),
                clock_store.as_ref(),
                network,
            )
        })?;
    }

    // One-time corrective restore of the global-committee provers' Seniority.
    // The re-bootstrapped mainnet left the genesis archive provers at
    // Seniority=0 (a pre-fix eviction that kicked global provers zeroes
    // Seniority). GLOBAL votes are equal, so that no longer moves the quorum,
    // but the value is under the prover root every archive must share. This
    // deterministically restores a lost genesis seniority and undoes nothing
    // GLOBAL frames did (a credit, penalty, succession or kick), so all
    // archives converge on the same prover-tree root. It ALSO SEEDS the
    // global committee when the prover tree is empty — the case on a
    // freshly-migrated DB (the KZG→JMT migration only carries shards that hold
    // state, so an emptied global prover shard is dropped), which is the only
    // post-genesis path that installs the Falcon global provers. Archive-only:
    // non-archives converge via hypersync of the corrected/seeded tree. See
    // `quil_engine::genesis::restore_global_prover_seniority`.
    if network == 0 && archive_mode {
        let head = storage
            .clock_store
            .latest_frame_number()
            .map_err(|error| {
                anyhow::anyhow!(
                    "the latest GLOBAL frame number could not be read: restart the node; if it \
                     repeats, check its disk: {error}"
                )
            })?
            .unwrap_or(0);
        match quil_engine::genesis::restore_global_prover_seniority(&crdt, head) {
            Ok(n) => {
                if n > 0 {
                    info!(corrected = n, head, "restored global prover seniority");
                }
            }
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "failed to restore global prover seniority: {}",
                    e
                ));
            }
        }
        // Remove the permanently-offline genesis archive prover from the
        // global committee, so the active set is exactly 5 members and the
        // hard-set count-based quorum resolves to 4-of-5. Deterministic +
        // idempotent; must run on every archive so they converge on the same
        // corrected prover-tree root before consensus resumes.
        match quil_engine::genesis::remove_offline_global_prover(&crdt, head) {
            Ok(changed) => {
                if changed {
                    info!(head, "removed offline global prover from committee");
                }
            }
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "failed to remove offline global prover: {}",
                    e
                ));
            }
        }
    }

    let frame_pipeline::FramePipeline {
        frame_prover,
        frame_validator,
        fee_manager,
    } = frame_pipeline::init();

    let networking::P2pHandles {
        p2p_handle,
        msg_rx,
        peer_id,
        consensus_loopback_tx,
        consensus_loopback_rx,
        listen_addr,
    } = networking::init(
        &mut sup,
        config,
        config_dir,
        network,
        archive_mode,
        &falcon_signing_key,
    )
    .await?;

    // Bridge the p2p prometheus registry (blossomsub_* mesh/graft/prune/
    // message families + libp2p_* connection families) into every metrics
    // exposition (HTTP /metrics, gRPC GetMetrics, --metrics, TUI).
    {
        let p2p_for_metrics = p2p_handle.clone();
        crate::rpc_metrics::set_extra_metrics_render(std::sync::Arc::new(move || {
            p2p_for_metrics.render_metrics()
        }));
    }

    // Frame tracking — single source of truth for "what frame is
    // this node on right now." Updated by the BlossomSub receive
    // loop (`observe`), archive poller (`observe`), and frame
    // materializer (`materialize`). Read by RPC handlers,
    // shard-info, peer-info publisher, lifecycle, eviction, and
    // every other site that previously took `max(clock_store, lrf)`.
    let current_frame = quil_engine::current_frame::CurrentFrame::new();
    // Seed from any frame already persisted to the clock store so
    // RPC consumers can read a sensible current frame *immediately*
    // at startup — before the first BlossomSub frame arrives. The
    // `observe` call is monotonic, so a later live frame can still
    // advance it.
    if let Ok(frame) = clock_store.get_latest_global_frame() {
        if let Some(h) = frame.header.as_ref() {
            current_frame.observe(h.frame_number);
            // The head's consensus rank, so submissions are filed and reported
            // at it before this process finalizes a frame: unseeded, every
            // archive restarted during the 880,560 halt (2026-10-14) answered
            // "rank 0, executed 0" for as long as it lasted.
            current_frame.observe_frame_rank(h.frame_number, h.rank);
            // Committee-handoff flag day: a master starting past activation
            // discards its legacy app frame chains before any worker, ingest
            // or mirror runs (the running paths discard at the crossing).
            if let Some(policy) = quil_types::consensus::committee_handoff_policy()
                .filter(|p| p.legacy_history == quil_types::consensus::LegacyHistory::Discard)
            {
                if h.frame_number >= policy.activation_frame
                    && matches!(
                        quil_types::store::ClockStore::app_frame_history_discarded(
                            clock_store.as_ref()
                        ),
                        Ok(None)
                    )
                {
                    match quil_types::store::ClockStore::discard_app_frame_history(clock_store.as_ref(), h.frame_number) {
                        Ok(()) => info!(global_frame = h.frame_number,
                            "committee-handoff flag day: discarded legacy app frame history at startup"),
                        Err(error) => warn!(%error, "legacy app frame history could not be discarded at startup"),
                    }
                }
            }
        }
    }
    // PeerInfo cache populated by the GLOBAL_PEER_INFO recv path, and
    // at startup from the verified records the last run saved.
    // Read by NodeService::get_peer_info so CLI tools can enumerate
    // the peers this node has observed on the network. Keyed by the
    // raw peer_id bytes; last-write-wins.
    // parking_lot::RwLock instead of std::sync::RwLock: smaller +
    // faster, no poisoning (so `.read()` / `.write()` return guards
    // directly without `.unwrap()`), and better fairness under
    // contention. This is a strict ergonomics + perf upgrade, NOT
    // an async-fix — parking_lot's lock is still blocking from
    // tokio's view. Switch to `tokio::sync::RwLock` if reads need
    // to yield instead of block.
    let peer_info_cache: Arc<
        parking_lot::RwLock<std::collections::HashMap<Vec<u8>, quil_p2p::CanonicalPeerInfo>>,
    > = Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new()));
    // Restored before any reader runs: regular nodes republish their
    // PeerInfo every 30 minutes on mainnet, and until then a restarted
    // node knew none of their endpoints. Saved every few minutes and at
    // shutdown (peer_info_file.rs).
    {
        let path = config_dir.join(peer_info_file::FILE_NAME);
        peer_info_file::restore_at_startup(&peer_info_cache, &path, network);
        let cache = peer_info_cache.clone();
        sup.spawn("peer-info-cache-saver", move |token| async move {
            peer_info_file::save_until_cancelled(cache, path, network, token).await;
            Ok(())
        });
    }
    // filter → AppEngineHandle registry. Populated by the worker→master
    // drain task on `WorkerToMaster::ShardActivated` and cleared on
    // `ShardDeactivated`. Read by the inbound BlossomSub recv loop to
    // route per-shard frame / consensus / prover / dispatch messages
    // to the right engine in multi-prover deployments.
    let shard_engines: Arc<
        parking_lot::RwLock<
            std::collections::HashMap<Vec<u8>, quil_engine::app_engine::AppEngineHandle>,
        >,
    > = Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new()));
    // filter → covering thread worker's own stores, for wallet reads of
    // application state the master's stores do not hold.
    let worker_app_states: worker_manager::WorkerAppStates =
        Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new()));
    // core → thread worker's stores, from its start (a worker pinned to a
    // shard it is joining holds the shard's registrations before it runs it).
    let worker_stores_by_core: worker_manager::WorkerStoresByCore =
        Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new()));
    // SignerRegistry — populated from inbound KeyRegistry broadcasts
    // on GLOBAL_PEER_INFO. Consumed by consensus message verification
    // (BLS signatures from peers whose identity↔prover binding we've
    // observed).
    let signer_registry: Arc<quil_p2p::SignerRegistry> = Arc::new(quil_p2p::SignerRegistry::new());
    // Seed from the local clock store so PeerInfo broadcasts our
    // real head on the first publish. Without this, restart leaves
    // the atomic at 0 until a new frame arrives over the network —
    // peers then see `head_frame=0` in our PeerInfo, can't form a
    // quorum on rank N+1 because they assume we have no state, and
    // consensus stalls. Loading the local latest from RocksDB
    // (which the migration already populated to e.g. 414) closes
    // the gap immediately.
    let initial_head_frame: u64 = clock_store
        .get_latest_global_frame()
        .ok()
        .and_then(|f| f.header.as_ref().map(|h| h.frame_number))
        .unwrap_or(0);
    if initial_head_frame > 0 {
        info!(
            head_frame = initial_head_frame,
            "seeded last_global_head_frame from local clock store",
        );
    }
    let last_global_head_frame = Arc::new(std::sync::atomic::AtomicU64::new(initial_head_frame));
    // Shared "gossip is carrying the global head" signal: stamped by the
    // `GLOBAL_FRAME` receive path, read by the RPC poller so it backs off while
    // gossip keeps the head fresh (regular nodes then follow the chain over the
    // mesh instead of per-second RPC).
    let gossip_freshness = quil_rpc::GossipFreshness::new();
    let header_follow = quil_rpc::header_follow::HeaderFollow::new(
        archive_mode,
        network,
        clock_store.strips_global_requests(),
    );

    // Deferred worker-manager handle for per-worker reachability
    // advertisements. The PeerInfo broadcaster spawns here (before
    // `worker_manager` exists). Once `worker_manager` is constructed
    // ~250 lines below, it's published into this OnceLock. The next
    // PeerInfo tick picks it up. First tick (immediate at startup)
    // may publish without per-worker entries; subsequent ticks
    // include them.
    let pi_worker_manager: Arc<std::sync::OnceLock<Arc<dyn quil_engine::worker::WorkerManager>>> =
        Arc::new(std::sync::OnceLock::new());
    // The master's addresses of the last published PeerInfo, for the node
    // info RPC.
    let (announced_tx, announced_rx) =
        tokio::sync::watch::channel(peer_info_publisher::AnnouncedAddrs::default());
    let own_peer_info: quil_explorer::OwnPeerInfo = Arc::new(parking_lot::RwLock::new(None));
    // The multiaddr the peer gRPC listener serves: the configured one until
    // it binds, below, and tells which address families it took.
    let (stream_served_tx, stream_served_rx) =
        tokio::sync::watch::channel(config.p2p.stream_listen_multiaddr.clone());
    peer_info_publisher::spawn(
        &mut sup,
        peer_info_publisher::PeerInfoPublisherArgs {
            p2p_handle: p2p_handle.clone(),
            peer_id,
            peer_priv_key_hex: config.p2p.peer_priv_key.clone(),
            announce_listen_multiaddr: config.p2p.announce_listen_multiaddr.clone(),
            announce_stream_listen_multiaddr: config.p2p.announce_stream_listen_multiaddr.clone(),
            stream_served: stream_served_rx,
            listen_fallback: listen_addr.clone(),
            current_frame: current_frame.clone(),
            last_global_head_frame: last_global_head_frame.clone(),
            worker_p2p_multiaddrs: config.engine.data_worker_p2p_multiaddrs.clone(),
            worker_stream_multiaddrs: config.engine.data_worker_stream_multiaddrs.clone(),
            worker_announce_p2p: config.engine.data_worker_announce_p2p_multiaddrs.clone(),
            worker_announce_stream: config.engine.data_worker_announce_stream_multiaddrs.clone(),
            worker_manager_cell: pi_worker_manager.clone(),
            bls_pubkey: bls_pubkey.clone(),
            key_manager: file_key_manager.clone(),
            exec_manager: exec_manager.clone(),
            archive_mode,
            network,
            onion_routing_enabled: !config.p2p.disable_onion_routing,
            announced: announced_tx,
            own_peer_info: own_peer_info.clone(),
        },
    );

    let runtime_state::RuntimeState {
        message_collector,
        prover_registry,
        prover_only_flag: _prover_only_flag,
        global_event_distributor,
        coverage_monitor,
        halt_state,
        remote_worker_manager_for_halt,
    } = runtime_state::init(
        &mut sup,
        global_consensus_participant(archive_mode, network),
        hg_store.clone(),
        shard_engines.clone(),
    );

    // EMPTY-SPLIT GUARD: give the coverage monitor a data-bearing test for a
    // shard's proposed children, read from the unified app tree. A split is only
    // proposed when the data actually divides (≥2 non-empty children). Under
    // legacy mode the app tree isn't the source of truth, so it returns
    // all-non-empty (guard passes → unchanged behavior).
    {
        let crdt_fb = crdt.clone();
        coverage_monitor.set_split_feasibility_provider(std::sync::Arc::new(
            move |filter: &[u8], factor: u8| -> Option<Vec<u64>> {
                if !crdt_fb.unified_tree() || filter.len() < 32 || factor == 0 {
                    return Some(vec![1u64; factor.max(1) as usize]);
                }
                let mut app = [0u8; 32];
                app.copy_from_slice(&filter[..32]);
                let parent_prefix: Vec<u32> = filter[32..].iter().map(|b| *b as u32).collect();
                let parent_bits = crdt_fb.canonical_bits_for_prefix(&app, &parent_prefix);
                let bits_per = (factor as u32).trailing_zeros() as usize; // log2(factor)
                (0..factor as usize)
                    .map(|i| {
                        let mut child_bits = parent_bits.clone();
                        for b in (0..bits_per).rev() {
                            child_bits.push((i >> b) & 1 == 1);
                        }
                        crdt_fb.unified_subtree_leaf_count_checked(
                            "vertex",
                            "adds",
                            &app,
                            &child_bits,
                        )
                    })
                    .collect()
            },
        ));
    }

    // Deep-bifurcation: give the coverage monitor a split
    // PROPOSER that descends to the shallowest REAL branch and emits variable-
    // depth bit-path child FILTERS (`propose_split_children` → `first_split_
    // bifurcation`). Under the unified app tree only — legacy stays on the
    // immediate-bit byte-suffix `compute_proposed_shards`. Gated on
    // `unified_tree()`, so it activates at the same cutover as the tree fork.
    {
        let crdt_pr = crdt.clone();
        // A small test network can keep enough workers on both children to exceed
        // the same threshold again. Limit its proposals to the root when a
        // single split is requested; mainnet never enables this test control.
        let split_roots_only =
            network != 0 && std::env::var("QUIL_SPLIT_ROOT_ONLY").is_ok_and(|v| v == "1");
        coverage_monitor.set_split_proposer(std::sync::Arc::new(
            move |filter: &[u8]| -> Option<Vec<Vec<u8>>> {
                if !crdt_pr.unified_tree() || filter.len() < 32 {
                    return None;
                }
                let mut app = [0u8; 32];
                app.copy_from_slice(&filter[..32]);
                // Parent shard bit-path: a deep (sentinel) shard's filter is
                // already a bit-path filter (`app ‖ bit_len ‖ packed`); a legacy
                // filter is `app ‖ byte-suffix` → derive via canonical bits.
                let parent_bits = if let Some((_, bits)) =
                    quil_forest::decode_shard_bit_path(filter, 32)
                {
                    bits
                } else {
                    let parent_prefix: Vec<u32> = filter[32..].iter().map(|b| *b as u32).collect();
                    crdt_pr.canonical_bits_for_prefix(&app, &parent_prefix)
                };
                if split_roots_only && !parent_bits.is_empty() {
                    return None;
                }
                // DIAGNOSTIC: the sub-shard's own committed leaf count, read the
                // WORKING way (`sub_shard_metadata_for_filter` — the byte-suffix
                // sub_meta path the reward calc uses). If this is >0 while the probe
                // shows the app-address tree empty (`whole_tree_leaves:0`), the
                // QUIL data is in the SUB-SHARD layout, not a unified app tree — so
                // `first_split_bifurcation` (which reads the app tree) must be
                // retargeted at the sub-shard.
                let sub_shard_leaves = crdt_pr
                    .sub_shard_metadata_for_filter(filter)
                    .map(|m| m.leaf_count);
                tracing::info!(
                    filter = hex::encode(filter),
                    sub_shard_leaves = ?sub_shard_leaves,
                    parent_bits_len = parent_bits.len(),
                    "split-proposer: sub-shard (byte-suffix) leaf count for the over-crowded shard"
                );
                // Descend up to 16 extra bits past any uniform run to the branch,
                // never past an empty side outputs can still reach: a split there
                // would leave it a spine with no committee to deliver them.
                crdt_pr.propose_split_children(
                    "vertex",
                    "adds",
                    &app,
                    &parent_bits,
                    quil_execution::global_intrinsic::verify::SPLIT_MAX_EXTRA_BITS,
                    &quil_forest::bit_path_reaches_outputs,
                )
            },
        ));
    }

    // Deep-bifurcation: tell the coverage monitor whether the unified app tree is
    // active (checked each frame — it flips at the cutover, not at wiring time) so
    // `propose_merge_rebalance` identifies bit-path siblings (parent = drop the
    // last BIT, merge-to-root at the bare app) instead of byte-suffix ones.
    {
        let crdt_um = crdt.clone();
        coverage_monitor.set_unified_provider(std::sync::Arc::new(move || crdt_um.unified_tree()));
    }

    // Bound a merge by the storage leaves the resulting shard would have.
    coverage_monitor.set_merge_leaf_counter(quil_engine::storage_snapshot::merge_leaf_counter(
        crdt.clone(),
    ));

    // Idempotent split/merge emission: report the parents that already have a
    // staged PendingShardChange so the proposer doesn't re-emit every frame (which
    // otherwise records a conflicting later-epoch duplicate that overlaps on apply).
    {
        let shards_for_pending = shards_store.clone();
        coverage_monitor.set_pending_change_provider(std::sync::Arc::new(move || {
            shards_for_pending
                .all_pending_shard_changes()
                .map(|v| v.into_iter().map(|c| c.parent).collect())
                .unwrap_or_default()
        }));
    }

    // Feed the coverage halt detector the CURRENT grid's sub-shards with their REAL
    // committed data sizes + Active prover counts. Without this the detector falls back
    // to the registry summaries with `size = u64::MAX`, which defeats the "no data →
    // don't halt" skip: STALE off-grid ANCESTOR filters (left behind as the grid splits
    // deeper, with zero provers and zero data) then trip a PERMANENT `u64::MAX` halt,
    // wedging `any_halted()` true and gating every leave/swap network-wide. The
    // inventory enumerates only the live grid (`range_app_shards`) with real sizes, so a
    // zero-data husk is skipped while a data-bearing shard nobody has joined still halts.
    // One kept count of each shard's size for every reader in this node:
    // counting an empty shard's committed deliveries reads every block it
    // owns, and the coverage check, the poller, the merge trigger and the
    // shard RPCs each counted all of them per frame.
    let committed_shard_sizes =
        std::sync::Arc::new(quil_engine::shard_info::CommittedShardSizes::default());
    // A regular node sizes its frozen genesis grid by its own data only; see
    // `shard_inventory_provider`.
    coverage_monitor.set_shard_inventory_provider(quil_engine::coverage::shard_inventory_provider(
        crdt.clone(),
        shards_store.clone(),
        prover_registry.clone() as std::sync::Arc<dyn quil_types::consensus::ProverRegistry>,
        committed_shard_sizes.clone(),
        archive_mode,
    ));

    // Lazy cell holding the prover-message transport. The transport
    // itself is constructed later (it depends on the archive pool and
    // mtls seed which are resolved further down), but worker_manager
    // needs a stable handle now to wire up its publish paths.
    // `set()` is called once the real transport is built.
    let prover_message_transport_cell: Arc<
        std::sync::OnceLock<Arc<dyn quil_engine::prover_message_transport::ProverMessageTransport>>,
    > = Arc::new(std::sync::OnceLock::new());

    // Archive endpoint pool — created HERE (before worker_manager) and shared as
    // one Arc: thread-mode workers resolve a live archive from it per step-4
    // app-shard catch-up sync. Starts empty; the pre-seed + PeerInfo discovery
    // below fill this same Arc, so a call-time `next()` sees the endpoints.
    let blacklist_ttl = match config.engine.archive_blacklist_ttl_secs {
        -1 => std::time::Duration::ZERO,
        n if n < 0 => anyhow::bail!(
            "engine.archiveBlacklistTtl must be -1 (disabled), 0 (default), or a \
             positive number of seconds; got {n}"
        ),
        n => std::time::Duration::from_secs(n as u64),
    };
    let archive_pool = std::sync::Arc::new(quil_rpc::ArchiveEndpointPool::new(blacklist_ttl));

    // Before the workers start: a regular node pulls its prover registry
    // from archives, and its workers' settlements wait for a view at their
    // window's start, none pulled yet when they start.
    let registry_notes = archive_sync::RegistryViewNotes::new(
        quil_engine::global_view_refresh::shared(),
        archive_mode,
    );

    let worker_manager: Arc<dyn quil_engine::worker::WorkerManager> = worker_manager::init(
        &mut sup,
        worker_manager::WorkerManagerArgs {
            historical_committees: historical_committees.clone(),
            peer_info_cache: peer_info_cache.clone(),
            config: config.clone(),
            archive_mode,
            p2p_handle: p2p_handle.clone(),
            db_arc: db_arc.clone(),
            clock_store: clock_store.clone(),
            crdt: crdt.clone(),
            exec_manager: exec_manager.clone(),
            inclusion_prover: inclusion_prover.clone(),
            frame_prover: frame_prover.clone(),
            message_collector: message_collector.clone(),
            fee_manager: fee_manager.clone(),
            prover_registry: prover_registry.clone(),
            halt_state: halt_state.clone(),
            file_key_manager: file_key_manager.clone(),
            prover_address,
            bls_pubkey: bls_pubkey.clone(),
            worker_app_states: worker_app_states.clone(),
            worker_stores_by_core: worker_stores_by_core.clone(),
            shard_engines: shard_engines.clone(),
            remote_worker_manager_for_halt: remote_worker_manager_for_halt.clone(),
            pi_worker_manager: pi_worker_manager.clone(),
            prover_message_transport: prover_message_transport_cell.clone(),
            archive_pool: archive_pool.clone(),
            spawner: detached_spawner.clone(),
            #[cfg(feature = "native-proof")]
            proof_worker: proof_worker.clone(),
        },
    );
    // Only a regular master's copy of shard frames may go (an archive serves
    // their history), never one an engine still holds: an engine whose
    // worker store could not be built reads the master's.
    if !archive_mode {
        crate::clock_retention::spawn_unserved_frame_pruner(
            &storage.clock_store,
            crate::clock_retention::served_shards(
                Arc::downgrade(&worker_manager),
                Arc::downgrade(&shard_engines),
            ),
            crate::clock_retention::masters_store_cores(Arc::downgrade(&worker_manager)),
            Arc::downgrade(&crdt),
            network,
            "master".into(),
        );
    } else if let Some(plan) = archive_frame_prune {
        crate::clock_retention::spawn_archive_frame_pruner(
            &storage.clock_store,
            crate::clock_retention::committed_tips(Arc::downgrade(&crdt)),
            network,
            plan,
            "master".into(),
        );
    }

    let allocator_and_lifecycle::LifecycleHandles {
        worker_allocator,
        prover_lifecycle,
        frame_materializer,
    } = allocator_and_lifecycle::init(
        &mut sup,
        allocator_and_lifecycle::LifecycleInitArgs {
            config: config.clone(),
            db: db_arc.clone(),
            network,
            archive_mode,
            worker_manager: worker_manager.clone(),
            prover_registry: prover_registry.clone(),
            prover_address,
            halt_state: halt_state.clone(),
            current_frame: current_frame.clone(),
            last_global_head_frame: last_global_head_frame.clone(),
            shards_store: shards_store.clone(),
            exec_manager: exec_manager.clone(),
            frame_prover: frame_prover.clone(),
            inclusion_prover: inclusion_prover.clone(),
            clock_store: clock_store.clone(),
            crdt: crdt.clone(),
            hg_store: hg_store.clone(),
            message_collector: message_collector.clone(),
        },
    )?;

    // ---------------------------------------------------------------
    // 6. Message receive loop
    // ---------------------------------------------------------------
    info!(
        archive = archive_mode,
        "master node initialized — waiting for frames"
    );

    // Resolve our Ed448 seed (57 bytes) for the mTLS cert. The peer key in
    // config is either 57 bytes (raw seed) or 114 bytes (seed + pubkey).
    let mtls_seed: Option<[u8; 57]> = (|| {
        let bytes = hex::decode(&config.p2p.peer_priv_key).ok()?;
        if bytes.len() < 57 {
            return None;
        }
        let mut seed = [0u8; 57];
        seed.copy_from_slice(&bytes[..57]);
        Some(seed)
    })();

    // Log the Ed448 SENIORITY-ROOT identity if available. NOTE: this is no
    // longer the network peer-id (that's the Falcon q-prover-key — see
    // networking::init); the Ed448 key is retained only as the seniority root.
    if let Some(ref seed) = mtls_seed {
        let ed448_pubkey = quil_p2p::ed448_identity::derive_public_key(seed);
        let ed448_peer_id = quil_p2p::ed448_identity::peer_id_from_ed448_pubkey(&ed448_pubkey);
        info!(
            ed448_peer_id = hex::encode(&ed448_peer_id),
            ed448_pubkey_len = ed448_pubkey.len(),
            "Ed448 seniority-root identity ready (NOT the network peer-id)"
        );
    }

    // Pool of *archive-capable* endpoints, populated by the BlossomSub
    // PeerInfo handler whenever it sees a peer advertising
    // ARCHIVE_SERVICE_CAPABILITY_ID. The poller spawned below picks one as
    // its source and forward-polls the chain head.
    // `-1` disables endpoint blacklisting entirely (devnet uses this so
    // partition recovery is instantaneous); `0` was already coerced to the
    // default by `EngineConfig::apply_defaults`. Any other negative value is
    // a config mistake, not a second way to spell "disabled".
    // `archive_pool` + `blacklist_ttl` are created earlier (before worker_manager)
    // so the pool Arc can be shared with thread-mode workers' step-4 syncer.

    // Pre-seed the archive pool with the archives `engine.archiveEndpoints`
    // names and, on mainnet, the genesis archives' static endpoints. On
    // another network with none configured, PeerInfo gossip populates the
    // pool once the libp2p mesh converges.
    // The pool needs at least one reachable endpoint before the mesh
    // converges so the shard-info remote fallback (and any other
    // archive-pool consumer) has somewhere to dial. mTLS gRPC
    // convention is TCP/8340.
    seed_archive_pool(&archive_pool, &config.engine.archive_endpoints, network).await;

    // Load genesis archive peer IDs for validation (5 archives + beacon)
    let genesis_archive_peer_ids: std::collections::HashSet<Vec<u8>> = {
        let mut ids: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        // 5 archive peers
        if let Ok(peers) = quil_engine::genesis::genesis_archive_peers() {
            for (pid, _) in peers {
                if let Ok(decoded) = bs58::decode(&pid).into_vec() {
                    ids.insert(decoded);
                }
            }
        }
        // Beacon peer — derive peer ID from Ed448 key
        if let Ok(data) = quil_engine::genesis::get_mainnet_genesis_data() {
            if let Ok(ed448_key) = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                &data.beacon_ed448_key,
            ) {
                // Ed448 peer ID = multihash(identity, protobuf(KeyType=4, key=ed448_bytes))
                // Protobuf: field 1 (varint) = 4, field 2 (bytes) = key
                let mut proto = vec![0x08, 0x04, 0x12, ed448_key.len() as u8];
                proto.extend_from_slice(&ed448_key);
                use sha2::{Digest, Sha256};
                let hash = Sha256::digest(&proto);
                // Multihash: 0x12 (SHA2-256) + 0x20 (32 bytes) + hash
                let mut mh = vec![0x12u8, 0x20];
                mh.extend_from_slice(&hash);
                ids.insert(mh);
            }
        }
        ids
    };
    // Valid genesis prover ADDRESSES (Poseidon(BLS pubkey)). The frame
    // header's `prover` field is the 32-byte address, not the raw key.
    // Mainnet uses embedded genesis (5 archive peers + beacon);
    // testnet/devnet uses `config.engine.genesis_seed`.
    let genesis_prover_addrs: std::collections::HashSet<Vec<u8>> = {
        let mut addrs = std::collections::HashSet::new();
        if network == 0 {
            if let Ok(data) = quil_engine::genesis::get_mainnet_genesis_data() {
                if let Ok(beacon_key) = base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    &data.beacon_bls48581_key,
                ) {
                    if let Ok(addr) = quil_crypto::poseidon::hash_bytes_to_32(&beacon_key) {
                        addrs.insert(addr.to_vec());
                    }
                }
                for (_pid, pubkey_hex) in &data.archive_peers {
                    if let Ok(key) = hex::decode(pubkey_hex) {
                        if let Ok(addr) = quil_crypto::poseidon::hash_bytes_to_32(&key) {
                            addrs.insert(addr.to_vec());
                        }
                    }
                }
            }
        } else {
            match quil_engine::genesis::resolve_testnet_prover_keys(
                network,
                &config.engine.genesis_seed,
                &bls_pubkey,
            ) {
                Ok(keys) => {
                    for key in &keys {
                        if let Ok(addr) = quil_crypto::poseidon::hash_bytes_to_32(key) {
                            addrs.insert(addr.to_vec());
                        }
                    }
                }
                Err(e) => {
                    warn!(error = %e, network = network, "could not resolve testnet genesis provers");
                }
            }
        }
        addrs
    };
    info!(
        genesis_archives = genesis_archive_peer_ids.len(),
        genesis_provers = genesis_prover_addrs.len(),
        "loaded genesis peer data for validation"
    );

    // Hand the split-reset config to the global intrinsic so the unified-tree
    // reset (flag day) can deterministically rebuild the QUIL grid + drop every
    // NON-archive prover record. The genesis prefix set is the canonical SENTINEL
    // form for the network (mainnet 64-way pre-split; testnet/localnet a single
    // root shard) — mirroring `quil_engine::genesis`. GLOBAL-only + a no-op on
    // nodes without a global engine; every materializing node reseeds its own
    // local grid (the grid does not sync), so all seed the same sentinel format.
    let reset_genesis_prefixes: Vec<Vec<u32>> = quil_forest::genesis_grid_prefixes(network);
    if let Err(e) = exec_manager.install_global_split_reset_config(
        std::sync::Arc::new(genesis_prover_addrs.clone()),
        std::sync::Arc::new(reset_genesis_prefixes),
    ) {
        warn!(error = %e, "failed to install split-reset config for unified split reset");
    }

    // Assemble the multisig Ed448 seed set for seniority merge helpers.
    // Always includes our local peer-private key seed; extra seeds are
    // loaded from `config.engine.multisig_prover_enrollment_paths`. The
    // pipeline signs the local BLS prover pubkey once per seed under
    // the `PROVER_SENIORITY_MERGE` domain.
    let mut multisig_ed448_seeds: Vec<[u8; 57]> = Vec::new();
    {
        let bytes = hex::decode(&config.p2p.peer_priv_key).unwrap_or_default();
        if bytes.len() >= 57 {
            let mut seed = [0u8; 57];
            seed.copy_from_slice(&bytes[..57]);
            multisig_ed448_seeds.push(seed);
        }
        for extra_path in &config.engine.multisig_prover_enrollment_paths {
            let path = std::path::PathBuf::from(extra_path);
            if let Ok(extra_cfg) = quil_config::load_config(&path) {
                if let Ok(extra_bytes) = hex::decode(&extra_cfg.p2p.peer_priv_key) {
                    if extra_bytes.len() >= 57 {
                        let mut seed = [0u8; 57];
                        seed.copy_from_slice(&extra_bytes[..57]);
                        multisig_ed448_seeds.push(seed);
                    }
                }
            }
        }
    }

    // Build the prover submission pipeline. Owned as an Arc so both the
    // poller on_frame callback and the BlossomSub message-receive loop
    // can dispatch lifecycle actions.
    // Hex-decode the configured delegate address (empty string =
    // empty Vec). A misconfigured delegate is downgraded to a warning
    // + default empty rather than aborting, so a typo doesn't take
    // the node down — emit an empty-delegate join (semantically
    // equivalent) instead of refusing to join.
    let delegate_address: Vec<u8> = {
        let raw = config.engine.delegate_address.trim();
        if raw.is_empty() {
            Vec::new()
        } else {
            match hex::decode(raw) {
                Ok(bytes) => bytes,
                Err(e) => {
                    warn!(
                        delegate_address = raw,
                        %e,
                        "config.engine.delegate_address is not valid hex; \
                         defaulting to empty"
                    );
                    Vec::new()
                }
            }
        }
    };

    // CW global-consensus committee roster. On mainnet (network 0) the committee
    // IS the embedded genesis data — the same `archive_peers` (peer_id ->
    // Falcon-512 pubkey) that already seeds `genesis_prover_addrs` and the
    // static archive pool. It is fixed by the binary, NOT a hand-populated
    // operator config: every archive would otherwise have to carry an identical
    // `consensusCommittee`/`consensusCommitteePeerIds` list, and any one archive
    // shipping it empty leaves that node unable to
    // start simplex (`start_cw_global_consensus returned None`), stranding it at
    // the last legacy head forever. `genesis_archive_peers()` derives each
    // member's peer id via `peer_id_from_falcon_pubkey`, so the resolve_peer map
    // keys match exactly what the :8340 PQNoise transport authenticates inbound
    // peers as. Non-mainnet networks keep the config-driven lists (localnet.sh
    // populates them from `--print-identity`).
    let (consensus_committee, consensus_committee_peer_ids): (Vec<String>, Vec<String>) =
        if network == 0 {
            match quil_engine::genesis::genesis_archive_peers() {
                Ok(peers) => {
                    let mut hexes = Vec::with_capacity(peers.len());
                    let mut pids = Vec::with_capacity(peers.len());
                    for (peer_id, pubkey) in peers {
                        pids.push(peer_id);
                        hexes.push(hex::encode(&pubkey));
                    }
                    info!(
                        committee = hexes.len(),
                        "CW committee loaded from genesis data"
                    );
                    (hexes, pids)
                }
                Err(e) => {
                    warn!(error = %e, "could not load genesis archive peers for CW committee");
                    (Vec::new(), Vec::new())
                }
            }
        } else {
            (
                config.engine.consensus_committee.clone(),
                config.engine.consensus_committee_peer_ids.clone(),
            )
        };
    // The check an archive's head header passes before it sets a join's
    // frame: the archive-sync header check against this committee.
    let join_header_check = archive_sync::join_header_check(
        genesis_prover_addrs.clone(),
        archive_sync::global_frame_verifier(
            frame_prover.clone(),
            network,
            &consensus_committee,
            &consensus_committee_peer_ids,
        ),
    );
    // Production transport: gRPC fan-out to archives. Archive nodes
    // also publish on BlossomSub for maximum dissemination; non-archive
    // nodes skip the gossip publish (they don't subscribe to
    // GLOBAL_PROVER so publishing into it is wasteful and unreliable).
    // GLOBAL refuses a proof whole once one of its seats' slots closed
    // (settled, or its window ended) or its registration was sealed.
    let retry_queue = Arc::new(
        crate::prover_message_transport_prod::SubmitRetryQueue::reading_slots(
            crate::prover_message_transport_prod::registry_slots(prover_registry.clone()),
        ),
    );
    // The retry queue's worker runs only while it holds messages, so the
    // transport's interval summaries take a tick of their own.
    let summaries_queue = retry_queue.clone();
    sup.run_until_cancelled("prover-message-summaries", move |_token| {
        crate::prover_message_transport_prod::report_summaries(summaries_queue)
    });
    let prover_message_transport: Arc<
        dyn quil_engine::prover_message_transport::ProverMessageTransport,
    > = Arc::new(
        crate::prover_message_transport_prod::ProdProverMessageTransport {
            archive_pool: archive_pool.clone(),
            clock_store: clock_store.clone() as Arc<dyn quil_types::store::ClockStore>,
            p2p_handle: p2p_handle.clone(),
            // Falcon network identity for :8340 dials (present iff we have a
            // transport identity, gated by mtls_seed as before).
            falcon_signing_key: mtls_seed.map(|_| falcon_signing_key.clone()),
            publish_to_blossomsub: archive_mode,
            retry_queue: retry_queue.clone(),
            join_header_check,
        },
    );

    // Hand the freshly-built transport to the worker_manager so its
    // coverage_publish closure can route
    // reward proofs through the gRPC archive fan-out instead of a
    // direct BlossomSub publish on GLOBAL_PROVER (which fails on
    // non-archive nodes — they don't subscribe to that bitmask).
    let _ = prover_message_transport_cell.set(prover_message_transport.clone());
    let fee_fence_transport = prover_message_transport.clone();

    let prover_pipeline = Arc::new(quil_engine::prover_pipeline::ProverPipeline {
        lifecycle: prover_lifecycle.clone(),
        worker_manager: worker_manager.clone(),
        frame_prover: frame_prover.clone(),
        key_manager: file_key_manager.clone() as Arc<dyn quil_keys::KeyManager + Send + Sync>,
        bls_pubkey: bls_pubkey.clone(),
        prover_address,
        multisig_ed448_seeds,
        delegate_address,
        transport: prover_message_transport,
        // Storage-attestation confirm hook deps (PoRep). Gated by
        // STORAGE_EPOCH_ACTIVATION_FRAME inside `submit_confirm`, so these are
        // inert until the storage fork.
        hypergraph: Some(crdt.clone()),
        replica_store: Some(quil_store::replica_store::ReplicaStore::new(
            db_arc.clone() as Arc<dyn quil_types::store::KvDb>
        )),
        // Shards a thread worker holds are confirmed from that worker's own
        // hypergraph and replica store, the ones it attests from.
        storage_for_filter: Some({
            let states = worker_app_states.clone();
            let by_core = worker_stores_by_core.clone();
            let workers = worker_manager.clone();
            Arc::new(move |filter: &[u8]| {
                // The worker running the shard; before it runs it (a join
                // not yet active), the worker pinned to it, which will.
                let state = states.read().get(filter).cloned().or_else(|| {
                    let core = workers
                        .range_workers()
                        .ok()?
                        .into_iter()
                        .find(|w| w.filter == filter)?
                        .core_id;
                    by_core.read().get(&core).cloned()
                })?;
                Some((
                    state.crdt.clone(),
                    quil_store::replica_store::ReplicaStore::new(
                        state.db.clone() as Arc<dyn quil_types::store::KvDb>
                    ),
                ))
            })
        }),
        // A standalone (cluster-mode) worker holds its shard in its own
        // process; it encodes the replicas and returns the leaf roots.
        remote_storage_confirm: Some({
            let cell = remote_worker_manager_for_halt.clone();
            let runtime = tokio::runtime::Handle::current();
            Arc::new(
                move |filter: &[u8],
                      targets: &[Vec<u8>],
                      frame_number: u64,
                      timeout: std::time::Duration,
                      snapshots: &[quil_engine::prover_pipeline::SnapshotSources]| {
                    let Some(manager) = cell.get().cloned() else {
                        return Ok(None);
                    };
                    if !manager.prepares_storage_confirm(filter, snapshots) {
                        return Ok(None);
                    }
                    runtime.block_on(manager.prepare_storage_confirm(
                        filter,
                        targets,
                        frame_number,
                        timeout,
                        snapshots,
                    ))
                },
            )
        }),
        pending_shard_changes: Some({
            let shards_store = shards_store.clone();
            Arc::new(move || shards_store.all_pending_shard_changes().unwrap_or_default())
        }),
        storage_snapshot: Some({
            let registry = prover_registry.clone();
            Arc::new(move |filter: &[u8], epoch: u64| {
                quil_types::consensus::ProverRegistry::get_storage_snapshot(
                    registry.as_ref(),
                    filter,
                    epoch,
                )
                .ok()
                .flatten()
            })
        }),
        // Loopback deps so a frame PRODUCER (which runs the coverage orchestrator)
        // includes its OWN ShardSplit/ShardMerge ops even when the remote publish
        // has no acceptor — single-archive localnet, or any moment with no other
        // archive reachable. Same collector + rank the gRPC/gossip ingest uses.
        local_message_collector: Some(message_collector.clone()),
        current_frame: Some(current_frame.clone()),
    });

    // Storage snapshots this node noted encoding before a restart are
    // requested once the prover registry holds GLOBAL's snapshot records,
    // each as its worker's store opens, not first at the seat's renewal.
    if !archive_mode {
        let pipeline = prover_pipeline.clone();
        let registry = prover_registry.clone();
        let clock = clock_store.clone();
        sup.spawn_startup_task("noted-snapshot-requests", move |token| async move {
            if archive_sync::await_registry_load(
                &registry,
                &token,
                "storage snapshot requests noted before the restart",
            )
            .await
            {
                request_noted_snapshots(pipeline, clock, token).await;
            }
            Ok(())
        });
    }

    // Shard orchestration subscriber: watches for ShardSplitEligible /
    // ShardMergeEligible events and submits signed canonical messages
    // via the prover pipeline (the coverage-monitor → shard-orchestrator
    // handoff).
    {
        let mut rx = global_event_distributor.subscribe("shard-orchestrator");
        let pp = prover_pipeline.clone();
        let cf_for_orch = current_frame.clone();
        let detached_spawner = detached_spawner.clone();
        sup.spawn("shard-orchestration-subscriber", move |cancel| async move {
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    maybe_event = rx.recv() => {
                        let Some(event) = maybe_event else { break };
                        let frame = cf_for_orch.effective();
                        if frame == 0 {
                            debug!("shard event received before any frame — ignoring");
                            continue;
                        }
                        match (event.event_type, &event.data) {
                            (
                                quil_types::consensus::ControlEventType::ShardSplitEligible,
                                quil_types::consensus::ControlEventData::ShardSplit { filter, proposed },
                            ) => {
                                let pp2 = pp.clone();
                                let shard = filter.clone();
                                let proposed = proposed.clone();
                                detached_spawner.detach("shard-split-submit", async move {
                                    if let Err(e) = pp2.submit_shard_split(shard, proposed, frame).await {
                                        warn!(%e, "ShardSplit submission failed");
                                    }
                                    Ok(())
                                });
                            }
                            (
                                quil_types::consensus::ControlEventType::ShardMergeEligible,
                                quil_types::consensus::ControlEventData::ShardMerge { filters, parent },
                            ) => {
                                let pp2 = pp.clone();
                                let shards = filters.clone();
                                let parent = parent.clone();
                                detached_spawner.detach("shard-merge-submit", async move {
                                    if let Err(e) = pp2.submit_shard_merge(shards, parent, frame).await {
                                        warn!(%e, "ShardMerge submission failed");
                                    }
                                    Ok(())
                                });
                            }
                            _ => {}
                        }
                    }
                }
            }
            Ok(())
        });
        info!("shard orchestration subscriber spawned");
    }

    // Archive: subscribe to each active shard's FRAME topic so the shard-frame
    // firehose actually reaches this node. The message-loop routes un-matched
    // shard-frame traffic → `ArchiveAppShardIngest`, but only if the archive is
    // MESHED on that shard's frame topic. The legacy `[0xFF; len]` catch-all
    // relied on blossomsub's overlapping-bitmask (bloom-cover) mesh; under stock
    // libp2p::gossipsub topics are EXACT-MATCH `IdentTopic`s, so the all-ones
    // bitmask meshes with nobody. Subscribe per-shard instead.
    //
    // FRAME-ONLY: earlier this ALSO subscribed the consensus/prover/dispatch/cw
    // topics so shard provers could mesh through the archive — but that made the
    // archive relay hundreds of millions of per-shard CW consensus messages
    // (dropping ~25%), which starved the whole gossip layer and stopped
    // GLOBAL_FRAME + frame propagation. Shard provers now mesh their consensus
    // DIRECTLY; the archive only ingests frames. Re-scan periodically for
    // new/split shards. `app_address == filter == shard_key l2`
    // (app_engine.rs:1224), so the shard's 32-byte l2 is the topic seed.
    // A CLUSTER MASTER (remote workers via `data_worker_stream_multiaddrs`) must
    // also mesh on its shards' frame topics: its app-shard frames are finalized in
    // SEPARATE worker processes and only reach the master over `shard_frame_bitmask`
    // gossip, where the recv loop mirrors them into the master clock store so the
    // store-backed `AppShardService` can serve reads (see
    // `worker_manager::mirror_shard_frame_to_clock_store`). Without the mesh, the
    // frames never arrive and cluster reads return empty. Thread-mode masters don't
    // need this (workers share the process + mirror in-band via the drain).
    let cluster_mode = !config.engine.data_worker_stream_multiaddrs.is_empty();
    if archive_mode || cluster_mode {
        let p2p_sub = p2p_handle.clone();
        let reg_sub: Arc<dyn quil_types::consensus::ProverRegistry> =
            prover_registry.clone() as Arc<dyn quil_types::consensus::ProverRegistry>;
        sup.spawn("archive-shard-topic-subscriber", move |cancel| async move {
            let mut subscribed: std::collections::HashSet<Vec<u8>> =
                std::collections::HashSet::new();
            loop {
                // Collect the EXACT per-shard filters the shard's provers publish
                // on — `ProverAllocationInfo.confirmation_filter` IS the app
                // engine's `filter` (`app_engine.rs:1224`), including the
                // sub-shard prefix byte. The base shard_key l2 alone yields a
                // DIFFERENT bloom topic (`get_bloom_filter`) and never meshes with
                // the workers. Owned (no borrow held across the awaits below).
                let mut filters: Vec<Vec<u8>> = Vec::new();
                if let Ok(provers) = reg_sub.get_all_active_app_shard_provers() {
                    for p in &provers {
                        for a in &p.allocations {
                            if !a.confirmation_filter.is_empty() {
                                filters.push(a.confirmation_filter.clone());
                            }
                        }
                    }
                }
                for f in filters {
                    if subscribed.insert(f.clone()) {
                        // FRAME topic ONLY — the archive/cluster-master ingests
                        // finalized app-shard frames here (materialize / serve /
                        // cluster mirror). It deliberately does NOT subscribe to the
                        // per-shard CONSENSUS topics (`consensus`/`prover`/`dispatch`
                        // and especially `cw` = commonware-simplex votes/certs/blocks):
                        // subscribing meshes+relays them, and relaying every shard's
                        // CW traffic made this node forward hundreds of millions of
                        // consensus messages (dropping ~25% of them), starving the
                        // gossip layer so GLOBAL_FRAME + shard frames stopped
                        // propagating. Shard provers (incl. cluster committee members)
                        // mesh their consensus DIRECTLY, not through the archive.
                        p2p_sub
                            .subscribe(quil_engine::bitmasks::shard_frame_bitmask(&f))
                            .await;
                        info!(
                            shard = %hex::encode(&f),
                            "archive subscribed to per-shard FRAME topic (consensus relay disabled)",
                        );
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(15)) => {}
                    _ = cancel.cancelled() => return Ok(()),
                }
            }
        });
        info!("archive shard-topic subscriber spawned");
    }

    // Commonware-simplex inbound router. Shared, set post-spawn at
    // the archive-sync activation site when the committee is configured; unset
    // (the default) leaves the simplex path off.
    let cw_router: Arc<std::sync::OnceLock<Arc<crate::cw_consensus_bridge::CwInboundRouter>>> =
        Arc::new(std::sync::OnceLock::new());
    // Atomic GLOBAL finalization pipeline, set at the same activation site.
    // Archives route authenticated frames from peers (poller and gossip)
    // through it instead of writing the canonical clock first.
    let global_finalization: Arc<
        std::sync::OnceLock<Arc<quil_engine::global_finalization::GlobalFinalizationPipeline>>,
    > = Arc::new(std::sync::OnceLock::new());
    // Archive app-frame ingest, built below (it needs the gap fetcher). GLOBAL
    // execution materializes it at the points the chain sequences.
    let app_ingest: archive_sync::AppIngestCell = Arc::new(std::sync::OnceLock::new());

    // The committee authors GLOBAL frames: the gossip gate rate-limits the
    // frames they sign per author rather than per forwarding peer.
    p2p_handle.global_frame_gate().set_committee(
        consensus_committee_peer_ids
            .iter()
            .filter_map(|peer_id| peer_id.parse::<quil_p2p::PeerId>().ok()),
    );

    // `cw_router` and `global_finalization` stay unset until activation; report
    // when readers start and stop falling back. Only an archive with a committee
    // ever sets them.
    let activation_waits = Arc::new(activation_wait::ActivationWaits::new(
        archive_mode && !consensus_committee.is_empty(),
    ));
    // Admission of peers' `SubmitGlobalConsensus` deliveries: committee
    // members (the configured committee, or as the router resolves them) and
    // every other caller each get a bounded budget and their own queue to the
    // message loop.
    let (consensus_intake, remote_consensus) = consensus_intake::ConsensusIntake::new(
        consensus_intake::committee_members(&consensus_committee_peer_ids, cw_router.clone()),
    );
    let consensus_intake = Arc::new(consensus_intake);

    // Bind the fixed global committee (genesis archives' Falcon pubkeys) into the
    // receive-path frame validator so CW-finalized global frames arriving over
    // GLOBAL_FRAME gossip are verified via their carried finalization cert (CWCT).
    // Without the committee the validator can't detect the cert, falls through to
    // the legacy BLS-aggregate path, and rejects every cert-bearing gossip frame
    // as "BLS signature INVALID" — which is exactly why non-archives couldn't
    // follow the chain over gossip. The poller's own verifier is already
    // committee-bound (see archive_sync); this gives the gossip path parity.
    let frame_validator = {
        let decode = |keys: &[String]| -> Vec<Vec<u8>> {
            keys.iter().filter_map(|s| hex::decode(s).ok()).collect()
        };
        let (successor, _) = archive_sync::global_committee_successor(
            network,
            &consensus_committee,
            &consensus_committee_peer_ids,
        );
        frame_validator
            .with_global_committee(decode(&consensus_committee))
            .with_global_committee_successor(decode(&successor))
    };

    // Broadcast channel for GlobalService::StreamGlobalMessages. Created here
    // (before archive_sync + the recv loop) so the archive poller can tee
    // GLOBAL_FRAME to cluster workers and the recv loop can feed GLOBAL_PEER_INFO;
    // the gRPC server takes a clone later.
    let global_msg_tx: tokio::sync::broadcast::Sender<
        quil_types::proto::global::StreamGlobalMessagesResponse,
    > = tokio::sync::broadcast::channel(
        quil_rpc::global_service::GLOBAL_MESSAGE_BROADCAST_CAPACITY,
    )
    .0;

    // GLOBAL_FRAME gossip publisher. The CW global finalizer (proposer-only)
    // hands each finalized global frame here; this drain publishes it on the
    // GLOBAL_FRAME topic so REGULAR / non-committee nodes get the chain head over
    // gossip instead of RPC-polling archives (the poller stays as gap-fill).
    // Non-blocking from the consensus finalize path: unbounded send → async
    // publish. Wired only for CW committee members that actually finalize.
    let global_frame_publisher: Option<std::sync::Arc<dyn Fn(Vec<u8>) + Send + Sync>> = {
        let (gf_tx, mut gf_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let gf_p2p = p2p_handle.clone();
        detached_spawner.detach("global-frame-gossip-publish", async move {
            while let Some(data) = gf_rx.recv().await {
                if let Err(e) = gf_p2p
                    .publish(quil_engine::bitmasks::GLOBAL_FRAME.to_vec(), data)
                    .await
                {
                    tracing::debug!(error = %e, "global-frame gossip publish failed");
                }
            }
            Ok(())
        });
        Some(std::sync::Arc::new(move |data: Vec<u8>| {
            let _ = gf_tx.send(data);
        }))
    };

    let inline_frames = inline_frames::SharedInlineFrames::default();
    archive_sync::spawn_all(
        &mut sup,
        archive_sync::ArchiveSyncArgs {
            inline_frames: inline_frames.clone(),
            historical_committees: historical_committees.clone(),
            inclusion_prover: inclusion_prover.clone(),
            committed_shard_sizes: committed_shard_sizes.clone(),
            mtls_seed,
            network,
            genesis_seed: config.engine.genesis_seed.clone(),
            archive_mode,
            archive_pool: archive_pool.clone(),
            clock_store: clock_store.clone(),
            hg_store: hg_store.clone(),
            crdt: crdt.clone(),
            shards_store: shards_store.clone(),
            exec_manager: exec_manager.clone(),
            worker_allocator: worker_allocator.clone(),
            prover_lifecycle: prover_lifecycle.clone(),
            registry_notes,
            prover_registry: prover_registry.clone(),
            worker_manager: worker_manager.clone(),
            coverage_monitor: coverage_monitor.clone(),
            current_frame: current_frame.clone(),
            last_global_head_frame: last_global_head_frame.clone(),
            gossip_freshness: gossip_freshness.clone(),
            header_follow: header_follow.clone(),
            p2p_handle: p2p_handle.clone(),
            prover_pipeline: prover_pipeline.clone(),
            file_key_manager: file_key_manager.clone(),
            frame_prover: frame_prover.clone(),
            message_collector: message_collector.clone(),
            bls_pubkey: bls_pubkey.clone(),
            prover_address,
            genesis_prover_addrs: genesis_prover_addrs.clone(),
            frame_materializer: frame_materializer.clone(),
            consensus_loopback_tx: consensus_loopback_tx.clone(),
            global_frame_publisher,
            peer_id,
            spawner: detached_spawner.clone(),
            consensus_committee,
            consensus_committee_peer_ids,
            consensus_leader_timeout_secs: config.engine.consensus_leader_timeout_secs,
            cw_router: cw_router.clone(),
            global_finalization: global_finalization.clone(),
            activation_waits: activation_waits.clone(),
            app_ingest: app_ingest.clone(),
            // A STABLE subdir of the node's data dir for the simplex journal, so
            // consensus resumes across restarts instead of replaying from the
            // migration head (the CW runtime otherwise defaults to a random temp
            // dir). Mirrors `storage::init`'s db-path default.
            cw_storage_dir: {
                let base = if config.db.path.is_empty() {
                    std::path::PathBuf::from(".config/store")
                } else {
                    std::path::PathBuf::from(&config.db.path)
                };
                base.join("cw-global-consensus")
            },
            global_msg_tx: global_msg_tx.clone(),
        },
    );

    // Archive-only: recover an app-shard frame this archive missed. Gossip
    // carries a frame once, so a frame produced while this node was restarting
    // is gone; without this the frames after it buffer forever, the durable
    // cursor never advances, and that application's app-shard state is frozen
    // for good — invisible while the application is whole (a wallet reads its
    // own node) and fatal once it splits, when a wallet must read an archive.
    // Fetched frames take the same verify-store-and-materialize path as
    // gossiped ones: verified off the message loop, then admitted to the ingest.
    // Frames a waiting GLOBAL frame needs come first; frames later GLOBAL
    // frames need are fetched only while none of those wait.
    let (gap_tx, gap_rx) = tokio::sync::mpsc::channel::<(Vec<u8>, u64)>(512);
    let (prefetch_tx, prefetch_rx) = tokio::sync::mpsc::channel::<(Vec<u8>, u64)>(512);
    // Frames peers ask this archive for and its store lacks: a hole below the
    // ingest's cursor gets its body recovered (`with_missing_frame_reports`).
    let (frame_miss_tx, frame_miss_rx) = tokio::sync::mpsc::channel::<(Vec<u8>, u64)>(256);
    // The archive ingest's validator, once built below.
    let gap_validator: Arc<
        std::sync::OnceLock<Arc<quil_engine::frame_validator::BlsAppFrameValidator>>,
    > = Default::default();
    // The archive ingest and its checks, once built below.
    let gap_ingest: Arc<
        std::sync::OnceLock<(
            Arc<std::sync::Mutex<quil_engine::archive_ingest::ArchiveAppShardIngest>>,
            quil_engine::archive_ingest::ArchiveFrameVerifier,
        )>,
    > = Default::default();
    if archive_mode {
        let pool = archive_pool.clone();
        let loopback = consensus_loopback_tx.clone();
        let gap_validator = gap_validator.clone();
        let gap_ingest = gap_ingest.clone();
        let key = mtls_seed.map(|_| falcon_signing_key.clone());
        let gap_peers = peer_info_cache.clone();
        let gap_registry: Arc<dyn quil_types::consensus::ProverRegistry> = prover_registry.clone();
        let gap_network = config.p2p.network;
        let no_member_notice: Arc<peer_info_file::HourlyNotice> = Default::default();
        // One connection per endpoint and the peer it must reach (none for
        // an archive, which the pool pins), shared by every fetch: a frame
        // each second used to open a new connection to every endpoint it
        // asked.
        type GapEndpoint = peer_info_file::GapEndpoint;
        let clients = Arc::new(peer_info_file::gap_clients());
        detached_spawner.detach("archive-shard-gap-fetch", async move {
            use futures::StreamExt;
            // Fetches at once, across shards. Four, each of one frame asked for
            // only once the one before it arrived, recovered about a frame a
            // second per shard; an archive thousands of frames behind executed
            // one GLOBAL frame in hours and fell further behind (2026-10-19).
            const FETCHES: usize = 16;
            let urgent = futures::stream::unfold(gap_rx, |mut rx| async move {
                rx.recv().await.map(|request| (request, rx))
            });
            let prefetch = futures::stream::unfold(prefetch_rx, |mut rx| async move {
                rx.recv().await.map(|request| (request, rx))
            });
            let requests = futures::stream::select_with_strategy(urgent, prefetch,
                |_: &mut ()| futures::stream::PollNext::Left);
            requests.for_each_concurrent(FETCHES, |(filter, frame_number)| {
                let pool = pool.clone();
                let loopback = loopback.clone();
                let key = key.clone();
                let clients = clients.clone();
                let validator = gap_validator.get().cloned();
                let ingest = gap_ingest.get().cloned();
                // The shard's own members first: they produced the frame and
                // keep it, and they publish a stream endpoint for exactly this
                // filter. Another archive is only a fallback, and a poor one:
                // archives that restarted together (the usual way a gap opens)
                // missed the same frame. A live run sat on such a gap for the
                // whole session while every member of the shard had the frame.
                // Members are the registered provers serving the shard: any
                // key can sign a PeerInfo claiming it. Until the registry has
                // loaded after a restart, every record's claim is taken,
                // bounded, as the members are whom such a restart needs.
                let (members, peer_info_records, registry_loaded) = {
                    let peers = gap_peers.read();
                    let loaded = gap_registry.initial_load_complete();
                    let members = if loaded {
                        peer_info_file::registered_member_endpoints(&peers, &filter, gap_network, &*gap_registry)
                    } else {
                        peer_info_file::shard_member_endpoints(&peers, &filter, gap_network)
                    };
                    (members, peers.len(), loaded)
                };
                if members.is_empty() && no_member_notice.due(&filter) {
                    tracing::info!(filter = %hex::encode(&filter), frame = frame_number, peer_info_records, registry_loaded,
                        "app-shard gap fetch knows no endpoint of a registered member of this shard, so it asks archives only; \
                         it ends when a member's PeerInfo arrives (repeated hourly while it lasts)");
                }
                let mut members: Vec<GapEndpoint> = members
                    .into_iter()
                    .map(|member| (member.addr, Some(member.peer)))
                    .collect();
                async move {
                    let Some(key) = key.as_ref() else { return };
                    // Every one of the shard's members and every archive: an
                    // archive that executed the GLOBAL frames rewarding this
                    // frame holds it. The archive used to be appended after
                    // the members and cut off at six endpoints, so on a shard
                    // with more members it was never asked, and two archives
                    // sat on one missing frame each until GLOBAL lost quorum.
                    // Members were then cut to the first three by address, so
                    // every retry asked the same three of a 16-member shard,
                    // none of which held frame 2063, and every archive's GLOBAL
                    // execution stopped at 903,301 (2026-10-19). The members
                    // are asked in an order that moves with each request and
                    // frame, a few at a time; each endpoint gets its own
                    // deadline, so unreachable members cannot use up the attempt.
                    // Archives follow the first few members, before the rest,
                    // so members that hold the dial for their whole deadline
                    // delay an archive's answer by one deadline at most.
                    // Missing/failed requests are retried by the ingest timer.
                    const ARCHIVES: usize = 8;
                    const CONCURRENT: usize = 4;
                    const PER_ENDPOINT: std::time::Duration = std::time::Duration::from_secs(4);
                    if !members.is_empty() {
                        let turn = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |elapsed| elapsed.as_secs() / 5) as usize;
                        let len = members.len();
                        members.rotate_left(turn.wrapping_add(frame_number as usize) % len);
                    }
                    // An endpoint's connection is dropped when its transport
                    // failed or it answered none of three fetches in a row in
                    // time, and opened again (once, however many fetches ask)
                    // on its next request; one that only missed a deadline
                    // is kept. A member's dial must reach the peer whose
                    // record named the endpoint.
                    let fetch_from = |addr: String, peer: Option<quil_p2p::PeerId>, number: u64| {
                        let filter = filter.clone();
                        let clients = clients.clone();
                        async move {
                            let endpoint: GapEndpoint = (addr, peer);
                            peer_info_file::gap_fetch(&clients, &endpoint, key, filter, number, PER_ENDPOINT).await
                        }
                    };
                    let first = pool.next().await;
                    let mut archives = pool.get_all().await;
                    if let Some(first) = first {
                        if let Some(index) = archives.iter().position(|addr| *addr == first) {
                            archives.rotate_left(index);
                        }
                    }
                    let later_members = members.split_off(CONCURRENT.min(members.len()));
                    let mut endpoints = members;
                    for addr in archives.into_iter().take(ARCHIVES) {
                        let archive: GapEndpoint = (addr, None);
                        if !endpoints.contains(&archive) {
                            endpoints.push(archive);
                        }
                    }
                    endpoints.extend(later_members);
                    // A frame that fails verification (a copy without its
                    // storage attestation, or one this archive stored from a
                    // session that later ended below it) does not end the
                    // round: the next endpoint is asked, as when one lacks
                    // the frame, unless the copy cannot be verified yet
                    // (`gap_fetch_asks_next_source`).
                    let mut failures = Vec::new();
                    let mut noted_refusal = false;
                    let mut awaiting_execution = 0usize;
                    let mut recovered = None;
                    // A frame above the cursor this archive stored before a
                    // restart is checked from its own store first: it
                    // remembers such bodies in memory only, and asking the
                    // network for hundreds of frames per shard it holds
                    // delayed every shard header behind them.
                    const LOCAL: &str = "this archive's store";
                    let local = |number: u64| ingest.as_ref()
                        .and_then(|(_, verifier)| verifier.stored_above_cursor(&filter, number));
                    let stored = local(frame_number).map(|frame| {
                        let attempt: peer_info_file::GapAttempt = Ok(Ok(Some(frame)));
                        (LOCAL.to_string(), None::<quil_p2p::PeerId>, attempt)
                    });
                    let mut attempts = futures::stream::iter(stored).chain(futures::stream::iter(endpoints.iter().cloned().map(|(addr, peer)| {
                        let attempt = fetch_from(addr.clone(), peer, frame_number);
                        async move { (addr, peer, attempt.await) }
                    })).buffer_unordered(CONCURRENT));
                    while let Some((source, source_peer, frame)) =
                        peer_info_file::next_gap_frame(&mut attempts, &filter, frame_number, &mut failures).await
                    {
                        // A frame anchored to a GLOBAL frame this archive has
                        // not stored cannot validate: it is parked below,
                        // unprepared, until that GLOBAL frame is stored.
                        let anchored = ingest.as_ref()
                            .is_none_or(|(_, verifier)| verifier.missing_anchor(&frame).is_none());
                        // Validation needs the storage registrations the
                        // frames' GLOBAL anchors name; an archive whose
                        // execution is behind those anchors fetches them
                        // here, off the ingest lock. A frame without a
                        // certificate comes with the run up to its
                        // certified descendant, the source asked first.
                        let mut prepare_error = None;
                        let frames = match validator.as_ref() {
                            Some(validator) if anchored => {
                                let fetch = |number: u64| {
                                    let asked: GapEndpoint = (source.clone(), source_peer);
                                    let order: Vec<GapEndpoint> = endpoints.iter().filter(|endpoint| **endpoint != asked)
                                        .cloned().collect();
                                    let order: Vec<GapEndpoint> = std::iter::once(asked).chain(order).collect();
                                    let filter = filter.clone();
                                    let fetch_from = &fetch_from;
                                    let local = &local;
                                    async move {
                                        for (addr, peer) in order {
                                            if addr == LOCAL {
                                                if let Some(frame) = local(number) {
                                                    return Some(frame);
                                                }
                                                continue;
                                            }
                                            if let Ok(Ok(Some(frame))) = fetch_from(addr, peer, number).await {
                                                if frame.header.as_ref().is_some_and(|h| h.address == filter && h.frame_number == number) {
                                                    return Some(frame);
                                                }
                                            }
                                        }
                                        None
                                    }
                                };
                                let (frames, prepared) = quil_engine::archive_ingest::prepare_gap_fetched(validator, frame, fetch).await;
                                if let Err(error) = prepared {
                                    if !quil_engine::archive_ingest::gap_fetch_asks_next_source(Some(&error)) {
                                        tracing::info!(filter = %hex::encode(&filter), frame = frame_number, %error,
                                            "app-shard gap fetch: historical storage registrations unavailable");
                                    }
                                    prepare_error = Some(error);
                                }
                                frames
                            }
                            _ => vec![frame],
                        };
                        let through = frames.last().and_then(|frame| frame.header.as_ref()).map_or(frame_number, |h| h.frame_number);
                        match ingest.clone() {
                            // Checked on the blocking pool, concurrently with
                            // other fetches; the ingest is held only to admit.
                            Some((ingest, verifier)) => {
                                let address = filter.clone();
                                let admitted = tokio::task::spawn_blocking(move || {
                                    quil_engine::archive_ingest::admit_fetched(&ingest, &verifier, &address, frames)
                                }).await;
                                use quil_engine::archive_ingest::FetchedFrames;
                                match admitted {
                                    Ok(FetchedFrames::Admitted) => {}
                                    Ok(FetchedFrames::Refused) => {
                                        failures.push(format!("{source}: served a frame that failed verification"));
                                        if !quil_engine::archive_ingest::gap_fetch_asks_next_source(prepare_error.as_ref()) {
                                            break;
                                        }
                                        if !noted_refusal {
                                            noted_refusal = true;
                                            let reason = prepare_error.as_ref()
                                                .map_or_else(|| "failed verification".to_string(), ToString::to_string);
                                            tracing::info!(filter = %hex::encode(&filter), frame = frame_number, %source, %reason,
                                                "app-shard gap fetch: a copy of the frame failed verification; asking the other endpoints \
                                                 for one that verifies");
                                        }
                                        continue;
                                    }
                                    // Not recovered from this endpoint: a forged copy
                                    // must not keep the others from being asked.
                                    Ok(FetchedFrames::AwaitsExecution { anchor, executed }) => {
                                        failures.push(format!("{source}: served a frame whose generation GLOBAL \
                                            execution at {executed} has not authorized (anchor {anchor})"));
                                        awaiting_execution += 1;
                                        continue;
                                    }
                                    // Any endpoint can make up a frame without a
                                    // certificate: answering first, its copy ended
                                    // every round and no other was asked. One whose
                                    // certified descendant checked out is the shard's.
                                    Ok(FetchedFrames::Held) if prepare_error.is_some() => {
                                        failures.push(format!("{source}: served a frame without a certificate, \
                                            and no certified frame that links to it"));
                                        continue;
                                    }
                                    // Whatever preparing it found: another endpoint
                                    // may serve the run whole.
                                    Ok(FetchedFrames::RunRefused) => {
                                        failures.push(format!("{source}: served a frame without a certificate, \
                                            and a frame above it that failed verification"));
                                        continue;
                                    }
                                    Ok(FetchedFrames::Held) => {}
                                    Err(error) => tracing::warn!(filter = %hex::encode(&filter), frame = frame_number, %error,
                                        "app-shard gap fetch: admitting the recovered frames failed"),
                                }
                            }
                            None => for frame in frames {
                                let data = prost::Message::encode_to_vec(&frame);
                                let _ = loopback.send(message_loop::gap_fetched_frame_message(&filter, data)).await;
                            },
                        }
                        recovered = Some((source, through));
                        break;
                    }
                    drop(attempts);
                    match recovered {
                        // Read back after a restart, up to hundreds per shard.
                        Some((source, through)) if source == LOCAL => tracing::debug!(filter = %hex::encode(&filter),
                            frame = frame_number, through, "app-shard gap fetch admitted a frame from this archive's store"),
                        Some((source, through)) => tracing::info!(filter = %hex::encode(&filter), frame = frame_number,
                            through, %source, endpoints_failed = failures.len(),
                            "app-shard gap fetch recovered a missing frame"),
                        None if awaiting_execution > 0 => tracing::info!(filter = %hex::encode(&filter), frame = frame_number,
                            tried = endpoints.len(), awaiting_execution, ?failures,
                            "app-shard gap fetch: endpoints served the frame, but its session generation is not authorized \
                             in executed GLOBAL state yet; it is asked for again once execution reaches its anchor"),
                        None => tracing::info!(filter = %hex::encode(&filter), frame = frame_number,
                            tried = endpoints.len(), ?failures,
                            "app-shard gap fetch found no endpoint with the frame; ingest will retry"),
                    }
                }
            }).await;
            Ok(())
        });
    }

    // Archive-only: ingest full app-shard frames into the archive's CRDT
    // so it holds (and can serve via HyperSync) every shard's state.
    let archive_app_shard_ingest = if archive_mode {
        let ingest = quil_engine::archive_ingest::ArchiveAppShardIngest::new(
            prover_registry.clone() as Arc<dyn quil_types::consensus::ProverRegistry>,
            Arc::new(quil_crypto::FalconKeyConstructor)
                as Arc<dyn quil_types::crypto::BlsConstructor>,
            frame_prover.clone(),
            exec_manager.clone(),
            inclusion_prover.clone(),
            crdt.clone(),
            clock_store.clone() as Arc<dyn quil_types::store::ClockStore>,
        )
        .with_gap_fetch(gap_tx)
        .with_fee_fence_offers(fee_fence_offers(
            fee_fence_transport.clone(),
            detached_spawner.clone(),
        ))
        .with_prefetch(prefetch_tx)
        .with_missing_frame_reports(frame_miss_rx)
        .sequenced();
        let ingest = match mtls_seed.map(|_| falcon_signing_key.clone()) {
            Some(key) => ingest.with_storage_history_source(crate::storage_history::from_pool(
                archive_pool.clone(),
                key,
            )),
            None => ingest,
        };
        let _ = gap_validator.set(ingest.validator());
        let verifier = ingest.verifier();
        let ingest = Arc::new(std::sync::Mutex::new(ingest));
        let _ = gap_ingest.set((ingest.clone(), verifier));
        Some(ingest)
    } else {
        None
    };
    if let Some(ingest) = archive_app_shard_ingest.as_ref() {
        let _ = app_ingest.set(ingest.clone());
    }

    // Explorer service is archive-only (only archives hold the full frame
    // + hypergraph history it serves) and gated by config. The recent-
    // message ring is created here so the message loop can feed it; `None`
    // means no tap and no overhead.
    let explorer_enabled = archive_mode && config.explorer.enabled;
    let explorer_source_share =
        quil_explorer::SourceShare::from_percent(config.explorer.max_source_share_percent);
    let recent_messages: Option<Arc<quil_explorer::RecentMessageRing>> = if explorer_enabled {
        Some(Arc::new(
            quil_explorer::RecentMessageRing::new(quil_explorer::message_ring::DEFAULT_CAPACITY)
                .with_source_share(explorer_source_share),
        ))
    } else {
        None
    };

    message_loop::spawn(
        &mut sup,
        message_loop::MessageLoopArgs {
            inline_frames,
            remote_workers: remote_worker_manager_for_halt.clone(),
            local_cw_tag: quil_engine::bitmasks::shard_cw_addressee_tag(&bls_pubkey),
            clock_store: clock_store.clone(),
            exec_manager: exec_manager.clone(),
            crdt: crdt.clone(),
            genesis_seed: config.engine.genesis_seed.clone(),
            msg_rx,
            consensus_loopback_rx,
            remote_consensus,
            global_msg_tx: global_msg_tx.clone(),
            archive_pool: archive_pool.clone(),
            mtls_seed,
            // Falcon network identity for the prover-tree bootstrap :8340 dial
            // (present iff we have a transport identity, gated by mtls_seed).
            prover_falcon_key: mtls_seed.map(|_| falcon_signing_key.clone()),
            hg_store: hg_store.clone(),
            frame_validator,
            message_collector: message_collector.clone(),
            coverage_monitor: coverage_monitor.clone(),
            worker_allocator: worker_allocator.clone(),
            prover_pipeline: prover_pipeline.clone(),
            peer_info_cache: peer_info_cache.clone(),
            shard_engines: shard_engines.clone(),
            signer_registry: signer_registry.clone(),
            current_frame: current_frame.clone(),
            cw_router: cw_router.clone(),
            global_finalization: global_finalization.clone(),
            activation_waits: activation_waits.clone(),
            last_global_head_frame: last_global_head_frame.clone(),
            gossip_freshness: gossip_freshness.clone(),
            header_follow,
            genesis_archive_peer_ids: genesis_archive_peer_ids.clone(),
            genesis_prover_addrs: genesis_prover_addrs.clone(),
            alert_pubkey: hex::decode(&config.engine.alert_key).unwrap_or_default(),
            network,
            archive_mode,
            prover_lifecycle: prover_lifecycle.clone(),
            prover_registry: prover_registry.clone(),
            worker_manager: worker_manager.clone(),
            prover_address,
            p2p_handle: p2p_handle.clone(),
            time_reel: if !archive_mode {
                Some(Arc::new(quil_engine::time_reel::GlobalTimeReel::new(
                    network,
                )))
            } else {
                None
            },
            spawner: detached_spawner.clone(),
            archive_app_shard_ingest,
            recent_messages: recent_messages.clone(),
            config_brief: crate::effective_config::EffectiveConfig::resolve(
                config,
                &crate::effective_config::Runtime::detect(config, 0, network, archive_mode, false),
            )
            .status_brief({
                // The slots the built verifier admits, whatever chose them.
                #[cfg(feature = "native-proof")]
                {
                    proof_worker.as_ref().map(|worker| worker.concurrency())
                }
                #[cfg(not(feature = "native-proof"))]
                {
                    None
                }
            }),
        },
    );

    // ---------------------------------------------------------------
    // 7. gRPC service
    // ---------------------------------------------------------------
    grpc::spawn_all(
        &mut sup,
        grpc::GrpcArgs {
            announced_addrs: announced_rx,
            stream_served: stream_served_tx,
            frame_observations_path: std::path::Path::new(config_dir)
                .join("frame-observations.bin"),
            diagnostics_spool: std::path::Path::new(config_dir)
                .join(".diagnostics")
                .join("log-bundles"),
            diagnostics_auto: config.logger.log_dir(config_dir).map(|log_dir| {
                quil_rpc::diagnostics_logs::AutoApproval {
                    log_dir,
                    token_maps: config_dir.join(".diagnostics").join("token-maps"),
                }
            }),
            historical_committees: historical_committees.clone(),
            halt_state: halt_state.clone(),
            committed_shard_sizes: committed_shard_sizes.clone(),
            worker_app_states: worker_app_states.clone(),
            shard_engines: shard_engines.clone(),
            remote_fee_workers: remote_worker_manager_for_halt.clone(),
            exec_manager: exec_manager.clone(),
            config: config.clone(),
            network,
            archive_mode,
            db_arc: db_arc.clone(),
            clock_store: clock_store.clone(),
            hg_store: hg_store.clone(),
            message_collector: message_collector.clone(),
            current_frame: current_frame.clone(),
            last_global_head_frame: last_global_head_frame.clone(),
            global_executor: frame_materializer.clone(),
            prover_address,
            prover_registry: prover_registry.clone(),
            signer_registry: signer_registry.clone(),
            prover_pipeline: prover_pipeline.clone(),
            worker_manager: worker_manager.clone(),
            inclusion_prover: inclusion_prover.clone(),
            peer_id,
            p2p_handle: p2p_handle.clone(),
            file_key_manager: file_key_manager.clone(),
            mtls_seed,
            crdt: crdt.clone(),
            peer_info_cache: peer_info_cache.clone(),
            key_store: key_store.clone(),
            metrics_handle: metrics_handle.clone(),
            global_msg_tx: global_msg_tx.clone(),
            archive_pool: archive_pool.clone(),
            app_frame_misses: archive_mode.then_some(frame_miss_tx),
            spawner: detached_spawner.clone(),
            consensus_intake: consensus_intake.clone(),
            consensus_loopback: consensus_loopback_tx.clone(),
        },
    )?;

    // ---------------------------------------------------------------
    // 7b. Explorer REST API (archive-only, config-gated)
    // ---------------------------------------------------------------
    // Serves a read-only JSON API over the live stores — no second DB,
    // no second sync (unlike the standalone Go `node/explorer`). Reuses
    // the same per-shard metadata provider the gRPC global service uses,
    // so `/provers/shards` sizes match `GetAppShards`.
    if explorer_enabled {
        let listen_addr = config.explorer.listen_addr.clone();
        let app_shards_provider: quil_explorer::AppShardsProvider = {
            let crdt = crdt.clone();
            Arc::new(move |shard_key: &[u8], prefix: &[u32]| {
                let info = quil_types::store::ShardInfo {
                    shard_key: shard_key.to_vec(),
                    prefix: prefix.to_vec(),
                    size: Vec::new(),
                    data_shards: 0,
                    commitment: Vec::new(),
                };
                let meta =
                    quil_engine::app_shard_metadata::get_app_shard_metadata(crdt.as_ref(), &info)?;
                Some((meta.size, meta.data_shards, meta.commitments))
            })
        };
        // Coverage-halt durations provider — the same source the archive
        // evictor consults, so the explorer's eviction-risk numbers match
        // real eviction decisions.
        let halt_durations_provider: quil_explorer::HaltDurationsProvider = {
            let cm = coverage_monitor.clone();
            Arc::new(move |frame: u64| cm.current_halt_durations(frame))
        };
        let state = quil_explorer::ExplorerState::new(
            clock_store.clone() as Arc<dyn quil_types::store::ClockStore>,
            crdt.clone(),
            prover_registry.clone() as Arc<dyn quil_types::consensus::ProverRegistry>,
            key_store.clone() as Arc<dyn quil_types::store::KeyStore>,
            shards_store.clone() as Arc<dyn quil_types::store::ShardsStore>,
            Some(app_shards_provider),
            Some(halt_durations_provider),
            peer_info_cache.clone(),
            recent_messages
                .clone()
                .expect("recent_messages ring present when explorer enabled"),
            last_global_head_frame.clone(),
        )
        .with_own_peer_info(own_peer_info);
        // Outside archive mode the shards store keeps the genesis grid: the
        // production KPIs take the current one from the archive cache.
        let state = if archive_mode {
            state
        } else {
            let lifecycle = prover_lifecycle.clone();
            state.with_archive_grid(Arc::new(move || lifecycle.remote_shard_metrics()))
        };
        // An archive prunes request bodies too where its operator asked.
        let clock = clock_store.clone();
        let state =
            state.with_request_retention(Arc::new(move || clock.global_requests_retained_from()));
        // Final production-history rows survive a restart: it then
        // backfills only the rows after the last saved one.
        let state = state.with_history_file(config_dir.join("explorer-history.json"), network);
        // Token operations since 2.1 outlive the pruned request bodies.
        let state = state.with_token_ops_file(config_dir.join("explorer-token-ops.json"), network);
        match tokio::net::TcpListener::bind(&listen_addr).await {
            Ok(listener) => {
                let (supply_index, supply_runner) = quil_explorer::supply_index::SupplyIndex::start(
                    crdt.clone(),
                    hg_store.clone() as Arc<dyn quil_types::store::HypergraphStore>,
                    db_arc.clone() as Arc<dyn quil_types::store::KvDb>,
                );
                let state = state.with_supply_index(supply_index);
                let router = quil_explorer::router(state.clone());
                info!(
                    addr = %listen_addr,
                    source_share_percent = explorer_source_share.percent(),
                    "explorer REST API listening"
                );
                sup.spawn("explorer-http", move |token| async move {
                    quil_explorer::serve(listener, router, explorer_source_share, async move {
                        token.cancelled().await;
                    })
                    .await
                    .map_err(anyhow::Error::from)
                });
                sup.spawn("explorer-token-supply", move |token| async move {
                    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let worker_stop = stop.clone();
                    let mut worker =
                        tokio::task::spawn_blocking(move || supply_runner.run(&worker_stop));
                    tokio::select! {
                        _ = token.cancelled() => {
                            stop.store(true, std::sync::atomic::Ordering::Release);
                            if let Err(error) = worker.await {
                                warn!(%error, "explorer supply worker failed during shutdown");
                            }
                        }
                        result = &mut worker => {
                            warn!(?result, "explorer supply worker stopped; full-scan fallback remains available");
                            // This is an optional cache. Report its failure now,
                            // but do not turn it into a canonical node shutdown.
                            token.cancelled().await;
                        }
                    }
                    Ok(())
                });
                // Token-ops ledger for `/token/supply`; it saves on cancellation.
                let ledger_state = state.clone();
                sup.spawn("explorer-token-ops", move |token| {
                    quil_explorer::token_ops::run(ledger_state, async move {
                        token.cancelled().await;
                    })
                });
                // App-shard production index for `/shards/production`; it
                // saves the history rows on cancellation.
                sup.spawn("explorer-production", move |token| {
                    quil_explorer::production::run_indexer(state, async move {
                        token.cancelled().await;
                    })
                });
            }
            Err(e) => warn!(
                addr = %listen_addr,
                error = %e,
                "failed to bind explorer REST API; explorer disabled",
            ),
        }
    }

    // ---------------------------------------------------------------
    // 8. Wait for shutdown
    // ---------------------------------------------------------------
    let reason = sup.run().await;
    info!("master node shutting down");

    // Stop the worker threads before returning: each closes its own stores
    // as it ends, and process exit must not race that teardown.
    let stopping = worker_manager.clone();
    match tokio::task::spawn_blocking(move || stopping.shutdown(WORKER_SHUTDOWN_GRACE)).await {
        Ok(running) if running.is_empty() => info!("worker threads stopped"),
        Ok(running) => warn!(
            ?running,
            grace_secs = WORKER_SHUTDOWN_GRACE.as_secs(),
            "worker threads still running at the shutdown deadline"
        ),
        Err(error) => warn!(%error, "worker shutdown task failed"),
    }
    // What the archives were never handed is lost with the process: count
    // it, and the open interval's reward proof summary.
    retry_queue.at_shutdown();

    // Release retained RocksDB snapshots before teardown so they don't
    // pin superseded versions past the DB's life. Drop would eventually
    // do this, but an explicit close also stops new generations from
    // being published during shutdown. Any in-flight sync session
    // holding a generation handle keeps its own snapshot alive until it
    // finishes (the Arc clone), then releases.
    crdt.close_snapshots();

    Ok(reason)
}

/// An archive's fee vote fence offers
/// ([`quil_engine::archive_ingest::FeeFenceOffers`]): each header goes to
/// the archives as a member's finalized header does.
fn fee_fence_offers(
    transport: Arc<dyn quil_engine::prover_message_transport::ProverMessageTransport>,
    spawner: quil_lifecycle::DetachedSpawner<anyhow::Error>,
) -> quil_engine::archive_ingest::FeeFenceOffers {
    quil_engine::archive_ingest::FeeFenceOffers::new(Arc::new(move |header: Vec<u8>| {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let request = match CanonicalMessageRequest::wrap(header) {
            Ok(request) => request,
            Err(error) => {
                warn!(%error, "fee vote fence offer: header does not wrap; not offered");
                return;
            }
        };
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        let bundle = match (CanonicalMessageBundle {
            requests: vec![Some(request)],
            timestamp,
        })
        .to_canonical_bytes()
        {
            Ok(bundle) => bundle,
            Err(error) => {
                warn!(%error, "fee vote fence offer: bundle does not encode; not offered");
                return;
            }
        };
        let transport = transport.clone();
        spawner.detach("fee-fence-offer", async move {
            if let Err(error) = transport.publish_prover_bundle(bundle).await {
                warn!(%error, "fee vote fence offer: no archive took it; GLOBAL fences the session only once some proposal carries the header");
            }
            Ok(())
        });
    }))
}

#[cfg(test)]
mod grid_clobber_repro {
    //! Reproduces a grid re-divergence: the removed boot-time
    //! `normalize_quil_token_grid` clobbered the LOCAL grid back to 64-way genesis
    //! on every restart while the CRDT-synced ALLOCATIONS kept their split children,
    //! so the archive's valid-shard set (built from the grid) no longer contained
    //! the deep shards provers were allocated on → `address not in current
    //! valid-shard set` rejects → eviction. Uses the REAL `shard_prefix_to_filter`
    //! (the exact logic archive_sync.rs builds the valid-shard set with).
    use quil_types::store::{ClockStore, ShardInfo, ShardsStore};

    /// Build `valid_shard_addresses` exactly as archive_sync does: for each QUIL
    /// grid row, `shard_prefix_to_filter(shard_key[3..35], prefix)`.
    fn valid_shard_set(
        store: &dyn ShardsStore,
        _quil: &[u8],
        gk: &[u8],
    ) -> std::collections::HashSet<Vec<u8>> {
        store
            .range_app_shards()
            .unwrap()
            .iter()
            .filter(|s| s.shard_key == gk)
            .map(|s| quil_forest::shard_prefix_to_filter(&s.shard_key[3..35], &s.prefix))
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect()
    }

    #[test]
    fn boot_normalize_clobber_desyncs_valid_shard_set_from_split_allocations() {
        let rocks = quil_store::RocksDb::open_in_memory().unwrap();
        let db = rocks.inner();
        let shards = quil_store::RocksShardsStore::new(db.clone());
        let clock = quil_store::RocksClockStore::new(db.clone());
        let quil = quil_execution::domains::QUIL_TOKEN;
        let mut gk = quil_hypergraph::addressing::get_bloom_filter_indices(&quil, 256, 3).to_vec();
        gk.extend_from_slice(&quil);

        // A LEGITIMATELY-SPLIT grid, as `apply_due_shard_changes` leaves it: genesis
        // shards 1..63 (byte-suffix) + genesis shard 0 replaced by its two depth-7
        // children in sentinel bit-path form.
        let child0 = quil_forest::bit_path_to_prefix(&[false; 7]); // 0000000
        let child1 =
            quil_forest::bit_path_to_prefix(&[false, false, false, false, false, false, true]); // 0000001
        let txn = clock.new_transaction(false).unwrap();
        for i in 1u32..64 {
            shards
                .put_app_shard(
                    txn.as_ref(),
                    &ShardInfo {
                        shard_key: gk.clone(),
                        prefix: vec![i],
                        size: vec![],
                        data_shards: 0,
                        commitment: vec![],
                    },
                )
                .unwrap();
        }
        for p in [&child0, &child1] {
            shards
                .put_app_shard(
                    txn.as_ref(),
                    &ShardInfo {
                        shard_key: gk.clone(),
                        prefix: p.clone(),
                        size: vec![],
                        data_shards: 0,
                        commitment: vec![],
                    },
                )
                .unwrap();
        }
        txn.commit().unwrap();

        // The confirmation_filter a prover on the depth-7 child submits as the
        // coverage-proof `FrameHeader.address` (== the explorer's `…794d9 000700`).
        let deep_filter = quil_forest::shard_prefix_to_filter(&quil, &child0);

        // PRE-clobber (split grid = post-FIX): valid-set INCLUDES the depth-7 shard
        // → the collector's `!valid.contains(address)` is false → proof ACCEPTED.
        let valid_split = valid_shard_set(&shards, &quil, &gk);
        assert!(
            valid_split.contains(&deep_filter),
            "split grid's valid-set contains the depth-7 shard the prover is on"
        );

        // CLOBBER — exactly what the removed `normalize_quil_token_grid` did on every
        // mainnet restart: delete all QUIL rows, force 64-way genesis.
        let txn = clock.new_transaction(false).unwrap();
        for s in shards
            .range_app_shards()
            .unwrap()
            .into_iter()
            .filter(|s| s.shard_key == gk)
        {
            shards
                .delete_app_shard(txn.as_ref(), &s.shard_key, &s.prefix)
                .unwrap();
        }
        for i in 0..64u32 {
            shards
                .put_app_shard(
                    txn.as_ref(),
                    &ShardInfo {
                        shard_key: gk.clone(),
                        prefix: vec![i],
                        size: vec![],
                        data_shards: 0,
                        commitment: vec![],
                    },
                )
                .unwrap();
        }
        txn.commit().unwrap();

        // POST-clobber (64-way grid = the BUG): the depth-7 shard is GONE from the
        // valid-set, but the allocation (CRDT-synced) is still on it → the collector
        // rejects the proof with `address not in current valid-shard set`.
        let valid_clobbered = valid_shard_set(&shards, &quil, &gk);
        assert_eq!(valid_clobbered.len(), 64, "clobbered to 64-way genesis");
        assert!(
            !valid_clobbered.contains(&deep_filter),
            "CLOBBER desyncs the valid-set: the depth-7 shard the prover is allocated on is no longer valid → proof rejected (the observed eviction cause)"
        );
        // `valid_clobbered` here is byte-for-byte what archive_sync installs via
        // `set_valid_shard_addresses`, and the collector rejects a shard-frame when
        // `!valid.contains(&fh.address)` — so `!valid_clobbered.contains(&deep_filter)`
        // above IS the observed reject, and `valid_split.contains(&deep_filter)` above
        // is the accept once the grid stops being clobbered.
    }
}

#[cfg(test)]
mod genesis_archive_pool_tests {
    use std::collections::BTreeSet;

    /// The mainnet archive pool holds each bootstrap archive once, at its
    /// IPv4 address on port 8340 and pinned to that archive: the archives
    /// serve `tcp/8340` over IPv4 only, while the bootstrap list names
    /// them over both families.
    #[test]
    fn the_genesis_archive_pool_holds_each_archive_once_over_ipv4() {
        let entries = quil_config::MAINNET_BOOTSTRAP_PEERS;
        assert!(
            entries.iter().any(|entry| entry.starts_with("/ip6/")),
            "premise: the bootstrap list names the archives over IPv6 too"
        );
        let expected: BTreeSet<(String, String)> = entries
            .iter()
            .filter_map(|entry| {
                let rest = entry.strip_prefix("/ip4/")?;
                let ip = rest.split('/').next()?;
                let peer = entry.rsplit("/p2p/").next()?;
                Some((format!("{ip}:8340"), peer.to_string()))
            })
            .collect();
        let endpoints = super::pin_genesis_archive_endpoints();
        let pooled: BTreeSet<(String, String)> = endpoints
            .iter()
            .map(|endpoint| {
                let peer = quil_rpc::archive_client::pinned_archive_peer(endpoint)
                    .unwrap_or_else(|| panic!("archive pool endpoint {endpoint} unpinned"));
                (endpoint.clone(), peer.to_string())
            })
            .collect();
        let peers: BTreeSet<&String> = pooled.iter().map(|(_, peer)| peer).collect();
        assert_eq!(
            pooled, expected,
            "archive pool endpoints are not the bootstrap list's IPv4 entries at 8340"
        );
        assert_eq!(
            (endpoints.len(), peers.len()),
            (4, 4),
            "archive pool endpoints and their archives"
        );
    }

    /// A mainnet node starts with its configured archives first and every
    /// genesis archive after them. A genesis archive configured at another
    /// address stays one archive, and an entry naming another peer for a
    /// genesis archive's endpoint does not repoint it.
    #[tokio::test]
    async fn configured_archives_add_to_the_genesis_pool() {
        let (genesis_peer, genesis_ip) = quil_engine::genesis::genesis_archive_static_ips()
            .into_iter()
            .next()
            .unwrap();
        let genesis = format!("{genesis_ip}:8340");
        let other = quil_p2p::PeerId::random();
        let configured = [
            "/ip4/8.8.8.8/tcp/8340".to_string(),
            format!("/dns6/archive.example.com/tcp/8340/p2p/{genesis_peer}"),
            format!("/ip4/{genesis_ip}/tcp/8340/p2p/{other}"),
        ];
        let pool = quil_rpc::ArchiveEndpointPool::new(std::time::Duration::from_secs(30));
        super::seed_archive_pool(&pool, &configured, 0).await;

        let pooled = pool.get_all().await;
        assert_eq!(
            pooled[..3],
            [
                "8.8.8.8:8340".to_string(),
                "archive.example.com:8340".to_string(),
                genesis.clone(),
            ],
            "configured_archives_not_first"
        );
        for endpoint in super::pin_genesis_archive_endpoints() {
            assert!(
                pooled.contains(&endpoint),
                "genesis_archive_left_the_pool: {endpoint}"
            );
        }
        assert_eq!(
            quil_rpc::archive_client::pinned_archive_peer(&genesis).map(|peer| peer.to_string()),
            Some(genesis_peer),
            "configured_entry_repointed_a_genesis_archive"
        );
        // Four genesis archives and the operator's own.
        assert_eq!(pool.archives().await.len(), 5, "archives in the pool");
    }
}
