use std::path::PathBuf;
use std::sync::Arc;

use tracing::{info, warn};

// Import KeyManager trait for get_public_key/get_signer methods
use quil_keys::KeyManager as _;

use quil_lifecycle::{ShutdownReason, Supervisor};

/// This worker process's hypergraph over its own store. A process whose
/// application sizes do not load does not start.
fn open_hypergraph(
    db: &Arc<quil_store::RocksDb>,
    inclusion_prover: Arc<dyn quil_types::crypto::InclusionProver>,
    mainnet_quil_grid: bool,
) -> quil_types::error::Result<Arc<quil_hypergraph::HypergraphCrdt>> {
    use crate::master_node::worker_manager;
    let crdt = worker_manager::open_worker_hypergraph(db, inclusion_prover, mainnet_quil_grid);
    let store = db.inner().path().display().to_string();
    worker_manager::initialize_worker_size_accounting(&crdt, &store)?;
    worker_manager::start_worker_store_upkeep(&crdt, db);
    Ok(crdt)
}

pub(crate) async fn start(
    mut sup: Supervisor<anyhow::Error>,
    config: &quil_config::Config,
    config_dir: &std::path::Path,
    core_id: u32,
    parent_process: u32,
) -> anyhow::Result<ShutdownReason<anyhow::Error>> {
    info!(core_id, parent_process, "worker node starting");

    // Separate processes must apply the same network settings and localnet
    // epoch override as their master before opening or evaluating state.
    crate::consensus_settings::initialize(config.p2p.network);

    // Fail before creating/opening any store when the verifier installation
    // is unusable. Separate processes own separate admission slots.
    #[cfg(feature = "native-proof")]
    let proof_worker = crate::proof_worker::build_node_worker(config)?;

    // Resolve the per-worker store path. Worker processes can NOT
    // share the master's RocksDB directory: RocksDB takes an exclusive
    // file lock per `LOCK` file, so a second `open` against the same
    // path fails. Each worker must own its own store.
    //
    // Resolution order:
    //   1. `db.worker_paths[core_id - 1]` (core 0 is master).
    //   2. `db.worker_path_prefix` with `%d` → core id.
    //   3. `<db.path or .config/store>/worker-<core_id>`.
    let db_path = crate::prover_tree_syncer_prod::worker_store_path(
        &config.db.worker_paths,
        &config.db.worker_path_prefix,
        &config.db.path,
        core_id,
    );
    info!(core_id, db_path = %db_path.display(), "worker store path resolved");
    std::fs::create_dir_all(&db_path)?;
    let db = quil_store::RocksDb::open_with_coin_changes(&db_path, config.db.coin_changes_enabled)?;
    db.inner()
        .register_store(quil_forest::StoreRole::Worker(core_id));
    quil_store::large_vertex_index::start(&db.inner(), format!("worker {core_id}"));
    crate::storage_watch::start(&config.db);
    // This process's store, once it stops writing, is reopened by a restart
    // of the process once its disk has room again, or five minutes after a
    // corrupt block (storage_watch::exit_when_store_reopenable).
    sup.run_until_cancelled("store-reopen", move |_token| {
        crate::storage_watch::exit_when_store_reopenable(quil_forest::StoreRole::Worker(core_id))
    });
    let db_arc = Arc::new(db);
    let rocks_clock = Arc::new(quil_store::RocksClockStore::new(db_arc.inner()));
    let clock_store: Arc<dyn quil_types::store::ClockStore> = rocks_clock.clone();
    let hg_store = Arc::new(quil_store::RocksHypergraphStore::new(db_arc.inner()));

    // Per-worker crypto + CRDT + execution engines. Each worker
    // process owns its own RocksDB store (per `worker_path_prefix`)
    // and therefore its own crdt + execution manager.
    let inclusion_prover: Arc<dyn quil_types::crypto::InclusionProver> =
        Arc::new(quil_tries::ShaInclusionProver);
    let key_manager: Arc<dyn quil_types::crypto::KeyManager> =
        Arc::new(quil_crypto::DefaultKeyManager::new());
    let crdt = open_hypergraph(&db_arc, inclusion_prover.clone(), config.p2p.network == 0)?;
    // Before any thread writes to the store.
    mark_worker_store(&rocks_clock, core_id);
    // Its own shard chain: only frames its engine can no longer read go.
    // Its engine journals under its own data dir (`data_dir` below).
    crate::clock_retention::spawn_worker_frame_pruner(
        &rocks_clock,
        core_id,
        config.p2p.network,
        Some(db_path.clone()),
        format!("worker-{core_id}"),
    );
    // Same crypto setup as the master node — bulletproof is real;
    // Decaf / circuit compiler are still noop stubs pending production
    // impls. See the master block earlier in this file for rationale.
    let circuit_compiler_worker: Arc<dyn quil_types::execution::CircuitCompiler> =
        Arc::new(quil_execution::testing::NoopCircuitCompiler);
    let clock_store_for_exec_worker: Arc<dyn quil_types::store::ClockStore> = clock_store.clone();
    let hypergraph_resolver_worker: Arc<
        dyn quil_execution::hypergraph_intrinsic::HypergraphConfigResolver,
    > = Arc::new(
        quil_execution::hypergraph_intrinsic::CrdtHypergraphConfigResolver::new(crdt.clone()),
    );
    let exec_manager = quil_execution::ExecutionEngineManager::new(
        inclusion_prover.clone(),
        key_manager.clone(),
        crdt.clone(),
        circuit_compiler_worker,
        clock_store_for_exec_worker,
        hypergraph_resolver_worker,
        true,
    )
    .with_pricing_network(config.p2p.network)
    .with_application_venue()?;
    // A separate OS process cannot share the master's admission slot, so the
    // remote worker builds its own verifier client from the same configuration.
    #[cfg(feature = "native-proof")]
    let exec_manager = {
        crate::proof_worker::install_token_worker(
            exec_manager,
            config.p2p.network,
            proof_worker.as_ref(),
        )?
    };
    let exec_manager = Arc::new(exec_manager);

    // Key management — same keys as master
    let bls_ctor = quil_crypto::FalconKeyConstructor;
    let keys_path = config.key.key_store_file.path.clone();
    let proving_key_id = if config.engine.proving_key_id.is_empty() {
        "q-prover-key".to_string()
    } else {
        config.engine.proving_key_id.clone()
    };
    let file_key_manager = Arc::new(quil_keys::FileKeyManager::new(
        PathBuf::from(&keys_path),
        &config.key.key_store_file.encryption_key,
        proving_key_id,
        Box::new(bls_ctor),
    )?);
    file_key_manager.set_peer_priv_key_hex(&config.p2p.peer_priv_key);
    let bls_pubkey = file_key_manager.get_public_key(quil_types::crypto::KeyType::Falcon512)?;
    let prover_address = quil_crypto::poseidon::hash_bytes_to_32(&bls_pubkey)?;

    // Shared prover registry (syncs from store)
    let prover_registry = Arc::new(quil_execution::SharedProverRegistry::new());

    // Frame prover
    let frame_prover: Arc<dyn quil_types::crypto::FrameProver> =
        Arc::new(quil_crypto::WesolowskiFrameProver::new(2048));
    let message_collector = Arc::new(quil_engine::message_collector::MessageCollector::new());
    let fee_manager: Arc<dyn quil_types::consensus::DynamicFeeManager> =
        Arc::new(quil_engine::InMemoryDynamicFeeManager::new(360));

    // BLS signer factory
    let fkm = file_key_manager.clone();
    let signer_factory: Arc<dyn Fn() -> Box<dyn quil_types::crypto::Signer> + Send + Sync> =
        Arc::new(move || {
            fkm.get_signer(quil_types::crypto::KeyType::Falcon512)
                .expect("BLS signer should be available")
        });

    // Compute worker listen address from config
    let listen_addr = quil_engine::worker_node::worker_listen_addr(
        core_id,
        &config.engine.data_worker_base_listen_multiaddr,
        config.engine.data_worker_base_stream_port,
        &config.engine.data_worker_stream_multiaddrs,
    );

    // Master endpoint — derived from p2p.stream_listen_multiaddr.
    // In a cluster, the worker's config has that field pointed at the
    // master's stream listener; on single-machine setups it's the
    // local `/ip4/0.0.0.0/tcp/8340` and gets rewritten to localhost.
    let master_endpoint = quil_engine::worker_node::master_grpc_endpoint(&config);
    // Clone for the syncer (master_endpoint gets moved into WorkerNodeConfig).
    let master_endpoint_for_syncer = master_endpoint.clone();

    // Worker's Ed448 seed for mTLS to the master. The master's
    // GlobalService listener requires mTLS; without a seed configured
    // here the worker would dial plaintext and the master's TLS
    // acceptor would immediately close the connection (surfaces as
    // "h2 protocol error" in the worker logs).
    let worker_mtls_seed: Option<[u8; 57]> = {
        let bytes = hex::decode(&config.p2p.peer_priv_key).unwrap_or_default();
        if bytes.len() >= 57 {
            let mut seed = [0u8; 57];
            seed.copy_from_slice(&bytes[..57]);
            Some(seed)
        } else {
            None
        }
    };
    if worker_mtls_seed.is_none() {
        warn!(
            "worker has no Ed448 seed configured (p2p.peerPrivKey empty or short); \
             will dial master in plaintext — only works against a plaintext-allowing \
             master (single-machine dev only)",
        );
    }
    let factory_endpoint = master_endpoint.clone();
    // Worker dials the master's :8340 with the node's FALCON identity, so the
    // handshake peer-id == the node's peer-id (the master's self-identity gate).
    let worker_dialer_falcon_sk: Option<Vec<u8>> = file_key_manager
        .get_private_key(quil_types::crypto::KeyType::Falcon512)
        .ok();
    let channel_factory: quil_engine::worker_node::MasterChannelFactory = Arc::new(move || {
        let endpoint_str = factory_endpoint.clone();
        let seed = worker_dialer_falcon_sk.clone();
        Box::pin(async move {
            use tonic::transport::Endpoint;
            let endpoint = Endpoint::from_shared(endpoint_str)
                .map_err(|e| {
                    Box::new(std::io::Error::other(format!("endpoint: {}", e)))
                        as Box<dyn std::error::Error + Send + Sync>
                })?
                .connect_timeout(std::time::Duration::from_secs(10))
                .keep_alive_while_idle(true);
            match seed {
                Some(seed) => {
                    // sntrup761 PQNoise (post-quantum), matching the master's
                    // pqnoise-only :8340 acceptor. The worker dials with the
                    // node's OWN Ed448 seed, so the handshake authenticates its
                    // peer_id == the node's peer_id — which the master's
                    // self-identity gate on worker-privileged RPCs enforces.
                    // (Was Ed448/X.509 mTLS via QuilTlsConnector — a transport
                    // mismatch against the pqnoise server + not post-quantum.)
                    // The master holds the same identity, so a node answering
                    // at its address as another is refused.
                    let connector = quil_rpc::QuilPqNoiseConnector::to_own_master(seed)
                        .map_err(|e| e as Box<dyn std::error::Error + Send + Sync>)?;
                    let channel = endpoint
                        .connect_with_connector(connector)
                        .await
                        .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
                    Ok(channel)
                }
                None => {
                    let channel = endpoint
                        .connect()
                        .await
                        .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
                    Ok(channel)
                }
            }
        })
    });

    // Worker-channel mTLS materials: derived deterministically from the node's
    // Falcon key (the master derives the identical cert), so the DataIpc server
    // requires a client cert from a master holding the node's key — closing the
    // previously plaintext/unauthenticated control channel. Without them the
    // worker does not start: it would serve DataIpc as unauthenticated
    // plaintext on its listen address.
    let channel_tls = file_key_manager
        .get_private_key(quil_types::crypto::KeyType::Falcon512)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .and_then(|sk| {
            quil_rpc::quil_tls::build_worker_channel_cert(&sk).map_err(|e| anyhow::anyhow!("{e}"))
        })
        .map_err(|e| {
            anyhow::anyhow!(
                "worker not started: could not build the worker-channel mTLS certificate from \
                 the node's Falcon key ({e}); without it the worker would serve DataIpc \
                 unauthenticated. Check that the worker reads the node's keys file"
            )
        })?;
    let (channel_tls_ca_pem, channel_tls_leaf_pem, channel_tls_key_pem) = (
        Some(channel_tls.ca_cert_pem),
        Some(channel_tls.leaf_cert_pem),
        Some(channel_tls.leaf_key_pem),
    );

    let worker_config = quil_engine::worker_node::WorkerNodeConfig {
        core_id,
        master_endpoint,
        listen_addr,
        channel_tls_ca_pem,
        channel_tls_leaf_pem,
        channel_tls_key_pem,
        parent_pid: if parent_process > 0 {
            Some(parent_process)
        } else {
            None
        },
        channel_factory: Some(channel_factory),
        // Persist the app-shard CW journal under the worker's resolved data dir
        // (else the ephemeral temp journal panics on prune once a real committee
        // starts producing views).
        data_dir: Some(db_path.clone()),
    };

    let reward_greedy = config.engine.reward_strategy == "reward-greedy";
    // Mainnet (`p2p.network == 0`) uses 3 — matches the protocol's
    // halt-risk floor so a single prover can't drive consensus alone.
    // Testnets use 1 so a single-prover test cluster still progresses.
    let min_active_provers_for_propose: u64 = if config.p2p.network == 0 { 3 } else { 1 };

    // Concrete registry + store for the post-sync refresh hook (the trait
    // `refresh()` is a no-op; a cluster worker must `refresh_from_store` to
    // repopulate its registry after syncing the prover tree, else its committee
    // build fails and the shard engine stays passive).
    let registry_refresh: Arc<dyn Fn() -> quil_types::error::Result<()> + Send + Sync> = {
        let r = prover_registry.clone();
        let s = hg_store.clone();
        Arc::new(move || r.refresh_from_store(s.as_ref()))
    };
    let mut worker_node = quil_engine::worker_node::WorkerOnlyNode::new(
        worker_config,
        clock_store,
        prover_registry as Arc<dyn quil_types::consensus::ProverRegistry>,
        frame_prover,
        message_collector,
        fee_manager,
        prover_address.to_vec(),
        bls_pubkey,
        signer_factory,
        reward_greedy,
        min_active_provers_for_propose,
    )
    .with_state_engines(crdt.clone(), exec_manager, inclusion_prover)
    // Back the storage-attestation replica store with the worker's own RocksDB
    // (disjoint keyspace from the hypergraph store). Without this the cluster
    // worker never emits a storage attestation and its shard reward is withheld.
    .with_kv_db(db_arc.clone() as Arc<dyn quil_types::store::KvDb>)
    .with_registry_refresh(registry_refresh);

    // The master collects this worker's own log lines into the diagnostics
    // log bundles it approves, over the worker channel (`ExportLogs`); its
    // host and user names travel along for the master's redactor.
    {
        let log_dir = config.logger.log_dir(config_dir);
        let home_paths: Vec<PathBuf> = std::iter::once(config_dir.to_path_buf())
            .chain(log_dir.clone())
            .collect();
        worker_node = worker_node.with_log_export(Arc::new(
            move |request: quil_types::proto::node::ExportWorkerLogsRequest| {
                quil_rpc::log_export::worker::spawn_export(
                    log_dir.clone(),
                    core_id,
                    request,
                    home_paths.clone(),
                )
            },
        ));
    }

    // Wire the prover-tree syncer so the worker can sync the global
    // prover tree from the master at startup and before materializing
    // frames with a prover-root mismatch. In Go, workers call
    // `HyperSyncSelf` which dials the master's
    // HypergraphComparisonService. We reuse the master_endpoint (the
    // same one the gRPC message stream connects to — port 8340).
    if worker_mtls_seed.is_some() {
        // Extract `host:port` from the master endpoint URL
        // (`http://host:port`) for the syncer. Dials with the Falcon network
        // identity (the same one the master's :8340 acceptor expects).
        let stream_addr = master_endpoint_for_syncer
            .strip_prefix("http://")
            .unwrap_or(&master_endpoint_for_syncer)
            .to_string();
        if let Ok(falcon_sk) =
            file_key_manager.get_private_key(quil_types::crypto::KeyType::Falcon512)
        {
            worker_node = worker_node
                .with_storage_history_source(crate::storage_history::from_master(
                    stream_addr.clone(),
                    falcon_sk.clone(),
                ))
                .with_global_anchor_source(crate::storage_history::global_frames_from_master(
                    stream_addr.clone(),
                    falcon_sk.clone(),
                ));
            let prod_syncer = Arc::new(worker_tree_syncer(
                stream_addr,
                hg_store.clone(),
                falcon_sk,
                crdt.clone(),
                config.p2p.network,
            ));
            worker_node =
                worker_node.with_outgoing_history_source(prod_syncer.outgoing_history_source());
            worker_node = with_delivery_sources(worker_node, &prod_syncer);
            quil_engine::storage_snapshot::install_remote(prod_syncer.storage_snapshot_remote(
                crate::prover_tree_syncer_prod::snapshot_scratch_dir(&db_path),
                tokio::runtime::Handle::current(),
            ));
            quil_engine::storage_labels::install(
                crate::prover_tree_syncer_prod::storage_labels_dir(&db_path),
            );
            let syncer: Arc<dyn quil_engine::prover_tree_syncer::ProverTreeSyncer> = prod_syncer;
            worker_node = worker_node.with_prover_tree_syncer(syncer);
        }
    } else {
        warn!("worker has no mTLS seed — prover-tree sync will be unavailable");
    }

    // Outbound pubsub. Two mutually exclusive modes:
    //   * `engine.enable_master_proxy = true` → dial the master's
    //     PubSubProxy on the peer mTLS listener and route all pubsub
    //     through it. Used when one machine should be the only mesh
    //     participant (homogenous LAN layouts, gateway-style setups).
    //   * `engine.enable_master_proxy = false` → the worker spins up
    //     its own libp2p instance with a synthetic peer key (per
    //     `node/p2p/blossomsub.go:473-496`) and joins the mesh
    //     directly. Pubsub messages are signed with the REAL prover
    //     key so peers attribute them to the prover, not the worker
    //     host. Required for multi-machine clusters where workers and
    //     master live on different hosts.
    if config.engine.enable_master_proxy {
        let master_addr = quil_engine::worker_node::master_grpc_endpoint(&config);
        // `master_addr` is already `http://host:port`. A worker started
        // before its master keeps connecting in the background instead of
        // running receive-only until restarted; its publishes are dropped
        // until the proxy connects.
        let proxy: Arc<std::sync::OnceLock<Arc<quil_rpc::proxy_pubsub::ProxyPubSub>>> =
            Arc::default();
        let master_addr_for_publish = master_addr.clone();
        let mut outage = quil_engine::outage::Outage::default();
        match quil_rpc::proxy_pubsub::ProxyPubSub::connect(master_addr.clone(), None).await {
            Ok(connected) => {
                let _ = proxy.set(Arc::new(connected));
                info!(master = %master_addr, "worker connected to master PubSubProxy");
            }
            Err(e) => {
                let _ = outage.observe(std::time::Instant::now(), false);
                warn!(error = ?e, master = %master_addr, scope = "local", action = "check",
                    "worker proxy connect failed — retrying in the background; this worker's publishes are \
                     dropped until it connects; check that the master runs and listens on that address");
                let proxy = proxy.clone();
                let master_addr = master_addr.clone();
                sup.spawn_startup_task("worker-proxy-connect", move |token| async move {
                    let mut backoff = std::time::Duration::from_secs(1);
                    loop {
                        tokio::select! {
                            _ = token.cancelled() => return Ok(()),
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(std::time::Duration::from_secs(30));
                        let connected = quil_rpc::proxy_pubsub::ProxyPubSub::connect(master_addr.clone(), None).await;
                        let now = std::time::Instant::now();
                        match connected {
                            Ok(connected) => {
                                let _ = proxy.set(Arc::new(connected));
                                if let Some(quil_engine::outage::OutageEvent::Ended { secs, failures }) = outage.observe(now, true) {
                                    info!(master = %master_addr, secs, failures,
                                        "worker connected to master PubSubProxy after {} failed attempts over {}s", failures, secs);
                                }
                                return Ok(());
                            }
                            Err(e) => {
                                if let Some(quil_engine::outage::OutageEvent::Continues { secs, failures }) = outage.observe(now, false) {
                                    warn!(error = ?e, master = %master_addr, secs, failures, scope = "local", action = "check",
                                        "worker still cannot connect to master PubSubProxy; its publishes are dropped");
                                }
                            }
                        }
                    }
                });
            }
        }
        let proxy_for_publish = proxy.clone();
        // A committee handoff seal dropped before the proxy connects warns,
        // at most once a minute with the count dropped since; other
        // publishes are routine and dropped quietly.
        let dropped_seals: Arc<std::sync::Mutex<(Option<std::time::Instant>, u64)>> =
            Arc::default();
        let publish_fn: quil_engine::worker_node::PublishFn = Arc::new(move |bitmask, data| {
            let p = proxy_for_publish.get().cloned();
            if p.is_none() && bitmask.as_slice() == quil_engine::bitmasks::GLOBAL_PROVER {
                if let Ok(mut dropped) = dropped_seals.lock() {
                    dropped.1 += 1;
                    let now = std::time::Instant::now();
                    if dropped.0.is_none_or(|at| {
                        now.duration_since(at) >= std::time::Duration::from_secs(60)
                    }) {
                        warn!(master = %master_addr_for_publish, dropped = dropped.1, scope = "local", action = "check",
                                "committee handoff seal not published: the master PubSubProxy is not connected yet; \
                                 check that the master runs and listens on that address");
                        *dropped = (Some(now), 0);
                    }
                }
            }
            Box::pin(async move {
                let Some(p) = p else {
                    tracing::debug!("proxy publish dropped: master PubSubProxy not connected yet");
                    return;
                };
                if let Err(e) = p.publish(bitmask, data).await {
                    if let Some(attempts) =
                        quil_engine::bounded_warn::due("proxy publish failed", &[], &[])
                    {
                        warn!(attempts, error = %e, "proxy publish failed");
                    }
                }
            })
        });
        worker_node = worker_node.with_publish_fn(publish_fn);
    }

    // Worker-owned p2p when proxy is off. Carry the receiver out of
    // this scope so we can spawn the routing task after the worker is
    // wrapped in an Arc.
    let worker_owned_p2p: Option<(
        Arc<quil_p2p::P2PHandle>,
        tokio::sync::mpsc::Receiver<quil_p2p::ReceivedMessage>,
    )> = if !config.engine.enable_master_proxy {
        // Falcon q-prover-key = the node's real network identity; the worker
        // signs pubsub as it (msg.from = real Falcon peer-id) while keeping a
        // synthetic Ed448 host identity.
        let worker_falcon_sk = file_key_manager
            .get_private_key(quil_types::crypto::KeyType::Falcon512)
            .map_err(|e| anyhow::anyhow!("worker load Falcon identity key: {}", e))?;
        let p2p_node =
            quil_p2p::P2PNode::new_for_worker(&config.p2p, core_id, Some(&worker_falcon_sk))
                .map_err(|e| anyhow::anyhow!("worker p2p node init: {}", e))?;
        let worker_listen = quil_p2p::P2PNode::worker_listen_multiaddr(&config.engine, core_id)
            .map_err(|e| anyhow::anyhow!("worker p2p listen addr: {}", e))?;
        info!(core_id, listen = %worker_listen, "starting worker-owned p2p");
        let (handle, rx) = p2p_node
            .start(&mut sup, &worker_listen)
            .await
            .map_err(|e| anyhow::anyhow!("worker p2p start: {}", e))?;
        let handle = Arc::new(handle);
        // Workers subscribe to GLOBAL_PEER_INFO (peer discovery) and
        // GLOBAL_ALERT. GLOBAL_FRAME, GLOBAL_PROVER, and GLOBAL_CONSENSUS are
        // deliberately omitted:
        //   - GLOBAL_FRAME: received via master gRPC stream
        //   - GLOBAL_PROVER: submitted via direct gRPC to archives
        //   - GLOBAL_CONSENSUS: workers participate in PER-SHARD
        //     consensus only (subscribed dynamically on Respawn via
        //     `subscribe_to_shard_bitmasks`). Subscribing to GLOBAL
        //     causes every worker to relay every shard's votes/
        //     proposals — massive amplification with zero benefit.
        // The topics get the master's mesh checks first, shard topics
        // included (the fallback): without them the worker forwarded what
        // masters refuse, and their scores of it fell.
        crate::master_node::networking::join_global_topics(
            &handle,
            crate::master_node::networking::MeshRole::Worker,
        )
        .await;
        // Wire publish_fn → worker's own p2p.
        let p2p_for_publish = handle.clone();
        let publish_fn: quil_engine::worker_node::PublishFn = Arc::new(move |bitmask, data| {
            let h = p2p_for_publish.clone();
            Box::pin(async move {
                if let Err(e) = h.publish(bitmask, data).await {
                    if let Some(attempts) =
                        quil_engine::bounded_warn::due("worker p2p publish failed", &[], &[])
                    {
                        warn!(attempts, error = %e, "worker p2p publish failed");
                    }
                }
            })
        });
        worker_node = worker_node
            .with_publish_fn(publish_fn)
            .with_p2p_handle(handle.clone());
        Some((handle, rx))
    } else {
        None
    };

    let worker = Arc::new(worker_node);

    // Route incoming pubsub messages from the worker's own p2p into
    // the active engine. The worker's `route_message` dispatches by
    // bitmask pattern; if no engine is active yet, the message is
    // silently dropped.
    if let Some((_handle, mut rx)) = worker_owned_p2p {
        let route_worker = worker.clone();
        sup.run_until_cancelled("worker-p2p-router", move |_token| async move {
            loop {
                match rx.recv().await {
                    // `msg.from` is the gossip sender's PeerId — needed to
                    // resolve the committee key for inbound app-shard CW.
                    Some(msg) => route_worker.route_message(
                        &msg.data,
                        &msg.bitmask,
                        &msg.from,
                        &msg.via,
                        msg.received,
                    ),
                    None => break,
                }
            }
            info!("worker p2p routing task stopped");
            Ok(())
        });
    }

    info!(core_id, "worker node initialized, starting event loop");

    // Memory telemetry for THIS worker process. In cluster mode each worker
    // is a SEPARATE OS process with its own jemalloc heap + RocksDB, invisible
    // to the master's status tick — so without this a cluster worker's memory
    // (the most likely OOM contributor on a node running many workers) is
    // completely unmonitored. Mirrors the master's `"jemalloc stats"` and the
    // thread-worker's `"worker rocksdb memory"` lines. Every 60s.
    {
        let db_for_mem = db_arc.clone();
        let crdt_for_mem = crdt.clone();
        sup.run_until_cancelled("worker-mem-telemetry", move |token| async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = tick.tick() => {
                        let proc_mem = crate::mem_stats::process_memory();
                        let rss = proc_mem
                            .map(|m| crate::mem_stats::fmt_mb(m.rss_bytes))
                            .unwrap_or_else(|| "?".to_string());
                        // Memory outside rss_mb, as the master's "memory
                        // snapshot" gives it; omitted where the OS does not
                        // report it.
                        let footprint =
                            crate::mem_stats::mb_field(proc_mem.and_then(|m| m.footprint_bytes));
                        let compressed =
                            crate::mem_stats::mb_field(proc_mem.and_then(|m| m.compressed_bytes));
                        let swap =
                            crate::mem_stats::mb_field(proc_mem.and_then(|m| m.swap_bytes));
                        let dbm = db_for_mem.memory_usage();
                        // Releases a published generation's store snapshot
                        // past its window when this worker no longer
                        // publishes; open snapshots keep every later deletion
                        // on disk, and the generation pins and wallet scans
                        // name two holders.
                        let held = crdt_for_mem.release_expired_snapshots();
                        let snapshots = db_for_mem.snapshots();
                        // As the master's "memory snapshot" gives them.
                        let (replica_loads, replica_loads_peak) =
                            quil_store::replica_store::replica_load_bytes();
                        let replica_loads = crate::mem_stats::fmt_mb(replica_loads);
                        let replica_loads_peak = crate::mem_stats::fmt_mb(replica_loads_peak);
                        if let Some(j) = crate::mem_stats::jemalloc_stats() {
                            info!(
                                core_id,
                                rss_mb = %rss,
                                footprint_mb = footprint,
                                compressed_mb = compressed,
                                swap_mb = swap,
                                allocated_mb = %crate::mem_stats::fmt_mb(j.allocated),
                                resident_mb = %crate::mem_stats::fmt_mb(j.resident),
                                retained_mb = %crate::mem_stats::fmt_mb(j.retained),
                                metadata_mb = crate::mem_stats::mb_field(j.metadata),
                                rocksdb_mb = %crate::mem_stats::fmt_mb(dbm.total()),
                                replica_loads_mb = %replica_loads,
                                replica_loads_peak_mb = %replica_loads_peak,
                                rocksdb_shared_cache_mb = crate::mem_stats::mb_field(
                                    quil_store::shared_block_cache_memory().map(|(used, _)| used)
                                ),
                                rocksdb_snapshots = snapshots.count,
                                oldest_snapshot_age_secs = snapshots.oldest_age_secs,
                                generation_pins = held.map(|h| h.generations),
                                scan_snapshots = held.map(|h| h.scans),
                                "worker process memory",
                            );
                            let br = crate::mem_stats::jemalloc_size_classes();
                            info!(
                                core_id,
                                breakdown = %crate::mem_stats::fmt_breakdown(&br),
                                "worker jemalloc size classes",
                            );
                        } else {
                            info!(
                                core_id,
                                rss_mb = %rss,
                                footprint_mb = footprint,
                                compressed_mb = compressed,
                                swap_mb = swap,
                                rocksdb_mb = %crate::mem_stats::fmt_mb(dbm.total()),
                                replica_loads_mb = %replica_loads,
                                replica_loads_peak_mb = %replica_loads_peak,
                                rocksdb_shared_cache_mb = crate::mem_stats::mb_field(
                                    quil_store::shared_block_cache_memory().map(|(used, _)| used)
                                ),
                                rocksdb_snapshots = snapshots.count,
                                oldest_snapshot_age_secs = snapshots.oldest_age_secs,
                                generation_pins = held.map(|h| h.generations),
                                scan_snapshots = held.map(|h| h.scans),
                                "worker process memory",
                            );
                        }
                    }
                }
            }
            Ok(())
        });
    }

    // Run the worker — uses plain `sup.spawn` (not `run_until_cancelled`)
    // because the cancel branch must call `worker.stop()`; drop-on-cancel
    // can't invoke a method.
    let worker_run = worker.clone();
    let worker_stop = worker.clone();
    sup.spawn("worker-engine", move |token| async move {
        tokio::select! {
            result = worker_run.run() => result.map_err(anyhow::Error::from),
            _ = token.cancelled() => {
                worker_stop.stop();
                Ok(())
            }
        }
    });

    let reason = sup.run().await;
    info!(core_id, "worker node shut down");
    Ok(reason)
}

/// Mark the store of the standalone worker `core_id`, at its open. It keeps
/// the master's GLOBAL stream for the committee anchor as headers alone; it
/// executes no GLOBAL frame and serves no history, even under an archive
/// master. The mark raises a boundary the request pruner recorded before it
/// existed and deletes the bodies still held, so no request pruner runs on
/// this store (its pass has nothing left below the mark). A GLOBAL
/// materialization cursor, which `--migrate-db` or the worker itself wrote,
/// does not stop it.
fn mark_worker_store(clock: &quil_store::RocksClockStore, core_id: u32) {
    if let Err(error) = clock.keep_worker_global_headers_only() {
        warn!(
            core_id,
            %error,
            "worker store not marked as keeping GLOBAL headers only: every GLOBAL \
             header it receives will be refused, its GLOBAL anchor will not advance \
             and its committee cannot form; check this worker's store"
        );
    }
}

/// Gives a cluster worker's `node` where its engines fetch the sources of
/// their shard's pending deliveries: a shard's frame, and GLOBAL's, both as
/// `syncer` reaches the archives.
pub(crate) fn with_delivery_sources(
    node: quil_engine::worker_node::WorkerOnlyNode,
    syncer: &Arc<crate::prover_tree_syncer_prod::ProdProverTreeSyncer>,
) -> quil_engine::worker_node::WorkerOnlyNode {
    use quil_engine::prover_tree_syncer::ProverTreeSyncer as _;
    let global = syncer.global_delivery_source();
    let syncer = syncer.clone();
    node.with_global_delivery_source(global)
        .with_delivery_frame_source(Arc::new(move |filter, number| {
            let syncer = syncer.clone();
            Box::pin(async move {
                tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    syncer.get_app_shard_frame(&filter, number),
                )
                .await
                .ok()?
                .ok()
                .flatten()
            })
        }))
}

/// The tree syncer of a cluster worker process: it discovers archives
/// through its authenticated master, then fetches app trees directly from
/// them (a regular master has no app forest), over a pool whose genesis
/// endpoints are pinned ([`worker_archive_pool`]).
fn worker_tree_syncer(
    master_stream_addr: String,
    hg_store: Arc<quil_store::RocksHypergraphStore>,
    falcon_signing_key: Vec<u8>,
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    network: u8,
) -> crate::prover_tree_syncer_prod::ProdProverTreeSyncer {
    crate::prover_tree_syncer_prod::ProdProverTreeSyncer {
        master_stream_addr,
        hg_store,
        falcon_signing_key,
        crdt,
        archive_pool: Some(worker_archive_pool(network)),
        discover_archives_from_master: true,
    }
}

/// The archive pool of a cluster worker process, filled later with the
/// endpoints its master discovered. Archive pins are per process and the
/// master's do not reach it, so on mainnet it pins the genesis archives'
/// static endpoints itself, as the master does: a dial to one must reach
/// that archive.
fn worker_archive_pool(network: u8) -> Arc<quil_rpc::ArchiveEndpointPool> {
    if network == 0 {
        let pinned = crate::master_node::pin_genesis_archive_endpoints();
        info!(
            endpoints = pinned.len(),
            "pinned the genesis archives' static endpoints for this worker"
        );
    }
    Arc::new(quil_rpc::ArchiveEndpointPool::new(
        std::time::Duration::from_secs(30),
    ))
}

#[cfg(test)]
mod tests {
    use super::{mark_worker_store, worker_tree_syncer};
    use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader, MessageBundle};
    use quil_types::store::ClockStore;
    use std::sync::Arc;

    /// GLOBAL frame `number`'s header, committing to requests.
    fn global_header(number: u64) -> GlobalFrameHeader {
        GlobalFrameHeader {
            frame_number: number,
            output: vec![number as u8; 516],
            requests_root: vec![7; 64],
            ..Default::default()
        }
    }

    /// A worker store converted by `--migrate-db` holds a GLOBAL
    /// materialization cursor though it executes no GLOBAL frame. Opened as
    /// a worker's it takes every GLOBAL header, so its head moves with them,
    /// also after a reopen, and it keeps the cursor, which committee session
    /// reads need.
    #[test]
    fn a_migrated_worker_store_takes_global_headers() {
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            let db = quil_store::RocksDb::open(dir.path()).unwrap();
            let clock = quil_store::RocksClockStore::new(db.inner());
            (db, clock)
        };
        {
            let (_db, clock) = open();
            for n in 1..=5 {
                let frame = GlobalFrame {
                    header: Some(global_header(n)),
                    requests: vec![MessageBundle::default()],
                };
                clock.put_global_frame(&frame, None).unwrap();
            }
        }
        crate::forest_migration::run_migrate_db(dir.path(), &quil_config::Config::default())
            .unwrap();
        for next in [6, 7] {
            let (_db, clock) = open();
            assert_eq!(
                clock.get_global_materialized_cursor(),
                Some(5),
                "premise: the migration seeded the cursor"
            );
            mark_worker_store(&clock, 1);
            clock
                .put_global_clock_frame_header(&global_header(next))
                .expect("a migrated worker store refused a GLOBAL header");
            assert_eq!(clock.get_latest_frame_number(), Some(next));
            assert_eq!(
                clock.get_global_frame(next).unwrap().header,
                Some(global_header(next))
            );
            assert!(clock.get_global_frame(5).unwrap().requests.is_empty());
        }
        let (_db, clock) = open();
        assert_eq!(clock.get_latest_frame_number(), Some(7));
    }

    const SHARD: [u8; 32] = [0x21; 32];

    /// The hypergraph a worker process opens over `db` when it starts.
    fn start(db: &Arc<quil_store::RocksDb>) -> Arc<quil_hypergraph::HypergraphCrdt> {
        super::open_hypergraph(db, Arc::new(quil_tries::ShaInclusionProver), false).unwrap()
    }

    /// A worker process keeps GLOBAL frames from its first minute, before its
    /// shard has any state. Restarted then, it must still read its tip: a
    /// shard voter votes for no frame without it.
    #[test]
    fn a_worker_process_restarted_before_its_first_state_reads_its_tip() {
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        start(&db)
            .capture_committed_shard(&SHARD)
            .expect("a new worker process reads its tip");
        let clock = quil_store::RocksClockStore::new(db.inner());
        let txn = clock.new_transaction(false).unwrap();
        let frame = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: 5,
                output: vec![5; 516],
                ..Default::default()
            }),
            ..Default::default()
        };
        clock.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
        txn.commit().unwrap();
        if let Err(error) = start(&db).capture_committed_shard(&SHARD) {
            panic!("a restarted worker process cannot read its tip: {error}");
        }
    }

    /// State committed without the persistent forest needs `--migrate-db`,
    /// whether or not the store has a GLOBAL frame: over an empty forest the
    /// worker would compute roots no other member has.
    #[test]
    fn a_worker_process_gets_no_forest_over_legacy_state() {
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let legacy = quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_tries::ShaInclusionProver),
        );
        let vertex = quil_hypergraph::Location {
            app_address: SHARD,
            data_address: [1; 32],
        };
        legacy.add_vertex(&vertex, &[7; 64]).unwrap();
        legacy.commit(1).unwrap();
        assert!(
            !start(&db).forest_is_persistent(),
            "an empty forest was installed over legacy state"
        );
    }

    /// A worker process that cannot read its stored application sizes stops
    /// its start: it could execute no selected parent.
    #[test]
    fn a_worker_process_without_its_sizes_does_not_start() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
        let record = quil_crypto::poseidon::hash_bytes_to_32(&[2; 40]).unwrap();
        db.inner().put(b"hgsz:buckets", record).unwrap();
        db.inner().flush().unwrap();
        let mut damaged = 0;
        for entry in std::fs::read_dir(db.inner().path()).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "sst") {
                continue;
            }
            let mut bytes = std::fs::read(&path).unwrap();
            if let Some(at) = bytes.windows(32).position(|window| window == record) {
                bytes[at] ^= 0xff;
                std::fs::write(&path, &bytes).unwrap();
                damaged += 1;
            }
        }
        assert_eq!(damaged, 1, "premise: the record is in one table file");
        assert!(
            super::open_hypergraph(&db, Arc::new(quil_tries::ShaInclusionProver), false).is_err(),
            "a worker process started without its application sizes"
        );
    }

    /// R112-D-2: a cluster worker process dials archives with its own pin
    /// map; the master's pins do not reach it. On mainnet it pins each
    /// genesis archive's static endpoint to that archive, as the master
    /// does.
    #[test]
    fn r112_d2_a_cluster_worker_pins_the_genesis_archive_endpoints() {
        let statics = quil_engine::genesis::genesis_archive_static_ips();
        assert!(!statics.is_empty());
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let hg_store = std::sync::Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let crdt = std::sync::Arc::new(quil_hypergraph::HypergraphCrdt::new(
            hg_store.clone(),
            std::sync::Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        // The syncer the worker process starts with.
        let syncer = worker_tree_syncer(String::new(), hg_store, Vec::new(), crdt, 0);
        assert!(syncer.discover_archives_from_master && syncer.archive_pool.is_some());
        for (peer_id, ip) in statics {
            let endpoint = format!("{ip}:8340");
            assert_eq!(
                quil_rpc::archive_client::pinned_archive_peer(&endpoint),
                Some(peer_id.parse::<quil_p2p::PeerId>().unwrap()),
                "R112-D-2: a cluster worker dials the genesis archive endpoint {endpoint} unpinned"
            );
        }
    }
}
