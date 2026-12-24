use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use clap::Parser;
use quil_crypto::release_check::{self, SelfCheck};
use quil_node::cli::Args;
use tracing::{error, info, warn};

use quil_lifecycle::{ShutdownReason, Supervisor};

// Global allocator: jemalloc. Replaces the system allocator on all
// non-MSVC targets. Heap profiling is enabled by
//   MALLOC_CONF=prof:true,prof_prefix:/tmp/jeprof
// at process start; dumps `/tmp/jeprof.<pid>.<seq>.[fihu].heap`
// files that `jeprof --text quil-node /tmp/jeprof.<...>.heap`
// rolls into a per-call-site allocation report.
#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod build_commit;
mod effective_config;
mod logging;

mod archive_pace;
mod forest_sync;
mod prover_message_transport_prod;
mod prover_tree_syncer_prod;

mod util;

mod cw_consensus_bridge;
mod direct_global_consensus_publisher;

mod dht_node;

#[cfg(feature = "confidential-tokens")]
mod legacy_index;
#[cfg(feature = "confidential-tokens")]
mod witness_index;
mod worker_node;

#[cfg(all(feature = "native-proof", target_os = "linux"))]
mod cpu_guard;
#[cfg(feature = "native-proof")]
mod proof_worker;

mod adopt_prover_root;
mod check_bootstrap;
mod check_submit;
mod coin_receipt_repair;
mod consensus_settings;
mod diagnostic;
mod dry_run_reset;
mod dump_shard_state;
mod forest_migration;
mod fork_ladder;
mod gen0_preflight;
mod legacy_migration;
mod query_shards;
mod reclaim_legacy_forest;
mod storage_history;
mod storage_readiness;
mod test_prover_sync;
mod unified_consolidation;
mod verify_migration;

mod clock_retention;
mod master_node;

mod jemalloc_purge;
mod jemalloc_retained;
mod mem_stats;
mod storage_watch;

mod metrics_tui;
mod rpc_metrics;
mod runtime_heartbeat;

#[cfg(test)]
mod required_anchor_tests;

#[cfg(test)]
mod fh_anchor_repro_tests;

/// The worker count storage memory policy sizes by: a master running its
/// workers in its process derives it ([`master_node::worker_manager::derived_worker_count`]),
/// the count its thread manager and allocation capacity use; any other
/// process keeps `dataWorkerCount` (0: its CPUs).
fn memory_worker_count(config: &quil_config::Config, args: &Args) -> i32 {
    let archive = args.archive || config.engine.archive_mode;
    master_node::worker_manager::derived_worker_count(config, args.core, archive, args.dht_only)
        .map_or(config.engine.data_worker_count, |derived| {
            i32::try_from(derived.count).unwrap_or(i32::MAX)
        })
}

fn main() -> anyhow::Result<ExitCode> {
    // A native lattice build compiled for CPU features this host lacks dies
    // with SIGILL in its first proof: refuse before anything runs, the proof
    // worker mode included. The error prints as one line on stderr. Linux
    // refuses earlier, before the allocator initialises (cpu_guard.rs).
    #[cfg(all(feature = "native-proof", not(target_os = "linux")))]
    if let Some(message) = quil_lattice_ct::native_cpu::unsupported_cpu_message("quil-node") {
        anyhow::bail!(message);
    }
    // The node is its own token proof worker (proof_worker.rs): in that mode it
    // verifies one request and exits, before logging, the runtime or arguments.
    #[cfg(feature = "native-proof")]
    if std::env::args().nth(1).as_deref() == Some(proof_worker::WORKER_MODE_ARG) {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(
            quil_lattice_ct::confidential::relation::backend::worker_request::run_worker(&args),
        );
    }
    // Before any data worker pins its thread to a core: verifier children
    // get this CPU set rather than their spawning worker's core.
    #[cfg(feature = "native-proof")]
    quil_lattice_ct::confidential::relation::backend::worker_process::remember_process_cpus();
    let result = match std::panic::catch_unwind(node_main) {
        Ok(result) => result,
        // A node mode's stores stay open until `exit_node` seals them, so a
        // panic out of the node ends there too rather than in the process's
        // teardown with its stores open.
        Err(_) if NODE_STARTED.load(Ordering::Acquire) => {
            Err(anyhow::anyhow!("the node panicked (see the panic above)"))
        }
        Err(panic) => std::panic::resume_unwind(panic),
    };
    if NODE_STARTED.load(Ordering::Acquire) {
        exit_node(&result);
    }
    result
}

/// Set when `node_main` hands off to a node mode (master, worker, DHT-only),
/// whose run ends in [`exit_node`]. The diagnostic commands return normally.
static NODE_STARTED: AtomicBool = AtomicBool::new(false);

#[tokio::main]
async fn node_main() -> anyhow::Result<ExitCode> {
    initialize_tls_provider();
    let args = Args::parse();
    if args.storage_readiness.benchmark_storage.is_some() {
        if args.network != 0 {
            anyhow::bail!("storage readiness authenticates mainnet checkpoints; use --network 0");
        }
        consensus_settings::initialize(0);
        quil_crypto::init();
        return storage_readiness::run(&args.storage_readiness).await;
    }

    // Load configuration first so logger paths / filters come from it. A
    // missing config is generated, unless this directory shows a node ran here.
    quil_keys::refuse_recreated_config(&args.config)?;
    let (config, config_notices) = quil_config::load_config_with_notices(&args.config)?;
    // Token proof worker settings fail fast, before any store opens.
    config
        .proof_worker
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid proofWorker configuration: {e}"))?;
    // An archive's corrupt-store advice keeps its store; set before any
    // store opens. The same role test as the master's start below. A
    // worker of an archive started without either gets the regular advice
    // for its own store, which serves no history even under an archive
    // master (worker_node.rs).
    quil_forest::storage_health::set_archive_node(args.archive || config.engine.archive_mode);

    // Initialize logging in tab-separated console format:
    //   ts \t level \t target:line \t msg \t {fields}.
    // Per-core file separation (`master.log` / `worker-N.log`) plus
    // size/age retention (maxAge, maxBackups).
    //
    // `_log_guard` must be held alive until shutdown so the async
    // file appender gets a chance to flush; we bind it with a `_`
    // prefix and let it drop at main's end.
    let _log_guard = logging::init_logging(
        &config.logger,
        &args.config,
        args.core,
        args.debug,
        args.log_filter.as_deref(),
    );

    // Name the shared rayon pool's threads before any parallel work starts
    // it, so a crash on one of them (a stack overflow, say) names the pool.
    if let Err(error) = rayon_pool().build_global() {
        warn!(%error, "the shared rayon pool was already running: its threads stay unnamed");
    }

    // Raise RLIMIT_NOFILE soft → hard. The Go runtime did this
    // automatically (Go ≥1.19), so the Go node never saw EMFILE; Rust
    // does not, leaving the default soft limit (often 1024) in place.
    // A regular node's RocksDB keeps up to 1000 files open, an archive's
    // a budget split from its limit (`quil_store::open_files`), before
    // counting p2p connections and gRPC — exhaustion kills the node
    // mid-dial with "too many open files".
    raise_fd_limit();

    // Initialize crypto subsystem
    quil_crypto::init();

    // ---------------------------------------------------------------
    // Diagnostic flags that print info and exit
    // ---------------------------------------------------------------
    let diag_flags = diagnostic::DiagnosticFlags {
        peer_id: args.peer_id,
        node_info: args.node_info,
        peer_info: args.peer_info,
        network: args.network,
    };
    if diagnostic::handle_diagnostic_flags(&diag_flags, &config)? {
        return Ok(ExitCode::SUCCESS);
    }

    // `--metrics` (Go parity): dial the RUNNING node's gRPC GetMetrics and
    // print the full prometheus snapshot (optionally `--metrics-filter`).
    if args.metrics {
        return match diagnostic::print_metrics_from_node(&config, args.metrics_filter.as_deref())
            .await
        {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    // `--metrics-tui`: live dashboard attached to the running node's gRPC.
    if args.metrics_tui {
        return match metrics_tui::run_metrics_tui(&config, args.metrics_filter.clone()).await {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    // `--print-identity`: ensure keys exist, print them machine-readably, exit.
    if args.print_identity {
        // Ensure a stable Ed448 peer key (generate + persist if missing).
        let mut cfg = config.clone();
        let store = quil_keys::StoreEvidence::unopened(std::path::Path::new(&cfg.db.path));
        if cfg.p2p.peer_priv_key.is_empty() {
            quil_keys::refuse_new_peer_key(&args.config, store)?;
            cfg.p2p.peer_priv_key = quil_p2p::ed448_identity::Ed448Identity::generate()
                .map_err(|e| anyhow::anyhow!("generate Ed448 peer key: {e}"))?
                .to_config_hex();
            quil_config::save_config(&args.config, &cfg)?;
        }
        // Derive the libp2p peer ID from the Ed448 key.
        let pk_bytes = hex::decode(&cfg.p2p.peer_priv_key).unwrap_or_default();
        let mut seed = [0u8; 57];
        seed.copy_from_slice(&pk_bytes[..57]);
        let ed_pub = quil_p2p::ed448_identity::derive_public_key(&seed);
        let peer_id = quil_p2p::ed448_identity::peer_id_from_ed448_pubkey(&ed_pub);
        // Ensure the BLS prover key (auto-created if missing), read full pubkey.
        let keys_path = quil_keys::resolve_keystore_path(&cfg.key.key_store_file, &args.config)?;
        let proving_key_id = if cfg.engine.proving_key_id.is_empty() {
            "default-proving-key".to_string()
        } else {
            cfg.engine.proving_key_id.clone()
        };
        let fkm = quil_keys::FileKeyManager::new(
            keys_path,
            &cfg.key.key_store_file.encryption_key,
            proving_key_id,
            Box::new(quil_crypto::FalconKeyConstructor),
        )?;
        fkm.set_peer_priv_key_hex(&cfg.p2p.peer_priv_key);
        quil_keys::refuse_prover_key_change(&fkm, &args.config, store)?;
        fkm.ensure_standard_keys()?;
        use quil_keys::KeyManager as _;
        let bls_pubkey = fkm.get_public_key(quil_types::crypto::KeyType::Falcon512)?;
        // The consensus committee identity IS the proving key: prover and
        // commonware-simplex committee roles share one Falcon-512 key. Emit it
        // under CONSENSUS_PUBKEY (equal to BLS_PUBKEY) so genesis tooling can
        // assemble the committee `Set<FalconPublicKey>` from the same value.
        let consensus_pubkey = bls_pubkey.clone();
        // The on-chain prover address = poseidon(prover pubkey). Emit it so
        // archive keys/addresses can be hard-coded into genesis / prover tries.
        let prover_address =
            quil_execution::global_intrinsic::materialize::prover_address_from_pubkey(&bls_pubkey)?;
        // The libp2p NETWORK peer-id is now derived from the Falcon q-prover-key
        // (== bls_pubkey), NOT the Ed448 peer key. The Ed448-derived id is still
        // emitted (as ED448_PEER_ID) since it's the seniority-root identity.
        let falcon_peer_id = quil_p2p::peer_id_from_falcon_pubkey(&bls_pubkey);
        println!("PEER_ID={}", bs58::encode(&falcon_peer_id).into_string());
        println!("ED448_PEER_ID={}", bs58::encode(&peer_id).into_string());
        println!("BLS_PUBKEY={}", hex::encode(&bls_pubkey));
        println!("CONSENSUS_PUBKEY={}", hex::encode(&consensus_pubkey));
        println!("PROVER_ADDRESS={}", hex::encode(prover_address));
        return Ok(ExitCode::SUCCESS);
    }

    // `--generate-keys`: ensure all standard keys exist in keys.yml, print the
    // consensus pubkey (which is the Falcon-512 proving key — prover and
    // committee roles share one key), and exit — WITHOUT opening the state DB
    // or starting the node. Used to bootstrap a node's consensus identity for a
    // committee list.
    if args.generate_keys {
        let mut cfg = config.clone();
        // The explicit way past a refusal of the node's start: a peer key
        // comes with it, as the next start would otherwise refuse to make one.
        if args.allow_new_identity && cfg.p2p.peer_priv_key.is_empty() {
            cfg.p2p.peer_priv_key = quil_p2p::ed448_identity::Ed448Identity::generate()
                .map_err(|e| anyhow::anyhow!("generate Ed448 peer key: {e}"))?
                .to_config_hex();
            quil_config::save_config(&args.config, &cfg)?;
        }
        let keys_path = quil_keys::resolve_keystore_path(&cfg.key.key_store_file, &args.config)?;
        let proving_key_id = if cfg.engine.proving_key_id.is_empty() {
            "default-proving-key".to_string()
        } else {
            cfg.engine.proving_key_id.clone()
        };
        let fkm = quil_keys::FileKeyManager::new(
            keys_path,
            &cfg.key.key_store_file.encryption_key,
            proving_key_id,
            Box::new(quil_crypto::FalconKeyConstructor),
        )?;
        fkm.set_peer_priv_key_hex(&cfg.p2p.peer_priv_key);
        if !args.allow_new_identity {
            let store = quil_keys::StoreEvidence::unopened(std::path::Path::new(&cfg.db.path));
            quil_keys::refuse_prover_key_change(&fkm, &args.config, store)?;
        }
        fkm.ensure_standard_keys()?;
        if args.allow_new_identity {
            quil_keys::record_identity(&fkm, &args.config);
        }
        use quil_keys::KeyManager as _;
        let consensus_pubkey = fkm.get_public_key(quil_types::crypto::KeyType::Falcon512)?;
        println!("CONSENSUS_PUBKEY={}", hex::encode(&consensus_pubkey));
        return Ok(ExitCode::SUCCESS);
    }

    // Install a Prometheus recorder. If `--prometheus-server` is given, a
    // unified HTTP `/metrics` endpoint is served on that address (spawned
    // below, once the supervisor exists); otherwise the recorder is
    // installed silently so `NodeService::get_metrics` can render a
    // snapshot on demand from the same recorder.
    //
    // We deliberately do NOT use the exporter's built-in
    // `with_http_listener`: it serves only the `metrics`-facade recorder,
    // while our exposition also appends the p2p `prometheus-client`
    // families (blossomsub_* / libp2p_*) via
    // `rpc_metrics::extra_metrics_render` — one endpoint, both stacks.
    let prometheus_http_addr: Option<std::net::SocketAddr> = args
        .prometheus_server
        .as_ref()
        .and_then(|addr| match addr.parse::<std::net::SocketAddr>() {
            Ok(sock) => Some(sock),
            Err(e) => {
                warn!(addr = %addr, error = %e, "invalid prometheus address, no HTTP listener");
                None
            }
        });
    let metrics_handle: Option<metrics_exporter_prometheus::PrometheusHandle> = {
        match metrics_exporter_prometheus::PrometheusBuilder::new().install_recorder() {
            Ok(h) => Some(h),
            Err(e) => {
                warn!(error = %e, "prometheus recorder install failed");
                None
            }
        }
    };

    // Preflight: Falcon (KeyType=5) is the network peer identity. Prove this
    // binary can round-trip a Falcon key through the peer-decode path BEFORE any
    // handshake, so a falcon-incapable build (stale artifact / mis-provisioned
    // feature / fn-dsa platform issue) fails here with one clear message instead
    // of a storm of "cargo feature `falcon` is not enabled" per-peer errors.
    match quil_p2p::falcon_identity_self_check() {
        Ok(()) => info!("Falcon (KeyType=5) network identity: enabled"),
        Err(e) => {
            error!("{e}");
            return Err(anyhow::anyhow!(e));
        }
    }

    // Register all engine metric descriptors once, AFTER the recorder
    // is installed so `describe_*` calls attach to it.
    quil_engine::metrics::register_engine_metrics();
    quil_execution::metrics::register_execution_metrics();
    rpc_metrics::register_rpc_metrics();

    // Build the supervisor that owns every long-running task in the
    // binary. Each spawned task is joined, so panics or task errors
    // propagate up to `sup.run()` instead of being silently swallowed.
    let mut sup = Supervisor::<anyhow::Error>::new().with_shutdown_timeout(Duration::from_secs(10));

    // Metrics upkeep: the recorder's histogram buckets need periodic
    // run_upkeep() to evict old samples. Missing this results in
    // ever-growing memory for histograms.
    if let Some(h) = metrics_handle.as_ref().cloned() {
        sup.run_until_cancelled("metrics-upkeep", move |_token| async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                h.run_upkeep();
            }
        });
    }

    // Unified prometheus HTTP endpoint (`--prometheus-server <addr>`, Go
    // parity with `-prometheus-server`): serves the facade recorder's
    // snapshot plus the p2p prometheus-client families on every GET. A
    // deliberately minimal HTTP/1.1 responder (Connection: close) — scrape
    // traffic doesn't justify a web framework dependency.
    if let (Some(sock), Some(h)) = (prometheus_http_addr, metrics_handle.as_ref().cloned()) {
        sup.run_until_cancelled("prometheus-http", move |_token| async move {
            let listener = match tokio::net::TcpListener::bind(sock).await {
                Ok(l) => {
                    info!(addr = %sock, "prometheus HTTP listener enabled");
                    l
                }
                Err(e) => {
                    warn!(addr = %sock, error = %e, "prometheus HTTP bind failed");
                    return Ok(());
                }
            };
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let h = h.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    // Drain the request head (we answer every GET the same
                    // way); bounded read with a short deadline so a stalled
                    // client can't pin the task.
                    let mut buf = [0u8; 2048];
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        stream.read(&mut buf),
                    )
                    .await;
                    let mut body = h.render();
                    let extra = rpc_metrics::extra_metrics_render();
                    if !extra.is_empty() {
                        if !body.ends_with('\n') {
                            body.push('\n');
                        }
                        body.push_str(&extra);
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
    }

    // CPU profiling (placeholder — requires pprof crate)
    if let Some(ref path) = args.cpuprofile {
        info!(path = %path.display(), "CPU profiling requested (requires pprof crate integration)");
    }

    // On-demand jemalloc heap-profile dump via SIGUSR1. Heap profiling is
    // compiled in (tikv-jemallocator `profiling` feature); it only produces
    // output when the process was started with `MALLOC_CONF=prof:true`
    // (+ `prof_prefix:<path>`). This is the remote-box workflow: the operator
    // runs `kill -USR1 <pid>` once, watches RSS climb, runs it again, then
    // diffs the two `.heap` files with `jeprof --base=` to name the leaking
    // allocation stacks. Armed unconditionally on unix so no restart/flag is
    // needed to capture a dump; a no-prof build just logs the enabling hint.
    #[cfg(unix)]
    {
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sig = match signal(SignalKind::user_defined1()) {
                Ok(s) => s,
                Err(e) => {
                    warn!(error = %e, "SIGUSR1 heap-dump handler unavailable");
                    return;
                }
            };
            info!(
                "SIGUSR1 heap-profile handler armed — `kill -USR1 <pid>` dumps a jemalloc \
                 profile (requires MALLOC_CONF=prof:true,prof_prefix:/tmp/jeprof at startup)"
            );
            while sig.recv().await.is_some() {
                match crate::mem_stats::dump_heap_profile() {
                    Ok(()) => info!(
                        "jemalloc heap profile dumped to the MALLOC_CONF prof_prefix path \
                         (<prefix>.<pid>.<seq>.heap)"
                    ),
                    Err(e) => warn!(error = %e, "heap profile dump failed"),
                }
            }
        });
    }
    if let Some(ref path) = args.memprofile {
        info!(
            path = %path.display(),
            "note: --memprofile is superseded by the SIGUSR1 heap dump (MALLOC_CONF=prof:true)"
        );
    }

    info!(
        version = quil_config::VERSION_STRING,
        subpatch = quil_config::SUBPATCH,
        build_fingerprint = env!("QUIL_BUILD_FINGERPRINT"),
        build_commit = build_commit::label(),
        core = args.core,
        network = args.network,
        "starting quil-node"
    );
    // Each worker report names this process's build.
    quil_engine::worker_execution::set_build_commit(build_commit::id_bytes(), build_commit::DIRTY);

    // Canonical paths: `--config` may be relative or a symlink, and an
    // operator comparing against the client needs the files actually read.
    let config_dir = std::fs::canonicalize(&args.config).unwrap_or_else(|_| args.config.clone());
    let keystore = quil_keys::resolve_keystore_path(&config.key.key_store_file, &args.config)
        .map(|path| std::fs::canonicalize(&path).unwrap_or(path))
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| "unresolved".to_string());
    info!(
        config_dir = %config_dir.display(),
        keystore = %keystore,
        "loaded configuration"
    );
    // The master reports, once, config keys the node does not know, the
    // settings of earlier releases and, on mainnet, a configured bootstrap
    // list that the built-in one replaced.
    if args.core == 0 {
        if let Some(line) = config_notices.unknown_keys_line() {
            warn!("{line}");
        }
        if let Some(line) = config_notices.retired_keys_line() {
            info!("{line}");
        }
        if args.network == 0 {
            if let Some(line) = config_notices.bootstrap_peers_line() {
                info!("{line}");
            }
        }
    }

    // Before any shard engine runs: shard frames anchored below this frame
    // relay nothing, as the mainnet build that made them did.
    let release_from =
        quil_execution::token_intrinsic::global_commit::init_orphan_replacement_frame(args.network);
    info!(
        release_activation_frame = release_from,
        "release activation frame"
    );
    let relay_from =
        quil_execution::token_intrinsic::global_commit::init_relay_activation_frame(args.network);
    info!(
        relay_activation_frame = %if relay_from == u64::MAX { "never (release frame unset)".to_string() } else { relay_from.to_string() },
        "application shard relay records"
    );
    let config_replay_from = quil_execution::config_replay::init_config_replay_frame(args.network);
    info!(
        config_replay_frame = config_replay_from,
        "deploys onto deployed applications refused and updates signed over the metadata they replace"
    );
    let app_creation_floor_from =
        quil_execution::token_intrinsic::settlement_claim::init_app_creation_floor_frame(
            args.network,
        );
    info!(
        app_creation_floor_frame = %if app_creation_floor_from == u64::MAX { "never".to_string() } else { app_creation_floor_from.to_string() },
        "deploys pay at least a quarter of the PoMW basis per application they create"
    );
    let marker_read_from =
        quil_execution::token_intrinsic::settlement_claim::init_marker_read_frame(args.network);
    info!(
        marker_read_frame = %if marker_read_from == u64::MAX { "never".to_string() } else { marker_read_from.to_string() },
        "settlement claims look their marker up among the written vertices"
    );
    let compute_domain_from =
        quil_execution::compute_domain::init_compute_domain_frame(args.network);
    info!(
        compute_domain_frame = %if compute_domain_from == u64::MAX { "never".to_string() } else { compute_domain_from.to_string() },
        "compute ops refused outside the application they are routed to"
    );
    let proof_cap_from = quil_engine::frame_bound::init_proof_cap_frame(args.network);
    info!(
        proof_cap_frame = %if proof_cap_from == u64::MAX { "never".to_string() } else { proof_cap_from.to_string() },
        limit = quil_engine::frame_bound::MAX_PROOF_UNITS,
        "proposals past the proofs one may carry refused"
    );
    let delivery_cap_from = quil_engine::frame_bound::init_delivery_cap_frame(args.network);
    info!(
        delivery_cap_frame = %if delivery_cap_from == u64::MAX { "never".to_string() } else { delivery_cap_from.to_string() },
        limit = quil_execution::token_intrinsic::constants::MAX_DELIVERIES_PER_FRAME,
        "proposals past the coin deliveries one may carry refused"
    );
    let seal_drain_from =
        quil_execution::global_intrinsic::handoff::init_seal_drain_frame(args.network);
    info!(
        seal_drain_frame = %if seal_drain_from == u64::MAX { "never".to_string() } else { seal_drain_from.to_string() },
        "committee handoff seals carrying their drain headers"
    );
    quil_execution::global_intrinsic::handoff::check_drain_anchor_settings(args.network)
        .map_err(|error| anyhow::anyhow!("invalid seal drain anchor setting: {error}"))?;
    let (drain_anchor_raise_frame, drain_anchor_raised_floor) =
        quil_execution::global_intrinsic::handoff::drain_anchor_raise();
    info!(
        drain_anchor_floor = quil_execution::global_intrinsic::handoff::drain_anchor_floor(),
        drain_anchor_raise_frame = %if drain_anchor_raise_frame == u64::MAX { "never".to_string() } else { drain_anchor_raise_frame.to_string() },
        drain_anchor_raised_floor,
        "seal drain headers' oldest GLOBAL anchor, and from which frame it is raised and an anchor required"
    );
    let seal_recovery_from =
        quil_execution::global_intrinsic::handoff::init_seal_recovery_frame(args.network);
    info!(
        seal_recovery_frame = %if seal_recovery_from == u64::MAX { "never".to_string() } else { seal_recovery_from.to_string() },
        "committee handoff partial drains and base re-seals"
    );
    let seal_checkpoint_drain_from =
        quil_execution::global_intrinsic::handoff::init_seal_checkpoint_drain_frame(args.network);
    info!(
        seal_checkpoint_drain_frame = %if seal_checkpoint_drain_from == u64::MAX { "never".to_string() } else { seal_checkpoint_drain_from.to_string() },
        "committee handoff drains of checkpoint frames certified only by their seal"
    );
    let session_leader_no_drain_from =
        quil_engine::shard_drain::init_session_leader_no_drain_frame(args.network);
    info!(
        session_leader_no_drain_frame = %if session_leader_no_drain_from == u64::MAX { "never".to_string() } else { session_leader_no_drain_from.to_string() },
        "committee session leaders proposing content on shards a frozen grid names retired"
    );
    let fenced_successor_eligibility_from =
        quil_execution::global_intrinsic::handoff::init_fenced_successor_eligibility_frame(
            args.network,
        );
    info!(
        fenced_successor_eligibility_frame = %if fenced_successor_eligibility_from == u64::MAX { "never".to_string() } else { fenced_successor_eligibility_from.to_string() },
        "committee handoff fenced membership successors from current eligibility"
    );
    let seal_successor_eligibility_from =
        quil_execution::global_intrinsic::handoff::init_seal_successor_eligibility_frame(
            args.network,
        );
    info!(
        seal_successor_eligibility_frame = %if seal_successor_eligibility_from == u64::MAX { "never".to_string() } else { seal_successor_eligibility_from.to_string() },
        "committee handoff sealed membership successors from current eligibility"
    );
    let presence_report_from =
        quil_execution::global_intrinsic::handoff::init_presence_report_frame(args.network);
    info!(
        presence_report_frame = %if presence_report_from == u64::MAX { "never".to_string() } else { presence_report_from.to_string() },
        "committee presence reports validated"
    );
    let presence_credit_from =
        quil_execution::global_intrinsic::handoff::init_presence_credit_frame(args.network);
    info!(
        presence_credit_frame = %if presence_credit_from == u64::MAX { "never".to_string() } else { presence_credit_from.to_string() },
        "committee presence reports recorded and credited as activity"
    );
    let presence_exclusion_from =
        quil_execution::global_intrinsic::handoff::init_presence_exclusion_frame(args.network);
    info!(
        presence_exclusion_frame = %if presence_exclusion_from == u64::MAX { "never".to_string() } else { presence_exclusion_from.to_string() },
        "committee successors leaving out members recorded absent from a stalled session"
    );
    let early_fence_from =
        quil_execution::global_intrinsic::handoff::init_early_fence_frame(args.network);
    info!(
        early_fence_frame = %if early_fence_from == u64::MAX { "never".to_string() } else { early_fence_from.to_string() },
        "committee handoff fences of unsealed closing sessions two epochs after their request"
    );
    let fee_vote_bound_from = quil_engine::fees::init_fee_vote_bound_frame(args.network);
    info!(
        fee_vote_bound_frame = %if fee_vote_bound_from == u64::MAX { "never".to_string() } else { fee_vote_bound_from.to_string() },
        "app shard frames refused when their fee vote is outside the bounds every leader computes"
    );
    let signed_frame_from = quil_types::consensus::init_signed_frame_activation_frame(args.network);
    info!(
        signed_frame_activation_frame = %if signed_frame_from == u64::MAX { "never".to_string() } else { signed_frame_from.to_string() },
        "included app frames recording their signers' last signed frame and sessions' tip-advance frames"
    );
    // After the two frames above, which decide where tip frames are recorded.
    let follow_executed_tip_from =
        quil_execution::global_intrinsic::handoff::init_follow_executed_tip_frame(args.network);
    info!(
        follow_executed_tip_frame = %if follow_executed_tip_from == u64::MAX { "never".to_string() } else { follow_executed_tip_from.to_string() },
        "archives moving app shards only through shard headers GLOBAL executed, one GLOBAL frame later"
    );
    let silent =
        quil_execution::global_intrinsic::handoff::silence::init_silent_fence(args.network);
    info!(
        silent_fence_frame = %if silent.frame == u64::MAX || signed_frame_from == u64::MAX { "never".to_string() } else { silent.frame.to_string() },
        window_frames = silent.window,
        evidence_shards = silent.evidence,
        "committee sessions stalled by provers silent on every shard fenced early without them \
         (not before one epoch after the signed-frame activation frame)"
    );
    let leaver_currency_from =
        quil_execution::prover_registry::init_leaver_currency_frame(args.network);
    info!(
        leaver_currency_frame = %if leaver_currency_from == u64::MAX { "never".to_string() } else { leaver_currency_from.to_string() },
        "committees counting a leaving allocation only if it was current when it left"
    );
    let confirm_release_from =
        quil_execution::global_intrinsic::prover_release::init_confirm_release_frame(args.network);
    info!(
        confirm_release_frame = %if confirm_release_from == u64::MAX { "never".to_string() } else { confirm_release_from.to_string() },
        "prover confirmations signing and recording their release"
    );
    let release_eligibility =
        quil_execution::global_intrinsic::prover_release::init_release_eligibility(args.network)
            .map_err(|error| anyhow::anyhow!("invalid QUIL_RELEASE_ELIGIBILITY: {error}"))?;
    info!(
        release_eligibility = %if release_eligibility.is_empty() {
            "never".to_string()
        } else {
            release_eligibility.iter().map(|step| format!("{}={}", step.from_frame, step.minimum)).collect::<Vec<_>>().join(",")
        },
        "committee sessions seating only provers that recorded the minimum release, from each step's frame"
    );
    let batch_shields_from =
        quil_execution::token_intrinsic::global_commit::init_batch_shield_frame(args.network);
    info!(
        batch_shield_frame = %if batch_shields_from == u64::MAX { "never".to_string() } else { batch_shields_from.to_string() },
        "batch shields and shield source coverage"
    );
    let migrated_owners_from =
        quil_execution::token_intrinsic::legacy_migration::init_migrated_owner_frame(args.network);
    info!(
        migrated_owner_frame = %if migrated_owners_from == u64::MAX { "never".to_string() } else { migrated_owners_from.to_string() },
        "shields matching legacy coin owners in their migrated form"
    );
    let committed_credit_from =
        quil_execution::token_intrinsic::settlement_record::init_committed_credit_frame(
            args.network,
        );
    info!(
        committed_credit_frame = %if committed_credit_from == u64::MAX { "never".to_string() } else { committed_credit_from.to_string() },
        "settlement records and mint-claim fees credited only with committed spends"
    );
    let canonical_owners_from =
        quil_execution::token_intrinsic::global_commit::init_canonical_owner_frame(args.network);
    info!(
        canonical_owner_frame = %if canonical_owners_from == u64::MAX { "never".to_string() } else { canonical_owners_from.to_string() },
        "confidential operations refused for an owner that is not a canonical identity"
    );
    if let Some(frame) =
        quil_execution::global_intrinsic::leaf_root_registration::init_pre_registration_frame(
            args.network,
        )
    {
        tracing::warn!(
            pre_registration_frame = frame,
            "QUIL_PRE_REGISTRATION_FRAME override active (test networks only)"
        );
    }

    // Verify the binary against `.dgst` + per-signatory `.dgst.sig.N`
    // using hardcoded Ed448 public keys, else the keys of the release
    // source qclient stored in its install root. The signed label names
    // this build's release or the executable's file name. Fails closed;
    // skipped on Windows and when --signature-check=false.
    let release = release_check::release_file_name("node");
    match release_check::self_check_as(args.signature_check, &release) {
        Ok(SelfCheck::Verified(count)) => info!(
            valid_signatures = count,
            total_signatories = quil_config::SIGNATORIES.len(),
            "signature check passed"
        ),
        Ok(SelfCheck::VerifiedBySource { valid, file }) => info!(
            valid_signatures = valid,
            release_source = %file.display(),
            "signature check passed under the stored release source"
        ),
        Ok(SelfCheck::Unavailable) => {
            info!("signature check not available for windows yet, skipping")
        }
        Ok(SelfCheck::Disabled) => info!("signature check disabled, skipping"),
        Err(e) => {
            // A label refusal is a signed release of another file, never a
            // build from source: its hint says so.
            error!(
                error = %e,
                release = %release,
                "signature check failed — {}",
                e.hint()
            );
            return Err(anyhow::anyhow!("signature check failed: {}", e));
        }
    }

    // Handle --import-db before anything else.
    // Supports file path or "-" for stdin (pipe from Go exporter).
    // Pipe mode uses zero extra disk:
    //   ./node --export-db - | ./quil-node --import-db -
    if let Some(ref import_path) = args.import_db {
        diagnostic::run_import(import_path, &config)?;
        return Ok(ExitCode::SUCCESS);
    }

    if let Some(ref verify_path) = args.verify_db {
        return match verify_migration::run_verify_db(verify_path, &config) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref dest_path) = args.migrate_db {
        return match forest_migration::run_migrate_db(dest_path, &config) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref snapshot_path) = args.dry_run_reset {
        return match dry_run_reset::run_dry_run_reset(
            snapshot_path,
            &config,
            args.network,
            args.dry_run_reset_frame,
        ) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref store) = args.prover_shard_dump {
        consensus_settings::initialize(args.network);
        let show = match args
            .prover_shard_show
            .iter()
            .map(hex::decode)
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(show) => show,
            Err(e) => {
                eprintln!("--prover-shard-show: {e}");
                return Ok(ExitCode::FAILURE);
            }
        };
        let mut out = std::io::BufWriter::new(std::io::stdout());
        return match gen0_preflight::prover_shard_dump(
            store,
            args.network,
            args.gen0_preflight_live,
            &show,
            &mut out,
        ) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref store) = args.global_frame_history {
        consensus_settings::initialize(args.network);
        let records = match args
            .prover_shard_show
            .iter()
            .map(hex::decode)
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(records) => records,
            Err(e) => {
                eprintln!("--prover-shard-show: {e}");
                return Ok(ExitCode::FAILURE);
            }
        };
        let mut out = std::io::BufWriter::new(std::io::stdout());
        return match gen0_preflight::global_frame_history(
            store,
            args.network,
            args.gen0_preflight_live,
            args.history_from,
            &records,
            &mut out,
        ) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref store) = args.global_halt_report {
        consensus_settings::initialize(args.network);
        return match gen0_preflight::global_halt_report(
            store,
            args.network,
            args.gen0_preflight_live,
            &mut std::io::stdout(),
        ) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref master) = args.gen0_preflight {
        // The node's epoch length and handoff policy for this network, so the
        // preflight judges the registering epoch by the epochs GLOBAL uses.
        consensus_settings::initialize(args.network);
        let resume_after = match args
            .gen0_preflight_resume_after
            .as_deref()
            .map(hex::decode)
            .transpose()
        {
            Ok(filter) => filter,
            Err(e) => {
                eprintln!("--gen0-preflight-resume-after: {e}");
                return Ok(ExitCode::FAILURE);
            }
        };
        if resume_after.is_some() && args.gen0_preflight_checkpoint.is_none() {
            eprintln!("--gen0-preflight-resume-after requires --gen0-preflight-checkpoint");
            return Ok(ExitCode::FAILURE);
        }
        let options = gen0_preflight::Options {
            workers: args.gen0_preflight_workers.clone(),
            window: args.gen0_preflight_window,
            resume_after,
            expect_checkpoint: args.gen0_preflight_checkpoint.clone(),
            network: args.network,
            archive: args.gen0_preflight_archive,
            live: args.gen0_preflight_live,
        };
        return match gen0_preflight::run(master, &options) {
            Ok(summary) if summary.blocked == 0 => Ok(ExitCode::SUCCESS),
            Ok(_) => Ok(ExitCode::from(2)),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref dump_path) = args.dump_shard_state {
        return match dump_shard_state::run_dump_shard_state(dump_path, &config, args.network) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref reclaim_path) = args.reclaim_legacy_forest {
        return match reclaim_legacy_forest::run_reclaim_legacy_forest(
            reclaim_path,
            &config,
            args.network,
        ) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref store) = args.adopt_prover_root {
        consensus_settings::initialize(args.network);
        let adopt = adopt_prover_root::AdoptArgs {
            store,
            from: &args.adopt_from,
            root: &args.adopt_root,
            commit: args.adopt_commit,
            any_frame: args.adopt_any_frame,
        };
        return match adopt_prover_root::run_adopt_prover_root(
            adopt,
            &config,
            &args.config,
            args.network,
        )
        .await
        {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref archive_addr) = args.test_prover_sync {
        return match test_prover_sync::run_test_prover_sync(
            archive_addr,
            &config,
            &args.config,
            args.network,
        )
        .await
        {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref archive_addr) = args.query_prover_root {
        return match query_shards::run_query_prover_root(archive_addr, &config, &args.config).await
        {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref archive_addr) = args.query_shards {
        return match query_shards::run_query_shards(
            archive_addr,
            &config,
            &args.config,
            args.network,
        )
        .await
        {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref dest_path) = args.migrate_legacy {
        return match legacy_migration::run_migrate_legacy(dest_path, &config) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref target_path) = args.repair_receipt {
        return match coin_receipt_repair::run_repair_receipt(target_path, &config) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref check_path) = args.check_bootstrap {
        return match check_bootstrap::run_check_bootstrap(check_path, &config) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref db_path) = args.fork_ladder {
        return match fork_ladder::run_fork_ladder(
            db_path,
            &config,
            args.fork_ladder_offsets.as_deref(),
        ) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    if let Some(ref addr) = args.check_submit {
        return match check_submit::run_check_submit(addr, &config).await {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::FAILURE)
            }
        };
    }

    // Resolve memory policy from local worker density before any storage
    // jobs start, including those in standalone worker processes. A master
    // running its workers in its process derives their count here, once.
    quil_engine::storage_jobs::set_memory_worker_count(memory_worker_count(&config, &args));

    // What this process runs with, as used: defaults applied, `QUIL_*`
    // overrides resolved. The master and each standalone worker log their own.
    {
        let archive =
            args.core == 0 && !args.dht_only && (args.archive || config.engine.archive_mode);
        let runtime = effective_config::Runtime::detect(
            &config,
            args.core,
            args.network,
            archive,
            args.dht_only,
        );
        effective_config::EffectiveConfig::resolve(&config, &runtime).log();
    }

    // Hand off to the chosen node mode. It owns `sup` for its lifetime,
    // registers its subsystems, runs the supervisor, and returns the
    // `ShutdownReason` for `main` to translate into an exit code.
    NODE_STARTED.store(true, Ordering::Release);
    runtime_heartbeat::watch("main");
    let reason = match (args.core, args.dht_only) {
        (_, true) => {
            info!("starting in DHT-only mode");
            dht_node::start(sup, &config).await
        }
        (0, false) => {
            // Archive mode comes from --archive OR engine.archiveMode.
            let archive_mode = args.archive || config.engine.archive_mode;
            info!(archive = archive_mode, "starting as master node");
            master_node::start(
                sup,
                &config,
                &args.config,
                archive_mode,
                args.network,
                metrics_handle.clone(),
            )
            .await
        }
        (core_id, false) => {
            info!(core_id, "starting as worker node");
            worker_node::start(sup, &config, &args.config, core_id, args.parent_process).await
        }
    };
    let reason = match reason {
        Ok(reason) => reason,
        Err(error) => {
            stop_detached_work();
            return Err(error);
        }
    };

    // The supervisor has returned, so shutdown is underway — but not
    // everything it kicked off is the supervisor's to stop. The consensus
    // event loop and materializer run as DETACHED tasks, and the
    // peer-facing :8340 gRPC server runs on its own dedicated runtime;
    // none are cancelled when `sup.run()` returns. Worse, tonic drives a
    // GRACEFUL shutdown of :8340 that waits for in-flight requests to
    // finish, and hypersync sessions are long-lived streams — a single
    // one still in flight wedges teardown indefinitely (observed in the
    // field: a node logged ctrl-c, then kept materializing frames and
    // serving sync for an hour). Arm a hard-deadline watchdog on a plain
    // OS thread (independent of any runtime): if the process can't exit
    // under its own power within the grace window, force it. This is
    // safe — RocksDB is crash-consistent via its WAL and the master node
    // already released its snapshots before returning, so a forced exit
    // costs only a WAL replay on restart.
    {
        // Forced teardown is a failure even when a signal requested the stop.
        // Only a completed, handled shutdown below returns success.
        let code = 1;
        const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(20);
        let _ = std::thread::Builder::new()
            .name("shutdown-watchdog".into())
            .spawn(move || {
                std::thread::sleep(SHUTDOWN_GRACE);
                // Logging may already be torn down; go straight to stderr.
                eprintln!(
                    "shutdown watchdog: graceful teardown exceeded {}s — forcing exit({})",
                    SHUTDOWN_GRACE.as_secs(),
                    code,
                );
                // Drain the file logs, as `exit_node` would have.
                logging::shutdown_logging();
                // Skipping the teardown that aborts under a thread still
                // using a store (`storage_jobs::exit_now`).
                quil_engine::storage_jobs::exit_now(code);
            });
    }

    let result = match reason {
        // These signals were handled and the supervisor finished draining.
        // Returning 128 + signal would report an ordinary unsuccessful exit
        // to service managers rather than successful cooperative shutdown.
        ShutdownReason::CtrlC => {
            info!("shut down via ctrl-c");
            Ok(ExitCode::SUCCESS)
        }
        ShutdownReason::Terminated => {
            info!("shut down via SIGTERM");
            Ok(ExitCode::SUCCESS)
        }
        ShutdownReason::TaskExited(name) => {
            error!(task = %name, "supervised task exited unexpectedly");
            Err(anyhow::anyhow!(
                "supervised task {name:?} exited unexpectedly"
            ))
        }
        ShutdownReason::TaskError(name, e) => {
            error!(task = %name, error = %e, "supervised task failed");
            Err(e.context(format!("supervised task {name:?} failed")))
        }
        ShutdownReason::JoinError(name, e) => {
            error!(task = %name, error = %e, "supervised task join failed");
            Err(anyhow::Error::from(e).context(format!("supervised task {name:?} join failed")))
        }
    };

    stop_detached_work();

    // The file logs stay up for the stores' seals: `exit_node` drains them
    // (the error! lines above, the only record of WHY the node died,
    // included) after the seals, and the shutdown watchdog before it forces
    // the exit.
    result
}

/// How long a stopping node waits for the work it runs on threads of their
/// own to stop, within the shutdown watchdog's grace: a storage job stops
/// between leaves, and a leaf can take minutes; a consensus host stops
/// within a second or two.
const STOP_GRACE: Duration = Duration::from_secs(10);

// A consensus host reads its stop flag within its poll, a bound its tests
// hold on paused time, then drops its engine: the grace must cover the poll.
const _: () =
    assert!(quil_cw_consensus::engine_host::STOP_POLL.as_millis() < STOP_GRACE.as_millis());

/// Stop the work that runs on threads of its own and holds store handles:
/// the storage jobs (`quil_engine::storage_jobs`), the consensus hosts
/// (`quil_cw_consensus::engine_host`, GLOBAL on a committee member and app
/// shards on a worker), a cluster master's shard mirror worker
/// (`master_node::message_loop`) and an archive's store of gossiped GLOBAL
/// frames (`master_node::gossip_frame_store`). The node's runtime ending does not stop them, and
/// one that drops the last handle of a store while the process exits runs
/// RocksDB's close under its static teardown: an abort ("pthread lock:
/// Invalid argument"). Whatever outlives [`STOP_GRACE`] is cut short by
/// [`exit_node`].
fn stop_detached_work() {
    let started = Instant::now();
    let hosts = quil_cw_consensus::engine_host::stop_hosts();
    let mirrors = master_node::message_loop::stop_shard_mirrors();
    master_node::gossip_frame_store::stop_workers();
    let jobs = quil_engine::storage_jobs::shut_down(STOP_GRACE);
    // Storage replica conversions and compactions (`quil_store::replica_store`).
    let replica_work = quil_store::replica_store::wait_for_background_work(
        STOP_GRACE.saturating_sub(started.elapsed()),
    );
    if replica_work > 0 {
        info!(
            threads = replica_work,
            grace_secs = STOP_GRACE.as_secs(),
            action = "no action needed: an interrupted conversion or compaction runs again at the next start",
            "exiting without waiting for storage replica conversions still running"
        );
    }
    let hosts_left = quil_cw_consensus::engine_host::wait_for_hosts(
        STOP_GRACE.saturating_sub(started.elapsed()),
    );
    if hosts > 0 && hosts_left == 0 {
        info!(
            hosts,
            seconds = format!("{:.2}", started.elapsed().as_secs_f64()),
            "consensus hosts stopped before exit"
        );
    }
    if hosts_left > 0 {
        info!(
            hosts = hosts_left,
            grace_secs = STOP_GRACE.as_secs(),
            action = "no action needed: their journals and stores recover at the next start",
            "exiting without waiting for consensus hosts still running"
        );
    }
    let mirrors_left = master_node::message_loop::wait_for_shard_mirrors(
        STOP_GRACE.saturating_sub(started.elapsed()),
    );
    if mirrors > 0 && mirrors_left > 0 {
        info!(
            threads = mirrors_left,
            grace_secs = STOP_GRACE.as_secs(),
            action = "no action needed: the stores replay their write-ahead log at the next start",
            "exiting without waiting for the shard mirror worker still checking a frame"
        );
    }
    let frame_stores_left = master_node::gossip_frame_store::wait_for_workers(
        STOP_GRACE.saturating_sub(started.elapsed()),
    );
    if frame_stores_left > 0 {
        info!(
            threads = frame_stores_left,
            grace_secs = STOP_GRACE.as_secs(),
            action = "no action needed: the store replays its write-ahead log at the next start and the frame is fetched again if it is missing",
            "exiting without waiting for the store of a gossiped GLOBAL frame"
        );
    }
    if !jobs.is_empty() {
        info!(
            jobs = %jobs.join(", "),
            grace_secs = STOP_GRACE.as_secs(),
            action = "no action needed: the stores replay their write-ahead log at the next start and the jobs run again when next needed",
            "exiting without waiting for storage jobs still running"
        );
    }
}

/// End a node run (every return of `node_main` past its hand-off to a node
/// mode) without the process's exit handlers and static destructors.
/// `node_main` has stopped its own detached work and its runtime has ended,
/// but threads of the node's own (cleanup loops, work past [`STOP_GRACE`])
/// and RocksDB's background threads may still use the stores, and `exit`
/// would tear RocksDB's statics down under them (an abort). Skipping that
/// loses nothing: the RocksDB in use (8.10) neither flushes memtables (the
/// node never writes without the write-ahead log) nor syncs the log when it
/// closes a store, so the next start replays the same log either way.
fn exit_node(result: &anyhow::Result<ExitCode>) -> ! {
    // The stores' last writes: a store whose index is not sealed walks its
    // rows again at the next start.
    quil_store::large_vertex_index::seal_all();
    logging::shutdown_logging();
    // Every successful return of a node mode is SUCCESS.
    let code = match result {
        Ok(_) => 0,
        Err(error) => {
            eprintln!("Error: {error:?}");
            1
        }
    };
    let _ = std::io::Write::flush(&mut std::io::stdout());
    quil_engine::storage_jobs::exit_now(code)
}

/// Stack size of each shared rayon pool thread. A thread waiting in a
/// join runs unrelated stolen jobs nested on its own stack, so the depth
/// needed grows with nesting on a large pool and outgrew rayon's 2 MiB
/// default during storage encoding. Reserved address space only (about
/// 16 MiB per thread); pages become resident only when touched.
const RAYON_STACK_SIZE: usize = 16 * 1024 * 1024;

/// The shared rayon pool the node's parallel work runs on, at rayon's
/// default size, its threads named `rayon-<index>` with
/// [`RAYON_STACK_SIZE`] stacks.
fn rayon_pool() -> rayon::ThreadPoolBuilder {
    rayon::ThreadPoolBuilder::new()
        .thread_name(|index| format!("rayon-{index}"))
        .stack_size(RAYON_STACK_SIZE)
}

/// Tonic's cluster channels can be the first TLS users in either process.
/// Both ring and aws-lc are linked transitively, so rustls cannot select one
/// from crate features. Match the ring provider used by the peer TLS builders
/// before any transport task starts; an already installed provider is retained.
fn initialize_tls_provider() {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
}

#[cfg(test)]
mod startup_tests {
    use quil_types::crypto::Signer;

    /// The shared pool's threads carry a name, so a crash on one names it.
    #[test]
    fn rayon_pool_threads_are_named() {
        let pool = super::rayon_pool().num_threads(1).build().unwrap();
        let name = pool.install(|| std::thread::current().name().map(str::to_owned));
        assert_eq!(name.as_deref(), Some("rayon-0"));
    }

    /// A pool thread runs a job needing ~6 MiB of stack, three times
    /// rayon's 2 MiB default, as nested stolen jobs can on a large pool.
    #[test]
    fn rayon_pool_threads_have_deep_stacks() {
        const CHILD: &str = "QUIL_TEST_RAYON_DEEP_STACK";
        if std::env::var_os(CHILD).is_none() {
            // A stack overflow aborts the process, so the job runs in a child.
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "startup_tests::rayon_pool_threads_have_deep_stacks",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env_remove("RUST_MIN_STACK")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "a pool thread could not run a ~6 MiB deep job ({}):\n{}\n{}",
                result.status,
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            return;
        }
        let pool = super::rayon_pool().num_threads(1).build().unwrap();
        assert_eq!(pool.install(|| deep_stack(96)), 97);
    }

    /// Recurses through `depth + 1` frames of 64 KiB each; returns the count.
    #[inline(never)]
    fn deep_stack(depth: usize) -> u32 {
        let frame = std::hint::black_box([1u8; 64 * 1024]);
        let below = depth.checked_sub(1).map_or(0, deep_stack);
        below + u32::from(std::hint::black_box(&frame)[depth])
    }

    #[test]
    fn cluster_tls_initializes_provider_in_fresh_process() {
        const CHILD: &str = "QUIL_TEST_COLD_CLUSTER_TLS";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "startup_tests::cluster_tls_initializes_provider_in_fresh_process",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "cold TLS startup failed:\n{}\n{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            return;
        }
        // A previous TLS test must not mask the production startup ordering.
        assert!(tokio_rustls::rustls::crypto::CryptoProvider::get_default().is_none());
        super::initialize_tls_provider();
        let key = quil_crypto::FalconSigner::generate();
        let cert = quil_rpc::quil_tls::build_worker_channel_cert(key.private_key()).unwrap();
        let identity = tonic::transport::Identity::from_pem(cert.leaf_cert_pem, cert.leaf_key_pem);
        let ca = tonic::transport::Certificate::from_pem(cert.ca_cert_pem);
        tonic::transport::Endpoint::from_static("https://127.0.0.1:1")
            .tls_config(
                tonic::transport::ClientTlsConfig::new()
                    .ca_certificate(ca.clone())
                    .identity(identity.clone())
                    .domain_name("quil-worker"),
            )
            .unwrap();
        tonic::transport::Server::builder()
            .tls_config(
                tonic::transport::ServerTlsConfig::new()
                    .client_ca_root(ca)
                    .identity(identity),
            )
            .unwrap();
    }
}

/// Raise the soft `RLIMIT_NOFILE` to the hard limit, walking down by
/// halves where the host refuses it ([`quil_store::open_files::raise_soft_limit`]).
/// Failure is non-fatal — the node may still run fine under a low limit on
/// small networks — but a low effective limit gets a loud warning so EMFILE
/// deaths aren't a mystery.
fn raise_fd_limit() {
    let limits = quil_store::open_files::ProcessLimit;
    let Ok(raise) = quil_store::open_files::raise_soft_limit(&limits) else {
        return;
    };
    if raise.soft > raise.before {
        info!(
            soft = raise.soft,
            previous = raise.before,
            "raised RLIMIT_NOFILE soft limit to hard limit"
        );
    }
    // A regular node's RocksDB keeps up to 1000 open files and the p2p
    // swarm allows 512 connections — anything under ~4096 is asking for an
    // EMFILE death under load.
    if raise.soft < 4096 {
        warn!(
            soft = raise.soft,
            hard = raise.hard,
            "open-file limit is low; raise the hard limit \
             (systemd: LimitNOFILE=, docker: --ulimit nofile=, \
             shell: ulimit -n) or the node may die with \
             'too many open files'"
        );
    }
}
