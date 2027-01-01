//! A worker's engine, started as the node starts it, fetches the source of a
//! pending delivery as a GLOBAL frame: from the node's source of such frames,
//! through the worker that is given it, to an archive's own service. One test
//! for a worker in the node's process and one for a cluster worker.

use quil_execution::token_intrinsic::{global_commit, TYPE_LATTICE_SHIELD};
use quil_types::proto::global::{
    message_request::Request, GlobalFrame, GlobalFrameHeader, MessageBundle, MessageRequest,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const QUIL: [u8; 32] = quil_execution::domains::QUIL_TOKEN;

/// The GLOBAL frame that is the source of the pending delivery.
const SOURCE_FRAME: u64 = 40;

const OPERATION: &[u8] = &[0, 0, 5, 18, 1, 2, 3];

/// GLOBAL frame `number` carrying `operations`.
pub(crate) fn global_frame(number: u64, operations: &[&[u8]]) -> GlobalFrame {
    let requests = operations.iter().map(|bytes| MessageBundle {
        requests: vec![MessageRequest {
            timestamp: 0,
            request: Some(Request::TokenOperation(
                quil_types::proto::token::TokenOperation {
                    canonical_bytes: bytes.to_vec(),
                },
            )),
        }],
        timestamp: 0,
    });
    GlobalFrame {
        header: Some(GlobalFrameHeader {
            frame_number: number,
            output: vec![number as u8; 516],
            requests_root: vec![1; 32],
            ..Default::default()
        }),
        requests: requests.collect(),
    }
}

/// An archive's peer listener (a PQNoise handshake, then `GlobalService`)
/// that has GLOBAL frame [`SOURCE_FRAME`] and no shard's frames. Returns a
/// pool of it alone, and the numbers of the GLOBAL frames it was asked for.
async fn archive() -> (Arc<quil_rpc::ArchiveEndpointPool>, Arc<Mutex<Vec<u64>>>) {
    use quil_types::proto::global::global_service_server::GlobalServiceServer;
    struct Frames(Arc<Mutex<Vec<u64>>>);
    impl quil_rpc::FrameLookup for Frames {
        fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
            Err("no latest frame".into())
        }
        fn get_frame(&self, number: u64) -> Result<GlobalFrame, String> {
            self.0.lock().unwrap().push(number);
            match number {
                SOURCE_FRAME => Ok(global_frame(number, &[OPERATION])),
                _ => Err("not held".into()),
            }
        }
    }
    let asked = Arc::<Mutex<Vec<u64>>>::default();
    let service = quil_rpc::GlobalRpcServer::new(Arc::new(Frames(asked.clone())));
    let services =
        tonic::transport::Server::builder().add_service(GlobalServiceServer::new(service));
    let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
    pool.add(peer_listener(services).await).await;
    (pool, asked)
}

/// The address of a peer listener, after whose handshake `services` answer.
pub(crate) async fn peer_listener(services: tonic::transport::server::Router) -> String {
    let server_key = quil_p2p::generate_falcon_signing_key();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let incoming = futures::stream::unfold(
        (listener, server_key),
        |(listener, server_key)| async move {
            loop {
                let (tcp, _) = listener.accept().await.ok()?;
                let stream = quil_rpc::pqnoise_channel::pq_server_handshake(tcp, &server_key).await;
                if let Ok(stream) = stream {
                    return Some((Ok::<_, std::io::Error>(stream), (listener, server_key)));
                }
            }
        },
    );
    tokio::spawn(services.serve_with_incoming(incoming));
    address
}

/// Whether the archive is asked for [`SOURCE_FRAME`], waited for while
/// `running`. The deadline only catches an engine that runs on without
/// asking: it looks for sources every 10 s.
async fn source_is_asked(asked: &Mutex<Vec<u64>>, running: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !asked.lock().unwrap().contains(&SOURCE_FRAME) {
        if Instant::now() > deadline || !running() {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    true
}

type Crdt = Arc<quil_hypergraph::HypergraphCrdt>;

fn prover() -> Arc<dyn quil_types::crypto::InclusionProver> {
    Arc::new(quil_tries::ShaInclusionProver)
}

fn crdt(db: &quil_store::RocksDb) -> Crdt {
    let store = quil_store::RocksHypergraphStore::new(db.inner());
    Arc::new(quil_hypergraph::HypergraphCrdt::new(
        Arc::new(store),
        prover(),
    ))
}

/// GLOBAL state in which one coin of QUIL, of the operation executed in GLOBAL
/// frame [`SOURCE_FRAME`], waits to be delivered to its owner's shard.
fn state_with_a_pending_delivery(db: &quil_store::RocksDb) -> Crdt {
    use quil_lattice_ct::confidential::transfer;
    let crdt = crdt(db);
    crdt.set_forest(quil_forest::Forest::in_memory());
    let state = quil_execution::hypergraph_state::HypergraphState::new(crdt.clone());
    let entry = global_commit::SpendEntry {
        kind: TYPE_LATTICE_SHIELD,
        tx_id: quil_execution::token_intrinsic::global_commit_tx_id(OPERATION),
        source_frame: SOURCE_FRAME,
        context: transfer::parameter_context(&transfer::network_identifier(0), &QUIL),
        root_digest: None,
        consumptions: vec![[1; 32]],
        outputs: vec![[2; 32]],
        escrow_create: None,
        escrow_claim: None,
        fee: 2,
        settlement: None,
    };
    let whole = quil_types::execution::ShardPath::WHOLE;
    let outcome = global_commit::commit_entry(&state, 100, &QUIL, &entry, whole).unwrap();
    assert!(
        matches!(outcome, global_commit::Outcome::Committed { .. }),
        "setup: {outcome:?}"
    );
    state.commit().unwrap();
    crdt.commit(100).unwrap();
    crdt
}

fn engines(
    crdt: Crdt,
    clock_store: Arc<dyn quil_types::store::ClockStore>,
) -> Arc<quil_execution::ExecutionEngineManager> {
    let resolver =
        quil_execution::hypergraph_intrinsic::CrdtHypergraphConfigResolver::new(crdt.clone());
    Arc::new(quil_execution::ExecutionEngineManager::new(
        prover(),
        Arc::new(quil_crypto::DefaultKeyManager::new()),
        crdt,
        Arc::new(quil_execution::testing::NoopCircuitCompiler),
        clock_store,
        Arc::new(resolver),
        true,
    ))
}

type Signers = Arc<dyn Fn() -> Box<dyn quil_types::crypto::Signer> + Send + Sync>;

fn signers() -> Signers {
    Arc::new(|| Box::new(quil_crypto::FalconSigner::generate()))
}

/// In the node's process: the sources its worker builder gives each worker
/// reach the engine that the worker's thread runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_thread_workers_engine_fetches_a_global_source() {
    use quil_engine::thread_worker::{ThreadWorkerManager, WorkerConsensusDeps, WorkerOwnedDeps};
    use quil_engine::worker::WorkerManager as _;
    let (pool, asked) = archive().await;
    let master = quil_store::RocksDb::open_in_memory().unwrap();
    let global = state_with_a_pending_delivery(&master);
    let manager = Arc::new(ThreadWorkerManager::new());
    manager.set_consensus_deps(WorkerConsensusDeps {
        prover_registry: Arc::new(quil_engine::test_support::TestProverRegistry::new()),
        frame_prover: Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        message_collector: Arc::new(quil_engine::message_collector::MessageCollector::new()),
        clock_store: Arc::new(quil_store::RocksClockStore::new(master.inner())),
        global_anchor_source: None,
        fee_manager: Arc::new(quil_engine::InMemoryDynamicFeeManager::new(32)),
        local_prover_address: vec![1; 32],
        local_bls_pubkey: Vec::new(),
        bls_signer_factory: signers(),
        reward_greedy: false,
        min_active_provers_for_propose: 1,
        db_config: quil_config::DbConfig::default(),
        coverage_publish: None,
        hypergraph: Some(global),
        topology: None,
        execution_engine: None,
        inclusion_prover: None,
        worker_init: None,
        worker_state_builder: Some(Arc::new(move |_core_id| {
            let db = Arc::new(quil_store::RocksDb::open_in_memory().map_err(|e| e.to_string())?);
            let clock_store: Arc<dyn quil_types::store::ClockStore> =
                Arc::new(quil_store::RocksClockStore::new(db.inner()));
            let crdt = crdt(&db);
            let (delivery_frame_source, global_delivery_source) =
                crate::master_node::worker_manager::delivery_sources(
                    pool.clone(),
                    Some(quil_p2p::generate_falcon_signing_key()),
                );
            Ok(WorkerOwnedDeps {
                execution_engine: engines(crdt.clone(), clock_store.clone()),
                clock_store,
                hypergraph: crdt,
                inclusion_prover: prover(),
                kv_db: Some(db as Arc<dyn quil_types::store::KvDb>),
                shard_syncer: None,
                unified_cutover_hook: None,
                delivery_frame_source,
                global_delivery_source,
                storage_history_source: None,
                outgoing_history_source: None,
                historical_committee_source: None,
                global_anchor_source: None,
            })
        })),
        kv_db: None,
    });
    let mut messages = manager.take_master_rx().unwrap();
    tokio::spawn(async move { while messages.recv().await.is_some() {} });
    manager.set_worker_filter(1, &QUIL, true).unwrap();
    let started = Instant::now();
    let running = || manager.worker_running(1) || started.elapsed() < Duration::from_secs(10);
    let reached = source_is_asked(&asked, running).await;
    let stopping = manager.clone();
    let stop = move || stopping.shutdown_workers(Duration::from_secs(20));
    tokio::task::spawn_blocking(stop).await.unwrap();
    assert!(
        reached,
        "WIRED-THREAD: the archive was not asked for the GLOBAL frame"
    );
}

/// In a cluster worker's process: the sources the worker node is given reach
/// the engine it starts on the master's word.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cluster_workers_engine_fetches_a_global_source() {
    use quil_engine::worker_node::{WorkerNodeConfig, WorkerOnlyNode};
    let (pool, asked) = archive().await;
    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
    let state = state_with_a_pending_delivery(&db);
    let clock_store: Arc<dyn quil_types::store::ClockStore> =
        Arc::new(quil_store::RocksClockStore::new(db.inner()));
    let syncer = Arc::new(crate::prover_tree_syncer_prod::ProdProverTreeSyncer {
        master_stream_addr: String::new(),
        hg_store: Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
        falcon_signing_key: quil_p2p::generate_falcon_signing_key(),
        crdt: state.clone(),
        archive_pool: Some(pool),
        discover_archives_from_master: false,
    });
    let config = WorkerNodeConfig {
        core_id: 1,
        master_endpoint: String::new(),
        listen_addr: "127.0.0.1:0".into(),
        channel_tls_ca_pem: None,
        channel_tls_leaf_pem: None,
        channel_tls_key_pem: None,
        parent_pid: None,
        data_dir: None,
        channel_factory: None,
    };
    let node = WorkerOnlyNode::new(
        config,
        clock_store.clone(),
        Arc::new(quil_engine::test_support::TestProverRegistry::new()),
        Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        Arc::new(quil_engine::message_collector::MessageCollector::new()),
        Arc::new(quil_engine::InMemoryDynamicFeeManager::new(32)),
        vec![1; 32],
        Vec::new(),
        signers(),
        false,
        1,
    )
    .with_state_engines(state.clone(), engines(state, clock_store), prover());
    let node = crate::worker_node::with_delivery_sources(node, &syncer);
    node.respawn(QUIL.to_vec()).await.unwrap();
    let reached = source_is_asked(&asked, || true).await;
    node.respawn(Vec::new()).await.unwrap();
    assert!(
        reached,
        "WIRED-CLUSTER: the archive was not asked for the GLOBAL frame"
    );
}
