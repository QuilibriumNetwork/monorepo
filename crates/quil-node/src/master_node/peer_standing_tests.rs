//! The peer listener while a publication stands in its commit. A caller's
//! standing is looked up in the prover registry on the runtime that serves
//! every connection, so a lookup that waits for the disk stops them all.
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;

use quil_execution::{ExecutionEngineManager, ExecutionForkContext, SharedProverRegistry};
use quil_p2p::SignerRegistry;
use quil_rpc::{
    request_budget::{BudgetConfig, Classifier, PeerBudget, Standing},
    ArchiveClient,
};
use quil_types::{crypto::Signer as _, proto::global::GlobalFrame, store::ClockStore as _};

/// One more than the listener's runtime has threads.
const PROVERS: usize = 9;
/// Only turns a hang into a failure: shorter than the gate holds a commit.
const ANSWER: Duration = Duration::from_secs(30);

fn limits() -> quil_execution::ExecutionBranchLimits {
    quil_execution::ExecutionBranchLimits {
        state: quil_hypergraph::ExecutionForkLimits {
            overlay: quil_forest::OverlayLimits {
                max_delta_bytes: 8 << 20,
                max_delta_entries: 50_000,
                max_record_bytes: 2 << 20,
                max_read_bytes: 64 << 20,
                max_read_operations: 1_000_000,
                max_cursors: 32,
            },
            max_metadata_entries: 10_000,
            max_metadata_bytes: 4 << 20,
        },
        registry: quil_execution::RegistryLimits {
            max_vertices: 1_000,
            max_record_bytes: 1 << 20,
            max_input_bytes: 8 << 20,
            max_cache_entries: 10_000,
            max_cache_bytes: 8 << 20,
        },
        max_summary_rebuilds: 100,
    }
}

fn frame(number: u64) -> GlobalFrame {
    GlobalFrame {
        header: Some(quil_types::proto::global::GlobalFrameHeader {
            frame_number: number,
            output: vec![number as u8; 516],
            ..Default::default()
        }),
        ..Default::default()
    }
}

struct Frames;

impl quil_rpc::FrameLookup for Frames {
    fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
        Ok(frame(1))
    }
    fn get_frame(&self, number: u64) -> Result<GlobalFrame, String> {
        Ok(frame(number))
    }
}

/// A canonical state whose registry knows every prover in `keys`.
struct Canonical {
    db: Arc<quil_store::RocksDb>,
    clock: Arc<quil_store::RocksClockStore>,
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    manager: ExecutionEngineManager,
    registry: SharedProverRegistry,
}

impl Canonical {
    fn new<'a>(keys: impl Iterator<Item = &'a [u8]>) -> Self {
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let inclusion = Arc::new(quil_tries::ShaInclusionProver);
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            inclusion.clone(),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        crdt.set_unified_tree(true);
        crdt.warm_sizes(&[]).unwrap();
        for key in keys {
            quil_engine::genesis::seed_active_prover_on_filter(&crdt, key, 1000, 0, &[]).unwrap();
        }
        let registry = SharedProverRegistry::new();
        registry.refresh_from_store(store.as_ref()).unwrap();
        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        let manager = ExecutionEngineManager::new_with_shards(
            inclusion,
            stubs.key_manager,
            crdt.clone(),
            stubs.circuit_compiler,
            clock.clone(),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            true,
            Some(Arc::new(quil_store::RocksShardsStore::new(db.inner()))),
            Some(db.clone()),
        );
        Self {
            db,
            clock,
            crdt,
            manager,
            registry,
        }
    }

    fn publish_frame_1(&self) -> quil_types::error::Result<()> {
        let (mut branch, mut guard) = self.manager.capture_execution_branch_guarded(limits())?;
        let clock = branch.clock_store().clone();
        let txn = clock.new_transaction(false)?;
        clock.put_global_clock_frame(&frame(1), txn.as_ref())?;
        txn.commit()?;
        guard.publish(
            &mut branch,
            ExecutionForkContext {
                crdt: self.crdt.clone(),
                clock_store: self.clock.clone(),
                global_clock_store: self.clock.clone(),
                shards_store: Some(Arc::new(quil_store::RocksShardsStore::new(self.db.inner()))),
                prover_registry: Arc::new(self.registry.clone()),
            },
            &self.registry,
            |_| {},
        )
    }
}

/// The listener's runtime, serving `peers` connections; its address.
fn peer_listener(classify: Classifier) -> (tokio::runtime::Runtime, String) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(PROVERS - 1)
        .thread_name("peer-grpc")
        .enable_all()
        .build()
        .unwrap();
    let node = quil_p2p::generate_falcon_signing_key();
    let me = quil_p2p::Keypair::falcon_from_bytes(&node)
        .unwrap()
        .public()
        .to_peer_id()
        .to_bytes();
    let budget = Arc::new(PeerBudget::new(BudgetConfig::default(), classify));
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (accepted, streams) = tokio::sync::mpsc::unbounded_channel();
    runtime.spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            if let Ok(stream) = quil_rpc::pqnoise_channel::pq_server_handshake(tcp, &node).await {
                let _ = accepted.send(stream.with_budget(budget.clone()));
            }
        }
    });
    let incoming = futures::stream::unfold(streams, |mut streams| async move {
        let stream = streams.recv().await?;
        Some((Ok::<_, std::io::Error>(stream), streams))
    });
    let service = quil_rpc::GlobalRpcServer::new(Arc::new(Frames)).with_self_peer_id(me);
    runtime.spawn(
        quil_rpc::pqnoise_channel::peer_server()
            .add_service(tonic::service::interceptor::InterceptedService::new(
                service.into_service(),
                quil_rpc::peer_auth_middleware::peer_auth_interceptor,
            ))
            .serve_with_incoming(incoming),
    );
    (runtime, address)
}

/// Nine provers whose standing must be looked up each complete a call while
/// a publication stands in its commit.
#[test]
fn provers_are_served_while_a_publication_commits() {
    quil_crypto::init();
    let provers: Vec<_> = (0..PROVERS)
        .map(|_| quil_crypto::FalconSigner::generate())
        .collect();
    let signers = Arc::new(SignerRegistry::new());
    for (n, prover) in provers.iter().enumerate() {
        let binding = super::active_prover_tests::binding_of(n as u8 + 1, prover);
        assert!(signers.update(binding));
    }
    let canonical = Canonical::new(provers.iter().map(|prover| prover.public_key()));

    let looked_up = Arc::new(AtomicUsize::new(0));
    let classify: Classifier = {
        let (signers, registry) = (signers.clone(), canonical.registry.clone());
        let looked_up = looked_up.clone();
        Arc::new(move |peer| {
            let prover = super::peer_is_active_prover(&signers, &registry, peer);
            looked_up.fetch_add(usize::from(prover), Ordering::SeqCst);
            Standing {
                member: false,
                prover,
            }
        })
    };
    let (_server, address) = peer_listener(classify);
    let callers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let clients: Vec<_> = callers.block_on(async {
        let mut clients = Vec::new();
        for prover in &provers {
            let client = ArchiveClient::connect_mtls(&address, prover.private_key()).await;
            clients.push(client.unwrap());
        }
        clients
    });

    // Declared last: an unwinding test opens it before the runtimes stop.
    let gate = canonical.db.inner().gate_next_execution_commit();
    std::thread::scope(|scope| {
        let gate = gate;
        let publication = scope.spawn(|| canonical.publish_frame_1());
        gate.entered();
        let answered = callers.block_on(futures::future::join_all(clients.into_iter().map(
            |mut client| async move {
                let call = tokio::time::timeout(ANSWER, client.get_global_frame(1));
                matches!(call.await, Ok(Ok(_)))
            },
        )));
        let answered = answered.into_iter().filter(|answered| *answered).count();
        assert_eq!(
            answered, PROVERS,
            "prover connections answered during the commit"
        );
        gate.release();
        publication.join().unwrap().unwrap();
    });
    assert_eq!(looked_up.load(Ordering::SeqCst), PROVERS);
}
