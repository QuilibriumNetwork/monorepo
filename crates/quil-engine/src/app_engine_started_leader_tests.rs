//! What the leader that a consensus start builds shares with its engine.
use super::*;
use quil_execution::hypergraph_state::HypergraphState;
use quil_execution::token_intrinsic::{constants, delivery, global_commit};
use quil_types::consensus::{ProverAllocationInfo, ProverInfo, ProverStatus};
use quil_types::proto::global::message_request::Request;

const APPLICATION: [u8; 32] = quil_execution::domains::QUIL_TOKEN;
/// The frame of another shard that executed the operation.
const SOURCE_FRAME: u64 = 40;
/// The GLOBAL frame that names the root holding the delivery's record.
const ANCHOR: u64 = 2;

/// A shield whose one output, told apart by `opening`, is to be delivered.
pub(super) fn shield(network: [u8; 32], opening: u8) -> Vec<u8> {
    use quil_lattice_ct::confidential::{
        relation::membership::IDENTITY_BYTES,
        shield::{Shield, ShieldStatement},
        transfer::{parameter_context, Output, MEMO_BYTES},
        AmountOpening, CommitmentKey,
    };
    use quil_types::crypto::Signer as _;
    let context = parameter_context(&network, &APPLICATION);
    let private = [23; 57];
    let public = quil_crypto::Ed448Signer::derive_public(&private).unwrap();
    let mut proof = vec![0; 40];
    proof[..4].copy_from_slice(b"QPF6");
    let statement = ShieldStatement {
        network,
        application: APPLICATION,
        transparent_address: [3; 32],
        owner_public_key: public.clone().try_into().unwrap(),
        amount: 12,
        fee: 2,
        outputs: vec![Output {
            commitment: CommitmentKey::derive(&context)
                .commit(10, &AmountOpening::from_seed(&context, &[opening; 32])),
            owner: [5; IDENTITY_BYTES],
            memo: [6; MEMO_BYTES],
        }],
    };
    let signature = quil_crypto::Ed448Signer::from_bytes(&private, &public)
        .unwrap()
        .sign(&statement.context_bytes().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    Shield {
        statement,
        signature,
        proof,
    }
    .encode()
    .unwrap()
}

/// Commit to GLOBAL state that `operation`, executed at [`SOURCE_FRAME`] of
/// the shard at `source`, delivers its outputs, and store the GLOBAL frame
/// naming the root that holds this.
fn commit_delivery(
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    clock: &quil_store::RocksClockStore,
    network: [u8; 32],
    operation: &[u8],
    source: &[bool],
) {
    let state = HypergraphState::new(crdt.clone());
    let outputs = delivery::delivered_addresses(
        &network,
        &APPLICATION,
        constants::TYPE_LATTICE_SHIELD,
        operation,
        SOURCE_FRAME,
    )
    .into_iter()
    .map(|(_, address)| address)
    .collect();
    let entry = global_commit::SpendEntry {
        kind: constants::TYPE_LATTICE_SHIELD,
        tx_id: quil_execution::token_intrinsic::global_commit_tx_id(operation),
        source_frame: SOURCE_FRAME,
        context: quil_lattice_ct::confidential::transfer::parameter_context(&network, &APPLICATION),
        root_digest: None,
        consumptions: vec![[9; 32]],
        outputs,
        escrow_create: None,
        escrow_claim: None,
        fee: 2,
        settlement: None,
    };
    let outcome = global_commit::commit_entry(
        &state,
        1,
        &APPLICATION,
        &entry,
        quil_types::execution::ShardPath::from_bits(source),
    )
    .unwrap();
    assert!(
        matches!(&outcome, global_commit::Outcome::Committed { placements, .. } if placements.len() == 1),
        "setup: the output is committed: {outcome:?}"
    );
    state.commit().unwrap();
    crdt.commit(1).unwrap();
    let root = crdt.compute_shard_root(
        "vertex",
        "adds",
        &quil_hypergraph::addressing::shard_key_for_location(
            &quil_hypergraph::addressing::Location {
                app_address: quil_execution::domains::GLOBAL,
                data_address: [0; 32],
            },
        ),
    );
    let txn = clock.new_transaction(false).unwrap();
    clock
        .put_global_clock_frame(
            &quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: ANCHOR,
                    output: vec![ANCHOR as u8; 516],
                    prover_tree_commitment: root,
                    ..Default::default()
                }),
                ..Default::default()
            },
            txn.as_ref(),
        )
        .unwrap();
    txn.commit().unwrap();
}

/// A prover seated on `filter`.
pub(super) fn seated(public_key: Vec<u8>, address: Vec<u8>, filter: Vec<u8>) -> ProverInfo {
    ProverInfo {
        public_key,
        address,
        status: ProverStatus::Active,
        kick_frame_number: 0,
        allocations: vec![ProverAllocationInfo {
            status: ProverStatus::Active,
            confirmation_filter: filter,
            rejection_filter: vec![],
            join_frame_number: 0,
            leave_frame_number: 0,
            pause_frame_number: 0,
            resume_frame_number: 0,
            kick_frame_number: 0,
            join_confirm_frame_number: 0,
            join_reject_frame_number: 0,
            leave_confirm_frame_number: 0,
            leave_reject_frame_number: 0,
            last_active_frame_number: ANCHOR,
            last_signed_frame_number: 0,
            epoch: u64::MAX,
            ring: 0,
            vertex_address: vec![],
        }],
        available_storage: 0,
        seniority: 0,
        delegate_address: vec![],
    }
}

/// The stores and execution of a shard ([`seated_engine`]).
struct Stores {
    _db: quil_store::RocksDb,
    clock: Arc<quil_store::RocksClockStore>,
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    manager: Arc<quil_execution::ExecutionEngineManager>,
}

fn stores() -> Stores {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
    let inclusion = Arc::new(quil_types::crypto::NoopInclusionProver);
    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
        inclusion.clone(),
    ));
    crdt.set_forest(quil_forest::Forest::with_namespace(
        db.inner(),
        quil_store::FOREST_NAMESPACE,
    ));
    let crypto = quil_execution::testing::NoopExecutionCrypto::new();
    let manager = Arc::new(quil_execution::ExecutionEngineManager::new(
        inclusion,
        crypto.key_manager,
        crdt.clone(),
        crypto.circuit_compiler,
        clock.clone(),
        Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
        false,
    ));
    Stores {
        _db: db,
        clock,
        crdt,
        manager,
    }
}

/// An engine over `stores` whose shard's one seat is `signer`'s.
fn seated_engine(
    stores: &Stores,
    signer: &quil_crypto::FalconSigner,
) -> (
    AppConsensusEngine,
    AppEngineHandle,
    mpsc::UnboundedReceiver<AppEngineEvent>,
) {
    use quil_types::crypto::Signer as _;
    let filter = APPLICATION.to_vec();
    let public_key = signer.public_key().to_vec();
    let address = quil_crypto::poseidon::hash_bytes_to_32(&public_key)
        .unwrap()
        .to_vec();
    let registry = Arc::new(crate::test_support::TestProverRegistry::with_prover(
        seated(public_key.clone(), address.clone(), filter.clone()),
    ));
    let (events, received) = mpsc::unbounded_channel();
    let deps = AppEngineDeps {
        delivery_frame_source: None,
        clock_store: stores.clock.clone(),
        global_anchor_store: Some(stores.clock.clone()),
        global_hypergraph: None,
        prover_registry: registry,
        frame_prover: Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        message_collector: Arc::new(MessageCollector::new()),
        fee_manager: Arc::new(crate::fees::InMemoryDynamicFeeManager::new(10)),
        local_prover_address: address,
        local_bls_pubkey: public_key.clone(),
        bls_signer: Box::new(quil_crypto::FalconSigner::from_bytes(
            signer.private_key(),
            &public_key,
        )),
        reward_greedy: false,
        min_active_provers_for_propose: 1,
        coverage_publish: None,
        hypergraph: Some(stores.crdt.clone()),
        storage_source_hypergraph: None,
        topology: None,
        execution_engine: Some(stores.manager.clone()),
        inclusion_prover: Some(Arc::new(quil_types::crypto::NoopInclusionProver)),
        kv_db: None,
        // No journal on disk, so the seat votes at once.
        db_config: quil_config::DbConfig {
            path: String::new(),
            worker_path_prefix: String::new(),
            ..Default::default()
        },
        unified_cutover_hook: None,
    };
    let (engine, handle) = AppConsensusEngine::new(1, filter, deps, events);
    engine
        .data_ready
        .store(true, std::sync::atomic::Ordering::Release);
    (engine, handle, received)
}

/// The leader of a started host proposes the delivery of an operation that
/// only the engine's fetched operations hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_started_leader_reads_the_engines_fetched_operations() {
    let stores = stores();
    let network = quil_lattice_ct::confidential::transfer::network_identifier(
        stores.manager.pricing_network(),
    );
    let operation = shield(network, 4);
    let source = [true];
    commit_delivery(&stores.crdt, &stores.clock, network, &operation, &source);

    let signer = quil_crypto::FalconSigner::generate();
    let (mut engine, _handle, _received) = seated_engine(&stores, &signer);
    engine.delivery_sources.operations().hold_for_test(
        &quil_forest::encode_shard_bit_path(&APPLICATION, &source),
        SOURCE_FRAME,
        &operation,
    );

    let host = engine.start_consensus_cw(Box::new(signer)).await.unwrap();
    // The first frame's proposal: the test runner bounds the wait.
    let proposed = loop {
        if let Some(bundles) = engine.frame_requests.lock().unwrap().get(&1) {
            break bundles.clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    host.shutdown_and_join().await.unwrap();
    let delivered: Vec<[u8; 32]> = proposed
        .iter()
        .flat_map(|bundle| &bundle.requests)
        .filter_map(|request| match &request.request {
            Some(Request::TokenOperation(operation)) => {
                delivery::CoinDelivery::decode(&operation.canonical_bytes, &network, &APPLICATION)
                    .ok()
            }
            _ => None,
        })
        .map(|delivery| delivery.tx_id)
        .collect();
    assert_eq!(
        delivered,
        [quil_execution::token_intrinsic::global_commit_tx_id(
            &operation
        )],
        "the started leader does not read the engine's fetched operations"
    );
}

/// A start over a head from before committee sessions checks it off the
/// runtime, both for whether to adopt it and before it resumes from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_checks_its_legacy_head_off_the_runtime() {
    let stores = stores();
    let network = quil_lattice_ct::confidential::transfer::network_identifier(
        stores.manager.pricing_network(),
    );
    commit_delivery(
        &stores.crdt,
        &stores.clock,
        network,
        &shield(network, 4),
        &[true],
    );
    let head = super::foreign_head_tests::frame(&APPLICATION, 1, 1, [0; 32]);
    crate::app_handoff::commit_clock_head(stores.clock.as_ref(), &APPLICATION, &head, 1).unwrap();
    let signer = quil_crypto::FalconSigner::generate();
    let (mut engine, _handle, _received) = seated_engine(&stores, &signer);
    crate::off_runtime::checks::forget();
    let refused = match engine.start_consensus_cw(Box::new(signer)).await {
        Ok(_) => panic!("a head without a certificate was resumed from"),
        Err(error) => error.to_string(),
    };
    println!("REACH legacy head refused: {refused}");
    // Adoption: the certificate, then the frame. Resuming: the frame.
    crate::off_runtime::checks::assert_off_the_runtime(3);
}
