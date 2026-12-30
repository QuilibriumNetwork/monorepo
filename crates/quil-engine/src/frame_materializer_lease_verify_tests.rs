//! A GLOBAL leader's proposal of a confidential token operation whose
//! verdict this node has not cached must not hold the GLOBAL execution
//! lease while the proof worker verifies it: while the lease is held, votes
//! defer and a leader waits, and anyone who can send such an operation
//! chooses how long that is (a batch shield takes 60 s or more).
use super::*;
use quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier;
use std::path::Path;
use std::time::{Duration, Instant};

const OWNER: u8 = 0x5b;
const AMOUNT: u128 = 1 << 100;
const FEE: u128 = 1 << 80;
const APPLICATION: [u8; 32] = quil_execution::domains::QUIL_TOKEN;
/// How long the proposal may still be running once the worker is
/// verifying: it returns at once when it does not wait for the verdict.
const RETURN_WITHIN: Duration = Duration::from_secs(60);
/// Far past anything the proposal takes before it reaches the worker.
const PROGRESS_LIMIT: Duration = Duration::from_secs(600);

/// The network the fixture is priced on: unlike mainnet, one whose frame 0 a
/// settlement claim may cite.
fn network() -> [u8; 32] {
    quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(1).network
}

fn owner_public() -> Vec<u8> {
    quil_crypto::Ed448Signer::derive_public(&[OWNER; 57]).unwrap()
}

/// The owner's legacy coin: its address, also written into `crdt` when
/// given.
fn legacy_coin(crdt: Option<&Arc<quil_hypergraph::HypergraphCrdt>>) -> [u8; 32] {
    legacy_coin_of(0x70, crdt)
}

/// [`legacy_coin`], another one of the owner's per `salt`.
fn legacy_coin_of(salt: u8, crdt: Option<&Arc<quil_hypergraph::HypergraphCrdt>>) -> [u8; 32] {
    use quil_execution::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
    use quil_execution::token_intrinsic::{legacy_migration, materialize};
    let tree = legacy_migration::create_transparent_coin_tree(
        &legacy_migration::TransparentCoin {
            owner_address: quil_crypto::poseidon::hash_bytes_to_32(&owner_public()).unwrap(),
            amount: AMOUNT,
        },
        &legacy_migration::transparent_type_hash(&APPLICATION).unwrap(),
        &[salt; 32],
    )
    .unwrap();
    let address = materialize::coin_content_address(&tree).unwrap();
    if let Some(crdt) = crdt {
        let state = HypergraphState::new(crdt.clone());
        state
            .set(
                &APPLICATION,
                &address,
                &vertex_adds_discriminator().unwrap(),
                1,
                quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
            )
            .unwrap();
        state.commit().unwrap();
        state.abort();
    }
    address
}

/// A signed shield of the legacy coin carrying well-formed proof bytes:
/// what anyone can send, and only the worker can judge.
fn shield() -> Vec<u8> {
    shield_of(0x70)
}

/// [`shield`] of the coin [`legacy_coin_of`] `salt`.
fn shield_of(salt: u8) -> Vec<u8> {
    shield_paying(salt, 0x40)
}

/// [`shield_of`] paying the recipients of `seed`: two of one coin differ in
/// it, and only one of them can take effect.
fn shield_paying(salt: u8, seed: u8) -> Vec<u8> {
    use quil_lattice_ct::confidential::{
        address::RecipientAddress,
        memo::create_output,
        relation::membership::RecipientSecret,
        shield::{Shield, ShieldStatement},
    };
    use quil_types::crypto::Signer as _;
    let context =
        quil_lattice_ct::confidential::transfer::parameter_context(&network(), &APPLICATION);
    let public = owner_public();
    let outputs = [AMOUNT - FEE - 256, 256]
        .iter()
        .enumerate()
        .map(|(output, amount)| {
            let recipient = RecipientSecret::from_seed(&context, &[seed + output as u8; 32]);
            let address = RecipientAddress::new(&context, &recipient, &[7; 1158]).unwrap();
            create_output(&context, &address, *amount).unwrap().output
        })
        .collect();
    let statement = ShieldStatement {
        network: network(),
        application: APPLICATION,
        transparent_address: legacy_coin_of(salt, None),
        owner_public_key: public.clone().try_into().unwrap(),
        amount: AMOUNT,
        fee: FEE,
        outputs,
    };
    let mut proof = vec![0; 40];
    proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
    let signature = quil_crypto::Ed448Signer::from_bytes(&[OWNER; 57], &public)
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

/// The collector's form of a token operation.
fn raw(operation: Vec<u8>) -> Vec<u8> {
    let bundle = quil_types::proto::global::MessageBundle {
        requests: vec![quil_types::proto::global::MessageRequest {
            request: Some(
                quil_types::proto::global::message_request::Request::TokenOperation(
                    quil_types::proto::token::TokenOperation {
                        canonical_bytes: operation,
                    },
                ),
            ),
            ..Default::default()
        }],
        ..Default::default()
    };
    crate::consensus_wire::proto_message_bundle_to_canonical_bytes(&bundle).unwrap()
}

/// [`Fixture`] with the owner's legacy coin and the token suite verifying
/// through `worker`, as a node configures it.
fn token_fixture(key: &[u8], worker: WorkerVerifier) -> Fixture {
    token_fixture_with(key, Some(worker))
}

/// [`token_fixture`], with no proof worker when `worker` is `None`: an
/// archive that verifies no confidential proof.
fn token_fixture_with(key: &[u8], worker: Option<WorkerVerifier>) -> Fixture {
    token_fixture_seeded(key, worker, |crdt| {
        legacy_coin(Some(crdt));
    })
}

/// [`token_fixture_with`], its genesis holding what `seed` writes in place
/// of the owner's legacy coin.
pub(super) fn token_fixture_seeded(
    key: &[u8],
    worker: Option<WorkerVerifier>,
    seed: impl FnOnce(&Arc<quil_hypergraph::HypergraphCrdt>),
) -> Fixture {
    let stubs = quil_execution::testing::NoopExecutionCrypto::new();
    token_fixture_judged(key, worker, stubs.key_manager, seed)
}

/// [`token_fixture_seeded`], its engines checking signatures with
/// `key_manager`.
fn token_fixture_judged(
    key: &[u8],
    worker: Option<WorkerVerifier>,
    key_manager: Arc<dyn quil_types::crypto::KeyManager>,
    seed: impl FnOnce(&Arc<quil_hypergraph::HypergraphCrdt>),
) -> Fixture {
    let policy = quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(1);
    token_fixture_under(policy, key, worker, key_manager, seed)
}

/// [`token_fixture_judged`], its token suite verifying under `policy`.
fn token_fixture_under(
    policy: quil_execution::token_intrinsic::dispatch::TokenPolicy,
    key: &[u8],
    worker: Option<WorkerVerifier>,
    key_manager: Arc<dyn quil_types::crypto::KeyManager>,
    seed: impl FnOnce(&Arc<quil_hypergraph::HypergraphCrdt>),
) -> Fixture {
    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
    let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
    let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
    let prover = Arc::new(quil_tries::ShaInclusionProver);
    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        store.clone(),
        prover.clone(),
    ));
    crdt.set_forest(quil_forest::Forest::with_namespace(
        db.inner(),
        quil_store::FOREST_NAMESPACE,
    ));
    crdt.set_unified_tree(true);
    crdt.warm_sizes(&[]).unwrap();
    crate::genesis::seed_active_prover_on_filter(&crdt, key, 1000, 0, &[]).unwrap();
    seed(&crdt);
    let stubs = quil_execution::testing::NoopExecutionCrypto::new();
    let manager = quil_execution::ExecutionEngineManager::new_with_shards(
        prover,
        key_manager,
        crdt.clone(),
        stubs.circuit_compiler,
        clock.clone(),
        Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
        true,
        Some(Arc::new(quil_store::RocksShardsStore::new(db.inner()))),
        Some(db.clone()),
    )
    .with_pricing_network(1);
    let manager = Arc::new(match worker {
        Some(worker) => manager.with_token_worker(policy, worker).unwrap(),
        None => manager,
    });
    crdt.commit_with_global_cursor(0, &quil_store::encoding::global_materialized_cursor_key())
        .unwrap();
    let root = crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap();
    crdt.record_prover_root(0, root.to_vec());
    let registry = Arc::new(ConcreteProverRegistry::new());
    registry.refresh_from_store(store.as_ref()).unwrap();
    let current = CurrentFrame::new();
    let notifications = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let source = FrameMaterializer::new(
        manager,
        registry.clone(),
        clock.clone(),
        crdt,
        store.clone(),
        Arc::new(crate::rewards::OptRewardIssuance),
        vec![8; 32],
        true,
    )
    .with_eviction_registry(registry)
    .with_current_frame(current.clone());
    let (tx, catchup) = tokio::sync::mpsc::unbounded_channel();
    *source.catchup_tx.lock().unwrap() = Some(tx);
    Fixture {
        db,
        store,
        clock,
        source,
        current,
        notifications,
        catchup,
    }
}

/// A worker that marks `started` when asked to verify, then holds the
/// verification until `release` exists and accepts it.
fn held_worker(dir: &Path) -> WorkerVerifier {
    let script = dir.join("held.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat > /dev/null\n: > '{}'\nwhile [ ! -e '{}' ]; do sleep 0.05; done\nexit 80\n",
            dir.join("started").display(),
            dir.join("release").display(),
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    WorkerVerifier::new(script, 600, Duration::from_secs(600))
        .and_then(|w| w.with_concurrency(2))
        .unwrap()
}

#[test]
fn a_proposal_does_not_hold_the_lease_while_an_unverified_proof_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture = token_fixture(signer.public_key(), held_worker(dir.path()));
    let rig = Rig::over(signer, fixture);
    let parent = rig.deploy();
    rig.put(&parent);
    assert!(rig.collector.add_message(1, raw(shield())));
    let executor = GlobalParentExecutor::new(
        rig.source.clone(),
        rig.leader.clone(),
        0,
        0,
        rig.genesis,
        GlobalParentLimits::default(),
    );
    let context = rig.context(&parent);
    let (blocks, verifier) = (&rig.blocks, &*rig.verifier);
    let (done, finished) = std::sync::mpsc::channel();
    let held_after_start = std::thread::scope(|scope| {
        let executor = &executor;
        scope.spawn(move || {
            let proposed = executor
                .prepare(context, 1, blocks, verifier, true)
                .and_then(|lease| lease.prove(&[]).map(|_| ()));
            let _ = done.send(proposed.map_err(|error| format!("{error:#}")));
        });
        // Progress: the worker is asked, or the proposal ends first.
        let begun = Instant::now();
        let held = loop {
            if dir.path().join("started").exists() {
                break match finished.recv_timeout(RETURN_WITHIN) {
                    Ok(_) => false,
                    Err(_) => executor.busy(),
                };
            }
            if finished.try_recv().is_ok() {
                break false;
            }
            assert!(
                begun.elapsed() < PROGRESS_LIMIT,
                "the proposal neither reached the worker nor ended"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        std::fs::write(dir.path().join("release"), b"").unwrap();
        held
    });
    assert!(
        !held_after_start,
        "GLOBAL execution lease held while the proof worker verified a sender's \
         unverified confidential operation: the proposal waited {} s and did not return",
        RETURN_WITHIN.as_secs()
    );
}

/// Frame 1 carrying the deployment and the shield.
fn shield_parent(rig: &Rig) -> GlobalFrame {
    let mut frame = rig.deploy();
    frame
        .requests
        .push(crate::consensus_wire::decode_message_bundle_at(&raw(shield()), Some(1)).unwrap());
    body_root(&mut frame);
    frame
}

/// A rig whose selected parent (frame 1) carries the shield, verified by a
/// [`held_worker`] in `dir`, and an executor over it.
fn ancestor_rig(dir: &Path) -> (Rig, GlobalFrame, GlobalParentExecutor) {
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let rig = Rig::over(
        signer.clone(),
        token_fixture(signer.public_key(), held_worker(dir)),
    );
    let parent = shield_parent(&rig);
    rig.put(&parent);
    let executor = GlobalParentExecutor::new(
        rig.source.clone(),
        rig.leader.clone(),
        0,
        0,
        rig.genesis,
        GlobalParentLimits::default(),
    );
    (rig, parent, executor)
}

/// A proposal over an ancestor carrying a confidential operation this node
/// has not verified must not verify it under the lease either: executing
/// the ancestry for a proposal is the leader's work too.
#[test]
fn a_proposal_over_an_unverified_ancestor_does_not_hold_the_lease() {
    let dir = tempfile::tempdir().unwrap();
    let (rig, parent, executor) = ancestor_rig(dir.path());
    let context = rig.context(&parent);
    let (blocks, verifier) = (&rig.blocks, &*rig.verifier);
    let (done, finished) = std::sync::mpsc::channel();
    let held_after_start = std::thread::scope(|scope| {
        let executor = &executor;
        scope.spawn(move || {
            let proposed = executor.prepare(context, 1, blocks, verifier, true);
            let _ = done.send(proposed.is_ok());
        });
        // Progress: the worker is asked, or the proposal ends first.
        let begun = Instant::now();
        let held = loop {
            if dir.path().join("started").exists() {
                break match finished.recv_timeout(RETURN_WITHIN) {
                    Ok(_) => false,
                    Err(_) => executor.busy(),
                };
            }
            if finished.try_recv().is_ok() {
                break false;
            }
            assert!(
                begun.elapsed() < PROGRESS_LIMIT,
                "the proposal neither reached the worker nor ended"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        std::fs::write(dir.path().join("release"), b"").unwrap();
        held
    });
    assert!(
        !held_after_start,
        "PROPOSAL VERIFIED UNDER THE LEASE: a proposal over an ancestor with an \
         unverified confidential operation waited {} s and did not return",
        RETURN_WITHIN.as_secs()
    );
}

#[path = "frame_materializer_lease_gate_tests.rs"]
mod gate_tests;

#[path = "frame_materializer_global_progress_tests.rs"]
mod global_progress_tests;

#[path = "frame_materializer_lease_refused_tests.rs"]
mod refused_tests;

#[path = "frame_materializer_lease_unit_tests.rs"]
mod unit_tests;
