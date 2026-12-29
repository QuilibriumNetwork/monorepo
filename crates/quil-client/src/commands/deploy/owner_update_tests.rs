//! What the node's engines make of the owner updates the client signs: each
//! application is deployed, updated and read back through its engine, with
//! real Falcon verification.

use std::sync::Arc;

use quil_crypto::{DefaultKeyManager, FalconKeyConstructor, FalconSigner};
use quil_execution::compute_intrinsic::config::{ComputeConfiguration, ComputeDeploy};
use quil_execution::config_replay::{metadata_vertex_binding, set_config_replay_frame_for_thread};
use quil_execution::engines::{ComputeExecutionEngine, ExecutionMode, HypergraphExecutionEngine};
use quil_execution::hypergraph_state::{
    vertex_adds_discriminator, HypergraphState, HYPERGRAPH_METADATA_ADDRESS,
};
use quil_execution::message_envelope::{
    proto_message_request_to_canonical_inner_bytes, CanonicalMessageRequest,
};
use quil_execution::owner_key::{set_owner_key_frame_for_thread, UpdateKind};
use quil_hypergraph::HypergraphCrdt;
use quil_keys::FileKeyManager;
use quil_types::crypto::{NoopInclusionProver, Signer};
use quil_types::execution::ShardExecutionEngine;
use quil_types::proto::global::{message_request::Request, MessageRequest};

use super::{COMPUTE_UPDATE, HYPERGRAPH_UPDATE};

const SCHEMA: &[u8] = b"@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n\
    @prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n\
    @prefix qcl: <https://types.quilibrium.com/qcl/> .\n\
    :Note a rdfs:Class .\n\
    :Field a rdfs:Property ;\n  rdfs:domain qcl:Uint ;\n  qcl:size 8 ;\n  \
    qcl:order 0 ;\n  rdfs:range :Note .\n";

/// The keys a client signs with; an update binds the state it replaces.
fn keys() -> (tempfile::TempDir, FileKeyManager) {
    set_config_replay_frame_for_thread(Some(0));
    let dir = tempfile::tempdir().unwrap();
    let km = FileKeyManager::new(
        dir.path().join("keys.yml"),
        &hex::encode([7; 32]),
        "q-prover-key".into(),
        Box::new(FalconKeyConstructor),
    )
    .unwrap();
    km.ensure_standard_keys().unwrap();
    (dir, km)
}

fn crdt() -> Arc<HypergraphCrdt> {
    Arc::new(HypergraphCrdt::new(
        Arc::new(quil_hypergraph::testing::MemStore::new()),
        Arc::new(NoopInclusionProver),
    ))
}

fn metadata(crdt: &Arc<HypergraphCrdt>, domain: &[u8; 32]) -> Vec<u8> {
    let adds = vertex_adds_discriminator().unwrap();
    HypergraphState::new(crdt.clone())
        .get(domain, &HYPERGRAPH_METADATA_ADDRESS, &adds)
        .unwrap()
        .expect("metadata vertex")
}

fn holds(blob: &[u8], key: &[u8]) -> bool {
    blob.windows(key.len()).any(|w| w == key)
}

/// The engine's admission verdict and its execution verdict, as text.
fn apply(
    engine: &dyn ShardExecutionEngine,
    frame: u64,
    address: &[u8],
    inner: Vec<u8>,
) -> (Result<(), String>, Result<(), String>) {
    let message = CanonicalMessageRequest::wrap(inner)
        .unwrap()
        .to_canonical_bytes()
        .unwrap();
    let admitted = engine
        .validate_message(frame, address, &message)
        .map_err(|e| e.to_string());
    let applied = engine
        .process_message(frame, &num_bigint::BigInt::from(0), address, &message)
        .map(|_| ())
        .map_err(|e| e.to_string());
    (admitted, applied)
}

fn wire(request: Request) -> Vec<u8> {
    proto_message_request_to_canonical_inner_bytes(&MessageRequest {
        request: Some(request),
        timestamp: 0,
    })
    .unwrap()
}

/// An application its engine deployed, and the update its owner signs.
struct Deployed {
    engine: Box<dyn ShardExecutionEngine>,
    crdt: Arc<HypergraphCrdt>,
    domain: [u8; 32],
    /// Its metadata vertex.
    stored: Vec<u8>,
    update: Vec<u8>,
}

/// Execute `deploy`, which names `owner` and another write key, where nodes
/// store owner keys (`stores_owner`) or do not yet, and return the metadata
/// vertex it writes.
fn deploy(
    engine: &dyn ShardExecutionEngine,
    crdt: &Arc<HypergraphCrdt>,
    (base, domain): (&[u8; 32], &[u8; 32]),
    deploy: Vec<u8>,
    (write, owner): (&[u8], &[u8]),
    stores_owner: bool,
) -> Vec<u8> {
    set_owner_key_frame_for_thread(Some(if stores_owner { 0 } else { u64::MAX }));
    let (_, applied) = apply(engine, 10, base, deploy);
    applied.expect("the deploy applies");
    let stored = metadata(crdt, domain);
    assert!(holds(&stored, write));
    assert_eq!(holds(&stored, owner), stores_owner);
    stored
}

fn owner_key(km: &FileKeyManager) -> Vec<u8> {
    km.get_public_key_bytes_by_id("q-prover-key").unwrap()
}

fn read_key() -> Vec<u8> {
    vec![7; quil_crypto::SNTRUP761_PUBLIC_KEY_LEN]
}

/// The hypergraph update the client signs with the keys of `km` for the
/// application at `domain`, whose metadata vertex is `stored`.
fn hypergraph_update(
    km: &FileKeyManager,
    domain: &[u8; 32],
    stored: &[u8],
    schema: &[u8],
) -> Vec<u8> {
    let owner = owner_key(km);
    let update = super::hypergraph_update::build_hypergraph_update(
        km,
        domain,
        quil_types::proto::hypergraph::HypergraphConfiguration {
            read_public_key: read_key(),
            write_public_key: owner.clone(),
            owner_public_key: owner,
        },
        schema.to_vec(),
        Some(&metadata_vertex_binding(stored).unwrap()),
    )
    .unwrap();
    wire(Request::HypergraphUpdate(update))
}

/// [`hypergraph_update`] of a compute application.
fn compute_update(km: &FileKeyManager, domain: &[u8; 32], stored: &[u8], schema: &[u8]) -> Vec<u8> {
    let owner = owner_key(km);
    let update = super::compute_update::build_compute_update(
        km,
        domain,
        quil_types::proto::compute::ComputeConfiguration {
            read_public_key: read_key(),
            write_public_key: owner.clone(),
            owner_public_key: owner,
        },
        schema.to_vec(),
        Some(&metadata_vertex_binding(stored).unwrap()),
    )
    .unwrap();
    wire(Request::ComputeUpdate(update))
}

fn hypergraph_engine(crdt: &Arc<HypergraphCrdt>) -> HypergraphExecutionEngine {
    use quil_execution::hypergraph_intrinsic::CrdtHypergraphConfigResolver;
    HypergraphExecutionEngine::new_with_state(
        ExecutionMode::Application,
        crdt.clone(),
        Arc::new(CrdtHypergraphConfigResolver::new(crdt.clone())),
    )
    .with_key_manager(Arc::new(DefaultKeyManager::new()))
}

fn deployed_hypergraph(km: &FileKeyManager, stores_owner: bool) -> Deployed {
    use quil_execution::hypergraph_intrinsic as hg;

    let owner = owner_key(km);
    // A write key other than the owner's, so the owner key found in state
    // cannot be the write key.
    let write = FalconSigner::generate().public_key().to_vec();
    let crdt = crdt();
    let engine = hypergraph_engine(&crdt);
    let config = hg::HypergraphConfiguration {
        read_public_key: read_key(),
        write_public_key: write.clone(),
        owner_public_key: owner.clone(),
    };
    let (_, domain) = hg::hypergraph_deployment(&config, stores_owner).unwrap();
    let message = hg::HypergraphDeploy {
        config: Some(config),
        rdf_schema: SCHEMA.to_vec(),
    };
    let stored = deploy(
        &engine,
        &crdt,
        (&hg::hypergraph_base_domain(), &domain),
        message.to_canonical_bytes().unwrap(),
        (&write, &owner),
        stores_owner,
    );
    let update = hypergraph_update(km, &domain, &stored, b"");
    Deployed {
        engine: Box::new(engine),
        crdt,
        domain,
        stored,
        update,
    }
}

fn compute_engine(crdt: &Arc<HypergraphCrdt>) -> ComputeExecutionEngine {
    ComputeExecutionEngine::new_with_state(
        ExecutionMode::Application,
        crdt.clone(),
        Arc::new(DefaultKeyManager::new()),
        Arc::new(quil_execution::testing::NoopCircuitCompiler),
    )
}

fn deployed_compute(km: &FileKeyManager, stores_owner: bool) -> Deployed {
    use quil_execution::compute_intrinsic::materialize::compute_deployment;

    let owner = owner_key(km);
    let write = FalconSigner::generate().public_key().to_vec();
    let crdt = crdt();
    let engine = compute_engine(&crdt);
    let config = ComputeConfiguration {
        read_public_key: read_key(),
        write_public_key: write.clone(),
        owner_public_key: owner.clone(),
    };
    let (_, domain) = compute_deployment(&config, stores_owner).unwrap();
    let message = ComputeDeploy {
        config: config.to_canonical_bytes().unwrap(),
        rdf_schema: SCHEMA.to_vec(),
    };
    let stored = deploy(
        &engine,
        &crdt,
        (&quil_execution::domains::COMPUTE, &domain),
        message.to_canonical_bytes().unwrap(),
        (&write, &owner),
        stores_owner,
    );
    let update = compute_update(km, &domain, &stored, b"");
    Deployed {
        engine: Box::new(engine),
        crdt,
        domain,
        stored,
        update,
    }
}

/// Admission and execution both refuse the owner's update of `app`, which
/// stores no owner key, and leave its metadata vertex as it was.
fn assert_update_refused(app: &Deployed) {
    let (admitted, applied) = apply(app.engine.as_ref(), 11, &app.domain, app.update.clone());
    for verdict in [admitted, applied] {
        assert!(
            verdict
                .as_ref()
                .is_err_and(|e| e.contains("it holds no owner key, so it cannot be updated")),
            "{verdict:?}"
        );
    }
    assert_eq!(metadata(&app.crdt, &app.domain), app.stored);
}

#[test]
fn the_network_refuses_the_owner_update_of_a_hypergraph() {
    let (_dir, km) = keys();
    assert_update_refused(&deployed_hypergraph(&km, false));
}

/// Execution refuses a code finalize too: it does not find the keys it
/// verifies with in the metadata vertex a deploy writes.
#[test]
fn the_network_refuses_the_owner_update_and_code_finalize_of_a_compute_application() {
    use quil_execution::compute_intrinsic::ops::ExecutionResult;
    use quil_execution::compute_intrinsic::CodeFinalize;

    let (_dir, km) = keys();
    let app = deployed_compute(&km, false);
    assert_update_refused(&app);

    let result = ExecutionResult {
        operation_id: vec![1],
        success: true,
        output: Vec::new(),
        error: Vec::new(),
    };
    let finalize = CodeFinalize {
        rendezvous: [3; 32],
        results: vec![result.to_canonical_bytes().unwrap()],
        state_changes: Vec::new(),
        proof_of_execution: Vec::new(),
        message_output: Vec::new(),
    };
    let finalize = finalize.to_canonical_bytes().unwrap();
    let (_, applied) = apply(app.engine.as_ref(), 11, &app.domain, finalize);
    assert!(
        applied
            .as_ref()
            .is_err_and(|e| e.contains("ComputeConfiguration: bad type")),
        "{applied:?}"
    );
    assert_eq!(metadata(&app.crdt, &app.domain), app.stored);
}

/// The check an update makes before it pays reads the owner key where the
/// node's deploy stores it: it lets through exactly the update the node then
/// applies.
#[test]
fn an_update_passes_the_client_check_exactly_when_the_node_applies_it() {
    let (_dir, km) = keys();
    let owner = owner_key(&km);
    for stores_owner in [false, true] {
        for (updates, app) in [
            (&HYPERGRAPH_UPDATE, deployed_hypergraph(&km, stores_owner)),
            (&COMPUTE_UPDATE, deployed_compute(&km, stores_owner)),
        ] {
            let kind = updates.name();
            let check =
                |stored: &[u8]| super::ensure_updatable(updates, &app.domain, stored, &owner, b"");
            let checked = check(&app.stored);
            assert_eq!(
                checked.is_ok(),
                stores_owner,
                "OWNER-KEY-MISREAD: {kind}: {checked:?}"
            );
            let note = super::owner_key_note(updates, Ok(app.stored.clone()));
            assert_eq!(note.is_none(), stores_owner, "{kind}: {note:?}");
            let verdict = apply(app.engine.as_ref(), 11, &app.domain, app.update);
            if !stores_owner {
                assert!(verdict.0.is_err() && verdict.1.is_err(), "{verdict:?}");
                continue;
            }
            assert_eq!(verdict, (Ok(()), Ok(())), "{kind}");
            // The update replaced the configuration, and the next one passes.
            let updated = metadata(&app.crdt, &app.domain);
            assert_ne!(updated, app.stored, "{kind}");
            check(&updated).unwrap();
        }
    }
}

type Verdict = Result<(), String>;

#[derive(Clone, Copy, Debug)]
enum Kind {
    Hypergraph,
    Compute,
}

const KINDS: [Kind; 2] = [Kind::Hypergraph, Kind::Compute];

impl Kind {
    fn updates(self) -> &'static UpdateKind {
        match self {
            Kind::Hypergraph => &HYPERGRAPH_UPDATE,
            Kind::Compute => &COMPUTE_UPDATE,
        }
    }

    fn deployed(self, km: &FileKeyManager) -> Deployed {
        match self {
            Kind::Hypergraph => deployed_hypergraph(km, true),
            Kind::Compute => deployed_compute(km, true),
        }
    }

    /// The client's verdict on an update of this kind to `app`, signed with
    /// the keys of `km`, then the admission and execution verdicts of the
    /// node's engine of this kind on the same update, signed all the same.
    fn verdicts(self, app: &Deployed, km: &FileKeyManager, schema: &[u8]) -> [Verdict; 3] {
        let stored = metadata(&app.crdt, &app.domain);
        let (domain, owner) = (&app.domain, owner_key(km));
        let client = super::ensure_updatable(self.updates(), domain, &stored, &owner, schema);
        let (engine, update): (Box<dyn ShardExecutionEngine>, _) = match self {
            Kind::Hypergraph => (
                Box::new(hypergraph_engine(&app.crdt)),
                hypergraph_update(km, domain, &stored, schema),
            ),
            Kind::Compute => (
                Box::new(compute_engine(&app.crdt)),
                compute_update(km, domain, &stored, schema),
            ),
        };
        let (admitted, applied) = apply(engine.as_ref(), 11, domain, update);
        if applied.is_err() {
            assert_eq!(metadata(&app.crdt, domain), stored, "{self:?}: written");
        }
        [client.map_err(|e| format!("{e:#}")), admitted, applied]
    }
}

fn refused_for(verdict: &Verdict, reason: &str) -> bool {
    verdict.as_ref().is_err_and(|e| e.contains(reason))
}

/// The client refused for `reason`, before anything was sent.
fn assert_client_refused(client: &Verdict, reason: &str) {
    assert!(
        refused_for(client, reason) && refused_for(client, "nothing was sent or paid"),
        "CLIENT-ACCEPTS-A-REFUSED-UPDATE: {client:?}"
    );
}

#[test]
fn an_update_of_an_application_of_another_kind_is_refused_by_client_and_node() {
    let (_dir, km) = keys();
    for (deployed, updated) in [
        (Kind::Hypergraph, Kind::Compute),
        (Kind::Compute, Kind::Hypergraph),
    ] {
        let [client, admitted, applied] = updated.verdicts(&deployed.deployed(&km), &km, b"");
        let name = updated.updates().name();
        assert_client_refused(&client, &format!("is no {name} application"));
        let reason = format!("no {name} application is deployed there");
        for node in [admitted, applied] {
            assert!(refused_for(&node, &reason), "{updated:?}: {node:?}");
        }
    }
}

#[test]
fn an_update_by_another_owner_is_refused_by_client_and_node() {
    let (_dir, km) = keys();
    let (_other_dir, other) = keys();
    assert_ne!(owner_key(&km), owner_key(&other));
    for kind in KINDS {
        let [client, admitted, applied] = kind.verdicts(&kind.deployed(&km), &other, b"");
        assert_client_refused(&client, "belongs to another owner key");
        for node in [admitted, applied] {
            let reason = "the signature does not verify against its owner key";
            assert!(refused_for(&node, reason), "{kind:?}: {node:?}");
        }
    }
}

/// [`SCHEMA`] and another class.
fn evolved() -> String {
    format!(
        "{}:Other a rdfs:Class .\n",
        std::str::from_utf8(SCHEMA).unwrap()
    )
}

/// The node admits an update whose schema only its execution finds invalid,
/// and refuses it there.
#[test]
fn an_update_to_a_schema_the_node_refuses_is_refused_by_the_client() {
    let (_dir, km) = keys();
    let unmatched = [SCHEMA, b"# >\n"].concat();
    let removed = evolved().replace(":Note", ":Memo").into_bytes();
    let garbage = b"not a schema".to_vec();
    for kind in KINDS {
        let app = kind.deployed(&km);
        for (schema, client_reason, node_reason, admits) in [
            (&unmatched, "unmatched '>'", "unmatched '>'", true),
            (&removed, "was removed", "was removed", false),
            (&garbage, "would refuse this rdf schema", "", false),
        ] {
            let [client, admitted, applied] = kind.verdicts(&app, &km, schema);
            assert_client_refused(&client, client_reason);
            assert!(refused_for(&applied, node_reason), "{kind:?}: {applied:?}");
            assert_eq!(admitted.is_ok(), admits, "{kind:?}: {admitted:?}");
        }
    }
}

/// The schema a later update must add to is the last update's, not the
/// deployed one.
#[test]
fn an_owner_update_that_adds_to_the_schema_in_force_passes_client_and_node() {
    let (_dir, km) = keys();
    for kind in KINDS {
        let app = kind.deployed(&km);
        for schema in [b"".as_slice(), SCHEMA, evolved().as_bytes()] {
            let verdicts = kind.verdicts(&app, &km, schema);
            assert_eq!(verdicts, [Ok(()), Ok(()), Ok(())], "{kind:?}");
        }
        let [client, admitted, applied] = kind.verdicts(&app, &km, SCHEMA);
        assert_client_refused(&client, "was removed");
        assert!(admitted.is_err() && applied.is_err(), "{kind:?}");
    }
}

#[test]
fn the_network_refuses_a_compute_deploy_without_an_rdf_schema() {
    let (_dir, km) = keys();
    let owner = km.get_public_key_bytes_by_id("q-prover-key").unwrap();
    let config = ComputeConfiguration {
        read_public_key: vec![7; quil_crypto::SNTRUP761_PUBLIC_KEY_LEN],
        write_public_key: owner.clone(),
        owner_public_key: owner,
    };
    let engine = compute_engine(&crdt());
    let base = quil_execution::domains::COMPUTE;
    for (rdf_schema, accepted) in [(SCHEMA, true), (b"".as_slice(), false)] {
        let deploy = ComputeDeploy {
            config: config.to_canonical_bytes().unwrap(),
            rdf_schema: rdf_schema.to_vec(),
        };
        let (_, applied) = apply(&engine, 10, &base, deploy.to_canonical_bytes().unwrap());
        assert_eq!(applied.is_ok(), accepted, "{applied:?}");
    }
}

/// A token stores its owner key, so its owner's update takes effect.
#[test]
fn the_network_applies_the_owner_update_of_a_token() {
    use super::token_update::{build_token_update, config_from_metadata_vertex, updated_config};
    use quil_execution::engines::TokenExecutionEngine;
    use quil_execution::token_intrinsic::constants::token_base_domain;
    use quil_execution::token_intrinsic::conversions::token_config_from_proto;
    use quil_execution::token_intrinsic::materialize::token_deploy_domain;
    use quil_execution::token_intrinsic::TokenDeploy;

    let (_dir, km) = keys();
    let owner = km.get_public_key_bytes_by_id("q-prover-key").unwrap();
    let crdt = crdt();
    let engine = TokenExecutionEngine::new_with_state(
        ExecutionMode::Application,
        Arc::new(NoopInclusionProver),
        crdt.clone(),
        Arc::new(DefaultKeyManager::new()),
        Arc::new(quil_execution::testing::NoopClockStore),
    );
    let config = token_config_from_proto(&quil_types::proto::token::TokenConfiguration {
        behavior: 1,
        units: vec![1],
        name: "Example".into(),
        symbol: "EXA".into(),
        owner_public_key: owner.clone(),
        ..Default::default()
    })
    .unwrap();
    let domain = token_deploy_domain(&config).unwrap();
    let deploy = TokenDeploy {
        config: config.to_canonical_bytes().unwrap(),
        rdf_schema: Vec::new(),
    };
    let base = token_base_domain();
    let (_, applied) = apply(&engine, 10, &base, deploy.to_canonical_bytes().unwrap());
    applied.expect("the deploy applies");
    let stored = metadata(&crdt, &domain);
    assert!(holds(&stored, &owner));

    let next = updated_config(
        &config_from_metadata_vertex(&stored).unwrap(),
        &["name=Renamed".to_string()],
    )
    .unwrap();
    let binding = metadata_vertex_binding(&stored).unwrap();
    let update = build_token_update(&km, &domain, next, Some(&binding)).unwrap();
    let verdict = apply(&engine, 11, &domain, wire(Request::TokenUpdate(update)));
    assert_eq!(verdict, (Ok(()), Ok(())));
    let after = config_from_metadata_vertex(&metadata(&crdt, &domain)).unwrap();
    assert_eq!(after.name, "Renamed");
}
