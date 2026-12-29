//! What an owner update of a hypergraph, a compute application and a token
//! pays and sends: the whole command, against a node that holds the
//! application's metadata vertex and a settlement paid in advance.
use super::*;

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use quil_execution::compute_intrinsic::{self as compute, ComputeConfiguration};
use quil_execution::hypergraph_intrinsic::{self as hypergraph, HypergraphConfiguration};
use quil_execution::hypergraph_state::{
    vertex_adds_discriminator, HypergraphState, HYPERGRAPH_METADATA_ADDRESS,
};
use quil_execution::token_intrinsic::conversions::token_config_from_proto;
use quil_execution::token_intrinsic::materialize::materialize_token_deploy_init;
use quil_execution::token_intrinsic::settlement_claim::SettlementClaim;
use quil_types::crypto::Signer;
use quil_types::store::HypergraphStore;

use crate::commands::deploy::DeployCommand;

/// A network whose updates are bound to the state they replace from its
/// first frame.
const NETWORK: u8 = 1;

const SCHEMA: &[u8] = b"@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n\
    @prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n\
    @prefix qcl: <https://types.quilibrium.com/qcl/> .\n\
    :Note a rdfs:Class .\n\
    :Field a rdfs:Property ;\n  rdfs:domain qcl:Uint ;\n  qcl:size 8 ;\n  \
    qcl:order 0 ;\n  rdfs:range :Note .\n";

#[derive(Clone, Copy, Debug)]
enum Kind {
    Hypergraph,
    Compute,
    Token,
}

impl Kind {
    /// The domain and metadata vertex of an application `owner` deployed with
    /// the read key of `km`, as the provers write them; a hypergraph or
    /// compute one stores its owner key only with `store_owner`, a token
    /// always.
    fn deploy(
        self,
        km: &quil_keys::FileKeyManager,
        owner: Vec<u8>,
        store_owner: bool,
    ) -> ([u8; 32], Vec<u8>) {
        let state = HypergraphState::new(Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(quil_tries::ShaInclusionProver),
        )));
        let prover = quil_tries::ShaInclusionProver;
        let read_public_key = km.public_key_by_id("q-onion-key").unwrap().unwrap();
        let domain = match self {
            Kind::Hypergraph => hypergraph::materialize_hypergraph_deploy_init(
                &state,
                &HypergraphConfiguration {
                    read_public_key,
                    write_public_key: owner.clone(),
                    owner_public_key: owner,
                },
                SCHEMA,
                store_owner,
                1,
                &prover,
            ),
            Kind::Compute => compute::materialize::materialize_compute_deploy_init(
                &state,
                &ComputeConfiguration {
                    read_public_key,
                    write_public_key: owner.clone(),
                    owner_public_key: owner,
                },
                SCHEMA,
                store_owner,
                1,
                &prover,
            ),
            Kind::Token => {
                let config = quil_types::proto::token::TokenConfiguration {
                    behavior: 1,
                    units: vec![1],
                    name: "Example".into(),
                    symbol: "EXA".into(),
                    owner_public_key: owner,
                    ..Default::default()
                };
                let config = token_config_from_proto(&config).unwrap();
                materialize_token_deploy_init(&state, &config, 1, &prover)
            }
        }
        .unwrap();
        let adds = vertex_adds_discriminator().unwrap();
        let vertex = state.get(&domain, &HYPERGRAPH_METADATA_ADDRESS, &adds);
        (domain, vertex.unwrap().unwrap())
    }

    fn update(self, domain: &[u8], args: Vec<String>) -> DeployCommand {
        let domain = hex::encode(domain);
        match self {
            Kind::Hypergraph => DeployCommand::HypergraphUpdate { domain, args },
            Kind::Compute => DeployCommand::ComputeUpdate { domain, args },
            Kind::Token => DeployCommand::TokenUpdate {
                domain,
                args: vec!["name=Renamed".into()],
            },
        }
    }
}

fn owner_key(km: &quil_keys::FileKeyManager) -> Vec<u8> {
    km.get_public_key_bytes_by_id("q-prover-key").unwrap()
}

/// What one run of an update command did.
#[derive(Debug)]
struct Attempt {
    /// The command's result, or `Ok` once the node accepted its message.
    outcome: Result<(), String>,
    fee_quotes: usize,
    sends: usize,
    /// Whether the settlement paid in advance was spent.
    settlement_spent: bool,
}

/// An update command and the application it names.
#[derive(Debug)]
struct Case {
    command: Kind,
    deployed: Kind,
    /// Whether it was deployed while nodes store owner keys, or before.
    stored: bool,
    /// Whether this client's key owns it.
    own: bool,
    /// The content of the schema file the command names, if any.
    schema: Option<Vec<u8>>,
}

impl Case {
    /// This client's update of the keys of its own application.
    fn of(kind: Kind) -> Self {
        Self {
            command: kind,
            deployed: kind,
            stored: true,
            own: true,
            schema: None,
        }
    }
}

/// Run the update command of `case` in a home of its own.
async fn update(case: &Case) -> Attempt {
    const AMOUNT: u128 = 1 << 60;
    const RECEIPT: [u8; 32] = [5; 32];
    let home = tempfile::tempdir().unwrap();
    // nextest runs each test in a process of its own.
    std::env::set_var("HOME", home.path());
    std::env::set_var("QUILIBRIUM_MAX_FEE", u128::MAX.to_string());
    let directory = home.path().join(".quilibrium/configs/node-quickstart");
    let (listener, multiaddr) = bind_loopback().await;
    let mut config = quil_config::Config::default();
    config.p2p.network = NETWORK;
    config.listen_grpc_multiaddr = multiaddr;
    config.key.key_store_file.path = directory.join("keys.yml").display().to_string();
    config.key.key_store_file.encryption_key = hex::encode([7; 32]);
    let seed = [8; 57];
    let public = quil_crypto::Ed448Signer::derive_public(&seed).unwrap();
    config.p2p.peer_priv_key = hex::encode([seed.as_slice(), public.as_slice()].concat());
    quil_config::save_config(&directory, &config).unwrap();
    let (km, _) = peer_key_manager(&directory);
    km.ensure_standard_keys().unwrap();
    km.create_falcon_key("q-claimant").unwrap();

    let owner = match case.own {
        true => owner_key(&km),
        false => quil_crypto::FalconSigner::generate().public_key().to_vec(),
    };
    let (domain, vertex) = case.deployed.deploy(&km, owner, case.stored);
    let store = quil_hypergraph::testing::MemStore::new();
    let shard = quil_hypergraph::addressing::shard_key_for_location(
        &quil_hypergraph::addressing::Location {
            app_address: domain,
            data_address: HYPERGRAPH_METADATA_ADDRESS,
        },
    );
    let address = [domain, HYPERGRAPH_METADATA_ADDRESS].concat();
    let txn = store.new_transaction(false).unwrap();
    store
        .save_vertex_underlying(txn.as_ref(), "vertex", "adds", &shard, &address, &vertex)
        .unwrap();
    txn.commit().unwrap();

    let network = quil_lattice_ct::confidential::transfer::network_identifier(NETWORK);
    let claimant = km.get_signer_by_id("q-claimant").unwrap();
    let record = SettlementClaim {
        network,
        application: domain,
        cited_global_frame: 0,
        global_root: [0; 32],
        receipt: RECEIPT,
        settlement: AMOUNT,
        context: [0; 32],
        payment_address: [0; 32],
        payment: 0,
        claimant_key_type: claimant.key_type() as u32,
        claimant_public_key: claimant.public_key().to_vec(),
        claimant_signature: Vec::new(),
        forest_proof: Vec::new(),
    }
    .entry()
    .unwrap();
    let journal = directory.join("wallet-prefunded-settlements.txt");
    write_prefunded(&journal, &[prefunded(RECEIPT, domain, AMOUNT)]).unwrap();

    let (quotes, sends) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let accepted = Arc::new(tokio::sync::Notify::new());
    let server = quil_rpc::node_service::NodeRpcServer::new()
        .with_token_fee_provider(Arc::new({
            let quotes = quotes.clone();
            move |_application, _global_venue| {
                quotes.fetch_add(1, SeqCst);
                Ok(quil_rpc::node_service::TokenFeeSnapshot {
                    network,
                    observed_frame: 42,
                    global_execution: true,
                    difficulty: 50_000,
                    world_state_bytes: 1 << 40,
                    fee_multiplier_vote: 1,
                })
            }
        }))
        .with_hypergraph_store(Arc::new(store))
        .with_coin_witness_provider(Arc::new(CertifiedSettlement(settlement_witness(&record))))
        .with_send_handler_fn(Arc::new({
            let (sends, accepted) = (sends.clone(), accepted.clone());
            move |_domain, _payload, _authentication| {
                sends.fetch_add(1, SeqCst);
                accepted.notify_one();
                Box::pin(async { Ok(()) })
            }
        }));
    let (stop, serving) = serve_node(listener, server);

    let global = crate::context::GlobalArgs {
        network: None,
        yes: true,
    };
    let args = case.schema.iter().map(|schema| {
        let path = home.path().join("schema.rdf");
        std::fs::write(&path, schema).unwrap();
        format!("rdf={}", path.display())
    });
    let command = case.command.update(&domain, args.collect());
    let run = Box::pin(crate::commands::deploy::run(global, &command));
    let after_send = async {
        accepted.notified().await;
        // The client marks the settlement spent once it has the answer.
        while !read_prefunded_at(&journal)
            .unwrap()
            .iter()
            .all(|e| e.used != 0)
        {
            tokio::task::yield_now().await;
        }
    };
    let outcome = tokio::select! {
        result = run => result.map_err(|e| format!("{e:#}")),
        // Nothing executes the update here, so a command that waits to read
        // its effect back is left once the node accepted it.
        () = after_send => Ok(()),
    };
    let _ = stop.send(());
    serving.await.unwrap();
    let attempt = Attempt {
        outcome,
        fee_quotes: quotes.load(SeqCst),
        sends: sends.load(SeqCst),
        settlement_spent: read_prefunded_at(&journal)
            .unwrap()
            .iter()
            .all(|e| e.used != 0),
    };
    eprintln!(
        "REACH owner-update {:?} of {:?} stored={} own={} {attempt:?}",
        case.command, case.deployed, case.stored, case.own
    );
    attempt
}

/// The network would refuse the update of `case`, or it would change
/// nothing: the command refuses it for `reason` and pays for nothing.
async fn refused_before_payment(case: Case, reason: &str) {
    let attempt = update(&case).await;
    assert!(
        attempt.fee_quotes == 0 && attempt.sends == 0 && !attempt.settlement_spent,
        "PAID-FOR-A-REFUSED-UPDATE: {case:?}: {attempt:?}"
    );
    assert!(
        attempt
            .outcome
            .as_ref()
            .is_err_and(|e| e.contains(reason) && e.contains("nothing was sent or paid")),
        "REFUSED-FOR-ANOTHER-REASON: {case:?}: {attempt:?}"
    );
}

async fn paid_and_sent(case: Case) {
    let attempt = update(&case).await;
    assert!(
        attempt.outcome.is_ok()
            && attempt.fee_quotes > 0
            && attempt.sends == 1
            && attempt.settlement_spent,
        "ACCEPTABLE-UPDATE-NOT-SENT: {case:?}: {attempt:?}"
    );
}

const KINDS: [Kind; 2] = [Kind::Hypergraph, Kind::Compute];

/// The network holds no owner key for the application and refuses every
/// update of it.
async fn ownerless_refused(kind: Kind) {
    let case = Case {
        stored: false,
        ..Case::of(kind)
    };
    refused_before_payment(case, "the network holds no owner key for the").await;
}

#[tokio::test]
async fn a_hypergraph_update_the_network_refuses_is_not_paid_for() {
    ownerless_refused(Kind::Hypergraph).await;
}

#[tokio::test]
async fn a_compute_update_the_network_refuses_is_not_paid_for() {
    ownerless_refused(Kind::Compute).await;
}

#[tokio::test]
async fn an_update_of_an_application_of_another_kind_is_not_paid_for() {
    for (command, deployed, reason) in [
        (
            Kind::Hypergraph,
            Kind::Compute,
            "is no hypergraph application",
        ),
        (Kind::Compute, Kind::Hypergraph, "is no compute application"),
        (Kind::Compute, Kind::Token, "is no compute application"),
    ] {
        let case = Case {
            deployed,
            ..Case::of(command)
        };
        refused_before_payment(case, reason).await;
    }
}

/// A/B reproducer: the command paid for an update signed with another key
/// than the owner's.
#[tokio::test]
async fn an_update_by_another_owner_is_not_paid_for() {
    for kind in KINDS {
        let case = Case {
            own: false,
            ..Case::of(kind)
        };
        refused_before_payment(case, "belongs to another owner key").await;
    }
}

fn naming(kind: Kind, schema: &[u8]) -> Case {
    Case {
        schema: Some(schema.to_vec()),
        ..Case::of(kind)
    }
}

/// A/B reproducer: the command paid for an update to an invalid schema that
/// adds to the one in force, which only the node's execution refuses.
#[tokio::test]
async fn an_update_to_an_invalid_schema_is_not_paid_for() {
    let schema = [SCHEMA, b"# >\n"].concat();
    for kind in KINDS {
        refused_before_payment(naming(kind, &schema), "unmatched '>'").await;
    }
}

/// A/B reproducer: the command paid for an update to a valid schema that
/// drops a class of the one in force.
#[tokio::test]
async fn an_update_that_removes_from_the_schema_is_not_paid_for() {
    let schema = std::str::from_utf8(SCHEMA)
        .unwrap()
        .replace(":Note", ":Memo");
    for kind in KINDS {
        refused_before_payment(naming(kind, schema.as_bytes()), "was removed").await;
    }
}

/// A/B reproducer: the command paid for an update whose `rdf=` file is
/// empty, which changes no schema.
#[tokio::test]
async fn an_update_naming_an_empty_schema_file_is_not_paid_for() {
    for kind in KINDS {
        refused_before_payment(naming(kind, b""), "is empty").await;
    }
}

#[tokio::test]
async fn a_hypergraph_update_is_sent_where_the_owner_key_is_stored() {
    paid_and_sent(Case::of(Kind::Hypergraph)).await;
}

#[tokio::test]
async fn a_compute_update_is_sent_where_the_owner_key_is_stored() {
    paid_and_sent(Case::of(Kind::Compute)).await;
}

#[tokio::test]
async fn an_update_that_adds_to_the_schema_is_sent() {
    let schema = [SCHEMA, b":Other a rdfs:Class .\n"].concat();
    for kind in KINDS {
        paid_and_sent(naming(kind, &schema)).await;
    }
}

/// A token stores its owner key at deploy.
#[tokio::test]
async fn a_token_update_is_paid_and_sent() {
    paid_and_sent(Case::of(Kind::Token)).await;
}
