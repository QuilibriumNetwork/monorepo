//! A token bundle refused by a busy proof worker partway through keeps none
//! of its earlier requests' writes: the GLOBAL materializer retries a busy
//! message in place, and the retry must run on the state before the bundle.

use super::*;
use crate::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
use crate::token_intrinsic::{
    constants::token_base_domain, materialize, TokenConfiguration, TokenDeploy,
};
use quil_crypto::FalconSigner;
use quil_types::crypto::{NoopInclusionProver, Signer};
use quil_types::execution::ShardExecutionEngine;

fn engine() -> TokenExecutionEngine {
    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        Arc::new(quil_hypergraph::testing::MemStore::new()),
        Arc::new(NoopInclusionProver),
    ));
    TokenExecutionEngine::new_with_state(
        ExecutionMode::Application,
        Arc::new(NoopInclusionProver),
        crdt,
        Arc::new(quil_crypto::DefaultKeyManager::new()),
        Arc::new(crate::testing::NoopClockStore),
    )
}

fn config(name: &[u8]) -> TokenConfiguration {
    TokenConfiguration {
        behavior: 1,
        units: vec![1],
        name: name.to_vec(),
        symbol: b"RFS".to_vec(),
        owner_public_key: FalconSigner::generate().public_key().to_vec(),
        ..Default::default()
    }
}

fn deploy(cfg: &TokenConfiguration) -> CanonicalMessageRequest {
    let deploy = TokenDeploy {
        config: cfg.to_canonical_bytes().unwrap(),
        rdf_schema: Vec::new(),
    }
    .to_canonical_bytes()
    .unwrap();
    CanonicalMessageRequest::wrap(deploy).unwrap()
}

/// Whether the token metadata vertex of `domain` is in `engine`'s state.
fn deployed(engine: &TokenExecutionEngine, domain: &[u8; 32]) -> bool {
    let va = crate::hypergraph_state::vertex_adds_discriminator().unwrap();
    engine
        .state
        .as_ref()
        .unwrap()
        .get(
            domain,
            &crate::hypergraph_state::HYPERGRAPH_METADATA_ADDRESS,
            &va,
        )
        .unwrap()
        .is_some()
}

/// A bundle of two deploys whose second the proof worker refuses busy: the
/// refusal comes back as busy, and the first deploy's writes are gone from
/// the staged changeset. The same bundle, run again with the worker free,
/// deploys both.
#[test]
fn a_busy_refusal_rolls_back_the_bundles_earlier_writes() {
    let engine = engine();
    let base = token_base_domain();
    let (first, second) = (config(b"first"), config(b"second"));
    let first_domain = materialize::token_deploy_domain(&first).unwrap();
    let second_domain = materialize::token_deploy_domain(&second).unwrap();
    let bundle = CanonicalMessageBundle {
        requests: vec![Some(deploy(&first)), Some(deploy(&second))],
        timestamp: 7,
    }
    .to_canonical_bytes()
    .unwrap();
    let staged = engine.state.as_ref().unwrap().changeset_len();

    crate::token_intrinsic::refuse_token_request_for_test(Some(1));
    let refused = engine.process_message(10, &num_bigint::BigInt::from(0), &base, &bundle);
    crate::token_intrinsic::refuse_token_request_for_test(None);
    let error = refused.expect_err("harness: the armed hook refuses the second deploy");
    assert!(
        crate::token_intrinsic::is_proof_worker_busy(&error),
        "harness: the refusal reads as busy: {error}"
    );
    assert_eq!(
        (
            engine.state.as_ref().unwrap().changeset_len(),
            deployed(&engine, &first_domain)
        ),
        (staged, false),
        "BUSY-KEPT-WRITES: a bundle refused busy at its second request kept its first \
         request's staged writes (changeset length, first deploy present)"
    );

    engine
        .process_message(10, &num_bigint::BigInt::from(0), &base, &bundle)
        .expect("harness: the bundle applies once the worker admits it");
    assert!(deployed(&engine, &first_domain) && deployed(&engine, &second_domain));
}
