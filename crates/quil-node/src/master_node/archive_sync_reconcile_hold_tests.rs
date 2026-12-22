//! The prover-tree reconcile of a diverged archive around a frame GLOBAL
//! execution holds at its epoch boundary pass.
use std::sync::Arc;

use quil_engine::frame_materializer::{FrameMaterializer, HeldBoundary};
use quil_types::store::HypergraphStore as _;

use super::{adopt_synced_head, prover_tree_pull, ProverTreePull};

/// An archive's materializer over an in-memory store, whose epoch boundary
/// pass cannot complete there, and that store.
fn archive_materializer() -> (FrameMaterializer, Arc<quil_hypergraph::testing::MemStore>) {
    let store = Arc::new(quil_hypergraph::testing::MemStore::new());
    let prover = Arc::new(quil_types::crypto::NoopInclusionProver);
    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        store.clone(),
        prover.clone(),
    ));
    let stubs = quil_execution::testing::NoopExecutionCrypto::new();
    let manager = Arc::new(quil_execution::ExecutionEngineManager::new(
        prover,
        stubs.key_manager,
        crdt.clone(),
        stubs.circuit_compiler,
        stubs.clock_store.clone(),
        Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
        true,
    ));
    let registry = Arc::new(quil_execution::prover_registry::SharedProverRegistry::new());
    let materializer = FrameMaterializer::new(
        manager,
        registry.clone(),
        stubs.clock_store,
        crdt,
        store.clone(),
        Arc::new(quil_engine::OptRewardIssuance),
        vec![1; 32],
        true,
    )
    .with_eviction_registry(registry);
    (materializer, store)
}

/// A diverged archive pulls no prover tree while GLOBAL execution holds a
/// frame at its epoch boundary pass, and a reconcile that converged meanwhile
/// adopts nothing and keeps the mismatch. Once the hold ends, the next cycle
/// pulls again and adopts its head.
#[test]
fn a_diverged_archive_reconciles_again_once_a_held_frame_recovers() {
    let (materializer, store) = archive_materializer();
    let epoch = 940u64;
    let boundary = quil_types::consensus::epoch_start_frame(epoch);
    let frame = quil_types::proto::global::GlobalFrame {
        header: Some(quil_types::proto::global::GlobalFrameHeader {
            frame_number: boundary,
            difficulty: 200_000,
            ..Default::default()
        }),
        requests: Vec::new(),
    };
    let cursor = || {
        let txn = store.new_transaction(false).unwrap();
        let cursor = txn
            .get(&quil_store::encoding::global_materialized_cursor_key())
            .unwrap();
        txn.abort().unwrap();
        cursor
    };
    materializer.seed_cursor(boundary - 1);
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(epoch));
    let executed = materializer.materialize(&frame);
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    assert!(
        executed.is_err(),
        "SETUP: the boundary pass must hold its frame"
    );
    assert_eq!(
        materializer.boundary_held_frame(),
        Some(boundary),
        "SETUP: held"
    );
    materializer.flag_prover_root_mismatch(vec![7; 32]);
    assert_eq!(
        prover_tree_pull(Some(&materializer), true),
        ProverTreePull::Held(boundary),
        "PULLS_WHILE_HELD: a diverged archive pulled the prover tree while a frame was held"
    );

    // A reconcile whose pull converged as the hold began.
    let (durable, in_memory) = (cursor(), materializer.last_materialized_frame());
    let head = boundary + 5;
    adopt_synced_head(&materializer, head);
    assert_eq!(
        (cursor(), materializer.last_materialized_frame()),
        (durable, in_memory),
        "SETUP: nothing adopted while held"
    );
    assert!(
        materializer.prover_root_mismatch_detected(),
        "NO_RESUME: a reconcile refused for a held frame cleared the mismatch, \
         so no cycle after the hold reconciles"
    );

    let HeldBoundary::Retry(wait) = materializer.retry_held_boundary_pass() else {
        panic!("SETUP: a held frame waits before its first retry");
    };
    std::thread::sleep(wait);
    assert!(
        matches!(
            materializer.retry_held_boundary_pass(),
            HeldBoundary::Recovered(_)
        ),
        "SETUP: the hold ends"
    );
    assert_eq!(
        prover_tree_pull(Some(&materializer), true),
        ProverTreePull::Pull {
            mismatch_recovery: true
        },
        "NO_RESUME: the reconcile did not pull again once the hold ended"
    );
    adopt_synced_head(&materializer, head);
    assert_eq!(cursor(), Some(head.to_be_bytes().to_vec()));
    assert_eq!(materializer.last_materialized_frame(), head);
    assert!(
        !materializer.prover_root_mismatch_detected(),
        "the adopted reconcile clears the mismatch"
    );
    assert_eq!(
        prover_tree_pull(Some(&materializer), true),
        ProverTreePull::Healthy
    );
}
