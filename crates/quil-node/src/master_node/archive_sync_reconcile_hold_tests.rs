//! The prover-tree reconcile of a diverged archive: around a frame GLOBAL
//! execution holds, and the frame it adopts.
use std::sync::Arc;

use quil_engine::frame_materializer::{FrameMaterializer, HeldBoundary};
use quil_types::store::HypergraphStore as _;

use super::{
    adopt_synced_head, fh_r1_tests::Rig, prover_tree_pull, synced_head, ProverTreePull,
    RegistrySyncAnchor,
};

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

/// A diverged archive pulls no prover tree while the marker of an execution
/// an earlier process left unfinished stands: it would adopt nothing, so
/// every cycle would pull again. Once the execution is recovered, the next
/// cycle pulls and adopts.
#[test]
fn a_diverged_archive_pulls_nothing_while_an_unfinished_execution_stands() {
    let rig = Rig::new();
    let first = rig.next_frame(&rig.genesis, Vec::new());
    rig.clock.put_global_frame(&first, None).unwrap();
    rig.source.materialize(&first).unwrap();
    let receipt = rig
        .db
        .inner()
        .get(quil_store::encoding::global_execution_checkpoint_key())
        .unwrap()
        .expect("SETUP: the frame left its receipt");
    rig.db
        .inner()
        .put(
            quil_store::encoding::global_execution_pending_key(),
            receipt,
        )
        .unwrap();
    let (_crdt, source) = rig.restarted();
    source.flag_prover_root_mismatch(vec![7; 32]);
    assert_eq!(
        source.boundary_held_frame(),
        None,
        "SETUP: no boundary hold"
    );
    assert_eq!(
        prover_tree_pull(Some(&source), true),
        ProverTreePull::Held(1),
        "PULLS_FOR_NOTHING: a diverged archive pulled a prover tree it cannot adopt"
    );
    adopt_synced_head(&source, 5);
    assert_eq!(source.last_materialized_frame(), 1, "SETUP: not adopted");

    assert!(source.recover_unfinished_execution().unwrap().is_some());
    assert_eq!(
        prover_tree_pull(Some(&source), true),
        ProverTreePull::Pull {
            mismatch_recovery: true
        },
        "NO_RESUME: the reconcile did not pull again once the execution was recovered"
    );
    adopt_synced_head(&source, 5);
    assert_eq!(source.last_materialized_frame(), 5);
}

/// A reconcile pinned to a header syncs the state before that header's frame.
/// An archive behind it adopts the frame below, with that state's root, and
/// still executes the pinned frame: here an epoch's first, whose boundary pass
/// no other frame runs.
#[test]
fn a_reconcile_leaves_the_frame_of_its_pinned_header_to_execute() {
    let rig = Rig::new();
    let epoch = 940u64;
    let boundary = quil_types::consensus::epoch_start_frame(epoch);
    let mut parent = rig.genesis.clone();
    parent.header.as_mut().unwrap().frame_number = boundary - 1;
    let pinned = rig.next_frame(&parent, Vec::new());
    rig.clock.put_global_frame(&pinned, None).unwrap();
    let marked_epoch = || {
        rig.db
            .inner()
            .get(quil_store::encoding::global_boundary_pass_key())
            .unwrap()
            .map(|marker| u64::from_be_bytes(marker[..8].try_into().unwrap()))
    };
    rig.source.flag_prover_root_mismatch(Vec::new());
    let anchor = RegistrySyncAnchor::capture(rig.clock.as_ref(), rig.source.fork_target_root());
    let synced = rig.crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap();
    assert_eq!(anchor.root, synced, "SETUP: synced to the pinned root");

    adopt_synced_head(&rig.source, synced_head(&anchor, &rig.clock));
    assert_eq!(
        rig.source.last_materialized_frame(),
        boundary - 1,
        "SKIPS_PINNED: the reconcile adopted a frame its synced state does not hold"
    );
    assert_eq!(
        rig.clock.get_global_materialized_cursor(),
        Some(boundary - 1)
    );
    assert_eq!(marked_epoch(), Some(epoch - 1));
    assert_eq!(
        rig.crdt.prover_root_at(boundary - 1),
        Some(synced.to_vec()),
        "the adopted frame has the synced root"
    );

    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(epoch));
    let executed = rig.source.materialize(&pinned);
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    let executed = executed.unwrap();
    assert!(executed.prover_root_matched);
    assert_eq!(rig.source.last_materialized_frame(), boundary);
    assert_eq!(marked_epoch(), Some(epoch), "its boundary pass ran");
}

/// A fork target no stored header commits is the root a proposal over the
/// latest frame declared for its parent: the reconcile adopts that frame.
#[test]
fn a_reconcile_to_an_uncited_fork_target_adopts_the_latest_frame() {
    let rig = Rig::new();
    let first = rig.next_frame(&rig.genesis, Vec::new());
    rig.clock.put_global_frame(&first, None).unwrap();
    let anchor = RegistrySyncAnchor::capture(rig.clock.as_ref(), Some(vec![7; 32]));
    assert_eq!(synced_head(&anchor, &rig.clock), 1);
}
