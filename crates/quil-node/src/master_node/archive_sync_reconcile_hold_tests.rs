//! The prover-tree reconcile of a diverged archive: around a frame GLOBAL
//! execution holds, and the frame it adopts.
use std::sync::Arc;

use quil_engine::frame_materializer::{ForkTarget, FrameMaterializer, HeldBoundary};
use quil_types::store::HypergraphStore as _;

use super::{
    adopt_synced_head, adopt_synced_state, checked_pull_anchor, fh_r1_tests::Rig, prover_tree_pull,
    ProverTreePull, ReconcileRefusal, RegistrySyncAnchor,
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
    materializer.flag_prover_root_mismatch(ForkTarget {
        root: vec![7; 32],
        frame: 4,
    });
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
    source.flag_prover_root_mismatch(ForkTarget {
        root: vec![7; 32],
        frame: 4,
    });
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
    rig.source.flag_prover_root_mismatch(ForkTarget::default());
    let anchor = RegistrySyncAnchor::capture(rig.clock.as_ref(), rig.source.fork_target());
    let synced = rig.crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap();
    assert_eq!(anchor.root, synced, "SETUP: synced to the pinned root");

    adopt_synced_state(&rig.source, &anchor);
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

/// Store frame `number`, whose header commits `commitment` as the state before
/// it, as this archive's latest frame, and return it.
fn latest_frame(
    rig: &Rig,
    number: u64,
    commitment: Vec<u8>,
) -> quil_types::proto::global::GlobalFrame {
    let mut frame = rig.genesis.clone();
    let header = frame.header.as_mut().unwrap();
    header.frame_number = number;
    header.prover_tree_commitment = commitment;
    rig.clock.put_global_frame(&frame, None).unwrap();
    frame
}

/// An archive told by a proposal over its latest frame of that frame's state
/// reconciles to it. The next frame, `offset` frames into its epoch, is stored
/// during the pull: the archive adopts the frame whose state it synced, and
/// still executes the next one.
fn adopts_the_declared_parent_of_a_frame_at(offset: u64) {
    let rig = Rig::new();
    let latest = quil_types::consensus::epoch_start_frame(940) + offset - 1;
    let parent = latest_frame(&rig, latest, vec![7; 32]);
    let synced = rig.crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap();
    rig.source.flag_prover_root_mismatch(ForkTarget {
        root: synced.to_vec(),
        frame: latest,
    });
    let anchor = RegistrySyncAnchor::capture(rig.clock.as_ref(), rig.source.fork_target());
    assert_eq!(anchor.root, synced, "SETUP: pinned to the declared root");
    assert_eq!(anchor.cursor, None, "SETUP: no stored header cites it");

    let next = rig.next_frame(&parent, Vec::new());
    rig.clock.put_global_frame(&next, None).unwrap();
    adopt_synced_state(&rig.source, &anchor);
    assert_eq!(
        rig.source.last_materialized_frame(),
        latest,
        "ADOPTS_UNEXECUTED: the reconcile adopted a frame stored during its pull, \
         whose state it did not sync"
    );
    assert_eq!(rig.clock.get_global_materialized_cursor(), Some(latest));
    let marked_epoch = || {
        rig.db
            .inner()
            .get(quil_store::encoding::global_boundary_pass_key())
            .unwrap()
            .map(|marker| u64::from_be_bytes(marker[..8].try_into().unwrap()))
    };
    let epoch_of = |frame| frame / quil_types::consensus::epoch_length_frames();
    assert_eq!(marked_epoch(), Some(epoch_of(latest)));

    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(epoch_of(
        latest + 1,
    )));
    let executed = rig.source.materialize(&next);
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    assert!(executed.unwrap().prover_root_matched);
    assert_eq!(rig.source.last_materialized_frame(), latest + 1);
    assert_eq!(marked_epoch(), Some(epoch_of(latest + 1)));
}

#[test]
fn a_frame_stored_during_a_reconcile_to_a_proposals_parent_still_executes() {
    adopts_the_declared_parent_of_a_frame_at(10);
}

/// The same where the next frame starts an epoch: its boundary pass, which no
/// other frame runs, is not marked done by the reconcile.
#[test]
fn an_epoch_start_stored_during_a_reconcile_to_a_proposals_parent_still_executes() {
    adopts_the_declared_parent_of_a_frame_at(0);
}

/// Execution in place leaves the fork target standing. Once a header above the
/// target's frame is stored, the reconcile follows that header: the old target
/// would put an old state under the latest frames.
#[test]
fn a_reconcile_follows_a_stored_header_past_an_older_fork_target() {
    let rig = Rig::new();
    let target = quil_types::consensus::epoch_start_frame(940) + 9;
    rig.source.adopt_reconciled_head(target + 2).unwrap();
    let synced = rig.crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap();
    latest_frame(&rig, target + 30, synced.to_vec());
    rig.source.flag_prover_root_mismatch(ForkTarget {
        root: vec![7; 32],
        frame: target,
    });
    let anchor = RegistrySyncAnchor::capture(rig.clock.as_ref(), rig.source.fork_target());
    adopt_synced_state(&rig.source, &anchor);
    assert_eq!(
        (
            hex::encode(&anchor.root),
            rig.source.last_materialized_frame()
        ),
        (hex::encode(synced), target + 29),
        "FOLLOWS_STALE_TARGET: the root pulled and the frame adopted are not the \
         state the latest header commits"
    );
}

/// With no header or proposal naming the synced state's frame, nothing is
/// adopted and the mismatch stays for a later cycle.
#[test]
fn a_reconcile_whose_state_names_no_frame_adopts_nothing() {
    let rig = Rig::new();
    latest_frame(&rig, 12, Vec::new());
    rig.source.flag_prover_root_mismatch(ForkTarget::default());
    let anchor = RegistrySyncAnchor::capture(rig.clock.as_ref(), rig.source.fork_target());
    adopt_synced_state(&rig.source, &anchor);
    assert_eq!(
        rig.source.last_materialized_frame(),
        0,
        "ADOPTS_UNNAMED: a reconcile adopted a frame nothing says it synced"
    );
    assert!(rig.source.prover_root_mismatch_detected());
}

/// This archive's shard records, running `during` when the grid check reads
/// the pending changes.
struct ReadDuringCheck(Box<dyn Fn() + Send + Sync>);

impl quil_types::store::ShardsStore for ReadDuringCheck {
    fn all_pending_shard_changes(
        &self,
    ) -> quil_types::error::Result<Vec<quil_types::store::PendingShardChange>> {
        (self.0)();
        Ok(Vec::new())
    }

    fn range_app_shards(&self) -> quil_types::error::Result<Vec<quil_types::store::ShardInfo>> {
        Ok(Vec::new())
    }

    fn get_app_shards(
        &self,
        _shard_key: &[u8],
        _prefix: &[u32],
    ) -> quil_types::error::Result<Vec<quil_types::store::ShardInfo>> {
        Ok(Vec::new())
    }

    fn put_app_shard(
        &self,
        _txn: &dyn quil_types::store::Transaction,
        _shard: &quil_types::store::ShardInfo,
    ) -> quil_types::error::Result<()> {
        Ok(())
    }

    fn delete_app_shard(
        &self,
        _txn: &dyn quil_types::store::Transaction,
        _shard_key: &[u8],
        _prefix: &[u32],
    ) -> quil_types::error::Result<()> {
        Ok(())
    }
}

/// The fork target moves while the frames up to the first one are checked, to
/// a frame that stages a split: this cycle pulls and adopts the state it
/// checked, and the next one checks the new target, and refuses it.
#[tokio::test]
async fn a_target_flagged_during_the_grid_check_waits_for_its_own_check() {
    use quil_types::proto::global::{
        message_request::Request, MessageBundle, MessageRequest, ShardSplit,
    };
    let rig = Rig::new();
    latest_frame(&rig, 1, vec![5; 32]);
    rig.source.flag_prover_root_mismatch(ForkTarget {
        root: vec![7; 32],
        frame: 1,
    });
    let mut splits = rig.genesis.clone();
    let header = splits.header.as_mut().unwrap();
    header.frame_number = 2;
    header.prover_tree_commitment = vec![6; 32];
    splits.requests = vec![MessageBundle {
        requests: vec![MessageRequest {
            request: Some(Request::ShardSplit(ShardSplit::default())),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let (clock, source) = (rig.clock.clone(), rig.source.clone());
    let moves = Arc::new(ReadDuringCheck(Box::new(move || {
        clock.put_global_frame(&splits, None).unwrap();
        source.flag_prover_root_mismatch(ForkTarget {
            root: vec![9; 32],
            frame: 2,
        });
    })));

    let anchor = checked_pull_anchor(
        &rig.clock,
        moves,
        rig.source.fork_target(),
        Some(&rig.source),
    )
    .await
    .unwrap();
    assert_eq!(
        rig.source.fork_target().map(|target| target.frame),
        Some(2),
        "SETUP: the target moved during the check"
    );
    assert_eq!(
        (hex::encode(&anchor.root), anchor.synced),
        (hex::encode([7; 32]), Some(1)),
        "PULLS_UNCHECKED: the pull is pinned to a target the grid check did not cover"
    );
    adopt_synced_state(&rig.source, &anchor);
    assert_eq!(rig.source.last_materialized_frame(), 1);

    let shards = Arc::new(quil_store::RocksShardsStore::new(rig.db.inner()));
    let next = checked_pull_anchor(
        &rig.clock,
        shards,
        rig.source.fork_target(),
        Some(&rig.source),
    )
    .await;
    assert!(
        matches!(
            next.err(),
            Some(ReconcileRefusal::GridChange { cursor: 1, to: 2, change })
                if change.contains("frame 2 stages")
        ),
        "the new target is checked in its turn"
    );
}

/// A target whose frame is not stored yet is waited for, not taken for a store
/// to restore: once the frame is stored, the pull proceeds.
#[tokio::test]
async fn a_reconcile_waits_for_a_target_frame_not_stored_yet() {
    let rig = Rig::new();
    latest_frame(&rig, 1, vec![5; 32]);
    rig.source.flag_prover_root_mismatch(ForkTarget {
        root: vec![7; 32],
        frame: 2,
    });
    let shards = Arc::new(quil_store::RocksShardsStore::new(rig.db.inner()));
    let check = || {
        checked_pull_anchor(
            &rig.clock,
            shards.clone(),
            rig.source.fork_target(),
            Some(&rig.source),
        )
    };
    assert_eq!(
        check().await.err(),
        Some(ReconcileRefusal::Awaits {
            cursor: 0,
            from: 2,
            to: 2,
        }),
        "NOT_AWAITED: a target frame still to arrive is not reported as awaited"
    );

    latest_frame(&rig, 2, vec![6; 32]);
    let anchor = check().await.unwrap();
    assert_eq!(
        (hex::encode(&anchor.root), anchor.synced),
        (hex::encode([7; 32]), Some(2)),
        "NO_RESUME: the pull did not proceed once the awaited frame was stored"
    );
    adopt_synced_state(&rig.source, &anchor);
    assert_eq!(rig.source.last_materialized_frame(), 2);
}
