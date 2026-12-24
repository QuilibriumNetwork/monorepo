//! A worker restarted while its shard's head is the frame GLOBAL last
//! committed: no frame above it comes to open the propose/vote gate, so its
//! own state or an archive's copy of that frame has to.

use super::anchor_wait_tests::{fence_engine, install_policy};
use super::*;
use crate::app_handoff::successor_tests::{at_committed_tip, store_header, PastFence};
use quil_types::store::HypergraphStore as _;

/// `past`'s filter: one whole application.
const APP: [u8; 32] = [2; 32];

/// List `(phase, bit path)` as interrupted downloads of `past`'s shard, as
/// a sync does: phase, bit length and packed bits of each.
fn list_incomplete(past: &PastFence, scopes: &[(u8, &[bool])]) {
    let mut key = b"quil/forest-sync/incomplete/v1/".to_vec();
    key.extend_from_slice(&32u16.to_be_bytes());
    key.extend_from_slice(&APP);
    let mut value = Vec::new();
    for (phase, bits) in scopes {
        value.push(*phase);
        value.extend_from_slice(&(bits.len() as u16).to_be_bytes());
        let mut packed = vec![0u8; bits.len().div_ceil(8)];
        for (i, _) in bits.iter().enumerate().filter(|(_, bit)| **bit) {
            packed[i / 8] |= 0x80 >> (i % 8);
        }
        value.extend_from_slice(&packed);
    }
    let store = quil_store::RocksHypergraphStore::new(past._clock_db.inner());
    let txn = store.new_transaction(false).unwrap();
    txn.set(&key, &value).unwrap();
    txn.commit().unwrap();
    assert!(
        scopes.is_empty() || past.shard.sync_incomplete(&APP, &[]).unwrap(),
        "tip_restart_setup: listed"
    );
}

/// A worker on `past`'s stores as a restart leaves it: nothing in memory,
/// its gate shut.
fn restarted(past: &PastFence) -> (AppConsensusEngine, tempfile::TempDir) {
    let (mut engine, base) = fence_engine(past, past.shard.clone(), 5);
    engine.received_full_frames.clear();
    engine.anchor_waits.clear();
    engine.hypergraph = Some(past.shard.clone());
    let cursor = engine.load_materialized_cursor().unwrap();
    engine.set_materialized_frame(cursor);
    assert_eq!(cursor, 4, "tip_restart_setup");
    assert!(!ready(&engine), "tip_restart_setup: the gate starts shut");
    (engine, base)
}

fn ready(engine: &AppConsensusEngine) -> bool {
    engine.data_ready.load(std::sync::atomic::Ordering::Acquire)
}

/// One start of consensus, as the retry timer makes them. The fixture's
/// session need not come up: the gate is what is asked about.
async fn start(engine: &mut AppConsensusEngine) -> Result<()> {
    let private = [7; 57];
    let public = quil_crypto::Ed448Signer::derive_public(&private).unwrap();
    let signer = quil_crypto::Ed448Signer::from_bytes(&private, &public).unwrap();
    match engine.start_consensus_cw(Box::new(signer)).await {
        Ok(handle) => {
            engine.cw_handle = Some(handle);
            Ok(())
        }
        Err(error) => Err(error),
    }
}

async fn stop(mut engine: AppConsensusEngine) {
    if let Some(handle) = engine.cw_handle.take() {
        let _ = handle.shutdown_and_join().await;
    }
}

/// `past`'s stored frame `number`.
fn frame(past: &PastFence, number: u64) -> quil_types::proto::global::AppShardFrame {
    past.clock
        .get_shard_clock_frame(&past.filter, number, false)
        .unwrap()
}

/// Take `past`'s shard back to the state its tip names, then drop the data
/// of its one leaf, its download listed as interrupted.
fn lose_its_blob(past: &PastFence) {
    let named: Vec<[u8; 32]> = frame(past, 4)
        .header
        .unwrap()
        .state_roots
        .iter()
        .map(|root| root.as_slice().try_into().unwrap())
        .collect();
    past.shard
        .rewind_app_shard(&past.filter, &named.try_into().unwrap())
        .unwrap();
    list_incomplete(past, &[(0, &[])]);
    let store = quil_store::RocksHypergraphStore::new(past._clock_db.inner());
    let shard_key = quil_types::store::ShardKey {
        l1: quil_hypergraph::addressing::get_bloom_filter_indices(&APP, 256, 3),
        l2: APP,
    };
    let vertex = [APP, [1; 32]].concat();
    let txn = store.new_transaction(false).unwrap();
    store
        .delete_vertex_underlying_versions_from(
            txn.as_ref(),
            "vertex",
            "adds",
            &shard_key,
            &vertex,
            0,
        )
        .unwrap();
    txn.commit().unwrap();
}

/// Download what [`lose_its_blob`] dropped, as a shard sync does.
fn download_its_blob(past: &PastFence) {
    let source_db = quil_store::RocksDb::open_in_memory().unwrap();
    let forest =
        quil_forest::Forest::with_namespace(source_db.inner(), quil_store::FOREST_NAMESPACE);
    let source = quil_hypergraph::HypergraphCrdt::new(
        Arc::new(quil_store::RocksHypergraphStore::new(source_db.inner())),
        Arc::new(quil_hypergraph::testing::StubProver),
    );
    source.set_forest(quil_forest::Forest::with_namespace(
        source_db.inner(),
        quil_store::FOREST_NAMESPACE,
    ));
    source.set_unified_tree(true);
    let at = quil_hypergraph::Location {
        app_address: APP,
        data_address: [1; 32],
    };
    source.add_vertex(&at, b"one").unwrap();
    source.commit(1).unwrap();
    let (version, _) = source.serve_forest_head(&APP, 0).unwrap();
    let reader = forest.shard_phase_reader(&APP, quil_forest::PHASES[0]);
    let mut plan = past
        .shard
        .prepare_phase_sync(&reader, version, &APP, 0, &[], None)
        .unwrap();
    past.shard
        .apply_sync_chunk(&mut plan, &[b"one".to_vec()])
        .unwrap();
    past.shard.finish_phase_sync(&plan).unwrap();
}

/// Store `below` under `past`'s tip in place of frame 3. A tip that does not
/// follow it cannot be installed.
fn store_below_the_tip(past: &PastFence, below: quil_types::proto::global::FrameHeader) {
    let tip = frame(past, 4).header.unwrap();
    past.clock
        .delete_shard_clock_frame_range(&past.filter, 3, 5)
        .unwrap();
    store_header(&past.clock, below);
    store_header(&past.clock, tip);
}

/// Start a worker on `past` whose state proves whole and whose tip is then
/// refused, by a frame below it that the tip does not follow: the re-anchor
/// is recorded, the state is the one the tip names, and nothing was
/// installed. A process that stops between the two leaves the same.
/// Returns the worker and the frame to put back below the tip.
async fn refused_after_the_check(
    past: &PastFence,
) -> (
    AppConsensusEngine,
    tempfile::TempDir,
    quil_types::proto::global::FrameHeader,
) {
    list_incomplete(past, &[(0, &[])]);
    let right = frame(past, 3).header.unwrap();
    let mut other = right.clone();
    other.output = vec![0x5a; right.output.len()];
    store_below_the_tip(past, other);
    let (mut engine, base) = restarted(past);
    let refused = start(&mut engine).await;
    assert!(refused.is_err() && !ready(&engine), "tip_retry_setup: shut");
    assert!(
        !past.shard.sync_incomplete(&APP, &[]).unwrap(),
        "tip_retry_setup: the state proved whole"
    );
    let (marker, _) = crate::app_handoff::load_reanchor_marker(&past.clock, &past.filter).unwrap();
    assert!(marker.is_some(), "tip_retry_setup: the re-anchor is owed");
    (engine, base, right)
}

/// The restarted worker opens its gate at a start, at the same frame, with
/// the state that frame's execution gives and nothing owed.
async fn votes_again_at_the_tip(past: &PastFence, why: &str) {
    let (mut engine, _base) = restarted(past);
    let started = start(&mut engine).await;
    // A later check of a running host opens a gate whose data is staged.
    engine.request_data_bootstrap_if_unstaged();
    assert!(
        ready(&engine),
        "tip_restart_gate_opens: {why} (start: {started:?})"
    );
    assert_eq!(engine.last_materialized_frame, 4, "no new frame");
    let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
    assert_eq!(past.shard.read_frame_cursor(&cursor_key).unwrap(), 4);
    assert!(engine.fence_reanchor.owed().is_none(), "nothing is owed");
    let head = past.clock.get_latest_shard_clock_frame(&past.filter);
    let head = head.unwrap().header.unwrap();
    assert_eq!(head.frame_number, 4);
    let roots = past
        .shard
        .capture_committed_shard(&past.filter)
        .unwrap()
        .roots;
    assert_eq!(
        roots.map(|root| root.to_vec()).to_vec(),
        head.state_roots,
        "a frame without requests leaves the state before it"
    );
    stop(engine).await;
}

/// A download listed as interrupted over state that is whole: the listing
/// outlived the data it was about, while the worker, its gate opened before,
/// went on voting until it restarted.
#[tokio::test]
async fn a_worker_restarted_at_the_tip_votes_again_over_a_stale_interrupted_download() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    list_incomplete(&past, &[(0, &[]), (2, &[true, false])]);
    votes_again_at_the_tip(&past, "every leaf has its data").await;
    assert!(!past.shard.sync_incomplete(&APP, &[]).unwrap());
}

/// The same with a held sync listed.
#[tokio::test]
async fn a_worker_restarted_at_the_tip_votes_again_over_a_stale_held_sync() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    list_incomplete(&past, &[(0xff, &[])]);
    votes_again_at_the_tip(&past, "every leaf has its data").await;
    assert!(!past.shard.sync_incomplete(&APP, &[]).unwrap());
}

/// A subtree the committed frame names empty, empty here, is whole.
#[tokio::test]
async fn a_worker_restarted_at_the_tip_votes_again_over_an_empty_subtree() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(false);
    votes_again_at_the_tip(&past, "nothing is missing from an empty subtree").await;
}

/// Leaves without the data they commit to have the committed roots all the
/// same. The worker does not vote on them, owes the committed frame's
/// installation, and votes once a download brought the data and that frame
/// was installed.
#[tokio::test]
async fn a_worker_restarted_at_the_tip_without_all_its_data_votes_only_once_it_is_installed() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let (tip, before) = (frame(&past, 4), frame(&past, 3));
    lose_its_blob(&past);
    let (mut engine, _base) = restarted(&past);
    for _ in 0..2 {
        let refused = start(&mut engine).await;
        engine.request_data_bootstrap_if_unstaged();
        assert!(!ready(&engine), "tip_restart_partial_state_does_not_vote");
        assert!(refused.is_err(), "tip_restart_partial: not started");
    }
    assert!(past.shard.sync_incomplete(&APP, &[]).unwrap());
    assert!(
        engine.fence_reanchor.owed().is_some(),
        "tip_restart_partial: the committed frame's installation is owed"
    );

    download_its_blob(&past);
    assert!(engine.install_archive_bootstrap(tip, Some(before)).await);
    assert!(ready(&engine), "tip_restart_installed");
    stop(engine).await;
}

/// A process that stops after the state proved whole and before the tip is
/// installed leaves state that reads as staged under an owed re-anchor. The
/// next start finishes it from here, without an archive.
#[tokio::test]
async fn a_worker_stopped_between_the_check_and_the_install_finishes_at_its_next_start() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let (engine, base, right) = refused_after_the_check(&past).await;
    stop(engine).await;
    drop(base);
    store_below_the_tip(&past, right);
    votes_again_at_the_tip(&past, "tip_retry_after_a_stop").await;
}

/// The timer's check may come before that next start: the state before the
/// tip is not the state to vote on.
#[tokio::test]
async fn staged_data_under_an_owed_reanchor_does_not_open_the_gate() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let (engine, base, _) = refused_after_the_check(&past).await;
    stop(engine).await;
    drop(base);
    let (mut engine, _base) = restarted(&past);
    engine.request_data_bootstrap_if_unstaged();
    assert!(!ready(&engine), "tip_retry_owed_state_does_not_vote");
    stop(engine).await;
}
