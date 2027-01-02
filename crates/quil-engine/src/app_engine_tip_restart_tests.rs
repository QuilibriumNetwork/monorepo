//! A worker restarted while its shard's head is the frame GLOBAL last
//! committed: no frame above it comes to open the propose/vote gate, so its
//! own state or an archive's copy of that frame has to.

use super::anchor_wait_tests::{fence_engine, install_policy};
use super::retry_discard_tests::{app as paying_app, consumed, paid, paying_manager, CITED};
use super::*;
use crate::app_handoff::successor_tests::{
    at_committed_tip, at_committed_tip_of, outflow_records, sealed_over, store_header, PastFence,
};
use crate::outage::test_logs::CapturedLogs;
use quil_types::crypto::Signer as _;
use quil_types::store::HypergraphStore as _;

/// The filter of [`at_committed_tip`]: one whole application.
const APP: [u8; 32] = [2; 32];

/// List `(phase, bit path)` as interrupted downloads of `past`'s shard, as
/// a sync does: phase, bit length and packed bits of each.
fn list_incomplete(past: &PastFence, scopes: &[(u8, &[bool])]) {
    list_incomplete_in(&past._clock_db, &past.filter, scopes);
    assert!(
        scopes.is_empty() || past.shard.sync_incomplete(&past.filter, &[]).unwrap(),
        "tip_restart_setup: listed"
    );
}

/// [`list_incomplete`] for the application `app` in `db`.
fn list_incomplete_in(db: &quil_store::RocksDb, app: &[u8], scopes: &[(u8, &[bool])]) {
    let mut key = b"quil/forest-sync/incomplete/v1/".to_vec();
    key.extend_from_slice(&32u16.to_be_bytes());
    key.extend_from_slice(app);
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
    let store = quil_store::RocksHypergraphStore::new(db.inner());
    let txn = store.new_transaction(false).unwrap();
    txn.set(&key, &value).unwrap();
    txn.commit().unwrap();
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

/// [`download_into`] the shard `past` built.
fn download_its_blob(past: &PastFence) {
    download_into(&past.shard);
}

/// Bring `shard`'s vertices to the state the tip names, its one record, as
/// a shard sync does: also what [`lose_its_blob`] dropped.
fn download_into(shard: &quil_hypergraph::HypergraphCrdt) {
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
    let mut plan = shard
        .prepare_phase_sync(&reader, version, &APP, 0, &[], None, None)
        .unwrap();
    shard
        .apply_sync_chunk(&mut plan, &[b"one".to_vec()])
        .unwrap();
    shard.finish_phase_sync(&plan).unwrap();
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

/// GLOBAL's view reaches the worker's head only after its host started with
/// the gate shut: the host is due for the start that opens it, once per look.
#[tokio::test]
async fn a_host_started_before_globals_view_reached_the_tip_is_started_again() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    list_incomplete(&past, &[(0, &[])]);
    let (mut engine, _base) = restarted(&past);
    let view = engine.global_hypergraph.take();
    engine.cw_handle = Some(crate::cw_app_seams::AppConsensusCwHandle::idle_for_test());
    let now = std::time::Instant::now();
    engine.tip_gate.look_again();
    assert!(!engine.host_shut_at_tip(now), "GLOBAL's tip is not known");
    engine.global_hypergraph = view;
    // Taking the tip's state back would discard a frame finalized above it.
    let (mut above, _above_base) = fence_engine(&past, past.shard.clone(), 5);
    std::mem::swap(
        &mut engine.received_full_frames,
        &mut above.received_full_frames,
    );
    engine.finalized_requests_roots.insert(5, vec![5; 32]);
    engine.tip_gate.look_again();
    assert!(
        !engine.host_shut_at_tip(now),
        "tip_restart_a_frame_above_is_kept"
    );
    engine.received_full_frames.clear();
    engine.finalized_requests_roots.clear();
    assert!(!engine.host_shut_at_tip(now), "looked at a moment ago");
    engine.tip_gate.look_again();
    assert!(
        engine.host_shut_at_tip(now),
        "tip_restart_shut_host_is_restarted"
    );
    let old = engine.cw_handle.take().unwrap();
    old.shutdown_and_join().await.unwrap();
    let started = start(&mut engine).await;
    assert!(ready(&engine), "tip_restart_shut_host: {started:?}");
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

/// The same within one process: a refusal that passes is tried again.
#[tokio::test]
async fn a_tip_whose_install_was_refused_for_a_while_is_installed_at_a_later_look() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let (mut engine, _base, right) = refused_after_the_check(&past).await;
    store_below_the_tip(&past, right);
    let again = start(&mut engine).await;
    assert!(
        again.is_err() && !ready(&engine),
        "tip_retry_is_paced: tried a moment ago"
    );
    engine.tip_gate.look_again();
    let started = start(&mut engine).await;
    assert!(ready(&engine), "tip_retry_after_a_refusal: {started:?}");
    assert!(engine.fence_reanchor.owed().is_none(), "nothing is owed");
    stop(engine).await;
}

/// Data that was missing at the first check and then came, from an archive
/// that no longer serves the tip itself, ends the wait from here.
#[tokio::test]
async fn a_worker_whose_missing_data_came_installs_the_tip_it_holds() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    lose_its_blob(&past);
    let (mut engine, _base) = restarted(&past);
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let started = std::time::Instant::now();
    let after = |secs| started + std::time::Duration::from_secs(secs);
    assert!(start(&mut engine).await.is_err());
    assert!(!ready(&engine));
    engine.reopen_at_tip(after(600)).await;
    let lines = logs.lines_with("held here is not whole at its committed tip");
    assert_eq!(lines.len(), 1, "tip_not_whole_is_logged_once: {lines:?}");
    let filter = hex::encode(&past.filter);
    for part in ["WARN", filter.as_str(), "check_secs="] {
        assert!(lines[0].contains(part), "{part}: {}", lines[0]);
    }
    download_its_blob(&past);
    engine.reopen_at_tip(after(1000)).await;
    assert!(!ready(&engine), "tip_retry_backs_off");
    engine.reopen_at_tip(after(1500)).await;
    assert!(ready(&engine), "tip_retry_after_a_download");
    assert!(engine.fence_reanchor.owed().is_none(), "nothing is owed");
    stop(engine).await;
}

/// What a download has staged since the first check is not undone by a
/// later one. The state proved whole at the first, so everything a rewind
/// needs is here and one would succeed.
#[tokio::test]
async fn a_later_look_keeps_what_a_download_staged() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let (mut engine, _base, _) = refused_after_the_check(&past).await;
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let staged = || {
        past.shard
            .capture_committed_shard(&past.filter)
            .unwrap()
            .roots
    };
    let named = staged();
    let at = quil_hypergraph::Location {
        app_address: APP,
        data_address: [2; 32],
    };
    past.shard.add_vertex(&at, b"two").unwrap();
    past.shard.commit(5).unwrap();
    let partial = staged();
    assert_ne!(partial, named, "the download moved the state");
    let later = std::time::Instant::now() + std::time::Duration::from_secs(600);
    engine.reopen_at_tip(later).await;
    assert_eq!(staged(), partial, "tip_retry_keeps_a_download");
    let checked = logs.lines_with("held here is not whole at its committed tip");
    assert_eq!(checked.len(), 1, "the later look checked the state");
    assert!(!ready(&engine), "nothing was installed");
    stop(engine).await;
}

/// Recoveries that keep ending at the committed tip with the gate shut are
/// warned about, with the reason, once per interval.
#[tokio::test]
async fn recoveries_ending_at_the_tip_with_the_gate_shut_are_warned_about() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    list_incomplete(&past, &[(0, &[])]);
    let (mut engine, _base) = restarted(&past);
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    const LINE: &str = "recoveries keep ending at the shard's committed tip";
    let since = std::time::Instant::now();
    let after = |secs| since + std::time::Duration::from_secs(secs);
    for _ in 0..3 {
        engine.tip_gate.recovery(4, since);
    }
    engine.watch_tip_gate(after(299));
    assert!(logs.lines_with(LINE).is_empty(), "under five minutes");
    engine.watch_tip_gate(after(300));
    engine.watch_tip_gate(after(301));
    let lines = logs.lines_with(LINE);
    assert_eq!(lines.len(), 1, "tip_gate_shut_is_warned_once: {lines:?}");
    let filter = hex::encode(&past.filter);
    for part in [
        "WARN",
        filter.as_str(),
        "vertex adds at depth 0",
        "recoveries=3",
        "shut_secs=300",
    ] {
        assert!(lines[0].contains(part), "{part}: {}", lines[0]);
    }
    engine
        .data_ready
        .store(true, std::sync::atomic::Ordering::Release);
    engine.watch_tip_gate(after(400));
    let ends = logs.lines_with("no longer stays shut at its committed tip");
    assert_eq!(ends.len(), 1, "tip_gate_end_is_logged");
}

/// What the execution of `past`'s tip answers from here on, if not its result.
fn hold_the_tip(past: &PastFence, held: Option<&'static str>) {
    hold_for_proofs(&past.filter, 4, held);
}

/// Start a worker on `past` whose state proves whole and whose tip is then
/// not executed, for `held`.
async fn started_with_the_tip_held(
    past: &PastFence,
    held: &'static str,
) -> (AppConsensusEngine, tempfile::TempDir) {
    list_incomplete(past, &[(0, &[])]);
    let (mut engine, base) = restarted(past);
    hold_the_tip(past, Some(held));
    let refused = start(&mut engine).await;
    assert!(refused.is_err() && !ready(&engine), "tip_held_setup: shut");
    (engine, base)
}

/// `past`'s stores still hold what a start at the tip begins from: the tip,
/// the cursor on it, and the re-anchor that has it executed again.
fn holds_the_tip(past: &PastFence) {
    let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
    let stored = past
        .clock
        .get_shard_clock_frame(&past.filter, 4, false)
        .is_ok();
    let cursor = past.shard.read_frame_cursor(&cursor_key).unwrap();
    let (marker, _) = crate::app_handoff::load_reanchor_marker(&past.clock, &past.filter).unwrap();
    assert_eq!(
        (stored, cursor, marker.is_some()),
        (true, 4, true),
        "tip_reapply_keeps_the_tip: stored, cursor, owed"
    );
}

/// A process that stops after the tip was taken up again and before its
/// execution commits: the next start finishes it from here, without an
/// archive.
#[tokio::test]
async fn a_worker_stopped_before_the_tip_is_executed_again_finishes_at_its_next_start() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let pending = quil_execution::token_intrinsic::PROOF_VERIFICATION_PENDING;
    let (engine, base) = started_with_the_tip_held(&past, pending).await;
    holds_the_tip(&past);
    stop(engine).await;
    drop(base);
    hold_the_tip(&past, None);
    votes_again_at_the_tip(&past, "tip_reapply_after_a_stop").await;
}

/// The same wait within one process ends on the retry timer, with nothing
/// left owed.
#[tokio::test]
async fn a_tip_waiting_for_its_proofs_owes_nothing_once_they_verify() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let pending = quil_execution::token_intrinsic::PROOF_VERIFICATION_PENDING;
    let (mut engine, _base) = started_with_the_tip_held(&past, pending).await;
    engine.request_data_bootstrap_if_unstaged();
    assert!(!ready(&engine), "tip_reapply_waiting_does_not_vote");
    hold_the_tip(&past, None);
    assert_eq!(engine.retry_proof_wait().await, None, "the verdicts are in");
    assert_eq!(engine.last_materialized_frame, 4);
    let (marker, _) = crate::app_handoff::load_reanchor_marker(&past.clock, &past.filter).unwrap();
    assert!(marker.is_none(), "tip_reapply_owes_nothing");
    engine.request_data_bootstrap_if_unstaged();
    assert!(ready(&engine), "tip_reapply_opens_the_gate");
    stop(engine).await;
}

/// An execution that fails leaves the worker at the tip, where a later look
/// tries again.
#[tokio::test]
async fn a_tip_whose_execution_failed_is_executed_at_a_later_look() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let (mut engine, _base) = started_with_the_tip_held(&past, "store write failed").await;
    assert_eq!(
        engine.last_materialized_frame, 4,
        "tip_reapply_failed_stays_at_the_tip"
    );
    holds_the_tip(&past);
    hold_the_tip(&past, None);
    engine.tip_gate.look_again();
    let started = start(&mut engine).await;
    assert!(ready(&engine), "tip_reapply_after_a_failure: {started:?}");
    assert!(engine.fence_reanchor.owed().is_none(), "nothing is owed");
    stop(engine).await;
}

/// Release `past`'s tip: the worker, back at it, executes it at a later look
/// and votes.
async fn is_executed_at_a_later_look(past: &PastFence, mut engine: AppConsensusEngine, case: &str) {
    hold_the_tip(past, None);
    engine.tip_gate.look_again();
    let started = start(&mut engine).await;
    assert!(ready(&engine), "{case}: {started:?}");
    assert_eq!(engine.last_materialized_frame, 4);
    assert!(engine.fence_reanchor.owed().is_none(), "nothing is owed");
    stop(engine).await;
}

/// The verdicts arrive and the retry timer's execution then fails for
/// another reason, with nothing left to retry it on the timer: the worker is
/// back at the tip.
#[tokio::test]
async fn a_tip_that_fails_after_its_proof_wait_is_executed_at_a_later_look() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let pending = quil_execution::token_intrinsic::PROOF_VERIFICATION_PENDING;
    let (mut engine, _base) = started_with_the_tip_held(&past, pending).await;
    assert_eq!(engine.last_materialized_frame, 3, "tip_wait_setup: waiting");
    assert_eq!(engine.retry_proof_wait().await, Some(4), "it still waits");
    assert_eq!(engine.last_materialized_frame, 3, "tip_wait_is_kept");
    hold_the_tip(&past, Some("store write failed"));
    assert_eq!(engine.retry_proof_wait().await, None, "the wait ended");
    assert!(!ready(&engine), "tip_wait_failed_does_not_vote");
    assert_eq!(
        engine.last_materialized_frame, 4,
        "tip_wait_failed_goes_back_to_the_tip"
    );
    holds_the_tip(&past);
    is_executed_at_a_later_look(&past, engine, "tip_wait_after_a_failure").await;
}

/// An archive's copy of the tip is installed while the tip waits for its
/// proofs, and is refused before it is executed: the frame that waited went
/// with the installation, so nothing waits any more.
#[tokio::test]
async fn a_waiting_tip_whose_second_install_is_refused_is_executed_at_a_later_look() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let pending = quil_execution::token_intrinsic::PROOF_VERIFICATION_PENDING;
    let (mut engine, _base) = started_with_the_tip_held(&past, pending).await;
    assert!(engine.proof_wait.is_some(), "tip_second_setup: waiting");
    let mut damaged = frame(&past, 4);
    damaged.requests.push(Default::default());
    let installed = engine
        .install_archive_bootstrap(damaged, Some(frame(&past, 3)))
        .await;
    assert!(!installed && !ready(&engine), "tip_second_setup: refused");
    assert!(
        engine.received_full_frames.is_empty(),
        "tip_second_setup: refused before its execution"
    );
    assert_eq!(
        engine.last_materialized_frame, 4,
        "tip_second_install_goes_back_to_the_tip"
    );
    assert_eq!(engine.retry_proof_wait().await, None, "nothing waits");
    holds_the_tip(&past);
    is_executed_at_a_later_look(&past, engine, "tip_second_install_later").await;
}

/// A tip that waits for its proofs when its shard is rewound below it is not
/// gone back to: the stores no longer name it.
#[tokio::test]
async fn a_waiting_tip_is_not_gone_back_to_once_its_shard_was_rewound() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let pending = quil_execution::token_intrinsic::PROOF_VERIFICATION_PENDING;
    let (mut engine, _base) = started_with_the_tip_held(&past, pending).await;
    let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
    past.shard
        .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&past.filter, 3))
        .unwrap();
    engine.drop_held_chain_state();
    assert_eq!(engine.retry_proof_wait().await, None, "nothing waits");
    assert_eq!(engine.last_materialized_frame, 3, "tip_rewound_stays_below");
    stop(engine).await;
}

/// What the execution of a frame left in a store: the roots, whether a
/// settlement was consumed, and the frame's outgoing records.
type Effects = ([[u8; 32]; 4], bool, Vec<Option<Vec<u8>>>);

/// The [`Effects`] of frame 4 in `past`'s stores, `receipt` naming the
/// settlement.
fn effects(past: &PastFence, receipt: &[u8; 32]) -> Effects {
    (
        past.shard
            .capture_committed_shard(&past.filter)
            .unwrap()
            .roots,
        consumed(&past.shard, receipt),
        outflow_records(&past.filter, 4)
            .iter()
            .map(|(key, _)| past.shard.read_execution_record(key).unwrap())
            .collect(),
    )
}

/// A tip that spends a settlement on a write and collects its fee, executed
/// before the restart: executed again, its effects are those of one
/// execution. Over its own effects the settlement would be refused as
/// consumed and the fee lost.
#[tokio::test]
async fn a_tip_with_a_paid_write_takes_effect_once_when_executed_again() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let signer = quil_crypto::FalconSigner::generate();
    let write = paid(&signer, 0x31, [0x51; 32], CITED);
    let manager = |past: &PastFence| {
        let clock = Arc::new(quil_store::RocksClockStore::new(past._clock_db.inner()));
        paying_manager(past.shard.clone(), clock, signer.public_key())
    };
    let past = at_committed_tip_of(paying_app(), true, |past, mut header| {
        past.clock.put_global_frame(&write.global, None).unwrap();
        crate::app_handoff::delete_frame_records(&past.shard, &past.clock, &past.filter, 4, 4)
            .unwrap();
        past.shard
            .rewind_app_shard(&past.filter, &past.fenced_roots)
            .unwrap();
        let exec = manager(past);
        header.global_frame_number = CITED;
        header.timestamp = 1;
        header.difficulty = 50_000;
        header.fee_multiplier_vote = 1;
        let messages = [write.canonical.clone()];
        header.requests_root =
            compute_requests_root(&messages, &past.filter, 4, Some(exec.as_ref()), None, true)
                .unwrap();
        let bundles = vec![write.bundle.clone()];
        let once =
            materialize_app_shard_requests(&exec, &bundles, 4, 50_000, 0, 1, &past.filter, CITED)
                .unwrap();
        assert_eq!(
            (once.processed, once.fee_total),
            (1, write.settlement),
            "tip_paid_setup: the write is admitted"
        );
        let global = write.global.header.as_ref().unwrap();
        quil_types::proto::global::AppShardFrame {
            header: Some(sealed_over(header, &global.output)),
            requests: bundles,
            ..Default::default()
        }
    });
    let once = effects(&past, &write.receipt);
    assert_ne!(once.0, past.fenced_roots, "tip_paid_setup: it wrote");
    assert!(once.1, "tip_paid_setup: the settlement is consumed");
    assert_eq!(
        once.2[0].as_deref(),
        Some(write.settlement.to_be_bytes().as_slice()),
        "tip_paid_setup: the fee is recorded"
    );

    list_incomplete(&past, &[(0, &[])]);
    let (mut engine, _base) = restarted(&past);
    engine.execution_engine = Some(manager(&past));
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let pending = quil_execution::token_intrinsic::PROOF_VERIFICATION_PENDING;
    hold_the_tip(&past, Some(pending));
    let refused = start(&mut engine).await;
    let lines = logs.lines_with("WARN");
    assert!(
        refused.is_err() && engine.proof_wait.is_some(),
        "tip_paid_setup: taken up again ({refused:?}): {lines:?}"
    );
    let before = effects(&past, &write.receipt);
    assert_eq!(before.0, past.fenced_roots, "tip_paid_state_is_taken_back");
    assert!(!before.1, "tip_paid_settlement_is_taken_back");
    hold_the_tip(&past, None);
    assert_eq!(engine.retry_proof_wait().await, None);
    assert_eq!(engine.last_materialized_frame, 4, "tip_paid_is_executed");
    assert_eq!(
        effects(&past, &write.receipt),
        once,
        "tip_paid_takes_effect_once"
    );
    let fee = materialized_fee_total(&engine.frame_outflows, &past.clock, &past.filter, 4);
    assert_eq!(fee, Some(write.settlement), "tip_paid_fee_is_reported_once");
    let (marker, _) = crate::app_handoff::load_reanchor_marker(&past.clock, &past.filter).unwrap();
    assert!(marker.is_none(), "nothing is owed");
    stop(engine).await;
}

/// Without the frame before the tip the state here cannot be checked: said
/// once per interval, naming that frame.
#[tokio::test]
async fn a_tip_whose_predecessor_is_missing_is_warned_about() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    list_incomplete(&past, &[(0, &[])]);
    past.clock
        .delete_shard_clock_frame_range(&past.filter, 3, 4)
        .unwrap();
    let (mut engine, _base) = restarted(&past);
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let started = std::time::Instant::now();
    for secs in [600, 1200, 1800] {
        engine
            .reopen_at_tip(started + std::time::Duration::from_secs(secs))
            .await;
    }
    let lines = logs.lines_with("frame 3, which the committed tip follows, is not stored here");
    assert_eq!(lines.len(), 1, "tip_predecessor_is_named_once: {lines:?}");
    let filter = hex::encode(&past.filter);
    for part in ["WARN", filter.as_str()] {
        assert!(lines[0].contains(part), "{part}: {}", lines[0]);
    }
    assert!(!ready(&engine), "nothing was installed");
    stop(engine).await;
}

/// A master's store holding `records` of the application.
fn master_store(records: &[(u8, &[u8])]) -> Arc<quil_hypergraph::HypergraphCrdt> {
    let master = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        Arc::new(quil_hypergraph::testing::MemStore::new()),
        Arc::new(quil_hypergraph::testing::StubProver),
    ));
    master.set_unified_tree(true);
    for (address, value) in records {
        let at = quil_hypergraph::Location {
            app_address: APP,
            data_address: [*address; 32],
        };
        master.add_vertex(&at, value).unwrap();
    }
    master.commit(1).unwrap();
    master
}

fn committed_roots(past: &PastFence) -> Vec<Vec<u8>> {
    let held = past.shard.capture_committed_shard(&past.filter).unwrap();
    held.roots.iter().map(|root| root.to_vec()).collect()
}

/// A worker with committed frames starts beside a master's store that holds
/// an older value of its record, or a record it does not have: its state stays
/// the one its frames built, and the network's next frame replays on it.
#[tokio::test]
async fn a_restarted_worker_keeps_its_state_beside_a_differing_master_store() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    for (case, records) in [
        ("older value", vec![(1, b"older".as_slice())]),
        (
            "extra record",
            vec![
                (1, b"one, changed after the fence".as_slice()),
                (9, b"extra"),
            ],
        ),
    ] {
        let past = at_committed_tip(true);
        let before = committed_roots(&past);
        let (mut engine, _base) = restarted(&past);
        engine.storage_source_hypergraph = Some(master_store(&records));
        engine.seed_from_storage_source();
        let after = committed_roots(&past);

        let mut next = frame(&past, 4);
        let header = next.header.as_mut().unwrap();
        header.frame_number = 5;
        header.rank = 7;
        header.parent_selector = quil_crypto::poseidon::hash_bytes_to_32(&header.output)
            .unwrap()
            .to_vec();
        header.output = vec![0x55; 32];
        header.state_roots = before.clone();
        header.requests_root = engine
            .recompute_requests_root_offloaded(Vec::new(), 5)
            .await
            .unwrap();
        let replayed = engine
            .replay_archive_frame_with(next, None, |_| Ok(true))
            .await;
        assert!(
            after == before && matches!(replayed, Ok(5)),
            "SEED-CHANGED-COMMITTED-STATE: {case}: same root {}, next frame {replayed:?}",
            after == before
        );
    }
}

/// A worker's store and clock as a first start finds them: nothing held.
struct Fresh {
    db: quil_store::RocksDb,
    clock: Arc<dyn ClockStore>,
    own: Arc<quil_hypergraph::HypergraphCrdt>,
}

impl Fresh {
    fn new() -> Self {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let own = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        own.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        Self {
            clock: Arc::new(quil_store::RocksClockStore::new(db.inner())),
            own,
            db,
        }
    }

    /// GLOBAL's frame `number` is this node's newest.
    fn global_at(&self, number: u64) {
        let txn = self.clock.new_transaction(false).unwrap();
        let global = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: number,
                output: vec![9; 32],
                ..Default::default()
            }),
            ..Default::default()
        };
        self.clock
            .put_global_clock_frame(&global, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
    }

    fn engine(
        &self,
        filter: Vec<u8>,
        global: Option<Arc<quil_hypergraph::HypergraphCrdt>>,
        master: &Arc<quil_hypergraph::HypergraphCrdt>,
    ) -> (AppConsensusEngine, tempfile::TempDir) {
        let (mut engine, base) =
            super::anchor_wait_tests::engine_on(self.clock.clone(), filter, global, None, 5);
        engine.hypergraph = Some(self.own.clone());
        engine.storage_source_hypergraph = Some(master.clone());
        (engine, base)
    }

    fn held(&self, address: u8) -> Option<Vec<u8>> {
        self.own
            .get_vertex_data_checked(&quil_hypergraph::Location {
                app_address: APP,
                data_address: [address; 32],
            })
            .unwrap()
    }
}

fn cutover() -> u64 {
    quil_execution::global_intrinsic::materialize::unified_tree_cutover_frame()
}

fn half(bit: bool) -> Vec<u8> {
    quil_forest::encode_shard_bit_path(&APP, &[bit])
}

/// A worker whose store holds nothing is seeded at its start: the covered
/// shard only, once GLOBAL is past the unified cutover, also in a process
/// that has not set the unified flag yet.
#[tokio::test]
async fn a_first_start_seeds_the_covered_shard_alone() {
    let fresh = Fresh::new();
    let master = master_store(&[(1, b"low"), (0x81, b"high")]);
    let started = |filter: Vec<u8>| {
        let (mut engine, base) = fresh.engine(filter, None, &master);
        engine.seed_from_storage_source();
        base
    };
    fresh.global_at(cutover() + 1);

    let _first = started(half(false));
    assert_eq!(
        (fresh.held(1), fresh.held(0x81)),
        (Some(b"low".to_vec()), None),
        "SEED-NOT-SCOPED-TO-THE-SHARD"
    );
    // The process ends; the next one is assigned the other half.
    fresh.own.set_unified_tree(false);
    let _second = started(half(true));
    assert_eq!(
        fresh.held(0x81),
        Some(b"high".to_vec()),
        "FIRST-START-NOT-SEEDED"
    );
}

/// A restarted worker whose store was folded into one tree at the cutover,
/// but holds none of its shard, does not take the main store's records of a
/// shard GLOBAL committed frames of: its gate stays shut and it asks for the
/// shard's state.
#[tokio::test]
async fn a_shard_with_committed_frames_is_not_seeded_from_the_main_store() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let master = master_store(&[(1, b"older"), (9, b"foreign")]);
    let fresh = Fresh::new();
    fresh.global_at(cutover() + 1);
    let (mut engine, _base) = fresh.engine(past.filter.clone(), Some(past.global.clone()), &master);
    // The marker is there: nothing is left to fold.
    engine.unified_cutover_hook = Some(Arc::new(|_: &[u8], _| true));
    let (events, mut requested) = mpsc::unbounded_channel();
    engine.event_tx = events;
    engine.seed_from_storage_source();
    engine.request_data_bootstrap_if_unstaged();
    let asked = std::iter::from_fn(|| requested.try_recv().ok())
        .any(|event| matches!(event, AppEngineEvent::ShardDataBootstrapRequested { .. }));
    assert!(
        fresh.held(1).is_none() && fresh.held(9).is_none() && !ready(&engine) && asked,
        "SEEDED-OVER-COMMITTED-FRAMES: held {:?} {:?}, gate open {}, state asked for {asked}",
        fresh.held(1),
        fresh.held(9),
        ready(&engine)
    );
}

/// While GLOBAL's view cannot tell whether it committed frames of the shard,
/// nothing is seeded, which is said once and is no failure. The seed is made
/// before a later consensus start.
#[tokio::test]
async fn a_seed_waits_for_globals_view() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let fresh = Fresh::new();
    fresh.global_at(cutover() + 1);
    let (global, state) = crate::app_handoff::successor_tests::global_state();
    let master = master_store(&[(1, b"genesis")]);
    let (mut engine, _base) = fresh.engine(APP.to_vec(), Some(global.clone()), &master);
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    engine.seed_from_storage_source();
    engine.seed_from_storage_source();
    assert_eq!(fresh.held(1), None, "SEEDED-WITHOUT-GLOBALS-VIEW");
    waits_quietly(&logs, "GLOBAL-WAIT-REPORTED-AS-FAILURE");
    // GLOBAL's first frame is in: the shard has none.
    crate::app_handoff::successor_tests::commit(&global, &state, 1);
    let _ = start(&mut engine).await;
    assert_eq!(
        fresh.held(1),
        Some(b"genesis".to_vec()),
        "WAITING-SEED-NOT-MADE"
    );
    stop(engine).await;
}

/// The seed's wait was logged once, at info, and as no failure.
fn waits_quietly(logs: &CapturedLogs, case: &str) {
    let waits = logs.lines_with("this shard's seed waits");
    let failures = logs.lines_with(OWN_STORE_SYNC);
    assert!(
        waits.len() == 1 && waits[0].contains("INFO") && failures.is_empty(),
        "{case}: {waits:?} {failures:?}"
    );
}

/// The same for a half of a managed application that has no session yet:
/// GLOBAL does not say which shards its state comes from.
#[tokio::test]
async fn a_seed_waits_for_its_shards_first_session() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let fresh = Fresh::new();
    fresh.global_at(cutover() + 1);
    let master = master_store(&[(1, b"genesis")]);
    let (mut engine, _base) = fresh.engine(half(false), Some(past.global.clone()), &master);
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    engine.seed_from_storage_source();
    engine.seed_from_storage_source();
    assert_eq!(fresh.held(1), None, "SEEDED-WITHOUT-A-SESSION");
    waits_quietly(&logs, "SESSION-WAIT-REPORTED-AS-FAILURE");
}

/// A worker's own store that cannot be read is a failure of this node, not a
/// wait: it is warned about with the shard and the reason, and its end is
/// logged once the store is read again and seeded.
#[tokio::test]
async fn a_seed_into_a_damaged_store_is_reported_as_a_failure() {
    let master = master_store(&[(1, b"genesis")]);
    let filter = APP.to_vec();
    let shard = hex::encode(&filter);
    for reason in [
        "malformed materialized frame cursor",
        "persisted phase head has no root",
    ] {
        let fresh = Fresh::new();
        fresh.global_at(cutover() + 1);
        let (key, damage) = if reason.contains("cursor") {
            let cursor = quil_store::encoding::consensus_materialized_cursor_key(&filter);
            (cursor, b"bad".to_vec())
        } else {
            // A head no root was written at, over a record of the lost tree.
            store_record(&fresh, 7, b"lost");
            quil_forest::Forest::with_namespace(fresh.db.inner(), quil_store::FOREST_NAMESPACE)
                .head_version_put(&APP, quil_forest::PHASES[0], 99)
                .unwrap()
        };
        fresh.db.inner().put(&key, damage).unwrap();
        let (mut engine, _base) = fresh.engine(filter.clone(), None, &master);
        let logs = CapturedLogs::default();
        let guard = logs.install();
        engine.seed_from_storage_source();
        engine.seed_from_storage_source();
        let failures = logs.lines_with(&format!("{OWN_STORE_SYNC} failed; retrying"));
        assert!(
            failures.len() == 1
                && ["WARN", shard.as_str(), reason]
                    .iter()
                    .all(|part| failures[0].contains(part)),
            "DAMAGED-STORE-NOT-REPORTED: {reason}: {failures:?}"
        );
        let waits = logs.lines_with("this shard's seed waits");
        assert!(waits.is_empty(), "DAMAGED-STORE-WAITS: {waits:?}");

        fresh.db.inner().delete(&key).unwrap();
        engine.seed_from_storage_source();
        let ends = logs.lines_with(&format!("{OWN_STORE_SYNC} succeeded after failures"));
        assert_eq!(
            (ends.len(), fresh.held(1)),
            (1, Some(b"genesis".to_vec())),
            "REPAIRED-STORE-NOT-SEEDED: {reason}"
        );
        drop(guard);
    }
}

/// An archive holding the state `past`'s tip names, and its frames.
struct TipArchive<'a> {
    past: &'a PastFence,
    own: Arc<quil_hypergraph::HypergraphCrdt>,
}

#[async_trait::async_trait]
impl crate::prover_tree_syncer::ProverTreeSyncer for TipArchive<'_> {
    async fn sync_prover_tree(&self, _: &[Vec<u8>]) -> Result<bool> {
        unreachable!("a shard recovery syncs no prover tree")
    }
    async fn get_app_shard_frame(
        &self,
        _: &[u8],
        number: u64,
    ) -> Result<Option<quil_types::proto::global::AppShardFrame>> {
        let number = if number == 0 { 4 } else { number };
        Ok((3..=4).contains(&number).then(|| frame(self.past, number)))
    }
    async fn sync_shard_tree(&self, filter: &[u8], roots: &[Vec<u8>]) -> Result<bool> {
        download_into(&self.own);
        let held = self.own.capture_committed_shard(filter)?.roots;
        Ok(held.map(|root| root.to_vec()).as_slice() == roots)
    }
}

/// A worker's engine as its shard recovery reaches it.
struct Recovering(tokio::sync::Mutex<AppConsensusEngine>);

#[async_trait::async_trait]
impl crate::prover_tree_syncer::ShardRecoveryTarget for Recovering {
    fn materialized(&self) -> u64 {
        self.0.try_lock().unwrap().last_materialized_frame
    }
    async fn replay(
        &self,
        frame: quil_types::proto::global::AppShardFrame,
        descendants: Vec<quil_types::proto::global::AppShardFrame>,
    ) -> Result<u64> {
        let mut engine = self.0.lock().await;
        engine.replay_archive_frame(frame, descendants).await
    }
    async fn validate(
        &self,
        anchor: quil_types::proto::global::AppShardFrame,
        predecessor: Option<quil_types::proto::global::AppShardFrame>,
    ) -> Result<bool> {
        let mut engine = self.0.lock().await;
        engine
            .validate_archive_sync_anchor(&anchor, predecessor.as_ref(), None)
            .await
            .map(|_| true)
    }
    async fn install(
        &self,
        anchor: quil_types::proto::global::AppShardFrame,
        predecessor: Option<quil_types::proto::global::AppShardFrame>,
    ) -> Result<()> {
        let mut engine = self.0.lock().await;
        if engine.install_archive_bootstrap(anchor, predecessor).await {
            return Ok(());
        }
        Err(QuilError::Internal(
            "the checkpoint was not installed".into(),
        ))
    }
    fn inherited(&self) {
        panic!("the archive serves the shard's frames: nothing is inherited unanchored")
    }
}

/// A node offline for long reads its old GLOBAL view: it names no frame of
/// the shard, and the worker's empty store is seeded with the main store's
/// older value of a record the shard still has. The committee's proposals
/// then disagree with that state: the gate shuts, the shard's state is asked
/// for, and the recovery leaves the state the committed frame names. The
/// archive here removes no record; a checkpoint install that does is tested
/// in `prover_tree_syncer_restore_tests.rs`.
#[tokio::test]
async fn a_seed_under_an_old_global_view_is_replaced_by_the_heal() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let fresh = Fresh::new();
    fresh.global_at(cutover() + 1);
    let (old, state) = crate::app_handoff::successor_tests::global_state();
    crate::app_handoff::successor_tests::commit(&old, &state, 1);
    let master = master_store(&[(1, b"older")]);
    let (mut engine, _base) = super::anchor_wait_tests::engine_on(
        fresh.clock.clone(),
        past.filter.clone(),
        Some(old),
        Some(fresh.own.clone()),
        5,
    );
    engine.received_full_frames.clear();
    engine.anchor_waits.clear();
    engine.hypergraph = Some(fresh.own.clone());
    engine.storage_source_hypergraph = Some(master);
    let (events, mut requested) = mpsc::unbounded_channel();
    engine.event_tx = events;
    let mut asked = || {
        std::iter::from_fn(|| requested.try_recv().ok())
            .filter(|event| matches!(event, AppEngineEvent::ShardDataBootstrapRequested { .. }))
            .count()
    };
    engine.seed_from_storage_source();
    engine.request_data_bootstrap_if_unstaged();
    assert_eq!(
        (fresh.held(1), ready(&engine), asked()),
        (Some(b"older".to_vec()), true, 0),
        "old_view_setup: seeded and taken as staged"
    );

    engine.global_hypergraph = Some(past.global.clone());
    engine.pre_state_mismatches.store(
        PRE_STATE_MISMATCH_BOOTSTRAP,
        std::sync::atomic::Ordering::Release,
    );
    engine.heal_disagreeing_pre_state();
    assert_eq!(
        (ready(&engine), asked()),
        (false, 1),
        "OLD-VIEW-SEED-KEPT: gate open, state asked for"
    );

    let archive = TipArchive {
        past: &past,
        own: fresh.own.clone(),
    };
    let lineage = fresh.clock.get_latest_shard_clock_frame(&past.filter).ok();
    let worker = Recovering(tokio::sync::Mutex::new(engine));
    let recovered = crate::prover_tree_syncer::recover_shard_from_latest(
        &archive,
        &past.filter,
        lineage,
        &worker,
        &[],
        None,
    )
    .await;
    let engine = worker.0.into_inner();
    let held = fresh.own.capture_committed_shard(&past.filter).unwrap();
    assert_eq!(
        (held.roots, fresh.held(1)),
        (past.fenced_roots, Some(b"one".to_vec())),
        "OLD-VIEW-SEED-NOT-REPLACED: {recovered:?}"
    );
    assert_eq!(engine.last_materialized_frame, 4, "{recovered:?}");
    assert!(ready(&engine), "OLD-VIEW-SEED-GATE-SHUT: {recovered:?}");
    stop(engine).await;
}

/// The start's seed runs the cutover's consolidation first, for its shard
/// and at GLOBAL's frame. A consolidation that fails leaves the store in its
/// old layout and unseeded; the seed is made once it succeeds.
#[tokio::test]
async fn a_seed_follows_the_cutovers_consolidation() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let fresh = Fresh::new();
    fresh.global_at(cutover() + 1);
    let master = master_store(&[(1, b"low"), (0x81, b"high")]);
    let (mut engine, _base) = fresh.engine(half(false), None, &master);
    let works = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (hook_works, hook_calls) = (works.clone(), calls.clone());
    engine.unified_cutover_hook = Some(Arc::new(move |filter: &[u8], frame| {
        hook_calls.lock().unwrap().push((filter.to_vec(), frame));
        hook_works.load(Ordering::SeqCst)
    }));
    engine.seed_from_storage_source();
    assert_eq!(
        (fresh.own.unified_tree(), fresh.held(1), fresh.held(0x81)),
        (false, None, None),
        "SEEDED-AFTER-FAILED-CONSOLIDATION"
    );
    works.store(true, Ordering::SeqCst);
    *engine.cutover_failed.lock().unwrap() = None;
    let _ = start(&mut engine).await;
    assert_eq!(
        (fresh.own.unified_tree(), fresh.held(1), fresh.held(0x81)),
        (true, Some(b"low".to_vec()), None),
        "SEED-NOT-MADE-AFTER-CONSOLIDATION"
    );
    assert_eq!(
        *calls.lock().unwrap(),
        vec![(half(false), cutover() + 1); 2],
        "CONSOLIDATION-CALLS"
    );
    stop(engine).await;
}

/// The node's cutover hook over the store of `fresh`: one tree of the
/// application, unless a tree of it is there already.
fn convert(fresh: &Fresh) {
    let db = fresh.db.inner();
    let forest = quil_forest::Forest::with_namespace(db.clone(), quil_store::FOREST_NAMESPACE);
    let held = quil_forest::PHASES
        .into_iter()
        .any(|phase| forest.read_head_version(&APP, phase).unwrap().is_some());
    if held {
        return;
    }
    let key = quil_types::store::ShardKey {
        l1: quil_hypergraph::addressing::get_bloom_filter_indices(&APP, 256, 3),
        l2: APP,
    };
    let store = quil_store::RocksHypergraphStore::new(db);
    quil_forest_migrate::convert_app_at_versions(&store, &forest, &key, [0; 4], &[Vec::new()])
        .unwrap();
}

/// One start of the worker of `filter` past the cutover, in a new process.
fn start_past_cutover(
    fresh: &Arc<Fresh>,
    filter: &[u8],
    master: &Arc<quil_hypergraph::HypergraphCrdt>,
) {
    fresh.own.set_unified_tree(false);
    let (mut engine, _base) = fresh.engine(filter.to_vec(), None, master);
    let store = fresh.clone();
    engine.unified_cutover_hook = Some(Arc::new(move |_: &[u8], _| {
        convert(&store);
        true
    }));
    engine.seed_from_storage_source();
    assert!(!engine.seed_due, "seed_setup: the seed is made");
}

fn past_cutover() -> Arc<Fresh> {
    let fresh = Arc::new(Fresh::new());
    fresh.global_at(cutover() + 1);
    fresh
}

fn roots_of(fresh: &Fresh, filter: &[u8]) -> [Vec<u8>; 4] {
    fresh.own.proposal_state_roots(filter).unwrap()
}

/// The roots of a store seeded in the old layout and converted afterwards,
/// as the builds before the scoped seed did.
fn roots_seeded_before_the_conversion(
    filter: &[u8],
    master: &quil_hypergraph::HypergraphCrdt,
) -> [Vec<u8>; 4] {
    let older = Fresh::new();
    crate::app_shard_metadata::sync_app_shard_to_own_crdt(master, &older.own, filter, 0).unwrap();
    convert(&older);
    older.own.set_unified_tree(true);
    roots_of(&older, filter)
}

/// An empty store seeded past the cutover holds the roots a member seeded
/// before its conversion holds, in all four phases.
#[tokio::test]
async fn a_seed_past_the_cutover_gives_the_roots_of_a_seed_before_it() {
    let master = master_store(&[(1, b"low"), (0x81, b"high")]);
    for filter in [APP.to_vec(), half(false)] {
        let older = roots_seeded_before_the_conversion(&filter, &master);
        assert_ne!(older[0], [0; 32], "seed_setup: there is data");
        let fresh = past_cutover();
        start_past_cutover(&fresh, &filter, &master);
        assert_eq!(
            roots_of(&fresh, &filter),
            older,
            "SEEDED-ROOTS-DIFFER-BY-ORDER"
        );
    }
}

/// With nothing to seed, the store keeps the empty trees of its conversion,
/// as in the older order.
#[tokio::test]
async fn a_start_with_nothing_to_seed_keeps_the_conversions_roots() {
    let master = master_store(&[]);
    let older = roots_seeded_before_the_conversion(&APP, &master);
    let empty = quil_forest::subtree_proof::EMPTY_ROOT.to_vec();
    assert_eq!(older, [(); 4].map(|_| empty.clone()), "seed_setup");
    let fresh = past_cutover();
    for start in 1..3 {
        start_past_cutover(&fresh, &APP, &master);
        assert_eq!(
            roots_of(&fresh, &APP),
            older,
            "UNSEEDED-ROOTS-CHANGED: start {start}"
        );
    }
}

/// A store seeded after its conversion, as an earlier build left it.
fn seeded_after_the_conversion() -> Arc<Fresh> {
    let fresh = past_cutover();
    convert(&fresh);
    fresh.own.set_unified_tree(true);
    store_data(&fresh, 1, b"low");
    assert_eq!(
        roots_of(&fresh, &APP)[1],
        quil_forest::subtree_proof::EMPTY_ROOT,
        "seed_setup: the conversion's empty tree"
    );
    fresh
}

/// Once a frame of the shard materialized, a start changes neither its
/// records nor its roots, whatever the master's store holds.
#[tokio::test]
async fn a_start_leaves_the_state_of_a_materialized_frame() {
    let fresh = seeded_after_the_conversion();
    let cursor = quil_store::encoding::consensus_materialized_cursor_key(&APP);
    let one = 1u64.to_be_bytes();
    fresh.db.inner().put(&cursor, one).unwrap();
    assert_eq!(fresh.own.read_frame_cursor(&cursor).unwrap(), 1);
    let before = roots_of(&fresh, &APP);
    let master = master_store(&[(1, b"older"), (9, b"foreign")]);
    start_past_cutover(&fresh, &APP, &master);
    assert_eq!(
        (fresh.held(1), fresh.held(9)),
        (Some(b"low".to_vec()), None),
        "COMMITTED-STATE-RESEEDED"
    );
    assert_eq!(roots_of(&fresh, &APP), before, "COMMITTED-ROOTS-CHANGED");
}

/// A download of the shard that stopped midway left state no seed wrote: a
/// start leaves its roots for the sync that finishes it.
#[tokio::test]
async fn a_start_leaves_the_state_of_an_unfinished_download() {
    let fresh = seeded_after_the_conversion();
    list_incomplete_in(&fresh.db, &APP, &[(0, &[])]);
    assert!(fresh.own.sync_incomplete(&APP, &[]).unwrap(), "seed_setup");
    let before = roots_of(&fresh, &APP);
    start_past_cutover(&fresh, &APP, &master_store(&[(1, b"low")]));
    assert_eq!(roots_of(&fresh, &APP), before, "DOWNLOAD-ROOTS-CHANGED");
}

/// Once GLOBAL committed a frame of the shard, a start leaves the roots of a
/// store that holds none: that frame's state comes from an archive.
#[tokio::test]
async fn a_start_leaves_a_seeded_store_once_global_committed_a_frame() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    assert_eq!(past.filter, APP, "seed_setup");
    let fresh = seeded_after_the_conversion();
    let before = roots_of(&fresh, &APP);
    let master = master_store(&[(1, b"low")]);
    let (mut engine, _base) = fresh.engine(APP.to_vec(), Some(past.global.clone()), &master);
    engine.seed_from_storage_source();
    assert!(!engine.seed_due, "seed_setup: GLOBAL's view was read");
    assert_eq!(
        roots_of(&fresh, &APP),
        before,
        "ROOTS-OF-A-RUN-SHARD-CHANGED"
    );
}

/// A store an earlier build converted while empty has the other members'
/// roots after its next start, whether that build seeded it or not.
#[tokio::test]
async fn a_store_converted_while_empty_is_repaired_at_its_next_start() {
    let master = master_store(&[(1, b"low")]);
    let older = roots_seeded_before_the_conversion(&APP, &master);
    let unseeded = past_cutover();
    convert(&unseeded);
    for (case, fresh) in [
        ("unseeded", unseeded),
        ("seeded", seeded_after_the_conversion()),
    ] {
        // The second start finds nothing to repair.
        for start in 1..3 {
            start_past_cutover(&fresh, &APP, &master);
            assert_eq!(
                roots_of(&fresh, &APP),
                older,
                "CONVERTED-STORE-NOT-REPAIRED: {case}, start {start}"
            );
        }
        assert_eq!(fresh.held(1), Some(b"low".to_vec()), "{case}");
    }
}

/// The roots of the shard as a commit reads them: a marker without its tree is
/// an error.
fn strict_roots(fresh: &Fresh) -> Result<Vec<[u8; 32]>> {
    (0..4)
        .map(|phase| fresh.own.current_forest_phase_root(&APP, phase))
        .collect()
}

/// Commit `blob` at `address` of the shard, before its first frame.
fn store_data(fresh: &Fresh, address: u8, blob: &[u8]) {
    let at = quil_hypergraph::Location {
        app_address: APP,
        data_address: [address; 32],
    };
    fresh.own.add_vertex(&at, blob).unwrap();
    fresh.own.commit(0).unwrap();
}

/// Remove the vertex at `address` of the shard, before its first frame.
fn remove_data(fresh: &Fresh, address: u8) {
    let at = quil_hypergraph::Location {
        app_address: APP,
        data_address: [address; 32],
    };
    fresh.own.remove_vertex(&at).unwrap();
    fresh.own.commit(0).unwrap();
    assert_ne!(
        roots_of(fresh, &APP)[1],
        quil_forest::subtree_proof::EMPTY_ROOT,
        "remove_setup: the first removes tree holds the removal"
    );
}

/// Store the record of an added vertex, which no tree holds.
fn store_record(fresh: &Fresh, address: u8, blob: &[u8]) {
    let store = quil_store::RocksHypergraphStore::new(fresh.db.inner());
    let shard = quil_types::store::ShardKey {
        l1: quil_hypergraph::addressing::get_bloom_filter_indices(&APP, 256, 3),
        l2: APP,
    };
    let key = [APP, [address; 32]].concat();
    store
        .save_vertex_underlying("vertex", "adds", &shard, &key, blob)
        .unwrap();
}

/// Remove the tree of `phase` with its marker, but no record of its leaves.
fn reset_tree(fresh: &Fresh, phase: usize) -> quil_forest::Forest {
    let forest =
        quil_forest::Forest::with_namespace(fresh.db.inner(), quil_store::FOREST_NAMESPACE);
    let tree = quil_forest::PHASES[phase];
    forest.reset_shard_phase_tree(&APP, tree).unwrap();
    forest
}

/// Leave the tree of `phase` as a kill midway through an earlier build's
/// reset did: no key of it, but the marker of its newest version.
fn stop_a_reset_of(fresh: &Fresh, phase: usize) {
    reset_tree(fresh, phase)
        .write_head_version(&APP, quil_forest::PHASES[phase], 0)
        .unwrap();
    assert!(
        fresh.own.current_forest_phase_root(&APP, phase).is_err(),
        "reset_setup: a commit refuses a marker without its tree"
    );
}

/// [`stop_a_reset_of`] for the first removes tree.
fn stop_a_reset_midway(fresh: &Fresh) {
    stop_a_reset_of(fresh, 1);
}

/// A drop of the empty trees that was killed midway ends at the next start:
/// commits read its roots again, and they are the other members'.
#[tokio::test]
async fn a_start_ends_a_drop_that_was_killed_midway() {
    let master = master_store(&[(1, b"low")]);
    let older = roots_seeded_before_the_conversion(&APP, &master)
        .map(|root| <[u8; 32]>::try_from(root).unwrap())
        .to_vec();
    let fresh = seeded_after_the_conversion();
    stop_a_reset_midway(&fresh);
    for start in 1..3 {
        fresh.own.set_unified_tree(true);
        let (mut engine, _base) = fresh.engine(APP.to_vec(), None, &master);
        engine.seed_from_storage_source();
        assert_eq!(
            (engine.seed_due, strict_roots(&fresh).ok()),
            (false, Some(older.clone())),
            "KILLED-DROP-NOT-ENDED: start {start}"
        );
    }
    assert_eq!(fresh.held(1), Some(b"low".to_vec()));
}

/// The same once GLOBAL committed a frame of the shard: commits read the roots
/// again, and the trees no drop reached stay for the archive's state.
#[tokio::test]
async fn a_killed_drop_ends_once_global_committed_a_frame() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let fresh = seeded_after_the_conversion();
    let mut expected = strict_roots(&fresh).unwrap();
    expected[1] = [0; 32];
    stop_a_reset_midway(&fresh);
    let master = master_store(&[(1, b"low")]);
    let (mut engine, _base) = fresh.engine(APP.to_vec(), Some(past.global.clone()), &master);
    engine.seed_from_storage_source();
    assert!(!engine.seed_due, "KILLED-DROP-NOT-ENDED-PAST-A-FRAME");
    assert_eq!(
        strict_roots(&fresh).ok(),
        Some(expected),
        "KILLED-DROP-NOT-ENDED-PAST-A-FRAME"
    );
}

/// A shard sync that emptied a tree of the shard, and was killed midway, ends
/// at the next start: also past a materialized frame, and with the tree of the
/// added vertices among those it emptied.
#[tokio::test]
async fn a_start_ends_a_syncs_wipe_that_was_killed_midway() {
    let master = master_store(&[(1, b"low")]);
    let run = seeded_after_the_conversion();
    let mut as_it_was = strict_roots(&run).unwrap();
    as_it_was[2] = [0; 32];
    let cursor = quil_store::encoding::consensus_materialized_cursor_key(&APP);
    run.db.inner().put(&cursor, 1u64.to_be_bytes()).unwrap();
    stop_a_reset_of(&run, 2);
    let emptied = past_cutover();
    convert(&emptied);
    for phase in 0..2 {
        stop_a_reset_of(&emptied, phase);
    }
    let seeded = roots_seeded_before_the_conversion(&APP, &master)
        .map(|root| <[u8; 32]>::try_from(root).unwrap())
        .to_vec();
    for (case, fresh, expected) in [
        ("past a frame", run, as_it_was),
        ("the added vertices", emptied, seeded),
    ] {
        fresh.own.set_unified_tree(true);
        let (mut engine, _base) = fresh.engine(APP.to_vec(), None, &master);
        engine.seed_from_storage_source();
        assert_eq!(
            (engine.seed_due, strict_roots(&fresh).ok()),
            (false, Some(expected)),
            "KILLED-WIPE-NOT-ENDED: {case}"
        );
    }
}

/// A marker over a lost tree whose records are still there is a damaged store,
/// at any frame: a start leaves it to be reported. The record of a removal is
/// empty and counts like any other.
#[tokio::test]
async fn a_start_keeps_the_marker_of_a_lost_tree() {
    let key = quil_store::encoding::consensus_materialized_cursor_key(&APP);
    for (phase, cursor) in [(0, 0), (0, 1), (1, 0), (1, 1u64)] {
        let fresh = seeded_after_the_conversion();
        if phase == 1 {
            store_data(&fresh, 2, b"gone");
            remove_data(&fresh, 2);
        }
        let frame = cursor.to_be_bytes();
        fresh.db.inner().put(&key, frame).unwrap();
        stop_a_reset_of(&fresh, phase);
        let (mut engine, _base) = fresh.engine(APP.to_vec(), None, &master_store(&[(1, b"low")]));
        engine.seed_from_storage_source();
        assert!(
            fresh.own.current_forest_phase_root(&APP, phase).is_err(),
            "LOST-TREE-COUNTED-AS-EMPTY: phase {phase}, cursor {cursor}"
        );
    }
}

/// Store a certified frame `number` of the shard over the state `roots`.
fn store_frame_over(fresh: &Fresh, number: u64, roots: &[Vec<u8>]) {
    let header = quil_types::proto::global::FrameHeader {
        address: APP.to_vec(),
        frame_number: number,
        state_roots: roots.to_vec(),
        ..Default::default()
    };
    store_header(&quil_store::RocksClockStore::new(fresh.db.inner()), header);
}

/// A stored frame of the shard was certified over its members' roots. Before
/// it is materialized a start keeps each empty tree it names, whether the
/// start copies the seed or finds it, and drops one it names zeros for.
#[tokio::test]
async fn a_start_keeps_the_trees_a_stored_frame_was_certified_over() {
    let master = master_store(&[(1, b"low")]);
    let trees = roots_of(&seeded_after_the_conversion(), &APP);
    let mut mixed = trees.clone();
    mixed[2] = vec![0; 32];
    let mut zeros = trees.clone();
    zeros[1..].fill(vec![0; 32]);
    for (case, number, named, expected) in [
        ("first names the trees", 1, &trees, &trees),
        ("first names one phase zeros", 1, &mixed, &mixed),
        ("first names zeros", 1, &zeros, &zeros),
        ("a later one alone", 3, &zeros, &trees),
    ] {
        for copies in [false, true] {
            let fresh = if copies {
                let fresh = past_cutover();
                convert(&fresh);
                fresh
            } else {
                seeded_after_the_conversion()
            };
            store_frame_over(&fresh, number, named);
            start_past_cutover(&fresh, &APP, &master);
            assert_eq!(fresh.held(1), Some(b"low".to_vec()), "{case}, {copies}");
            assert_eq!(
                &roots_of(&fresh, &APP),
                expected,
                "CERTIFIED-ROOTS-CHANGED: {case}, copied by this start: {copies}"
            );
        }
    }
}

/// Run the engine of the whole application over `fresh`, whose start finds
/// nothing to seed, through a sync that then brings its data. Returns the
/// roots the data has as it comes and those after the sync's end.
async fn roots_across_a_sync(
    fresh: &Arc<Fresh>,
    global: Option<Arc<quil_hypergraph::HypergraphCrdt>>,
) -> [[Vec<u8>; 4]; 2] {
    convert(fresh);
    fresh.own.set_unified_tree(true);
    let (engine, _base) = fresh.engine(APP.to_vec(), global, &master_store(&[]));
    let (before, open) = sync_into(fresh, engine, || {}).await;
    assert!(open, "sync_setup: the sync opened the gate");
    [before, roots_of(fresh, &APP)]
}

/// Run `engine` over `fresh` through a sync that brings the shard's data,
/// then `spoil`. Returns the roots the data has as it comes, and whether the
/// sync's end opened the propose/vote gate.
async fn sync_into(
    fresh: &Arc<Fresh>,
    mut engine: AppConsensusEngine,
    spoil: impl FnOnce(),
) -> ([Vec<u8>; 4], bool) {
    // Its own channels: the fixture's handle is gone, which would end the run.
    let (messages, received) = mpsc::channel(4);
    engine.msg_rx = Some(received);
    let ready = engine.data_ready.clone();
    ready.store(false, std::sync::atomic::Ordering::Release);
    let signer: Arc<dyn Fn() -> Box<dyn quil_types::crypto::Signer> + Send + Sync> =
        Arc::new(|| {
            let private = [7; 57];
            let public = quil_crypto::Ed448Signer::derive_public(&private).unwrap();
            Box::new(quil_crypto::Ed448Signer::from_bytes(&private, &public).unwrap())
        });
    // Answered once the start and every message before it are through.
    let handled = || async {
        let (reply, answer) = tokio::sync::oneshot::channel();
        let message = AppEngineMessage::InheritedBase { reply };
        assert!(messages.send(message).await.is_ok());
        let _ = answer.await.unwrap();
    };
    let synced = async {
        handled().await;
        store_data(fresh, 1, b"synced");
        let before = roots_of(fresh, &APP);
        spoil();
        let message = AppEngineMessage::ShardSyncCompleted { synced_to_frame: 0 };
        assert!(messages.send(message).await.is_ok());
        handled().await;
        before
    };
    let before = tokio::select! {
        () = engine.run(signer) => panic!("the engine stopped"),
        before = synced => before,
    };
    (before, ready.load(std::sync::atomic::Ordering::Acquire))
}

/// Data a sync brings after a start that had nothing to seed gives the other
/// members' roots at once, not at the next start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_synced_after_an_empty_seed_has_the_other_members_roots() {
    let fresh = past_cutover();
    let [before, after] = roots_across_a_sync(&fresh, None).await;
    let empty = quil_forest::subtree_proof::EMPTY_ROOT.to_vec();
    assert_eq!(before[1..], [(); 3].map(|_| empty.clone()), "sync_setup");
    let mut expected = before.clone();
    expected[1..].fill(vec![0; 32]);
    assert_eq!(after, expected, "SYNCED-DATA-KEPT-EMPTY-TREES");
}

/// Once GLOBAL committed a frame of the shard, what a sync brought is that
/// frame's state: its roots stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_synced_past_a_committed_frame_keeps_its_roots() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let fresh = past_cutover();
    let [before, after] = roots_across_a_sync(&fresh, Some(past.global.clone())).await;
    assert_eq!(after, before, "SYNCED-ROOTS-OF-A-RUN-SHARD-CHANGED");
}

/// An archive's certified first frame of the ended session names the empty
/// trees beside the data at the base GLOBAL executed no frame past. The state
/// synced from it keeps the roots it names, at the sync's end and after a
/// restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_synced_from_an_attested_base_keeps_the_attested_roots() {
    let archive = past_cutover();
    convert(&archive);
    archive.own.set_unified_tree(true);
    store_data(&archive, 1, b"synced");
    let attested = roots_of(&archive, &APP);
    let ended = super::tests::EndedAtBase::new(APP.to_vec());

    let fresh = past_cutover();
    convert(&fresh);
    fresh.own.set_unified_tree(true);
    let master = master_store(&[]);
    let (mut engine, _base) = fresh.engine(APP.to_vec(), Some(ended.global.clone()), &master);
    assert_eq!(
        engine
            .discarded_base_roots(ended.frame_one(attested.to_vec()))
            .await
            .unwrap(),
        Some(attested.to_vec()),
        "attest_setup"
    );
    let (synced, open) = sync_into(&fresh, engine, || {}).await;
    assert_eq!((&synced, open), (&attested, true), "sync_setup");
    assert_eq!(
        roots_of(&fresh, &APP),
        attested,
        "ATTESTED-ROOTS-CHANGED: at the sync's end"
    );
    start_past_cutover(&fresh, &APP, &master);
    assert_eq!(
        roots_of(&fresh, &APP),
        attested,
        "ATTESTED-ROOTS-CHANGED: after a restart"
    );
}

/// Attested roots keep the trees they name, and no tree they name zeros for,
/// nor any beside other data than they were attested over.
#[tokio::test]
async fn a_start_drops_what_the_attested_roots_name_zeros() {
    let ended = super::tests::EndedAtBase::new(APP.to_vec());
    let master = master_store(&[(1, b"low")]);
    let trees = roots_of(&seeded_after_the_conversion(), &APP);
    let mut mixed = trees.clone();
    mixed[2] = vec![0; 32];
    let mut other = trees.clone();
    other[0] = vec![0x22; 32];
    let mut zeros = trees.clone();
    zeros[1..].fill(vec![0; 32]);
    for (case, named, expected) in [
        ("they name the trees", &trees, &trees),
        ("they name one phase zeros", &mixed, &mixed),
        ("they are of other data", &other, &zeros),
    ] {
        let fresh = seeded_after_the_conversion();
        let (mut engine, _base) = fresh.engine(APP.to_vec(), Some(ended.global.clone()), &master);
        let roots = engine
            .discarded_base_roots(ended.frame_one(named.to_vec()))
            .await;
        assert_eq!(roots.unwrap(), Some(named.to_vec()), "attest_setup");
        for start in 1..3 {
            start_past_cutover(&fresh, &APP, &master);
            assert_eq!(
                &roots_of(&fresh, &APP),
                expected,
                "ATTESTED-ZEROS-NOT-FOLLOWED: {case}, start {start}"
            );
        }
    }
}

/// A stored first frame over other data hides neither the roots attested for
/// this data nor, without those, that the first state is unknown.
#[tokio::test]
async fn a_first_frame_over_other_data_does_not_hide_the_attested_roots() {
    let ended = super::tests::EndedAtBase::new(APP.to_vec());
    let master = master_store(&[(1, b"low")]);
    let trees = roots_of(&seeded_after_the_conversion(), &APP);
    let mut zeros = trees.clone();
    zeros[1..].fill(vec![0; 32]);
    let over_other_data = |roots: &[Vec<u8>; 4]| {
        let mut roots = roots.clone();
        roots[0] = vec![0x22; 32];
        roots
    };
    for (case, framed, attested, expected) in [
        ("they name the trees", &zeros, Some(&trees), &trees),
        ("they name zeros", &trees, Some(&zeros), &zeros),
        ("there are none", &zeros, None, &trees),
    ] {
        let fresh = seeded_after_the_conversion();
        if let Some(named) = attested {
            let (mut engine, _base) =
                fresh.engine(APP.to_vec(), Some(ended.global.clone()), &master);
            let roots = engine
                .discarded_base_roots(ended.frame_one(named.to_vec()))
                .await;
            assert_eq!(roots.unwrap(), Some(named.to_vec()), "attest_setup");
        }
        store_frame_over(&fresh, 1, &over_other_data(framed));
        start_past_cutover(&fresh, &APP, &master);
        assert_eq!(
            &roots_of(&fresh, &APP),
            expected,
            "FRAME-OVER-OTHER-DATA-FOLLOWED: {case}"
        );
    }
}

/// A lost tree beside synced data keeps the gate shut, and no sync builds on
/// it: the line names what the operator does, at the periodic check and at a
/// start.
#[tokio::test]
async fn a_lost_tree_beside_the_data_names_the_operators_step() {
    let master = master_store(&[(1, b"low")]);
    let next_step = quil_forest::storage_health::damaged_state_next_step(Some(
        quil_forest::StoreRole::Worker(0),
    ));
    for at_start in [false, true] {
        let fresh = seeded_after_the_conversion();
        store_data(&fresh, 2, b"gone");
        remove_data(&fresh, 2);
        let plans = || {
            let empty = quil_forest::Forest::in_memory();
            let source = empty.shard_phase_reader(&APP, quil_forest::PHASES[1]);
            let anchor = quil_forest::SubtreeSyncAnchor::SubtreeRoot([0; 32]);
            let roots = vec![vec![0; 32]; 4];
            fresh
                .own
                .prepare_phase_sync(&source, 0, &APP, 1, &[], Some(anchor), Some(&roots))
                .is_ok()
        };
        assert!(plans(), "lost_setup: a sync builds on the tree");
        stop_a_reset_of(&fresh, 1);
        assert!(!plans(), "SYNC-BUILDS-ON-A-LOST-TREE");

        let (mut engine, _base) = fresh.engine(APP.to_vec(), None, &master);
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        engine
            .data_ready
            .store(false, std::sync::atomic::Ordering::Release);
        if at_start {
            engine.seed_from_storage_source();
        } else {
            engine.request_data_bootstrap_if_unstaged();
        }
        assert!(!ready(&engine), "GATE-OPENED-OVER-A-LOST-TREE");
        let lines = logs.lines_with(OWN_STORE_SYNC);
        assert!(
            lines.iter().any(|line| line.contains(&next_step)),
            "LOST-TREE-WITHOUT-A-STEP: at a start {at_start}: {lines:?}"
        );
        // A failure under way gets no line of its own in the next case.
        note_shard_seed(&APP, 0, &Ok(Some(0)));
    }
}

/// A consolidation that keeps failing runs again after a wait, not at each
/// call of the engine's loop.
#[tokio::test]
async fn a_failed_consolidation_waits_before_it_runs_again() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let fresh = Fresh::new();
    fresh.global_at(cutover() + 1);
    let (mut engine, _base) = fresh.engine(half(false), None, &master_store(&[]));
    let (runs, works) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(false)),
    );
    let (hook_runs, hook_works) = (runs.clone(), works.clone());
    engine.unified_cutover_hook = Some(Arc::new(move |_: &[u8], _| {
        hook_runs.fetch_add(1, Ordering::SeqCst);
        hook_works.load(Ordering::SeqCst)
    }));
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    for _ in 0..3 {
        assert!(
            !engine.maybe_flip_unified_at_cutover(),
            "CUTOVER-NOT-DEFERRED"
        );
    }
    assert_eq!(
        (
            runs.load(Ordering::SeqCst),
            logs.lines_with("unified cutover consolidation failed")
                .len()
        ),
        (1, 1),
        "CONSOLIDATED-AGAIN-AT-ONCE"
    );
    works.store(true, Ordering::SeqCst);
    *engine.cutover_failed.lock().unwrap() = std::time::Instant::now().checked_sub(CUTOVER_RETRY);
    assert!(
        engine.maybe_flip_unified_at_cutover(),
        "NOT-CONSOLIDATED-AFTER-THE-WAIT"
    );
    assert!(engine.maybe_flip_unified_at_cutover());
    assert_eq!(runs.load(Ordering::SeqCst), 2);
}

/// A consolidation that fails again names what the operator does; the first
/// failure may pass by itself.
#[tokio::test]
async fn a_consolidation_that_fails_again_names_the_operators_step() {
    let fresh = Fresh::new();
    fresh.global_at(cutover() + 1);
    let (mut engine, _base) = fresh.engine(half(false), None, &master_store(&[]));
    engine.unified_cutover_hook = Some(Arc::new(|_: &[u8], _| false));
    let next_step = quil_forest::storage_health::damaged_state_next_step(Some(
        quil_forest::StoreRole::Worker(0),
    ));
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    for _ in 0..3 {
        *engine.cutover_failed.lock().unwrap() =
            std::time::Instant::now().checked_sub(CUTOVER_RETRY);
        assert!(!engine.maybe_flip_unified_at_cutover());
    }
    let named: Vec<bool> = logs
        .lines_with("unified cutover consolidation failed")
        .iter()
        .map(|line| line.contains(&next_step))
        .collect();
    assert_eq!(
        named,
        [false, true, true],
        "REPEATED-FAILURE-WITHOUT-A-STEP"
    );
}

/// While the empty trees beside synced data cannot be dropped, the member's
/// roots are not the other members' and it does not vote. The periodic check
/// drops them once it can, and opens the gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_drop_after_a_sync_keeps_the_gate_shut_until_it_ends() {
    let fresh = past_cutover();
    convert(&fresh);
    fresh.own.set_unified_tree(true);
    let master = master_store(&[]);
    let (engine, _base) = fresh.engine(APP.to_vec(), None, &master);
    let (mut expected, open) = sync_into(&fresh, engine, || stop_a_reset_midway(&fresh)).await;
    assert!(!open, "GATE-OPENED-BY-A-FAILED-DROP");
    reset_tree(&fresh, 1);
    let (mut engine, _base) = fresh.engine(APP.to_vec(), None, &master);
    let ready = engine.data_ready.clone();
    ready.store(false, std::sync::atomic::Ordering::Release);
    engine.request_data_bootstrap_if_unstaged();
    expected[1..].fill(vec![0; 32]);
    assert_eq!(
        (
            ready.load(std::sync::atomic::Ordering::Acquire),
            roots_of(&fresh, &APP)
        ),
        (true, expected),
        "GATE-NOT-OPENED-AFTER-THE-DROP"
    );
}

/// The periodic check can find a sync's data before the sync's end is
/// handled: it opens the gate over the other members' roots only.
#[tokio::test]
async fn the_periodic_check_drops_the_empty_trees_before_it_opens_the_gate() {
    let master = master_store(&[(1, b"low")]);
    let expected = roots_seeded_before_the_conversion(&APP, &master);
    let fresh = seeded_after_the_conversion();
    let (mut engine, _base) = fresh.engine(APP.to_vec(), None, &master_store(&[]));
    let ready = engine.data_ready.clone();
    ready.store(false, std::sync::atomic::Ordering::Release);
    engine.request_data_bootstrap_if_unstaged();
    assert_eq!(
        (
            ready.load(std::sync::atomic::Ordering::Acquire),
            roots_of(&fresh, &APP)
        ),
        (true, expected),
        "GATE-OPENED-BEFORE-THE-DROP"
    );
}

/// A seed that first waited for the cutover's consolidation, then for GLOBAL's
/// view, tells of the second wait.
#[tokio::test]
async fn a_seeds_wait_after_a_failed_consolidation_is_logged() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let fresh = Fresh::new();
    fresh.global_at(cutover() + 1);
    let (global, _state) = crate::app_handoff::successor_tests::global_state();
    let master = master_store(&[(1, b"genesis")]);
    let (mut engine, _base) = fresh.engine(APP.to_vec(), Some(global), &master);
    let works = Arc::new(AtomicBool::new(false));
    let hook_works = works.clone();
    engine.unified_cutover_hook = Some(Arc::new(move |_: &[u8], _| {
        hook_works.load(Ordering::SeqCst)
    }));
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    engine.seed_from_storage_source();
    assert!(
        !fresh.own.unified_tree() && logs.lines_with("this shard's seed waits").is_empty(),
        "harness: the consolidation did not fail first"
    );
    works.store(true, Ordering::SeqCst);
    *engine.cutover_failed.lock().unwrap() = None;
    engine.seed_from_storage_source();
    engine.seed_from_storage_source();
    waits_quietly(&logs, "WAIT-AFTER-CONSOLIDATION-UNLOGGED");
}

/// Before the cutover the seed is of the whole application, in the old
/// layout, and nothing is consolidated.
#[tokio::test]
async fn a_seed_before_the_cutover_keeps_the_old_layout() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let fresh = Fresh::new();
    fresh.global_at(cutover() - 1);
    let master = master_store(&[(1, b"low"), (0x81, b"high")]);
    let (mut engine, _base) = fresh.engine(half(false), None, &master);
    let called = Arc::new(AtomicBool::new(false));
    let hook_called = called.clone();
    engine.unified_cutover_hook = Some(Arc::new(move |_: &[u8], _| {
        hook_called.store(true, Ordering::SeqCst);
        true
    }));
    engine.seed_from_storage_source();
    assert_eq!(
        (fresh.own.unified_tree(), called.load(Ordering::SeqCst)),
        (false, false),
        "CONSOLIDATED-BEFORE-THE-CUTOVER"
    );
    assert_eq!(
        (fresh.held(1), fresh.held(0x81)),
        (Some(b"low".to_vec()), Some(b"high".to_vec())),
        "NOT-SEEDED-BEFORE-THE-CUTOVER"
    );
}

/// A peer's certified frame above the tip comes while the tip waits for its
/// proofs, and the tip's execution then fails. Nothing here finalized that
/// frame, so it never executes from here: it does not keep the worker from
/// executing the tip at a later look.
#[tokio::test]
async fn a_peers_frame_above_a_failed_tip_does_not_stop_a_later_look() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let pending = quil_execution::token_intrinsic::PROOF_VERIFICATION_PENDING;
    let (mut engine, _base) = started_with_the_tip_held(&past, pending).await;
    engine.hold_gossip_frame(5, Default::default(), &[]);
    hold_the_tip(&past, Some("store write failed"));
    assert_eq!(engine.retry_proof_wait().await, None, "the wait ended");
    assert_eq!(engine.last_materialized_frame, 4, "tip_peer_setup: back");
    assert!(
        engine.received_full_frames.contains_key(&5),
        "tip_peer_setup: the frame is still held"
    );
    is_executed_at_a_later_look(&past, engine, "tip_peer_frame_does_not_block").await;
}

/// GLOBAL states no look at the tip can be answered from: one whose sync has
/// installed only some of its chunks, and one with no frame yet.
fn unready_globals() -> [(&'static str, Arc<quil_hypergraph::HypergraphCrdt>); 2] {
    let syncing = at_committed_tip(true).global;
    crate::test_support::begin_global_sync(&syncing);
    let (empty, _) = crate::app_handoff::successor_tests::global_state();
    [("syncing", syncing), ("empty", empty)]
}

/// A look refused because GLOBAL's state is not ready is neither a failure
/// to warn about nor the turn of the next five minutes.
#[tokio::test]
async fn a_look_refused_by_a_global_sync_is_made_again_once_it_ends() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    for (case, unready) in unready_globals() {
        let past = at_committed_tip(true);
        list_incomplete(&past, &[(0, &[])]);
        let (mut engine, _base) = restarted(&past);
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let now = std::time::Instant::now();
        let global = engine.global_hypergraph.replace(unready);
        let refused = engine.shut_at_tip();
        assert!(refused.is_err(), "tip_sync_setup: {case}: {refused:?}");
        engine.reopen_at_tip(now).await;
        let warned = logs.lines_with(TIP_REOPEN_FAILED);
        assert!(
            warned.is_empty(),
            "tip_sync_is_no_warning: {case}: {warned:?}"
        );
        engine.global_hypergraph = global;
        engine
            .reopen_at_tip(now + std::time::Duration::from_secs(1))
            .await;
        assert!(ready(&engine), "tip_sync_look_is_made_again: {case}");
        stop(engine).await;
    }
}

/// The same for the look at a running host.
#[tokio::test]
async fn a_look_at_a_running_host_refused_by_a_global_sync_is_made_again_once_it_ends() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    for (case, unready) in unready_globals() {
        let past = at_committed_tip(true);
        list_incomplete(&past, &[(0, &[])]);
        let (mut engine, _base) = restarted(&past);
        engine.cw_handle = Some(crate::cw_app_seams::AppConsensusCwHandle::idle_for_test());
        let now = std::time::Instant::now();
        let global = engine.global_hypergraph.replace(unready);
        assert!(!engine.host_shut_at_tip(now), "tip_sync_setup: {case}");
        engine.global_hypergraph = global;
        assert!(
            engine.host_shut_at_tip(now + std::time::Duration::from_secs(1)),
            "tip_sync_host_look_is_made_again: {case}"
        );
        stop(engine).await;
    }
}

/// The same for a sync that begins while the state here is checked, and so
/// refuses the installation after it.
#[tokio::test]
async fn an_install_refused_by_a_global_sync_that_began_meanwhile_is_tried_again() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    // The check runs beside the sync's start: one that finished first
    // installed the tip, which shows nothing here.
    for _ in 0..20 {
        let past = at_committed_tip(true);
        list_incomplete(&past, &[(0, &[])]);
        let (mut engine, _base) = restarted(&past);
        let now = std::time::Instant::now();
        tokio::join!(engine.reopen_at_tip(now), async {
            crate::test_support::begin_global_sync(&past.global)
        });
        let opened = ready(&engine);
        let due = engine
            .tip_gate
            .look_due(now + std::time::Duration::from_secs(1));
        stop(engine).await;
        if !opened {
            assert!(due, "tip_sync_refused_install_is_tried_again");
            return;
        }
    }
    panic!("tip_sync_install_setup: no sync began during a check");
}

/// A GLOBAL state whose committed frame does not decode: a read failure, and
/// no wait.
fn unreadable_global() -> Arc<quil_hypergraph::HypergraphCrdt> {
    use quil_execution::global_intrinsic::handoff::CommittedView;
    let (global, _) = crate::app_handoff::successor_tests::global_state();
    global
        .commit_with_frame_cursor_and_records(
            1,
            b"tip_restart_tests/cursor",
            &[(
                quil_store::encoding::global_materialized_cursor_key(),
                vec![1, 2, 3],
            )],
        )
        .unwrap();
    let error = CommittedView::capture(&global)
        .err()
        .expect("tip_sync_setup: unreadable");
    assert!(
        error.to_string().contains("corrupt"),
        "tip_sync_setup: no wait: {error}"
    );
    global
}

/// A worker restarted on `past` while the re-anchor of its tip is owed, its
/// state the one the tip names and the tip installable again.
async fn restarted_owing(past: &PastFence) -> (AppConsensusEngine, tempfile::TempDir) {
    let (engine, base, right) = refused_after_the_check(past).await;
    stop(engine).await;
    drop(base);
    store_below_the_tip(past, right);
    let (mut engine, base) = restarted(past);
    assert!(
        engine.recorded_reanchor().unwrap().is_some(),
        "tip_owed_setup: owed"
    );
    (engine, base)
}

/// A worker restarted on `past` without its data, which owes the tip's
/// installation, and whose data has come since: no installation was refused.
async fn restarted_with_its_data_come(past: &PastFence) -> (AppConsensusEngine, tempfile::TempDir) {
    lose_its_blob(past);
    let (mut engine, base) = restarted(past);
    let refused = start(&mut engine).await;
    assert!(
        refused.is_err() && engine.fence_reanchor.owed().is_some(),
        "tip_download_setup: owed"
    );
    download_its_blob(past);
    (engine, base)
}

/// Whether the end of a GLOBAL sync makes the start after `refused` due.
fn is_woken_by_a_syncs_end(engine: &AppConsensusEngine, refused: &QuilError) -> bool {
    let now = std::time::Instant::now();
    let mut pace = StartPace::default();
    pace.refused(
        now,
        4,
        paced_start_wait(refused, &engine.start_context, false),
    );
    pace.global_sync_installed();
    pace.due(now, 4, || 0)
}

const APPLIES_UNKNOWN: &str = "could not tell whether the shard re-anchor still applies";
const EVICTED_UNKNOWN: &str = "could not check whether this worker evicted";
const MISMATCH_UNRECORDED: &str = "could not record a re-anchor after a persistent archive replay";
const INSTALL_REJECTED: &str = "archive sync completion rejected";

/// A start with a re-anchor owed, refused because GLOBAL's state is not
/// ready: nothing is warned, no attempt is asked of an archive, and the end
/// of the sync wakes the start that opens the gate from here.
#[tokio::test]
async fn a_start_owing_a_reanchor_refused_by_a_global_sync_is_woken_by_its_end() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    for (case, unready) in unready_globals() {
        let past = at_committed_tip(true);
        let (mut engine, _base) = restarted_owing(&past).await;
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let global = engine.global_hypergraph.replace(unready);
        let refused = start(&mut engine).await.unwrap_err();
        assert!(
            refused.to_string().contains(REANCHOR_IN_PROGRESS),
            "tip_owed_setup: {case}: {refused}"
        );
        assert!(
            is_woken_by_a_syncs_end(&engine, &refused),
            "tip_owed_start_is_woken: {case}"
        );
        // The check of the re-anchor alone, as when no look was due.
        engine.start_context = StartContext::default();
        let refused = engine.rewind_past_fence().unwrap_err();
        assert!(
            is_woken_by_a_syncs_end(&engine, &refused),
            "tip_owed_check_is_woken: {case}: {refused}"
        );
        let warned = logs.lines_with(APPLIES_UNKNOWN);
        assert!(
            warned.is_empty(),
            "tip_owed_sync_is_no_warning: {case}: {warned:?}"
        );
        assert!(
            engine.fence_reanchor.requested.is_none(),
            "tip_owed_sync_takes_no_attempt: {case}"
        );
        engine.global_hypergraph = global;
        let started = start(&mut engine).await;
        assert!(ready(&engine), "tip_owed_start: {case}: {started:?}");
        assert!(engine.fence_reanchor.owed().is_none(), "nothing is owed");
        stop(engine).await;
    }
}

/// The sync may end between the look at the tip and the check of the
/// re-anchor, which then finds GLOBAL's state: the end wakes that start too.
/// One that waits only for an archive keeps its pace.
#[tokio::test]
async fn a_sync_that_ends_within_a_start_wakes_the_next_one() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let (mut engine, _base) = restarted_owing(&past).await;
    let syncing = unready_globals()[0].1.clone();
    let global = engine.global_hypergraph.replace(syncing);
    engine.reopen_at_tip(std::time::Instant::now()).await;
    engine.global_hypergraph = global;
    let refused = engine.rewind_past_fence().unwrap_err();
    assert!(
        is_woken_by_a_syncs_end(&engine, &refused),
        "tip_owed_sync_ended_meanwhile: {refused}"
    );
    engine.start_context = StartContext::default();
    let refused = engine.rewind_past_fence().unwrap_err();
    assert!(
        refused.to_string().contains(REANCHOR_IN_PROGRESS)
            && !is_woken_by_a_syncs_end(&engine, &refused),
        "tip_owed_archive_wait_keeps_its_pace: {refused}"
    );
    stop(engine).await;
}

/// A replay mismatch that would re-anchor the shard while GLOBAL's state is
/// not ready: the next failure is considered again, and nothing is warned.
#[tokio::test]
async fn a_replay_mismatch_during_a_global_sync_is_considered_at_the_next_failure() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    for (case, unready) in unready_globals() {
        let past = at_committed_tip(true);
        let (mut engine, _base) = restarted(&past);
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        past.shard
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&past.filter, 3))
            .unwrap();
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let now = std::time::Instant::now();
        let global = engine.global_hypergraph.replace(unready);
        engine.note_replay_mismatch(4, 0, now, true);
        let warned = logs.lines_with(MISMATCH_UNRECORDED);
        assert!(
            warned.is_empty(),
            "mismatch_sync_is_no_warning: {case}: {warned:?}"
        );
        engine.global_hypergraph = global;
        engine.note_replay_mismatch(4, 0, now + std::time::Duration::from_secs(1), true);
        assert!(
            engine.recorded_reanchor().unwrap().is_some(),
            "mismatch_is_considered_again: {case}"
        );
        stop(engine).await;
    }
}

/// Record `past`'s shard as dropped by an eviction at its cursor, as a pass
/// before `engine` was built does.
fn evict(past: &PastFence, engine: &mut AppConsensusEngine) {
    let txn = past.clock.new_transaction(false).unwrap();
    txn.set(
        &quil_store::encoding::app_lineage_dropped_key(&past.filter),
        &4u64.to_be_bytes(),
    )
    .unwrap();
    txn.commit().unwrap();
    engine.lineage_record_absent = false;
}

/// The check for an evicted lineage that a start could not make because
/// GLOBAL's state was not ready is made again without one, and nothing is
/// warned.
#[tokio::test]
async fn an_evicted_check_refused_by_a_global_sync_is_made_again() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    for (case, unready) in unready_globals() {
        let past = at_committed_tip(true);
        let (mut engine, _base) = restarted(&past);
        evict(&past, &mut engine);
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let global = engine.global_hypergraph.replace(unready);
        let refused = start(&mut engine).await;
        assert!(
            refused.is_err() && !ready(&engine),
            "evicted_setup: {case}: {refused:?}"
        );
        let warned = logs.lines_with(EVICTED_UNKNOWN);
        assert!(
            warned.is_empty(),
            "evicted_sync_is_no_warning: {case}: {warned:?}"
        );
        engine.global_hypergraph = global;
        engine.cleanup_tick(std::time::Instant::now()).await;
        assert!(
            engine.fence_reanchor.owed().is_some(),
            "evicted_check_is_made_again: {case}"
        );
        stop(engine).await;
    }
}

/// An archive's copy of the tip whose installation GLOBAL's state is not
/// ready for is not refused, and is installed once it is.
#[tokio::test]
async fn an_installation_during_a_global_sync_is_not_refused() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    for (case, unready) in unready_globals() {
        let past = at_committed_tip(true);
        let (tip, before) = (frame(&past, 4), frame(&past, 3));
        let (mut engine, _base) = restarted_with_its_data_come(&past).await;
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let global = engine.global_hypergraph.replace(unready);
        let installed = engine
            .install_archive_bootstrap(tip.clone(), Some(before.clone()))
            .await;
        assert!(!installed, "install_sync_setup: {case}");
        let warned = logs.lines_with(INSTALL_REJECTED);
        assert!(
            warned.is_empty(),
            "install_sync_is_no_warning: {case}: {warned:?}"
        );
        assert!(
            engine.fence_reanchor.refusal.is_none(),
            "install_sync_is_no_refusal: {case}"
        );
        engine.global_hypergraph = global;
        assert!(
            engine.install_archive_bootstrap(tip, Some(before)).await,
            "install_sync_later: {case}"
        );
        assert!(ready(&engine), "install_sync_opens_the_gate: {case}");
        stop(engine).await;
    }
}

/// GLOBAL state that cannot be read is no wait: each of these checks warns
/// about it, and none opens the gate.
#[tokio::test]
async fn global_state_that_cannot_be_read_is_warned_about_on_every_path() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let warned = |logs: &CapturedLogs, text: &str, path: &str| {
        let lines = logs.lines_with(text);
        assert!(
            lines.len() == 1 && lines[0].contains("WARN"),
            "real_error_warns: {path}: {lines:?}"
        );
    };
    let now = std::time::Instant::now();

    // First: a process warns of refused installations once in ten minutes,
    // and the setup of the next part has one.
    let past = at_committed_tip(true);
    let (tip, before) = (frame(&past, 4), frame(&past, 3));
    let (mut engine, _base) = restarted_with_its_data_come(&past).await;
    engine.global_hypergraph = Some(unreadable_global());
    {
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        assert!(!engine.install_archive_bootstrap(tip, Some(before)).await);
        warned(&logs, INSTALL_REJECTED, "the installation");
    }
    assert!(
        engine.fence_reanchor.refusal.is_some(),
        "real_error_is_a_refusal"
    );
    assert!(!ready(&engine), "nothing was installed");
    stop(engine).await;

    let past = at_committed_tip(true);
    let (mut engine, _base) = restarted_owing(&past).await;
    engine.global_hypergraph = Some(unreadable_global());
    {
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        engine.reopen_at_tip(now).await;
        warned(&logs, TIP_REOPEN_FAILED, "the look");
        let refused = engine.rewind_past_fence().unwrap_err();
        warned(&logs, APPLIES_UNKNOWN, "the re-anchor");
        assert!(
            engine.fence_reanchor.requested.is_some()
                && !is_woken_by_a_syncs_end(&engine, &refused),
            "real_error_asks_an_archive: {refused}"
        );
    }
    assert!(!ready(&engine), "nothing was installed");
    stop(engine).await;

    // Without a re-anchor owed.
    let past = at_committed_tip(true);
    let (mut engine, _base) = restarted(&past);
    engine.global_hypergraph = Some(unreadable_global());
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    engine.note_replay_mismatch(5, 0, now, true);
    warned(&logs, MISMATCH_UNRECORDED, "the replay mismatch");
    assert!(
        engine.replay_mismatch.considered.is_some(),
        "real_error_uses_the_turn: the replay mismatch"
    );
    evict(&past, &mut engine);
    let _ = engine.check_evicted_lineage(now);
    warned(&logs, EVICTED_UNKNOWN, "the evicted lineage");
    stop(engine).await;
}

/// GLOBAL state that stays not ready is reported, at the pace of any other
/// failure of these checks.
#[tokio::test]
async fn global_state_that_never_becomes_ready_is_warned_about() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let overdue = std::time::Instant::now() - GLOBAL_WAIT_OVERDUE;
    for (case, unready) in unready_globals() {
        let past = at_committed_tip(true);
        let (mut engine, _base) = restarted_owing(&past).await;
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        engine.global_hypergraph = Some(unready.clone());
        engine.fence_reanchor.global_wait = Some(overdue);
        for _ in 0..2 {
            assert!(engine.rewind_past_fence().is_err());
        }
        let lines = logs.lines_with(APPLIES_UNKNOWN);
        assert_eq!(lines.len(), 1, "overdue_reanchor_warns: {case}: {lines:?}");
        stop(engine).await;

        let past = at_committed_tip(true);
        let (mut engine, _base) = restarted(&past);
        engine.global_hypergraph = Some(unready);
        evict(&past, &mut engine);
        engine.fence_reanchor.global_wait = Some(overdue);
        for _ in 0..2 {
            let waits = engine.check_evicted_lineage(std::time::Instant::now());
            assert!(waits.is_err(), "overdue_evicted_still_waits: {case}");
        }
        let lines = logs.lines_with(EVICTED_UNKNOWN);
        assert_eq!(lines.len(), 1, "overdue_evicted_warns: {case}: {lines:?}");
        stop(engine).await;
    }
}

/// The look at a running host repeats while GLOBAL's state is not ready: ten
/// minutes of that are warned about, then every half hour. A wait that ended
/// is not added to the next one.
#[tokio::test]
async fn a_running_hosts_look_that_waits_ten_minutes_for_globals_state_is_warned_about() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let waits = "check of its shard's committed tip still waits for GLOBAL's state";
    for (case, unready) in unready_globals() {
        let past = at_committed_tip(true);
        list_incomplete(&past, &[(0, &[])]);
        let (mut engine, _base) = restarted(&past);
        engine.cw_handle = Some(crate::cw_app_seams::AppConsensusCwHandle::idle_for_test());
        let start = std::time::Instant::now();
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let look = |engine: &mut AppConsensusEngine, minutes: u64, warned: usize, why: &str| {
            let now = start + std::time::Duration::from_secs(60 * minutes);
            engine.host_shut_at_tip(now);
            let lines = logs.lines_with(waits);
            assert!(
                lines.len() == warned && lines.iter().all(|line| line.contains("WARN")),
                "{why}: {case}, minute {minutes}: {lines:?}"
            );
        };
        let global = engine.global_hypergraph.replace(unready.clone());
        look(&mut engine, 0, 0, "host_wait_is_expected");
        look(&mut engine, 9, 0, "host_wait_is_expected");
        look(&mut engine, 10, 1, "host_wait_overdue_warns");
        look(&mut engine, 11, 1, "host_wait_is_bounded");
        look(&mut engine, 40, 2, "host_wait_repeats");
        engine.global_hypergraph = global;
        look(&mut engine, 41, 2, "host_wait_ended");
        engine.global_hypergraph = Some(unready);
        look(&mut engine, 80, 2, "host_wait_starts_anew");
        // The gate opened by itself, and shut again.
        let gate = engine.data_ready.clone();
        gate.store(true, std::sync::atomic::Ordering::Release);
        look(&mut engine, 81, 2, "host_wait_ended");
        gate.store(false, std::sync::atomic::Ordering::Release);
        look(&mut engine, 95, 2, "host_wait_starts_anew");
        stop(engine).await;
    }
}

/// An owed re-anchor's attempt as the shard sync makes it, whose question
/// for GLOBAL's committed frame was answered with `tip`.
struct Attempt {
    tip: std::sync::Mutex<Option<Result<Option<u64>>>>,
    failed: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl crate::prover_tree_syncer::ShardRecoveryTarget for Attempt {
    fn materialized(&self) -> u64 {
        4
    }
    async fn replay(
        &self,
        _: quil_types::proto::global::AppShardFrame,
        _: Vec<quil_types::proto::global::AppShardFrame>,
    ) -> Result<u64> {
        unreachable!("nothing to replay")
    }
    async fn validate(
        &self,
        _: quil_types::proto::global::AppShardFrame,
        _: Option<quil_types::proto::global::AppShardFrame>,
    ) -> Result<bool> {
        unreachable!("no anchor")
    }
    async fn install(
        &self,
        _: quil_types::proto::global::AppShardFrame,
        _: Option<quil_types::proto::global::AppShardFrame>,
    ) -> Result<()> {
        unreachable!("no anchor")
    }
    fn inherited(&self) {
        unreachable!("no anchor")
    }
    async fn reanchor_fence(&self) -> crate::prover_tree_syncer::ReanchorAttempt {
        crate::prover_tree_syncer::ReanchorAttempt::Take(4)
    }
    async fn reanchor_tip(&self) -> Result<Option<u64>> {
        self.tip.lock().unwrap().take().expect("asked once")
    }
    fn reanchor_failed(&self, reason: String) {
        self.failed.lock().unwrap().push(reason);
    }
}

/// An archive no attempt here gets to ask.
struct NoArchive;

#[async_trait::async_trait]
impl crate::prover_tree_syncer::ProverTreeSyncer for NoArchive {
    async fn sync_prover_tree(&self, _: &[Vec<u8>]) -> Result<bool> {
        unreachable!("no anchor")
    }
    async fn get_app_shard_frame(
        &self,
        _: &[u8],
        _: u64,
    ) -> Result<Option<quil_types::proto::global::AppShardFrame>> {
        unreachable!("no anchor")
    }
    async fn sync_shard_tree(&self, _: &[u8], _: &[Vec<u8>]) -> Result<bool> {
        unreachable!("no anchor")
    }
}

/// An attempt that could not read GLOBAL's committed frame, and whose end is
/// handled only after GLOBAL's state became ready, is still no failure. One
/// that found no session is.
#[tokio::test]
async fn a_reanchor_attempt_whose_global_sync_ended_since_is_given_back() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let [syncing, empty] = unready_globals();
    for (case, unready, failures) in [
        (syncing.0, Some(syncing.1), 0),
        (empty.0, Some(empty.1), 0),
        ("no GLOBAL view", None, 1),
    ] {
        let past = at_committed_tip(true);
        let (mut engine, _base) = restarted_owing(&past).await;
        let logs = CapturedLogs::default();
        let _guard = logs.install();
        let now = std::time::Instant::now();
        engine.request_fence_reanchor(now);
        assert!(engine.fence_reanchor.take_attempt(now), "withheld_setup");
        let global = std::mem::replace(&mut engine.global_hypergraph, unready);
        let target = Attempt {
            tip: std::sync::Mutex::new(Some(engine.reanchor_tip())),
            failed: Default::default(),
        };
        engine.global_hypergraph = global;
        let result = crate::prover_tree_syncer::recover_shard_from_latest(
            &NoArchive,
            &past.filter,
            None,
            &target,
            &[],
            None,
        )
        .await;
        let failed = target.failed.lock().unwrap().clone();
        assert_eq!(failed.len(), 1, "withheld_setup: {case}: {result:?}");
        engine.end_failed_reanchor(&failed[0], now);
        assert_eq!(
            engine.fence_reanchor.failures, failures,
            "withheld_tip_is_no_failure: {case}: {failed:?}"
        );
        let warned = logs.lines_with("last_refusal_age_secs");
        assert_eq!(
            warned.len(),
            failures as usize,
            "withheld_tip_is_no_warning: {case}: {warned:?}"
        );
        stop(engine).await;
    }
}

/// Attempts that keep ending in a wait for GLOBAL's state are warned about
/// after ten minutes, then every half hour, with their count. An attempt
/// that ended otherwise starts the count again.
#[tokio::test]
async fn reanchor_attempts_given_back_again_and_again_are_warned_about() {
    use quil_execution::global_intrinsic::handoff::GLOBAL_SYNC_IN_PROGRESS;
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let (mut engine, _base) = restarted_owing(&past).await;
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let start = std::time::Instant::now();
    let give_back = |engine: &mut AppConsensusEngine, minutes: u64, warned: usize, why: &str| {
        let now = start + std::time::Duration::from_secs(60 * minutes);
        engine.end_failed_reanchor(GLOBAL_SYNC_IN_PROGRESS, now);
        let lines = logs.lines_with(REANCHOR_KEEPS_WAITING);
        assert_eq!(lines.len(), warned, "{why}: minute {minutes}: {lines:?}");
        lines
    };
    give_back(&mut engine, 0, 0, "given_back_once_is_expected");
    give_back(&mut engine, 5, 0, "given_back_early_is_expected");
    let lines = give_back(&mut engine, 10, 1, "given_back_again_warns");
    assert!(
        lines[0].contains("WARN") && lines[0].contains("attempts=3"),
        "given_back_is_counted: {lines:?}"
    );
    give_back(&mut engine, 15, 1, "given_back_is_bounded");
    give_back(&mut engine, 40, 2, "given_back_repeats");
    engine.end_failed_reanchor(crate::prover_tree_syncer::REANCHOR_UNAVAILABLE, start);
    give_back(&mut engine, 80, 2, "given_back_starts_anew");
    stop(engine).await;
}

/// The sync of a re-anchor may end, for GLOBAL's state or otherwise, after
/// the re-anchor is no longer owed. That end is none of the next
/// re-anchor's: its own first wait is expected, and it has not failed yet.
#[tokio::test]
async fn an_attempt_that_ends_with_no_reanchor_owed_is_not_counted() {
    use crate::prover_tree_syncer::REANCHOR_UNAVAILABLE;
    use quil_execution::global_intrinsic::handoff::GLOBAL_SYNC_IN_PROGRESS;
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let (mut engine, _base) = restarted_owing(&past).await;
    let owed = engine.fence_reanchor.marker;
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let start = std::time::Instant::now();
    engine.request_fence_reanchor(start);
    assert!(engine.fence_reanchor.take_attempt(start), "unowed_setup");
    engine.finish_reanchor(start);
    engine.end_failed_reanchor(GLOBAL_SYNC_IN_PROGRESS, start);

    engine.fence_reanchor.marker = owed;
    let later = start + GLOBAL_WAIT_OVERDUE;
    engine.end_failed_reanchor(GLOBAL_SYNC_IN_PROGRESS, later);
    let lines = logs.lines_with(REANCHOR_KEEPS_WAITING);
    assert!(lines.is_empty(), "unowed_is_not_given_back: {lines:?}");
    // The wait of the re-anchor owed now is still warned about.
    engine.end_failed_reanchor(GLOBAL_SYNC_IN_PROGRESS, later + GLOBAL_WAIT_OVERDUE);
    let lines = logs.lines_with(REANCHOR_KEEPS_WAITING);
    assert!(
        lines.len() == 1 && lines[0].contains("attempts=2"),
        "owed_is_given_back: {lines:?}"
    );

    engine.finish_reanchor(later);
    engine.end_failed_reanchor(REANCHOR_UNAVAILABLE, later);
    assert_eq!(engine.fence_reanchor.failures, 0, "unowed_is_no_failure");
    stop(engine).await;
}

/// An attempt of the owed re-anchor that only a GLOBAL sync kept from its
/// anchor counts as no failure and is asked for again at once; one an
/// archive failed keeps its interval.
#[tokio::test]
async fn a_reanchor_attempt_ended_by_a_global_sync_is_given_back() {
    use crate::prover_tree_syncer::REANCHOR_UNAVAILABLE;
    use quil_execution::global_intrinsic::handoff::GLOBAL_SYNC_IN_PROGRESS;
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = at_committed_tip(true);
    let (mut engine, _base) = restarted_owing(&past).await;
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let now = std::time::Instant::now();
    let attempt = |engine: &mut AppConsensusEngine| {
        engine.request_fence_reanchor(now);
        assert!(
            engine.fence_reanchor.take_attempt(now),
            "attempt_is_given_back"
        );
    };
    let installing = format!("re-anchor installation on this node: {GLOBAL_SYNC_IN_PROGRESS}");
    for reason in [GLOBAL_SYNC_IN_PROGRESS, installing.as_str()] {
        attempt(&mut engine);
        engine.end_failed_reanchor(reason, now);
        assert_eq!(
            engine.fence_reanchor.failures, 0,
            "attempt_is_no_failure: {reason}"
        );
    }
    // A field of the line about a waiting re-anchor alone.
    let waits = "last_refusal_age_secs";
    let warned = logs.lines_with(waits);
    assert!(warned.is_empty(), "attempt_is_no_warning: {warned:?}");
    attempt(&mut engine);
    engine.end_failed_reanchor(REANCHOR_UNAVAILABLE, now);
    assert_eq!(engine.fence_reanchor.failures, 1, "attempt_failed_counts");
    assert!(
        !logs.lines_with(waits).is_empty(),
        "attempt_failed_is_warned_about"
    );
    assert!(engine.fence_reanchor.due(now).is_none(), "it is paced");
    stop(engine).await;
}
