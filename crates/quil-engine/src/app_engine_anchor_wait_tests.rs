//! Finalized shard frames this worker had not verified that wait for the
//! GLOBAL frame they anchor to: what is held, fetched and logged.
use super::anchor_wait_repro_tests::{
    anchored, anchored_with_requests_root, build, global, produced,
};
use super::*;
use crate::outage::test_logs::CapturedLogs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// A frame failing validation for anything but a missing GLOBAL frame is
/// dropped as before, with its warn, and nothing waits.
#[tokio::test]
async fn a_frame_failing_for_another_reason_is_still_dropped() {
    let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
    clock.seed_frame(global(99));
    let (mut engine, _handle, mut received) = build(clock.clone());
    engine.frame_validator();
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mut frame: quil_types::proto::global::AppShardFrame =
        prost::Message::decode(anchored(5, 99).as_slice()).unwrap();
    frame.header.as_mut().unwrap().output[0] ^= 1;
    engine
        .handle_cw_finalized_frame(
            &prost::Message::encode_to_vec(&frame),
            &[],
            false,
            Vec::new(),
        )
        .await;
    assert_eq!(
        engine.anchor_waits.waiting(),
        0,
        "anchor_wait_mismatch_held: a mismatching frame does not wait"
    );
    println!("REACH anchor_wait");
    assert_eq!(produced(&mut received), Vec::<u64>::new());
    let dropped = logs.lines_with("dropped a finalized shard frame this worker had not verified");
    assert_eq!(
        dropped.len(),
        1,
        "anchor_wait_mismatch_unlogged: {dropped:?}"
    );
    assert!(
        logs.lines_with("holding finalized shard frames").is_empty(),
        "anchor_wait_mismatch_held"
    );
}

/// A frame missing its GLOBAL frame logs the wait's start once, a summary
/// per interval naming why this node's GLOBAL view lags, then the end; never
/// a warn per frame.
#[tokio::test]
async fn a_missing_anchor_logs_its_start_summaries_and_end() {
    let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
    clock.seed_frame(global(99));
    let (mut engine, _handle, mut received) = build(clock.clone());
    engine.frame_validator();
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    for number in [5, 6] {
        engine
            .handle_cw_finalized_frame(&anchored(number, 100), &[], false, Vec::new())
            .await;
    }
    println!("REACH anchor_wait");
    let started = logs.lines_with("holding finalized shard frames");
    assert_eq!(started.len(), 1, "anchor_wait_no_start: {started:?}");
    for field in [
        "frame=5",
        "anchor=100",
        "latest_global=99",
        "1 frames behind",
    ] {
        assert!(
            started[0].contains(field),
            "anchor_wait_start_{field}: {}",
            started[0]
        );
    }
    assert_eq!(
        logs.lines_with("dropped a finalized shard frame"),
        Vec::<String>::new(),
        "anchor_wait_warn_per_frame"
    );
    let start = Instant::now();
    engine.log_anchor_waits(start);
    assert_eq!(logs.lines_with("still wait for the GLOBAL frame").len(), 0);
    engine.log_anchor_waits(start + Duration::from_secs(61));
    let summary = logs.lines_with("still wait for the GLOBAL frame");
    assert_eq!(summary.len(), 1, "anchor_wait_no_summary: {summary:?}");
    for field in [
        " WARN ",
        "waiting=2",
        "first_frame=5",
        "last_frame=6",
        "first_anchor=100",
        "last_anchor=100",
        "latest_global=99",
        "1 frames behind the anchor",
    ] {
        assert!(
            summary[0].contains(field),
            "anchor_wait_summary_{field}: {}",
            summary[0]
        );
    }
    clock.seed_frame(global(100));
    engine
        .resume_anchor_waits(start + Duration::from_secs(62))
        .await;
    assert_eq!(
        produced(&mut received),
        vec![5, 6],
        "anchor_wait_not_resumed"
    );
    engine.log_anchor_waits(start + Duration::from_secs(122));
    let ended = logs.lines_with("no finalized shard frame waits");
    assert_eq!(ended.len(), 1, "anchor_wait_no_end: {ended:?}");
    for field in [" INFO ", "resumed=2", "dropped=0", "latest_global=100"] {
        assert!(
            ended[0].contains(field),
            "anchor_wait_end_{field}: {}",
            ended[0]
        );
    }
}

/// An execution manager over an in-memory store, so frames materialize.
fn test_manager(
    clock: Arc<quil_store::testing::InMemoryClockStore>,
) -> Arc<quil_execution::ExecutionEngineManager> {
    let rocks = quil_store::RocksDb::open_in_memory().unwrap();
    let prover = Arc::new(quil_types::crypto::NoopInclusionProver);
    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        Arc::new(quil_store::RocksHypergraphStore::new(rocks.inner())),
        prover.clone(),
    ));
    crdt.set_forest(quil_forest::Forest::with_namespace(
        rocks.inner(),
        quil_store::FOREST_NAMESPACE,
    ));
    let crypto = quil_execution::testing::NoopExecutionCrypto::new();
    Arc::new(quil_execution::ExecutionEngineManager::new(
        prover,
        crypto.key_manager,
        crdt,
        crypto.circuit_compiler,
        clock,
        Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
        false,
    ))
}

/// A recovery attempt that failed for the GLOBAL frame held frames wait for
/// stops being this worker's last word once they resume: the health
/// condition `recovery_failing` (a last error newer than the last outcome)
/// ends with the wait, as after a recovery that caught the worker up. A
/// resume with no failure standing leaves the archive's outcome shown.
#[tokio::test]
async fn a_resumed_wait_ends_a_failed_recovery_for_its_global_frame() {
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
    clock.seed_frame(global(99));
    let (mut engine, _handle, mut received) = build(clock.clone());
    engine.frame_validator();
    engine.execution_engine = Some(test_manager(clock.clone()));
    engine.set_materialized_frame(4);
    let (execution, filter) = (engine.execution.clone(), engine.filter.clone());
    let _ = execution
        .recovering(&filter, async {
            Err(QuilError::ExecutionUnavailable(
                "storage frame: anchored global frame 100 unavailable (latest local global \
                 frame: 99)"
                    .into(),
            ))
        })
        .await;
    // A frame with no requests, committing to their root as a worker with
    // an execution engine checks it, so it materializes.
    let address = engine.app_address.clone();
    let empty = |number, anchor| {
        let root = compute_requests_root(&[], &address, number, None, None, false).unwrap();
        anchored_with_requests_root(number, anchor, root)
    };
    let failing = |engine: &AppConsensusEngine| {
        let r = engine.execution.snapshot().recovery.unwrap_or_default();
        (
            r.last_error_unix_ms > r.last_outcome_unix_ms,
            r.last_outcome,
        )
    };
    assert!(failing(&engine).0, "the failed attempt stands");
    engine
        .handle_cw_finalized_frame(&empty(5, 100), &[], false, Vec::new())
        .await;
    assert_eq!(engine.anchor_waits.waiting(), 1);
    clock.seed_frame(global(100));
    engine.resume_anchor_waits(Instant::now()).await;
    println!("REACH anchor_wait");
    assert_eq!(
        produced(&mut received),
        vec![5],
        "anchor_wait_not_resumed: {:?}",
        logs.lines_with("")
    );
    assert_eq!(engine.last_materialized_frame, 5, "anchor_wait_not_applied");
    let (still, outcome) = failing(&engine);
    assert!(
        !still,
        "anchor_wait_resume_keeps_recovery_failing: {outcome:?}"
    );
    assert_eq!(outcome, "resumed held finalized frames 5 to 5");

    // No failure standing: the resume records nothing.
    engine
        .handle_cw_finalized_frame(&empty(6, 101), &[], false, Vec::new())
        .await;
    clock.seed_frame(global(101));
    engine.resume_anchor_waits(Instant::now()).await;
    assert_eq!(produced(&mut received), vec![6]);
    assert_eq!(
        failing(&engine).1,
        "resumed held finalized frames 5 to 5",
        "anchor_wait_resume_overwrites_outcome"
    );
}

/// A GLOBAL frame below this worker's GLOBAL head is fetched once from its
/// master, and the frames waiting for it resume.
#[tokio::test]
async fn a_missing_anchor_below_the_head_is_fetched_from_the_master() {
    let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
    clock.seed_frame(global(99));
    clock.seed_frame(global(101));
    let asks = Arc::new(AtomicUsize::new(0));
    let source: crate::global_anchor::GlobalAnchorSource = {
        let asks = asks.clone();
        Arc::new(move |number| {
            asks.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok::<_, QuilError>(global(number)) })
        })
    };
    let (engine, _handle, mut received) = build(clock.clone());
    let mut engine = engine.with_global_anchor_source(Some(source));
    engine.frame_validator();
    for number in [5, 6] {
        engine
            .handle_cw_finalized_frame(&anchored(number, 100), &[], false, Vec::new())
            .await;
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        while clock.get_global_clock_frame(100).is_err() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("anchor_wait_hole_not_fetched");
    println!("REACH anchor_wait");
    assert_eq!(asks.load(Ordering::SeqCst), 1, "anchor_wait_fetch_repeated");
    engine.resume_anchor_waits(Instant::now()).await;
    let mut frames = produced(&mut received);
    frames.sort_unstable();
    assert_eq!(frames, vec![5, 6], "anchor_wait_hole_not_resumed");
}

/// A frame held for its GLOBAL frame before a re-anchor rebases the shard
/// below it is dropped with the rest of the chain above the new cursor; it
/// never resumes above the rebased cursor once its GLOBAL frame arrives.
#[tokio::test]
async fn a_frame_held_before_a_rebase_does_not_resume_above_the_rebased_cursor() {
    let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
    clock.seed_frame(global(99));
    let (mut engine, _handle, mut received) = build(clock.clone());
    engine.frame_validator();
    engine
        .handle_cw_finalized_frame(&anchored(5, 100), &[], false, Vec::new())
        .await;
    assert_eq!(engine.anchor_waits.waiting(), 1, "anchor_wait_setup");
    engine.execution_engine = Some(test_manager(clock.clone()));
    let base = tempfile::tempdir().unwrap();
    engine.cw_storage_base = Some(base.path().to_path_buf());
    let marker = crate::app_handoff::ReanchorMarker {
        generation: 1,
        fence: 2,
        from_cursor: 4,
        head: None,
    };
    let predecessor: quil_types::proto::global::AppShardFrame =
        prost::Message::decode(anchored(2, 99).as_slice()).unwrap();
    engine
        .rebase_for_reanchor(&marker, 3, Some(&predecessor))
        .unwrap();
    engine.execution_engine = None;
    println!("REACH anchor_wait");
    assert_eq!(
        engine.last_materialized_frame, 2,
        "anchor_wait_setup_cursor"
    );
    assert_eq!(
        engine.anchor_waits.waiting(),
        0,
        "anchor_wait_kept_past_rebase: a held frame is dropped with the chain"
    );
    clock.seed_frame(global(100));
    engine.resume_anchor_waits(Instant::now()).await;
    assert_eq!(
        produced(&mut received),
        Vec::<u64>::new(),
        "anchor_wait_kept_past_rebase: nothing resumes above the rebased cursor"
    );
}

/// A wait's summary is info while its frames wait less than
/// [`crate::anchor_waits::WARN_AFTER`] and none was dropped, the expected
/// wait for a GLOBAL frame on its way; it warns once a frame waited that
/// long, and when the interval dropped a frame.
#[tokio::test]
async fn a_wait_summary_warns_only_once_a_frame_waited_a_minute_or_was_dropped() {
    let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
    clock.seed_frame(global(99));
    let (mut engine, _handle, _received) = build(clock.clone());
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let start = Instant::now();
    let at = |secs: u64| start + Duration::from_secs(secs);
    let hold = |engine: &mut AppConsensusEngine, number: u64, anchor: u64, secs: u64| {
        engine
            .anchor_waits
            .hold(number, anchor, Vec::new(), Vec::new(), Vec::new(), at(secs))
    };
    hold(&mut engine, 5, 100, 0);
    engine
        .anchor_waits
        .take_due(0, at(50), |anchor| anchor == 100);
    hold(&mut engine, 6, 101, 55);
    engine.log_anchor_waits(at(61));
    println!("REACH anchor_wait");
    let summaries = || logs.lines_with("still wait for the GLOBAL frame");
    assert_eq!(summaries().len(), 1, "anchor_wait_no_summary");
    assert!(
        summaries()[0].contains(" INFO ") && summaries()[0].contains("longest_secs=6"),
        "anchor_wait_summary_warned_early: {}",
        summaries()[0]
    );
    engine.log_anchor_waits(at(121));
    assert!(
        summaries()[1].contains(" WARN ") && summaries()[1].contains("longest_secs=66"),
        "anchor_wait_summary_quiet_after_a_minute: {}",
        summaries()[1]
    );
    engine.anchor_waits.clear();
    hold(&mut engine, 7, 102, 170);
    engine.log_anchor_waits(at(181));
    assert!(
        summaries()[2].contains(" WARN ")
            && summaries()[2].contains("longest_secs=11")
            && summaries()[2].contains("dropped=1"),
        "anchor_wait_summary_quiet_after_a_drop: {}",
        summaries()[2]
    );
}

/// Puts back the committee-handoff policy a test installed.
pub(super) struct RestorePolicy(Option<quil_types::consensus::CommitteeHandoffPolicy>);

impl Drop for RestorePolicy {
    fn drop(&mut self) {
        quil_types::consensus::set_committee_handoff_policy(self.0);
    }
}

pub(super) fn install_policy(
    legacy_history: quil_types::consensus::LegacyHistory,
) -> RestorePolicy {
    let restore = RestorePolicy(quil_types::consensus::committee_handoff_policy());
    quil_types::consensus::set_committee_handoff_policy(Some(
        quil_types::consensus::CommitteeHandoffPolicy {
            activation_frame: 0,
            chain_id: [7; 32],
            legacy_history,
            membership_boundary_frame: u64::MAX,
            first_session_boundary_frame: u64::MAX,
        },
    ));
    restore
}

/// An engine of shard `filter` on `clock`, GLOBAL's view `global` and shard
/// state `shard`, its finalized records under a temporary directory; one
/// frame (7) held for its GLOBAL anchor and one (`buffered`) buffered for
/// catch-up.
pub(super) fn engine_on(
    clock: Arc<dyn ClockStore>,
    filter: Vec<u8>,
    global: Option<Arc<quil_hypergraph::HypergraphCrdt>>,
    shard: Option<Arc<quil_hypergraph::HypergraphCrdt>>,
    buffered: u64,
) -> (AppConsensusEngine, tempfile::TempDir) {
    let (events, _received) = mpsc::unbounded_channel();
    let private = [7; 57];
    let public = quil_crypto::Ed448Signer::derive_public(&private).unwrap();
    let prover = Arc::new(quil_types::crypto::NoopInclusionProver);
    let execution_engine = shard.map(|crdt| {
        let crypto = quil_execution::testing::NoopExecutionCrypto::new();
        Arc::new(quil_execution::ExecutionEngineManager::new(
            prover.clone(),
            crypto.key_manager,
            crdt,
            crypto.circuit_compiler,
            clock.clone(),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            false,
        ))
    });
    let deps = AppEngineDeps {
        delivery_frame_source: None,
        clock_store: clock,
        global_anchor_store: None,
        global_hypergraph: global,
        prover_registry: Arc::new(crate::test_support::TestProverRegistry::new()),
        frame_prover: Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        message_collector: Arc::new(MessageCollector::new()),
        fee_manager: Arc::new(crate::fees::InMemoryDynamicFeeManager::new(10)),
        local_prover_address: vec![1; 32],
        local_bls_pubkey: vec![],
        bls_signer: Box::new(quil_crypto::Ed448Signer::from_bytes(&private, &public).unwrap()),
        reward_greedy: false,
        min_active_provers_for_propose: 1,
        coverage_publish: None,
        hypergraph: None,
        storage_source_hypergraph: None,
        topology: None,
        execution_engine,
        inclusion_prover: None,
        kv_db: None,
        db_config: Default::default(),
        unified_cutover_hook: None,
    };
    let (mut engine, _handle) = AppConsensusEngine::new(1, filter, deps, events);
    let base = tempfile::tempdir().unwrap();
    engine.cw_storage_base = Some(base.path().to_path_buf());
    engine
        .anchor_waits
        .hold(7, 100, vec![7], Vec::new(), Vec::new(), Instant::now());
    engine
        .received_full_frames
        .insert(buffered, Default::default());
    (engine, base)
}

/// An engine on the past-fence fixture's stores over shard `shard`
/// ([`engine_on`]).
pub(super) fn fence_engine(
    past: &crate::app_handoff::successor_tests::PastFence,
    shard: Arc<quil_hypergraph::HypergraphCrdt>,
    buffered: u64,
) -> (AppConsensusEngine, tempfile::TempDir) {
    engine_on(
        Arc::new(quil_store::RocksClockStore::new(past._clock_db.inner())),
        past.filter.clone(),
        Some(past.global.clone()),
        Some(shard),
        buffered,
    )
}

/// The past-fence fixture with a member at the fence (its cursor and
/// clock head at frame 3) that never applied the fenced session's frame 4,
/// over the returned shard; its clock store keeps the fenced frames `kept`.
fn at_the_fence(
    past: &crate::app_handoff::successor_tests::PastFence,
    kept: &[u64],
) -> Arc<quil_hypergraph::HypergraphCrdt> {
    use crate::app_handoff::successor_tests::{crdt, outflow_records, store_header};
    let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
    let shard = crdt();
    shard
        .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&past.filter, 3))
        .unwrap();
    past.clock
        .delete_shard_clock_frame_range(&past.filter, 4, 5)
        .unwrap();
    for &number in kept {
        let output = number as u8 * 0x11;
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: number,
                rank: number + 2,
                output: vec![output; 32],
                parent_selector: vec![output - 0x11; 32],
                ..Default::default()
            },
        );
    }
    shard
}

/// A member past a fence that rewinds to it at a consensus start drops the
/// frames it held for their GLOBAL frame and buffered: they lay past the
/// fence, on the fenced session's chain, and would resume above the
/// rewound cursor.
#[tokio::test]
async fn a_frame_held_before_a_fence_rewind_is_dropped_with_the_chain_past_it() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = crate::app_handoff::successor_tests::past_fence();
    past.execute_successor(0x55);
    let (mut engine, _base) = fence_engine(&past, past.shard.clone(), 5);
    assert!(
        engine.rewind_past_fence().unwrap(),
        "anchor_wait_setup: rewound"
    );
    println!("REACH anchor_wait");
    assert_eq!(
        engine.last_materialized_frame, 3,
        "anchor_wait_setup_cursor"
    );
    assert_eq!(
        engine.anchor_waits.waiting(),
        0,
        "anchor_wait_kept_past_fence_rewind"
    );
    assert!(
        engine.received_full_frames.is_empty(),
        "anchor_wait_buffer_kept_past_fence_rewind"
    );
}

/// A rewind to a fence that stopped once the cursor moved is finished by the
/// next attempt of the same engine, whose own cursor goes back with it: it
/// stayed past the fence, so the engine refused the session's next frames.
#[tokio::test]
async fn an_engine_finishes_a_fence_rewind_that_stopped_after_its_cursor_moved() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = crate::app_handoff::successor_tests::past_fence();
    past.execute_successor(0x55);
    let (mut engine, _base) = fence_engine(&past, past.shard.clone(), 5);
    engine.last_materialized_frame = 4;
    engine.shard_frame_number = 4;
    let fault = quil_store::testing::UnreadableValue::new(
        &past._clock_db.inner(),
        &quil_store::encoding::clock_prover_trie_key(&past.filter, 0, 4),
    );
    assert!(engine.rewind_past_fence().is_err(), "premise: it stopped");
    fault.repair();
    engine.rewind_past_fence().unwrap();
    assert_eq!(
        (engine.last_materialized_frame, engine.shard_frame_number),
        (3, 3),
        "REWIND-CURSOR-KEPT"
    );
    assert!(past
        .clock
        .get_shard_clock_frame(&past.filter, 4, false)
        .is_err());
}

/// A seated member whose head is a frame of a session GLOBAL ended at its
/// base, the frame after the checkpoint no longer held: its consensus start
/// records a re-anchor and waits for it.
#[tokio::test]
async fn a_start_over_a_foreign_head_without_the_first_frame_owes_a_reanchor() {
    for sealed in [true, false] {
        let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
        let mut ended = crate::app_handoff::successor_tests::ended_at_base(sealed);
        ended.head_alone(Some(2));
        let (mut engine, _base) = engine_on(
            Arc::new(quil_store::RocksClockStore::new(ended._clock_db.inner())),
            ended.filter.clone(),
            Some(ended.global.clone()),
            Some(ended.shard.clone()),
            6,
        );
        let refused = engine
            .start_consensus_cw(Box::new(ended.signers.remove(0)))
            .await
            .err()
            .map(|error| error.to_string());
        let marker = crate::app_handoff::read_reanchor_marker(&ended.clock, &ended.filter).unwrap();
        assert_eq!(
            marker.map(|marker| (marker.generation, marker.fence, marker.from_cursor)),
            Some((3, 3, 5)),
            "the start owes a re-anchor, sealed {sealed}; it was refused with {refused:?}"
        );
        assert!(
            refused
                .as_ref()
                .is_some_and(|error| error.contains(REANCHOR_IN_PROGRESS)),
            "sealed {sealed}: {refused:?}"
        );
    }
}

/// A member of a session ended at its base, frame 4 lost, frame 5 certified,
/// frame 6 lost and its cursor at 7 without a certificate: nothing it holds
/// tells whose its head is, and each of the network's frames is refused as
/// unlinked. The refusals, persisting, owe a re-anchor that keeps its frames;
/// nothing starts while it is owed, and once rebased the next start decides.
#[tokio::test]
async fn unlinked_replays_end_the_wait_of_a_head_no_held_frame_tells_of() {
    for sealed in [true, false] {
        let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
        let ended = crate::app_handoff::successor_tests::ended_at_base(sealed);
        ended.head_alone(Some(2));
        ended.frame_of(7, None);
        ended.applied_through(7);
        let (mut engine, _base) = engine_on(
            Arc::new(quil_store::RocksClockStore::new(ended._clock_db.inner())),
            ended.filter.clone(),
            Some(ended.global.clone()),
            Some(ended.shard.clone()),
            9,
        );
        engine.last_materialized_frame = 7;
        engine.shard_frame_number = 7;
        let marker =
            || crate::app_handoff::read_reanchor_marker(&ended.clock, &ended.filter).unwrap();
        assert!(!engine.rewind_past_fence().unwrap());
        assert_eq!(marker(), None, "premise: undecided, sealed {sealed}");

        // The network's next frame, of the successor (generation 3).
        ended.frame_of(5, Some(3));
        let own = ended
            .clock
            .get_shard_clock_frame(&ended.filter, 5, false)
            .unwrap()
            .header
            .unwrap();
        ended.frame_of(5, Some(2));
        let network = quil_types::proto::global::AppShardFrame {
            header: Some(quil_types::proto::global::FrameHeader {
                address: ended.filter.clone(),
                frame_number: 8,
                rank: 12,
                output: vec![0x78; 32],
                parent_selector: vec![0x99; 32],
                state_roots: vec![vec![0x11; 32]; 4],
                global_frame_number: own.global_frame_number,
                public_key_signature_bls48581: own.public_key_signature_bls48581,
                ..Default::default()
            }),
            ..Default::default()
        };
        ended.executed_tip(9, [0x79; 32]);
        for _ in 0..REPLAY_MISMATCH_FAILURES {
            let refused = engine
                .replay_archive_frame_with(network.clone(), None, |_| Ok(true))
                .await
                .unwrap_err()
                .to_string();
            assert!(refused.contains(UNLINKED), "{refused}");
        }
        assert_eq!(marker(), None, "not before it persists, sealed {sealed}");
        if let Some(since) = engine.replay_mismatch.since.as_mut() {
            *since -= REPLAY_MISMATCH_PERSISTS;
        }
        engine
            .replay_archive_frame_with(network.clone(), None, |_| Ok(true))
            .await
            .unwrap_err();
        let owed = marker();
        assert_eq!(
            owed.as_ref()
                .map(|marker| (marker.generation, marker.fence, marker.from_cursor)),
            Some((3, 7, 7)),
            "UNLINKED-WAITS-ON: sealed {sealed}"
        );
        let refused = engine.rewind_past_fence().unwrap_err().to_string();
        assert!(
            refused.contains(REANCHOR_IN_PROGRESS),
            "nothing starts while it is owed, sealed {sealed}: {refused}"
        );

        engine
            .rebase_for_reanchor(&owed.unwrap(), 9, Some(&network))
            .unwrap();
        for number in [5, 7] {
            assert!(
                ended
                    .clock
                    .get_shard_clock_frame(&ended.filter, number, false)
                    .is_ok(),
                "CERTIFIED-DROPPED: frame {number}, sealed {sealed}"
            );
        }
        assert_eq!(engine.last_materialized_frame, 8);
        assert!(!engine.rewind_past_fence().unwrap());
        assert_eq!(marker(), None, "the next start decides, sealed {sealed}");
    }
}

/// A member at a fence whose clock store kept the fenced session's frames
/// past it drops them at a consensus start, and with them the frames it
/// held for their GLOBAL frame and buffered.
#[tokio::test]
async fn a_frame_held_when_the_fenced_frames_are_dropped_goes_with_them() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = crate::app_handoff::successor_tests::past_fence();
    let shard = at_the_fence(&past, &[5, 6]);
    let (mut engine, _base) = fence_engine(&past, shard, 5);
    assert!(!engine.rewind_past_fence().unwrap());
    println!("REACH anchor_wait");
    let head = past
        .clock
        .get_latest_shard_clock_frame(&past.filter)
        .unwrap()
        .header
        .unwrap()
        .frame_number;
    assert_eq!(head, 3, "anchor_wait_setup: the fenced frames went");
    assert_eq!(
        engine.anchor_waits.waiting(),
        0,
        "anchor_wait_kept_past_fenced_drop"
    );
    assert!(
        engine.received_full_frames.is_empty(),
        "anchor_wait_buffer_kept_past_fenced_drop"
    );
}

/// A consensus start at a fence drops the fenced session's frames and
/// finalized records past it that this member never applied, and moves the
/// engine's head back with the clock head: read at startup, it named the
/// highest dropped frame, and the start went on from there.
#[tokio::test]
async fn a_drop_past_a_fence_moves_the_engines_head_and_records_back() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = crate::app_handoff::successor_tests::past_fence();
    let shard = at_the_fence(&past, &[5, 6]);
    let (mut engine, _base) = fence_engine(&past, shard, 5);
    engine.shard_frame_number = 6;
    let directory = engine.finalized_records_directory().unwrap();
    let records = crate::cw_app_seams::FinalizedRecords::open(directory.clone()).unwrap();
    let fenced = quil_crypto::poseidon::hash_bytes_to_32(&[0x33; 32]).unwrap();
    let refused = quil_types::proto::global::AppShardFrame {
        header: Some(quil_types::proto::global::FrameHeader {
            address: past.filter.clone(),
            frame_number: 4,
            rank: 6,
            output: vec![0x44; 32],
            parent_selector: fenced.to_vec(),
            ..Default::default()
        }),
        ..Default::default()
    };
    records
        .persist_implied(4, false, &prost::Message::encode_to_vec(&refused))
        .unwrap();
    let held = || {
        std::fs::read_dir(&directory)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .path()
                    .to_string_lossy()
                    .ends_with(".implied")
            })
            .count()
    };
    assert_eq!(held(), 1, "SETUP");

    assert!(!engine.rewind_past_fence().unwrap());
    assert_eq!(
        engine.shard_frame_number, 3,
        "STALE_HEAD: the engine's head stayed at a frame the fence drop deleted"
    );
    assert_eq!(
        held(),
        0,
        "UNWIRED: the fenced session's finalized record past the fence stayed"
    );
}

/// A start attempt at a fence with nothing past it to drop, which every
/// passive start attempt below the fence makes, drops the frames held for
/// their GLOBAL frame (a host now gone finalized them, perhaps the fenced
/// session's) but keeps the frames buffered for catch-up.
#[tokio::test]
async fn a_start_at_a_fence_drops_held_frames_and_keeps_the_catch_up_buffer() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    let past = crate::app_handoff::successor_tests::past_fence();
    let shard = at_the_fence(&past, &[]);
    let (mut engine, _base) = fence_engine(&past, shard, 4);
    assert!(!engine.rewind_past_fence().unwrap());
    println!("REACH anchor_wait");
    assert_eq!(
        engine.anchor_waits.waiting(),
        0,
        "anchor_wait_kept_past_fence_start"
    );
    assert!(
        engine.received_full_frames.contains_key(&4),
        "anchor_wait_buffer_dropped_at_a_start"
    );
}

/// The flag day's discard of the legacy app history drops the frames held
/// for their GLOBAL frame with the chain.
#[tokio::test]
async fn a_frame_held_before_the_legacy_history_discard_is_dropped() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Discard);
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
    let (mut engine, _base) = engine_on(
        clock,
        quil_execution::domains::QUIL_TOKEN.to_vec(),
        None,
        None,
        5,
    );
    assert!(
        engine.discard_legacy_history_if_due().await.unwrap(),
        "anchor_wait_setup: discarded"
    );
    println!("REACH anchor_wait");
    assert_eq!(
        engine.anchor_waits.waiting(),
        0,
        "anchor_wait_kept_past_discard"
    );
    assert!(
        engine.received_full_frames.is_empty(),
        "anchor_wait_buffer_kept_past_discard"
    );
}

/// A GLOBAL head that does not read is no frame before the activation, at
/// which a shard without a session would run its legacy committee.
#[tokio::test]
async fn an_unread_global_head_makes_no_governed_shard_legacy() {
    use crate::app_handoff::{resolve_at_head, SessionChoice};
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Discard);
    let mut policy = quil_types::consensus::committee_handoff_policy().unwrap();
    policy.activation_frame = 5;
    quil_types::consensus::set_committee_handoff_policy(Some(policy));
    let past = crate::app_handoff::successor_tests::past_fence();
    let db = past._clock_db.inner();
    let clock = Arc::new(quil_store::RocksClockStore::new(db.clone()));
    let head = quil_types::proto::global::GlobalFrame {
        header: Some(quil_types::proto::global::GlobalFrameHeader {
            frame_number: 10,
            output: vec![7; 516],
            ..Default::default()
        }),
        ..Default::default()
    };
    clock.put_global_frame(&head, None).unwrap();
    let filter = vec![0x99; 32];
    let (mut engine, _base) = engine_on(
        clock.clone(),
        filter.clone(),
        Some(past.global.clone()),
        Some(past.shard.clone()),
        5,
    );
    let governed = || {
        matches!(
            resolve_at_head(&past.global, &filter, clock.as_ref()),
            Ok(SessionChoice::Pending(_))
        )
    };
    assert!(governed(), "premise: past the activation");
    let latest = quil_store::encoding::clock_global_latest_index();
    db.fail_reads_of(Some(&latest));
    let unread = resolve_at_head(&past.global, &filter, clock.as_ref());
    let rewind = engine.rewind_past_fence();
    db.fail_reads_of(None);
    assert!(unread.is_err(), "LEGACY-UNREAD-HEAD");
    assert!(rewind.is_err(), "LEGACY-UNREAD-HEAD");
    assert!(governed());
}

/// The latest GLOBAL index names a frame whose record is gone: the store's
/// head is not known, so it is no frame before the activation either.
#[tokio::test]
async fn a_missing_global_head_makes_no_governed_shard_legacy() {
    use crate::app_handoff::{resolve_at_head, SessionChoice};
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Discard);
    let mut policy = quil_types::consensus::committee_handoff_policy().unwrap();
    policy.activation_frame = 5;
    quil_types::consensus::set_committee_handoff_policy(Some(policy));
    let past = crate::app_handoff::successor_tests::past_fence();
    let db = past._clock_db.inner();
    let clock = || quil_store::RocksClockStore::new(db.clone());
    let head = quil_types::proto::global::GlobalFrame {
        header: Some(quil_types::proto::global::GlobalFrameHeader {
            frame_number: 10,
            output: vec![7; 516],
            ..Default::default()
        }),
        ..Default::default()
    };
    clock().put_global_frame(&head, None).unwrap();
    let choice = || resolve_at_head(&past.global, &[0x99; 32], &clock());
    assert!(
        matches!(choice(), Ok(SessionChoice::Pending(_))),
        "premise: past the activation"
    );
    db.delete(quil_store::encoding::clock_global_frame_key(10))
        .unwrap();
    assert!(choice().is_err(), "LEGACY-MISSING-HEAD");
}

/// A consensus start that cannot delete a fenced session's finalized record
/// past the fence is refused, whether it rewound this member or found it at
/// the fence, and the next one that can deletes it: started over it, the
/// host replayed the record.
#[tokio::test]
async fn a_start_that_leaves_a_fenced_record_is_refused_until_it_is_gone() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Migrate);
    for applied in [false, true] {
        let past = crate::app_handoff::successor_tests::past_fence();
        let shard = match applied {
            true => past.shard.clone(),
            false => at_the_fence(&past, &[5, 6]),
        };
        let (mut engine, _base) = fence_engine(&past, shard, 5);
        let directory = engine.finalized_records_directory().unwrap();
        let records = crate::cw_app_seams::FinalizedRecords::open(directory.clone()).unwrap();
        let fenced = quil_crypto::poseidon::hash_bytes_to_32(&[0x33; 32]).unwrap();
        let refused = quil_types::proto::global::AppShardFrame {
            header: Some(quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 4,
                rank: 6,
                output: vec![0x44; 32],
                parent_selector: fenced.to_vec(),
                ..Default::default()
            }),
            ..Default::default()
        };
        records
            .persist_implied(4, false, &prost::Message::encode_to_vec(&refused))
            .unwrap();
        // Named like a record, and neither read nor deleted like one.
        let stuck = directory.join(format!("{:020}", 7));
        std::fs::create_dir(&stuck).unwrap();
        let first = engine.rewind_past_fence();
        assert!(
            first.is_err(),
            "RECORD-LEFT-UNSAID: applied {applied}: {first:?}"
        );
        assert_eq!(engine.shard_frame_number, 3, "applied {applied}");
        std::fs::remove_dir(&stuck).unwrap();
        engine.rewind_past_fence().unwrap();
        assert!(
            !records.any_above(3),
            "RECORD-LEFT: applied {applied}: the next start kept it"
        );
    }
}
