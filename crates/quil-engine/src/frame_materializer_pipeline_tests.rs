//! The runtime finalization worker's decisions over real Falcon finalizations
//! and fixture VDF/execution crypto: atomic publication, restart recovery,
//! legacy fallback, busy leases and authentication failures.
use super::*;
use crate::global_finalization::{
    FinalizationStep, FinalizedFrameAnnouncer, GlobalFinalizationLimits,
    GlobalFinalizationPipeline, SequencedIngest,
};
use quil_hypergraph::ApplicationState;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::time::Duration;

#[path = "frame_materializer_implied_base_tests.rs"]
mod implied_base_tests;
#[path = "frame_materializer_staged_recheck_tests.rs"]
mod staged_recheck_tests;

struct Announcements {
    heads: Arc<AtomicUsize>,
    gossip: Arc<AtomicUsize>,
}

fn pipeline(
    rig: &Rig,
    prover: Vec<u8>,
    max_queued: usize,
) -> (GlobalFinalizationPipeline, Announcements) {
    pipeline_with_busy_patience(rig, prover, max_queued, Duration::from_secs(60))
}

fn pipeline_with_busy_patience(
    rig: &Rig,
    prover: Vec<u8>,
    max_queued: usize,
    busy_patience: Duration,
) -> (GlobalFinalizationPipeline, Announcements) {
    let heads = Arc::new(AtomicUsize::new(0));
    let gossip = Arc::new(AtomicUsize::new(0));
    let announcer = FinalizedFrameAnnouncer::new(
        {
            let heads = heads.clone();
            Arc::new(move |_, _| {
                heads.fetch_add(1, Ordering::SeqCst);
            })
        },
        Some({
            let gossip = gossip.clone();
            Arc::new(move |_| {
                gossip.fetch_add(1, Ordering::SeqCst);
            })
        }),
        prover,
    );
    let pipeline = GlobalFinalizationPipeline::new(
        rig.executor.clone(),
        rig.verifier.clone(),
        rig.clock.clone(),
        announcer,
        GlobalFinalizationLimits {
            max_queued,
            max_attempts: 3,
            busy_patience,
            retry: Duration::from_millis(1),
            max_ahead: 32,
        },
    );
    (pipeline, Announcements { heads, gossip })
}

/// `ingest` as the hook an archive's finalization pipeline and its catch-up
/// worker share.
fn sequenced(
    ingest: impl Fn(&GlobalFrame) -> quil_types::error::Result<bool> + Send + Sync + 'static,
) -> SequencedIngest {
    SequencedIngest::new(ingest)
}

/// The wait for the frames above `published` through `finalized` to publish.
fn publishing(
    published: u64,
    finalized: u64,
) -> Option<crate::frame_materializer::PublicationWait> {
    Some(crate::frame_materializer::PublicationWait {
        published,
        finalized,
        settling: false,
    })
}

fn certified_deploy(rig: &Rig) -> GlobalFrame {
    certified(rig, rig.deploy())
}

/// [`certified_deploy`] with the deploy paid (a paying rig only).
fn certified_paid_deploy(rig: &Rig) -> GlobalFrame {
    certified(rig, rig.paid_deploy())
}

fn certified(rig: &Rig, mut frame: GlobalFrame) -> GlobalFrame {
    frame.header.as_mut().unwrap().prover = vec![0x42; 32];
    certify(&mut frame, &rig.signer, 0);
    frame
}

fn prover(frame: &GlobalFrame) -> Vec<u8> {
    frame.header.as_ref().unwrap().prover.clone()
}

/// An archive executes a GLOBAL frame only once the application frames it
/// rewards are ingested: until then the step retries and publishes nothing,
/// and the ingest sees exactly the frame being executed.
#[test]
fn a_frame_waits_for_its_sequenced_ingest_before_executing() {
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen_frames = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (pipeline, _) = pipeline(&rig, prover(&input), 8);
    let pipeline = pipeline.with_sequenced_ingest({
        let (ready, seen_frames) = (ready.clone(), seen_frames.clone());
        sequenced(move |frame: &GlobalFrame| {
            seen_frames
                .lock()
                .unwrap()
                .push(frame.header.as_ref().unwrap().frame_number);
            Ok(ready.load(Ordering::SeqCst))
        })
    });
    assert!(pipeline.offer(input.clone()));
    assert!(matches!(pipeline.step(1), FinalizationStep::Retry(_)));
    assert!(matches!(pipeline.step(1), FinalizationStep::Retry(_)));
    assert_eq!(
        rig.source.last_materialized_frame(),
        0,
        "nothing executes before its ingest"
    );
    assert_ne!(
        rig.clock.get_latest_global_clock_frame().ok(),
        Some(input.clone()),
        "nor becomes canonical"
    );

    ready.store(true, Ordering::SeqCst);
    let FinalizationStep::Published { frame, .. } = pipeline.step(1) else {
        panic!("expected publication once ingested");
    };
    assert_eq!(frame, input);
    assert_eq!(rig.source.last_materialized_frame(), 1);
    assert_eq!(*seen_frames.lock().unwrap(), vec![1, 1, 1]);
}

#[test]
fn queued_finalization_publishes_atomically_before_any_announcement() {
    let rig = Rig::paying();
    let input = certified_paid_deploy(&rig);
    let (pipeline, seen) = pipeline(&rig, prover(&input), 8);
    assert!(pipeline.offer(input.clone()));
    let FinalizationStep::Published { frame, result } = pipeline.step(1) else {
        panic!("expected publication");
    };
    assert_eq!(frame, input);
    assert_eq!((result.processed, result.skipped), (1, 0));
    assert_eq!(rig.source.last_materialized_frame(), 1);
    assert_eq!(rig.clock.get_latest_global_clock_frame().unwrap(), input);
    assert_eq!(pipeline.queued(), 0);
    // The worker announces only after its mempool/topology follow-ups.
    assert_eq!(seen.heads.load(Ordering::SeqCst), 0);
    pipeline.announce(&frame);
    assert_eq!(seen.heads.load(Ordering::SeqCst), 1);
    assert_eq!(seen.gossip.load(Ordering::SeqCst), 1);
    assert!(matches!(pipeline.step(2), FinalizationStep::Idle));
    // Another node's proposal is announced without gossip.
    let (other, seen) = pipeline_for_other_prover(&rig);
    other.announce(&frame);
    assert_eq!(seen.heads.load(Ordering::SeqCst), 1);
    assert_eq!(seen.gossip.load(Ordering::SeqCst), 0);
}

fn pipeline_for_other_prover(rig: &Rig) -> (GlobalFinalizationPipeline, Announcements) {
    pipeline(rig, vec![0xee; 32], 8)
}

#[test]
fn restart_recovers_only_a_certified_durable_candidate() {
    let rig = Rig::new();
    let mut uncertified = rig.deploy();
    uncertified
        .header
        .as_mut()
        .unwrap()
        .public_key_signature_bls48581 = None;
    let noop = crate::cw_global_seams::NoopTxn;
    rig.clock
        .put_global_clock_frame_candidate(&uncertified, &noop)
        .unwrap();
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    let sequence = rig.db.inner().latest_sequence_number();
    assert!(matches!(pipeline.step(1), FinalizationStep::Idle));
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    assert_eq!(rig.source.last_materialized_frame(), 0);

    // The finalizer overwrites the same candidate key with the certified header.
    let input = certified_deploy(&rig);
    rig.clock
        .put_global_clock_frame_candidate(&input, &noop)
        .unwrap();
    // A later proposal or vote persisting it as an ancestor carries no
    // certificate; the stored certificate survives for restart recovery.
    let mut ancestor = input.clone();
    ancestor
        .header
        .as_mut()
        .unwrap()
        .public_key_signature_bls48581 = None;
    rig.clock
        .put_global_clock_frame_candidate(&ancestor, &noop)
        .unwrap();
    let (fresh, _) = pipeline_for_other_prover(&rig);
    let FinalizationStep::Published { frame, .. } = fresh.step(1) else {
        panic!("expected recovery from the durable candidate");
    };
    assert_eq!(frame, input);
    assert_eq!(rig.source.last_materialized_frame(), 1);
    assert_eq!(rig.clock.get_latest_global_clock_frame().unwrap(), input);
}

#[test]
fn a_held_proposal_lease_defers_publication_without_counting_a_failure() {
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    pipeline.offer(input.clone());
    let genesis = rig.clock.get_global_clock_frame(0).unwrap();
    let lease = rig
        .executor
        .prepare(rig.context(&genesis), 0, &rig.blocks, &rig.verifier, false)
        .unwrap();
    let sequence = rig.db.inner().latest_sequence_number();
    for _ in 0..5 {
        assert!(matches!(pipeline.step(1), FinalizationStep::Retry(_)));
    }
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    assert!(rig.clock.get_global_clock_frame(1).is_err());
    drop(lease);
    assert!(matches!(
        pipeline.step(1),
        FinalizationStep::Published { .. }
    ));
}

#[test]
fn a_store_without_an_execution_receipt_publishes_on_its_certified_head() {
    let rig = Rig::new();
    let old = certified_deploy(&rig);
    rig.source.materialize(&old).unwrap();
    save(rig.clock.as_ref(), &old);
    rig.db
        .inner()
        .delete(quil_store::encoding::global_execution_checkpoint_key())
        .unwrap();
    let mut next = state_frame(&rig.source, 2, 73, id(&old));
    certify_parent(&mut next, &rig.signer, 0, old.header.as_ref().unwrap().rank);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    pipeline.offer(next.clone());
    assert!(matches!(
        pipeline.step(2),
        FinalizationStep::Published { .. }
    ));
    assert_eq!(rig.source.last_materialized_frame(), 2);
    assert!(rig
        .db
        .inner()
        .get(quil_store::encoding::global_execution_checkpoint_key())
        .unwrap()
        .is_some());
}

#[test]
fn an_uncertified_canonical_base_falls_back_to_legacy_after_retries() {
    let rig = Rig::new();
    let old = certified_deploy(&rig);
    rig.source.materialize(&old).unwrap();
    // A legacy writer stored the head without its certificate, so it is not
    // an authenticated base for atomic publication.
    let mut stored = old.clone();
    stored
        .header
        .as_mut()
        .unwrap()
        .public_key_signature_bls48581 = None;
    save(rig.clock.as_ref(), &stored);
    let mut next = state_frame(&rig.source, 2, 73, id(&old));
    certify_parent(&mut next, &rig.signer, 0, old.header.as_ref().unwrap().rank);
    let (pipeline, seen) = pipeline(&rig, prover(&next), 8);
    pipeline.offer(next.clone());
    let sequence = rig.db.inner().latest_sequence_number();
    for _ in 0..2 {
        assert!(matches!(pipeline.step(2), FinalizationStep::Retry(_)));
        assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    }
    assert!(matches!(pipeline.step(2), FinalizationStep::Legacy));
    assert_eq!(rig.clock.get_global_clock_frame(2).unwrap(), next);
    assert_eq!(rig.source.last_materialized_frame(), 1);
    assert_eq!(seen.heads.load(Ordering::SeqCst), 0);
    // The worker's legacy branch materializes it, then announces it.
    rig.source.materialize(&next).unwrap();
    assert!(pipeline.finish_legacy(&next));
    assert_eq!(pipeline.queued(), 0);
    assert!(!pipeline.finish_legacy(&next));
    assert_eq!(rig.source.last_materialized_frame(), 2);
}

#[test]
fn a_canonical_clock_written_ahead_by_sync_uses_the_legacy_order() {
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let mut ahead = input.clone();
    ahead.header.as_mut().unwrap().frame_number = 2;
    save(rig.clock.as_ref(), &ahead);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    pipeline.offer(input.clone());
    assert!(matches!(pipeline.step(1), FinalizationStep::Legacy));
    assert_eq!(rig.clock.get_global_clock_frame(1).unwrap(), input);
    assert_eq!(rig.source.last_materialized_frame(), 0);
}

/// An archive filling holes below a canonical clock that sync wrote ahead
/// publishes every one through the legacy materializer: only the first warns.
#[test]
fn many_frames_below_a_canonical_clock_ahead_warn_once() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let at = |number: u64| {
        let mut frame = certified_deploy(&rig);
        frame.header.as_mut().unwrap().frame_number = number;
        frame
    };
    save(rig.clock.as_ref(), &at(1000));
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    for number in 1..=20 {
        pipeline.prune_through(number - 1);
        assert!(pipeline.offer(at(number)));
        assert!(matches!(pipeline.step(number), FinalizationStep::Legacy));
    }
    let warned = logs.lines_with("through the legacy materializer");
    assert_eq!(warned.len(), 1, "legacy_frame_spew: {warned:?}");
    assert!(
        warned[0].contains(" WARN ")
            && warned[0].contains("frame=1 ")
            && warned[0].contains("canonical clock is ahead of execution"),
        "{}",
        warned[0]
    );
}

/// A run of legacy publications warns at its start, gives one summary once
/// an interval has passed, and one end once execution is well past the last.
#[test]
fn a_run_of_legacy_publications_logs_a_start_a_summary_and_an_end() {
    use crate::legacy_publications::{RUN_GAP, SUMMARY_INTERVAL};
    use crate::outage::test_logs::CapturedLogs;
    const START: &str = "through the legacy materializer";
    const SUMMARY: &str = "still go through the legacy path";
    const END: &str = "no longer go through the legacy path";
    const AHEAD: &str = "canonical clock is ahead of execution";
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    let t0 = std::time::Instant::now();
    for number in 1..=20 {
        pipeline.prune_through_at(number - 1, t0);
        pipeline.note_legacy(number, AHEAD, t0);
    }
    // The last one written again before it executed is no new frame.
    pipeline.note_legacy(20, AHEAD, t0);
    assert_eq!(logs.lines_with(START).len(), 1, "legacy_frame_spew");
    assert!(logs.lines_with(SUMMARY).is_empty(), "legacy_summary_early");

    // The interval passes; later frames fall inside the next one. Canonical
    // records between the holes do not end the run.
    let due = t0 + SUMMARY_INTERVAL;
    for number in 21..=60 {
        pipeline.prune_through_at(number - 1, due);
        if number % 2 == 0 {
            pipeline.note_legacy(number, AHEAD, due);
        }
    }
    let summary = logs.lines_with(SUMMARY);
    assert_eq!(summary.len(), 1, "legacy_summary: {summary:?}");
    assert!(
        summary[0].contains(" WARN ")
            && summary[0].contains("frames=19 ")
            && summary[0].contains("first_frame=2 ")
            && summary[0].contains("last_frame=20 ")
            && summary[0].contains(AHEAD),
        "{}",
        summary[0]
    );

    pipeline.prune_through_at(60 + RUN_GAP - 1, due);
    assert!(logs.lines_with(END).is_empty(), "legacy_end_early");
    for cursor in 60 + RUN_GAP..100 {
        pipeline.prune_through_at(cursor, due);
    }
    let ended = logs.lines_with(END);
    assert_eq!(ended.len(), 1, "legacy_end: {ended:?}");
    assert!(
        ended[0].contains("frames=40 ")
            && ended[0].contains("first_frame=1 ")
            && ended[0].contains("last_frame=60 "),
        "{}",
        ended[0]
    );
    assert_eq!(logs.lines_with(START).len(), 1);
    assert_eq!(logs.lines_with(SUMMARY).len(), 1);

    // A later run starts anew.
    pipeline.note_legacy(200, AHEAD, due);
    assert_eq!(logs.lines_with(START).len(), 2, "legacy_restart");
}

/// A store that refuses writes fails the canonical clock write at every
/// retry (an archive peer logged it two or three times a second for
/// hours): the failures warn once, not once per retry.
#[test]
fn a_store_refusing_writes_warns_once_for_repeated_canonical_write_failures() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let mut ahead = input.clone();
    ahead.header.as_mut().unwrap().frame_number = 2;
    save(rig.clock.as_ref(), &ahead);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    pipeline.offer(input.clone());
    rig.db.inner().refuse_writes(
        "Corruption: block checksum mismatch: stored = 0, computed = 1, type = 4 in 000001.sst",
    );
    assert!(
        rig.db.inner().write_failed(),
        "premise: the store refuses writes"
    );
    for retry in 0..50 {
        assert!(
            matches!(pipeline.step(1), FinalizationStep::Retry(_)),
            "premise: retry {retry} of a refused canonical write"
        );
    }
    assert!(
        rig.clock.get_global_clock_frame(1).is_err(),
        "premise: no canonical write went through"
    );
    let warned = logs.lines_with("canonical GLOBAL frame write failed");
    assert_eq!(
        warned.len(),
        1,
        "write_failure_spew: {} lines for 50 refused writes",
        warned.len()
    );
    assert!(warned[0].contains("frame=1"), "{warned:?}");
}

/// A store that refuses writes fails every synced frame's candidate write
/// (the poller offers each fetched frame): 50 refused offers log one line.
#[test]
fn a_store_refusing_writes_warns_once_for_synced_candidates() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    rig.db.inner().refuse_writes(
        "Corruption: block checksum mismatch: stored = 0, computed = 1, type = 4 in 000001.sst",
    );
    for offer in 0..50 {
        assert!(
            !pipeline.offer_synced(&input),
            "premise: offer {offer} refused"
        );
    }
    assert_eq!(
        crate::bounded_warn::failing_attempts(crate::global_finalization::SYNCED_CANDIDATE),
        Some(50),
        "synced_candidate_unbounded"
    );
    let warned = logs.lines_with("persist synced GLOBAL candidate failed");
    assert_eq!(warned.len(), 1, "synced_candidate_spew: {warned:?}");
    assert!(warned[0].contains("frame=1"), "{warned:?}");
}

/// A store that refuses writes fails every synced chain's ancestor write:
/// 50 refused chains log one line.
#[test]
fn a_store_refusing_writes_warns_once_for_synced_ancestors() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let ancestor = rig.deploy();
    let rank = ancestor.header.as_ref().unwrap().rank;
    let mut descendant = state_frame(&rig.source, 2, rank + 5, id(&ancestor));
    certify_parent(&mut descendant, &rig.signer, 0, rank);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    rig.db.inner().refuse_writes(
        "Corruption: block checksum mismatch: stored = 0, computed = 1, type = 4 in 000001.sst",
    );
    for offer in 0..50 {
        assert!(
            !pipeline.offer_synced_chain(&[ancestor.clone(), descendant.clone()]),
            "premise: chain {offer} refused"
        );
    }
    assert_eq!(
        crate::bounded_warn::failing_attempts(crate::global_finalization::SYNCED_ANCESTOR),
        Some(50),
        "synced_ancestor_unbounded"
    );
    let warned = logs.lines_with("persist synced GLOBAL ancestor candidate failed");
    assert_eq!(warned.len(), 1, "synced_ancestor_spew: {warned:?}");
}

/// A sequenced ingest that fails at every retry of the finalization
/// worker (its store refuses writes) warns once, not once per retry.
#[test]
fn a_failing_sequenced_ingest_warns_once_for_repeated_retries() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    let pipeline = pipeline.with_sequenced_ingest(sequenced(|_: &GlobalFrame| {
        Err(quil_types::error::QuilError::Store(
            "database has a failed write; reopen and reconcile durable state before writing again"
                .into(),
        ))
    }));
    for retry in 0..50 {
        assert!(
            !pipeline.ingest_before(&input),
            "premise: retry {retry} waits"
        );
    }
    let warned = logs.lines_with("ingest of its application frames failed");
    assert_eq!(warned.len(), 1, "ingest_failure_spew: {warned:?}");
    assert!(warned[0].contains("frame=1"), "{warned:?}");
}

/// Canonical clock writes failing in a row log one line at the first, one
/// per WARN_REPEAT with the failures since the last line, and one when a
/// write succeeds again with all the failures.
#[test]
fn canonical_write_failures_log_a_start_bounded_repeats_and_an_end() {
    use crate::bounded_warn::WARN_REPEAT;
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    let error = quil_types::error::QuilError::Store(
        "database has a failed write; reopen and reconcile durable state before writing again"
            .into(),
    );
    let t0 = std::time::Instant::now();
    // 1000 retries over 100 s, ten frames.
    for retry in 0..1000u64 {
        pipeline.note_retry(
            crate::global_finalization::CANONICAL_WRITE,
            7 + retry / 100,
            Some(&error),
            t0 + Duration::from_millis(100 * retry),
        );
    }
    let started = logs.lines_with("canonical GLOBAL frame write failed");
    assert_eq!(started.len(), 1, "write_failure_spew: {started:?}");
    assert!(started[0].contains("frame=7"), "{started:?}");
    assert!(
        logs.lines_with("still failing").is_empty(),
        "write_failure_summary_early"
    );
    pipeline.note_retry(
        crate::global_finalization::CANONICAL_WRITE,
        20,
        Some(&error),
        t0 + WARN_REPEAT,
    );
    let summary = logs.lines_with("canonical GLOBAL frame write still failing");
    assert_eq!(summary.len(), 1, "write_failure_summary_missing");
    assert!(summary[0].contains("frame=20"), "{summary:?}");
    assert!(summary[0].contains("attempts=1000"), "{summary:?}");
    assert_eq!(
        logs.lines_with("canonical GLOBAL frame write failed").len(),
        1,
        "write_failure_spew: a repeat logged as a start"
    );
    pipeline.note_retry(
        crate::global_finalization::CANONICAL_WRITE,
        20,
        None,
        t0 + WARN_REPEAT + Duration::from_secs(1),
    );
    let ended = logs.lines_with("canonical GLOBAL frame write succeeded after failures");
    assert_eq!(ended.len(), 1, "write_failure_end_missing");
    assert!(ended[0].contains("attempts=1001"), "{ended:?}");
    pipeline.note_retry(
        crate::global_finalization::CANONICAL_WRITE,
        21,
        None,
        t0 + WARN_REPEAT + Duration::from_secs(2),
    );
    assert_eq!(
        logs.lines_with("succeeded after failures").len(),
        1,
        "write_failure_end_repeated"
    );
}

#[test]
fn unauthenticated_finalizations_are_never_published_or_reloaded() {
    let rig = Rig::new();
    let (pipeline, seen) = pipeline(&rig, vec![], 8);
    let sequence = rig.db.inner().latest_sequence_number();
    // A certificate from another epoch is refused before execution.
    let mut wrong_epoch = rig.deploy();
    certify(&mut wrong_epoch, &rig.signer, 1);
    pipeline.offer(wrong_epoch);
    assert!(matches!(pipeline.step(1), FinalizationStep::Idle));
    assert_eq!(pipeline.queued(), 0);
    // A valid certificate over a substituted body is refused and remembered,
    // so the same durable candidate is not retried.
    let mut substituted = certified_deploy(&rig);
    substituted
        .requests
        .push(quil_types::proto::global::MessageBundle::default());
    pipeline.offer(substituted.clone());
    assert!(matches!(pipeline.step(1), FinalizationStep::Idle));
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    rig.clock
        .put_global_clock_frame_candidate(&substituted, &crate::cw_global_seams::NoopTxn)
        .unwrap();
    let sequence = rig.db.inner().latest_sequence_number();
    assert!(matches!(pipeline.step(1), FinalizationStep::Idle));
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    assert!(rig.clock.get_global_clock_frame(1).is_err());
    assert_eq!(rig.source.last_materialized_frame(), 0);
    assert_eq!(seen.heads.load(Ordering::SeqCst), 0);
}

#[test]
fn the_queue_keeps_the_lowest_heights_and_prunes_executed_ones() {
    let rig = Rig::new();
    let (pipeline, _) = pipeline(&rig, vec![], 2);
    let at = |number: u64| {
        let mut frame = rig.deploy();
        frame.header.as_mut().unwrap().frame_number = number;
        frame
    };
    assert!(pipeline.offer(at(3)));
    assert!(pipeline.offer(at(4)));
    // Full: a lower height evicts the highest; a higher one is refused.
    assert!(pipeline.offer(at(2)));
    assert!(!pipeline.offer(at(5)));
    assert_eq!(pipeline.queued(), 2);
    assert!(pipeline.offer(at(3)));
    pipeline.prune_through(2);
    assert_eq!(pipeline.queued(), 1);
    pipeline.prune_through(u64::MAX);
    assert_eq!(pipeline.queued(), 0);
}

#[test]
fn atomic_finalizer_defers_clock_head_and_gossip_to_the_worker() {
    use quil_cw_consensus::adapters::FrameFinalizer as _;
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let (pipeline, published) = pipeline(&rig, prover(&input), 8);
    let pipeline = Arc::new(pipeline);
    let (tx, mut jobs) = tokio::sync::mpsc::unbounded_channel();
    let direct = Arc::new(AtomicUsize::new(0));
    let finalizer = crate::cw_global_seams::GlobalSeamFinalizer::new(
        rig.clock.clone(),
        tx,
        {
            let direct = direct.clone();
            Arc::new(move |_, _| {
                direct.fetch_add(1, Ordering::SeqCst);
            })
        },
        Some({
            let direct = direct.clone();
            Arc::new(move |_| {
                direct.fetch_add(1, Ordering::SeqCst);
            })
        }),
        prover(&input),
    )
    .with_pipeline(Some(pipeline.clone()));
    let view = input.header.as_ref().unwrap().rank;
    let bytes = crate::consensus_wire::encode_global_frame(&input).unwrap();
    // The finalizer persists the body as consensus delivered it.
    let input = crate::consensus_wire::decode_global_frame(&bytes).unwrap();
    finalizer.on_finalized(view, id(&input), Some(bytes), None, true);
    assert!(rig.clock.get_global_clock_frame(1).is_err());
    assert_eq!(
        rig.clock
            .get_global_clock_frame_candidate(1, id(&input).as_ref())
            .unwrap(),
        input
    );
    assert_eq!(jobs.try_recv().unwrap().1, 1);
    assert_eq!(pipeline.queued(), 1);
    assert_eq!(direct.load(Ordering::SeqCst), 0);
    let FinalizationStep::Published { frame, .. } = pipeline.step(1) else {
        panic!("expected publication");
    };
    pipeline.announce(&frame);
    assert_eq!(rig.clock.get_global_clock_frame(1).unwrap(), input);
    assert_eq!(published.heads.load(Ordering::SeqCst), 1);
    assert_eq!(published.gossip.load(Ordering::SeqCst), 1);
    assert_eq!(direct.load(Ordering::SeqCst), 0);
}

#[test]
fn synced_frames_wait_as_certified_candidates_only_inside_the_admission_window() {
    let rig = Rig::new();
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    let input = certified_deploy(&rig);
    let candidate = |number: u64, frame: &GlobalFrame| {
        rig.clock
            .get_global_clock_frame_candidate(number, id(frame).as_ref())
            .ok()
    };
    // Without this epoch's certificate the poller stores it canonically.
    let mut plain = input.clone();
    plain.header.as_mut().unwrap().public_key_signature_bls48581 = None;
    assert!(!pipeline.offer_synced(&plain));
    let mut other_epoch = rig.deploy();
    certify(&mut other_epoch, &rig.signer, 1);
    assert!(!pipeline.offer_synced(&other_epoch));
    assert_eq!(candidate(1, &plain), None);
    assert_eq!(pipeline.queued(), 0);
    // A certified frame above the head waits durably and publishes atomically.
    assert!(pipeline.offer_synced(&input));
    assert_eq!(candidate(1, &input), Some(input.clone()));
    assert_eq!(pipeline.queued(), 1);
    assert!(rig.clock.get_global_clock_frame(1).is_err());
    assert!(matches!(
        pipeline.step(1),
        FinalizationStep::Published { .. }
    ));
    // At or below the head, and beyond the window, it keeps the legacy order.
    assert!(!pipeline.offer_synced(&input));
    let at = |number: u64| {
        let mut frame = input.clone();
        frame.header.as_mut().unwrap().frame_number = number;
        frame
    };
    assert!(
        !pipeline.admits(1) && pipeline.admits(2) && pipeline.admits(33) && !pipeline.admits(34)
    );
    assert!(!pipeline.offer_synced(&at(34)));
    assert!(pipeline.offer_synced(&at(33)));
    assert_eq!(pipeline.queued(), 1);
}

/// A synced frame the clock already holds as a certified candidate (the
/// finalizer stored it first) is queued without rewriting it, so the plan
/// executing it is not invalidated; a different body is still written.
#[test]
fn a_synced_frame_already_held_as_a_certified_candidate_is_not_rewritten() {
    let rig = Rig::new();
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    let input = certified_deploy(&rig);
    assert!(pipeline.offer_synced(&input));
    let sequence = rig.db.inner().latest_sequence_number();
    assert!(pipeline.offer_synced(&input));
    assert_eq!(
        rig.db.inner().latest_sequence_number(),
        sequence,
        "not rewritten"
    );
    assert_eq!(pipeline.queued(), 1);

    let mut other_body = input.clone();
    other_body.requests.push(Default::default());
    assert!(pipeline.offer_synced(&other_body));
    assert_ne!(rig.db.inner().latest_sequence_number(), sequence);
    assert_eq!(
        rig.clock
            .get_global_clock_frame_candidate(1, id(&input).as_ref())
            .unwrap()
            .requests,
        other_body.requests,
    );
}

#[test]
fn atomic_finalizer_keeps_the_legacy_order_beyond_the_admission_window() {
    use quil_cw_consensus::adapters::FrameFinalizer as _;
    let rig = Rig::new();
    let mut far = certified_deploy(&rig);
    far.header.as_mut().unwrap().frame_number = 40;
    let (pipeline, _) = pipeline(&rig, prover(&far), 8);
    let pipeline = Arc::new(pipeline);
    let (tx, mut jobs) = tokio::sync::mpsc::unbounded_channel();
    let heads = Arc::new(AtomicUsize::new(0));
    let finalizer = crate::cw_global_seams::GlobalSeamFinalizer::new(
        rig.clock.clone(),
        tx,
        {
            let heads = heads.clone();
            Arc::new(move |_, _| {
                heads.fetch_add(1, Ordering::SeqCst);
            })
        },
        None,
        prover(&far),
    )
    .with_pipeline(Some(pipeline.clone()));
    let bytes = crate::consensus_wire::encode_global_frame(&far).unwrap();
    let delivered = crate::consensus_wire::decode_global_frame(&bytes).unwrap();
    finalizer.on_finalized(
        far.header.as_ref().unwrap().rank,
        id(&far),
        Some(bytes),
        None,
        true,
    );
    assert_eq!(rig.clock.get_global_clock_frame(40).unwrap(), delivered);
    assert_eq!(heads.load(Ordering::SeqCst), 1);
    assert_eq!(jobs.try_recv().unwrap().1, 40);
    assert_eq!(pipeline.queued(), 0);
}

// Simplex finalizes every ancestor of a finalized block, but only that block
// carries a certificate. After a restart, views can be notarized without
// being finalized until a later one is; a worker waiting at the first
// uncertified ancestor stops GLOBAL publishing.
#[test]
fn a_certified_descendant_publishes_its_notarized_ancestor() {
    let rig = Rig::paying();
    let ancestor = rig.paid_deploy();
    let noop = crate::cw_global_seams::NoopTxn;
    rig.clock
        .put_global_clock_frame_candidate(&ancestor, &noop)
        .unwrap();
    let rank = ancestor.header.as_ref().unwrap().rank;
    let mut descendant = state_frame(&rig.source, 2, rank + 5, id(&ancestor));
    certify_parent(&mut descendant, &rig.signer, 0, rank);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    assert!(pipeline.offer(descendant));
    let FinalizationStep::Published { frame, result } = pipeline.step(1) else {
        panic!("expected the implied ancestor to publish");
    };
    assert_eq!(frame, ancestor);
    assert_eq!((result.processed, result.skipped), (1, 0));
    assert_eq!(rig.source.last_materialized_frame(), 1);
    assert_eq!(rig.clock.get_latest_global_clock_frame().unwrap(), ancestor);
}

#[test]
fn a_certified_frame_that_does_not_link_implies_nothing() {
    let rig = Rig::new();
    let ancestor = rig.deploy();
    let noop = crate::cw_global_seams::NoopTxn;
    rig.clock
        .put_global_clock_frame_candidate(&ancestor, &noop)
        .unwrap();
    let rank = ancestor.header.as_ref().unwrap().rank;
    let unrelated = quil_cw_consensus::adapters::digest_from_identity([9; 32]);
    let mut descendant = state_frame(&rig.source, 2, rank + 5, unrelated);
    certify_parent(&mut descendant, &rig.signer, 0, rank);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    assert!(pipeline.offer(descendant));
    let sequence = rig.db.inner().latest_sequence_number();
    assert!(matches!(pipeline.step(1), FinalizationStep::Idle));
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    assert_eq!(rig.source.last_materialized_frame(), 0);
}

/// A peer serves an ancestor Simplex finalized through a descendant, without a
/// certificate of its own, followed by that descendant. Offered as a chain, the
/// ancestor waits as a candidate (the canonical clock is untouched) and is
/// published atomically through the descendant, not by the legacy path.
#[test]
fn a_synced_chain_publishes_its_uncertified_ancestor_atomically() {
    let rig = Rig::new();
    let ancestor = rig.deploy();
    let rank = ancestor.header.as_ref().unwrap().rank;
    let mut descendant = state_frame(&rig.source, 2, rank + 5, id(&ancestor));
    certify_parent(&mut descendant, &rig.signer, 0, rank);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    let before = rig.clock.get_latest_global_clock_frame().ok();

    assert!(
        !pipeline.offer_synced(&ancestor),
        "alone, the ancestor has no certificate"
    );
    assert!(pipeline.offer_synced_chain(&[ancestor.clone(), descendant.clone()]));
    assert_eq!(
        rig.clock.get_latest_global_clock_frame().ok(),
        before,
        "nothing canonical before publication"
    );
    let FinalizationStep::Published { frame, .. } = pipeline.step(1) else {
        panic!("expected the synced ancestor to publish atomically");
    };
    assert_eq!(frame, ancestor);
    assert_eq!(rig.source.last_materialized_frame(), 1);
}

/// A chain whose frames do not link, or whose top is not certified, is
/// refused whole, so the caller keeps its previous behavior.
#[test]
fn a_synced_chain_that_does_not_link_or_certify_is_refused() {
    let rig = Rig::new();
    let ancestor = rig.deploy();
    let rank = ancestor.header.as_ref().unwrap().rank;
    let unrelated = quil_cw_consensus::adapters::digest_from_identity([9; 32]);
    let mut stranger = state_frame(&rig.source, 2, rank + 5, unrelated);
    certify_parent(&mut stranger, &rig.signer, 0, rank);
    let uncertified = state_frame(&rig.source, 2, rank + 5, id(&ancestor));
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    assert!(!pipeline.offer_synced_chain(&[ancestor.clone(), stranger]));
    assert!(!pipeline.offer_synced_chain(&[ancestor.clone(), uncertified]));
    assert!(!pipeline.offer_synced_chain(&[]));
    let selector =
        quil_crypto::poseidon::hash_bytes_to_32(&ancestor.header.as_ref().unwrap().output).unwrap();
    assert!(
        rig.clock
            .get_global_clock_frame_candidate(1, &selector)
            .is_err(),
        "a refused chain leaves no ancestor candidate"
    );
}

/// While execution trails the head beyond the voting window, an authentic
/// finalization goes to the legacy materializer without an atomic attempt
/// when none is allowed, and after one failed attempt when one is. An
/// unauthentic one is still refused.
#[test]
fn a_catching_up_worker_hands_finalizations_to_the_legacy_path_without_retrying() {
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let (pipeline, seen) = pipeline(&rig, prover(&input), 8);
    let mut substituted = input.clone();
    substituted
        .requests
        .push(quil_types::proto::global::MessageBundle::default());
    pipeline.offer(substituted);
    assert!(matches!(pipeline.step_within(1, 0), FinalizationStep::Idle));
    assert!(rig.clock.get_global_clock_frame(1).is_err());

    pipeline.offer(input.clone());
    let before = rig.source.execution_counts();
    assert!(matches!(
        pipeline.step_within(1, 0),
        FinalizationStep::Legacy
    ));
    assert_eq!(rig.source.execution_counts(), before, "no atomic attempt");
    assert_eq!(
        rig.source.last_materialized_frame(),
        0,
        "nothing executed yet"
    );
    assert_eq!(rig.clock.get_global_clock_frame(1).unwrap(), input);
    assert_eq!(seen.heads.load(Ordering::SeqCst), 0);
    rig.source.materialize(&input).unwrap();
    assert!(pipeline.finish_legacy(&input));

    // One attempt allowed: its failure hands the frame over at once.
    let mut stored = input.clone();
    stored
        .header
        .as_mut()
        .unwrap()
        .public_key_signature_bls48581 = None;
    save(rig.clock.as_ref(), &stored);
    let mut next = state_frame(&rig.source, 2, 73, id(&input));
    certify_parent(
        &mut next,
        &rig.signer,
        0,
        input.header.as_ref().unwrap().rank,
    );
    pipeline.offer(next.clone());
    assert!(matches!(
        pipeline.step_within(2, 1),
        FinalizationStep::Legacy
    ));
    let counts = rig.source.execution_counts();
    assert_eq!((counts.atomic_published, counts.atomic_failed), (0, 1));
    assert_eq!(rig.clock.get_global_clock_frame(2).unwrap(), next);
}

/// Near the head, a finalization whose atomic attempts fail goes to the
/// legacy path after three, and its canonical record then executes in place
/// at once: no frame executes more than three times plus once in place.
/// The canonical clock written ahead by sync is not an attempt.
#[test]
fn a_finalization_handed_over_after_failed_attempts_is_not_attempted_again() {
    let rig = Rig::new();
    let old = certified_deploy(&rig);
    rig.source.materialize(&old).unwrap();
    let mut stored = old.clone();
    stored
        .header
        .as_mut()
        .unwrap()
        .public_key_signature_bls48581 = None;
    save(rig.clock.as_ref(), &stored);
    let mut next = state_frame(&rig.source, 2, 73, id(&old));
    certify_parent(&mut next, &rig.signer, 0, old.header.as_ref().unwrap().rank);
    let (worker, _) = pipeline(&rig, prover(&next), 8);
    worker.offer(next.clone());
    for _ in 0..2 {
        assert!(matches!(worker.step(2), FinalizationStep::Retry(_)));
    }
    assert!(matches!(worker.step(2), FinalizationStep::Legacy));
    assert!(worker.attempted(2));
    let failed = rig.source.execution_counts();
    assert_eq!((failed.atomic_published, failed.atomic_failed), (0, 3));

    // The worker's canonical path.
    let attempts = if worker.attempted(2) {
        0
    } else {
        crate::global_catch_up::AT_HEAD_ATOMIC_ATTEMPTS
    };
    let outcome = crate::global_catch_up::attempt_atomically(attempts, || {
        rig.source.materialize_canonical_atomically(&next, limits())
    });
    assert!(outcome.is_none());
    rig.source.materialize(&next).unwrap();
    assert_eq!(rig.source.last_materialized_frame(), 2);
    let counts = rig.source.execution_counts();
    assert_eq!(
        (counts.atomic_published, counts.atomic_failed),
        (0, 3),
        "three attempts, then in place"
    );
    assert!(worker.finish_legacy(&next));
    assert!(!worker.attempted(2));

    // Written ahead by sync: handed over without an attempt.
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let mut ahead = input.clone();
    ahead.header.as_mut().unwrap().frame_number = 2;
    save(rig.clock.as_ref(), &ahead);
    let (synced, _) = pipeline(&rig, vec![], 8);
    synced.offer(input);
    assert!(matches!(synced.step(1), FinalizationStep::Legacy));
    assert!(!synced.attempted(1));
}

/// A pipeline whose sequenced ingest reports the frame's application frames
/// ingested once `ready` is set.
fn sequenced_pipeline(
    rig: &Rig,
    input: &GlobalFrame,
    ready: &Arc<std::sync::atomic::AtomicBool>,
) -> GlobalFinalizationPipeline {
    let (pipeline, _) = pipeline(rig, prover(input), 8);
    let ready = ready.clone();
    pipeline.with_sequenced_ingest(sequenced(move |_: &GlobalFrame| {
        Ok(ready.load(Ordering::SeqCst))
    }))
}

/// An archive materializes the application frames a GLOBAL frame sequences
/// only when finalization publishes the frame, and shard-header rewards read
/// the shard and world sizes they change. A leader or voter that executed the
/// finalized parent privately before then, past the publication priority,
/// declared or accepted a prover root the finalized execution did not
/// reproduce: every archive logged a prover root mismatch and GLOBAL stalled
/// for 70-160 s (devnet, 2026-10-30). The archive waits until the parent
/// publishes, then votes and proposes on the published state.
#[test]
fn an_archive_never_executes_a_finalized_parent_before_its_sequenced_ingest() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let parent = certified_deploy(&rig);
    rig.put(&parent);
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pipeline = sequenced_pipeline(&rig, &parent, &ready);
    assert!(pipeline.offer(parent.clone()));
    assert!(
        matches!(pipeline.step(1), FinalizationStep::Retry(_)),
        "the parent's application frames are not ingested yet"
    );
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    // Without the wait, a node past its publication priority executes the
    // parent privately (a_voter_lets_its_finalized_parent_publish_before_executing_it_privately).
    let seam = rig.seam(&parent).with_publication_priority(Duration::ZERO);
    for attempt in 0..3 {
        assert!(
            seam.verify_or_defer(context, id(&child), Some(encoded.clone()))
                .is_err(),
            "attempt {attempt}: the vote executed the finalized parent privately before its sequenced ingest"
        );
        assert!(
            seam.propose_with_context(context).is_none(),
            "attempt {attempt}: the proposal executed the finalized parent privately before its sequenced ingest"
        );
    }
    assert!(!rig.executor.busy(), "waiting takes no lease");
    assert_eq!(rig.source.last_materialized_frame(), 0);
    seam.verify_patience_ran_out(context, Duration::from_secs(20));

    ready.store(true, Ordering::SeqCst);
    assert!(matches!(
        pipeline.step(1),
        FinalizationStep::Published { .. }
    ));
    assert_eq!(
        seam.verify_or_defer(context, id(&child), Some(encoded)),
        Ok(true),
        "then it votes on the published state"
    );
    assert!(
        seam.propose_with_context(context).is_some(),
        "and proposes on it"
    );

    let began = logs.lines_with("wait for this archive's finalized frames to publish");
    assert_eq!(began.len(), 1, "one line for the wait: {began:?}");
    assert!(
        began[0].contains("INFO")
            && began[0].contains("parent=1")
            && began[0].contains("published=0")
            && began[0].contains("finalized=1"),
        "{}",
        began[0]
    );
    let declined = logs.lines_with("GLOBAL vote declined");
    assert_eq!(declined.len(), 1, "{declined:?}");
    assert!(
        declined[0].contains("INFO")
            && declined[0].contains("action=\"wait\"")
            && declined[0].contains("finalized frames through 1 wait to publish"),
        "an expected wait, with the event ending it: {}",
        declined[0]
    );
    let ended = logs.lines_with("no longer wait");
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert!(
        ended[0].contains("INFO") && ended[0].contains("through=1"),
        "{}",
        ended[0]
    );
}

/// The wait holds only while finalized frames wait to publish here. A parent
/// that is not finalized may finalize only through its child, so an archive
/// executes it privately at once, as before: waiting for it would halt
/// GLOBAL.
#[test]
fn an_archive_executes_a_parent_not_finalized_here_at_once() {
    let rig = Rig::new();
    let parent = certified_deploy(&rig);
    rig.put(&parent);
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _pipeline = sequenced_pipeline(&rig, &parent, &ready);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    let seam = rig.seam(&parent);
    assert_eq!(
        seam.verify_or_defer(context, id(&child), Some(encoded)),
        Ok(true),
        "a notarized parent is voted on at once"
    );
    assert!(seam.propose_with_context(context).is_some(), "and built on");
}

/// The bounds of the wait, through the consensus adapter: a vote still
/// waiting when its verify patience (20 s) runs out is declined, with one
/// line saying the wait was expected, and the views after it wait the same
/// way; a vote whose parent publishes within the patience is cast on the
/// published state.
#[test]
fn an_archive_vote_waiting_for_publication_declines_at_its_patience_and_votes_once_published() {
    use crate::outage::test_logs::CapturedLogs;
    use quil_cw_consensus::_consensus::simplex::types::Context;
    use quil_cw_consensus::_consensus::types::{Epoch, Round, View};
    use quil_cw_consensus::_consensus::Automaton as _;
    use quil_cw_consensus::_runtime::{deterministic, Clock as _, Runner as _, Supervisor as _};
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let parent = certified_deploy(&rig);
    rig.put(&parent);
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pipeline = sequenced_pipeline(&rig, &parent, &ready);
    assert!(pipeline.offer(parent.clone()));
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let mut context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    let store = BlockStore::new();
    // Past its publication priority only the wait keeps the vote from
    // executing the parent.
    let seam = Arc::new(rig.seam(&parent).with_publication_priority(Duration::ZERO));
    let leader =
        quil_cw_consensus::falcon_base::FalconPublicKey::from_bytes(rig.signer.public_key())
            .unwrap();
    // Checks `child` for `context.view`; publishes the parent after
    // `published_after`, if given. Returns the answer and when it came.
    let verify = |context: ProposalContext,
                  child: &GlobalFrame,
                  published_after: Option<Duration>| {
        let digest = id(child);
        store.put(
            digest,
            crate::consensus_wire::encode_global_frame(child).unwrap(),
        );
        let (seam, store, leader, pipeline, ready) = (&seam, &store, &leader, &pipeline, &ready);
        deterministic::Runner::timed(Duration::from_secs(120)).start(|runtime| async move {
            let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
                runtime.child("automaton"),
                seam.clone(),
                store.clone(),
            );
            let started = runtime.current();
            let pending = automaton
                .verify(
                    Context {
                        round: Round::new(Epoch::new(context.epoch), View::new(context.view)),
                        leader: leader.clone(),
                        parent: (View::new(context.parent_view), context.parent),
                    },
                    digest,
                )
                .await;
            if let Some(after) = published_after {
                runtime.sleep(after).await;
                ready.store(true, Ordering::SeqCst);
                assert!(matches!(
                    pipeline.step(1),
                    FinalizationStep::Published { .. }
                ));
            }
            let verdict = pending.await.ok();
            (verdict, runtime.current().duration_since(started).unwrap())
        })
    };

    for view in [73, 74] {
        context.view = view;
        let mut child = child.clone();
        child.header.as_mut().unwrap().rank = view;
        body_root(&mut child);
        let (verdict, answered) = verify(context, &child, None);
        assert_eq!(verdict, Some(false), "view {view}: unpublished, no vote");
        assert!(
            answered >= Duration::from_secs(20) && answered < Duration::from_secs(21),
            "view {view}: declined when its patience ran out: {answered:?}"
        );
        assert!(!rig.executor.busy());
    }
    assert_eq!(rig.source.last_materialized_frame(), 0);

    context.view = 75;
    let mut child = child.clone();
    child.header.as_mut().unwrap().rank = 75;
    body_root(&mut child);
    let (verdict, answered) = verify(context, &child, Some(Duration::from_secs(5)));
    assert_eq!(verdict, Some(true), "published within the patience: a vote");
    assert!(
        answered >= Duration::from_secs(5) && answered < Duration::from_secs(6),
        "{answered:?}"
    );
    assert_eq!(rig.source.last_materialized_frame(), 1);

    // Each declined view says so once, as an expected wait with the event
    // ending it; the vote cast within the patience says nothing.
    let declined = logs.lines_with("GLOBAL vote declined");
    assert_eq!(
        declined.len(),
        2,
        "one line per declined vote: {declined:?}"
    );
    for (line, view) in declined.iter().zip([73, 74]) {
        assert!(
            line.contains("INFO")
                && line.contains(&format!("view={view}"))
                && line.contains("waited_s=20")
                && line.contains("action=\"wait\"")
                && line.contains("finalized frames through 1 wait to publish"),
            "{line}"
        );
    }
}

/// The application whose committee the shard-reward tests certify a header of.
const REWARDED_APP: [u8; 32] = [0x55; 32];

fn app_data(data: u8) -> (quil_hypergraph::Location, Vec<u8>) {
    (
        quil_hypergraph::Location {
            app_address: REWARDED_APP,
            data_address: [data; 32],
        },
        vec![data; 4096],
    )
}

/// A fixture whose registry holds `shard` as [`REWARDED_APP`]'s committee,
/// whose application holds some data, and which executes shard headers and
/// issues their rewards as an archive does. `extra` more application vertices
/// stand for frames an ingest already materialized.
fn rewarding_fixture(
    global: &quil_crypto::FalconSigner,
    shard: &quil_crypto::FalconSigner,
    extra: bool,
) -> Fixture {
    let stubs = quil_execution::testing::NoopExecutionCrypto::new();
    rewarding_fixture_checking(global, shard, extra, stubs.key_manager)
}

/// [`rewarding_fixture`], its engines checking signatures with `key_manager`.
fn rewarding_fixture_checking(
    global: &quil_crypto::FalconSigner,
    shard: &quil_crypto::FalconSigner,
    extra: bool,
    key_manager: Arc<dyn quil_types::crypto::KeyManager>,
) -> Fixture {
    let fixture = Fixture::seeded_checking(Some(global.public_key()), key_manager, |crdt| {
        crate::genesis::seed_active_prover_on_filter(
            crdt,
            shard.public_key(),
            1000,
            0,
            &REWARDED_APP,
        )
        .unwrap();
        let (location, value) = app_data(1);
        crdt.add_vertex(&location, &value).unwrap();
        crdt.commit(0).unwrap();
    });
    install_header_deps(&fixture);
    if extra {
        let (location, value) = app_data(2);
        fixture
            .source
            .hypergraph
            .add_vertex(&location, &value)
            .unwrap();
        fixture.source.hypergraph.commit(0).unwrap();
    }
    fixture
}

/// Have `fixture` execute shard headers and issue their rewards as an
/// archive does.
fn install_header_deps(fixture: &Fixture) {
    fixture
        .source
        .execution_manager
        .install_global_frame_header_deps(
            fixture.source.prover_registry.clone(),
            Arc::new(crate::rewards::OptRewardIssuance),
            Arc::new(quil_crypto::FalconKeyConstructor),
            Arc::new(quil_tries::ShaInclusionProver),
            Arc::new(TestFrameProver),
        )
        .unwrap();
}

/// `parent` with a shard header of [`REWARDED_APP`] that `shard` certified.
fn with_shard_header(parent: GlobalFrame, shard: &quil_crypto::FalconSigner) -> GlobalFrame {
    with_shard_header_of(parent, shard, 1)
}

/// [`with_shard_header`] with the header of the shard's frame `number`.
fn with_shard_header_of(
    mut parent: GlobalFrame,
    shard: &quil_crypto::FalconSigner,
    number: u64,
) -> GlobalFrame {
    let rank = 4 + number;
    let mut header = quil_types::proto::global::FrameHeader {
        address: REWARDED_APP.to_vec(),
        frame_number: number,
        rank,
        timestamp: 1,
        difficulty: 200_000,
        parent_selector: vec![0; 32],
        requests_root: vec![0; 32],
        state_roots: vec![vec![0; 32]; 4],
        prover: quil_crypto::poseidon::hash_bytes_to_32(shard.public_key())
            .unwrap()
            .to_vec(),
        ..Default::default()
    };
    header.output = quil_crypto::porep::deterministic_app_frame_output(
        &header.parent_selector,
        &header.requests_root,
        &header.state_roots,
        &quil_crypto::porep::derive_storage_beacon(0, &[]),
        header.frame_number,
        header.rank,
        &header.prover,
        header.difficulty,
        0,
        header.timestamp,
        &[],
        0,
        &[],
        &[],
        &[],
    );
    let mut namespace = b"appshard".to_vec();
    namespace.extend_from_slice(&REWARDED_APP);
    header.public_key_signature_bls48581 =
        Some(quil_types::proto::keys::Bls48581AggregateSignature {
            signature: finalization_certificate(&namespace, shard, 0, rank, 0, &header.output),
            ..Default::default()
        });
    parent.requests = vec![quil_types::proto::global::MessageBundle {
        requests: vec![quil_types::proto::global::MessageRequest {
            request: Some(quil_types::proto::global::message_request::Request::Shard(
                header,
            )),
            ..Default::default()
        }],
        ..Default::default()
    }];
    body_root(&mut parent);
    parent
}

/// The defect itself, through the real reward path: the parent carries a
/// certified shard header, and the ingest finalization runs first adds data
/// to that shard, which moves the reward the header credits into the prover
/// tree. A private execution before the ingest therefore yields another root
/// than the finalized execution, and a voter that accepts it votes for a chain
/// no member can execute: every archive logged a prover root mismatch and
/// GLOBAL stalled (devnet, 2026-10-30). The archive waits instead, then accepts
/// only the root finalization published.
#[test]
fn an_archive_never_accepts_a_root_its_finalized_execution_does_not_reproduce() {
    let global = Arc::new(quil_crypto::FalconSigner::generate());
    let shard = quil_crypto::FalconSigner::generate();
    let rig = Rig::over(global.clone(), rewarding_fixture(&global, &shard, false));
    let mut parent = with_shard_header(state_frame(&rig.source, 1, 41, rig.genesis), &shard);
    parent.header.as_mut().unwrap().prover = vec![0x42; 32];
    certify(&mut parent, &rig.signer, 0);
    rig.put(&parent);
    let context = rig.context(&parent);

    // What executing the parent yields without and with the ingest.
    let child_of = |extra: bool| {
        let twin = rewarding_fixture(&global, &shard, extra);
        twin.source.materialize(&parent).unwrap();
        state_frame(&twin.source, 2, context.view, context.parent)
    };
    let private_child = child_of(false);
    let finalized_child = child_of(true);
    let root = |child: &GlobalFrame| {
        child
            .header
            .as_ref()
            .unwrap()
            .prover_tree_commitment
            .clone()
    };
    assert_ne!(
        root(&private_child),
        root(&finalized_child),
        "the ingest moves the reward basis, so the two executions declare different prover roots"
    );

    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (pipeline, _) = pipeline(&rig, prover(&parent), 8);
    let pipeline = pipeline.with_sequenced_ingest({
        let (ready, crdt) = (ready.clone(), rig.source.hypergraph.clone());
        let done = std::sync::atomic::AtomicBool::new(false);
        sequenced(move |_: &GlobalFrame| -> quil_types::error::Result<bool> {
            if !ready.load(Ordering::SeqCst) {
                return Ok(false);
            }
            if !done.swap(true, Ordering::SeqCst) {
                let (location, value) = app_data(2);
                crdt.add_vertex(&location, &value)?;
                crdt.commit(0)?;
            }
            Ok(true)
        })
    });
    assert!(pipeline.offer(parent.clone()));
    assert!(matches!(pipeline.step(1), FinalizationStep::Retry(_)));

    let check = |seam: &GlobalSeamProposer, child: &GlobalFrame| {
        seam.verify_or_defer(
            context,
            id(child),
            Some(crate::consensus_wire::encode_global_frame(child).unwrap()),
        )
    };
    let seam = rig.seam(&parent).with_publication_priority(Duration::ZERO);
    for _ in 0..3 {
        assert!(
            check(&seam, &private_child).is_err(),
            "the vote accepted prover root {} of a private execution before the sequenced \
             ingest; the finalized execution yields {}",
            hex::encode(root(&private_child)),
            hex::encode(root(&finalized_child)),
        );
    }

    ready.store(true, Ordering::SeqCst);
    assert!(matches!(
        pipeline.step(1),
        FinalizationStep::Published { .. }
    ));
    assert_eq!(
        check(&seam, &private_child),
        Ok(false),
        "published: the root of the private execution is refused"
    );
    assert_eq!(
        check(&seam, &finalized_child),
        Ok(true),
        "and the finalized root accepted"
    );
}

type Hook = Box<dyn FnOnce() + Send>;

/// [`TestFrameProver`] that runs what a test gives it in the middle of a
/// private execution: while a proposal is proved, once its parent executed,
/// or while a vote's preparation authenticates an ancestor, once it captured
/// the state it executes that ancestor on.
#[derive(Default)]
struct HookedProver {
    /// One hook per proof, in order.
    proving: std::sync::Mutex<std::collections::VecDeque<Hook>>,
    /// Run when the frame of this number is next verified.
    verifying: std::sync::Mutex<Option<(u64, Hook)>>,
    proofs: AtomicUsize,
}

impl HookedProver {
    fn while_proving(&self, hook: impl FnOnce() + Send + 'static) {
        self.proving.lock().unwrap().push_back(Box::new(hook));
    }
    fn while_verifying(&self, number: u64, hook: impl FnOnce() + Send + 'static) {
        *self.verifying.lock().unwrap() = Some((number, Box::new(hook)));
    }
    fn proofs(&self) -> usize {
        self.proofs.load(Ordering::SeqCst)
    }
}

impl FrameProver for HookedProver {
    fn prove_frame_header(
        &self,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &[Vec<u8>],
        _: &[u8],
        _: i64,
        _: u32,
        _: u64,
        _: u64,
        _: &[u8],
        _: u64,
    ) -> Result<quil_types::proto::global::FrameHeader> {
        unreachable!()
    }
    fn prove_global_frame_header(
        &self,
        parent: &GlobalFrameHeader,
        commitments: &[Vec<u8>],
        root: &[u8],
        auxiliary: &[Vec<u8>],
        requests: &[u8],
        size: u64,
        signer: &dyn Signer,
        timestamp: i64,
        difficulty: u32,
        index: u8,
    ) -> Result<GlobalFrameHeader> {
        self.proofs.fetch_add(1, Ordering::SeqCst);
        // Taken before it runs: what it publishes is verified here too.
        let hook = self.proving.lock().unwrap().pop_front();
        if let Some(hook) = hook {
            println!("REACH mid-execution prove");
            hook();
        }
        TestFrameProver.prove_global_frame_header(
            parent,
            commitments,
            root,
            auxiliary,
            requests,
            size,
            signer,
            timestamp,
            difficulty,
            index,
        )
    }
    fn verify_global_frame_header(&self, header: &GlobalFrameHeader) -> Result<Vec<u8>> {
        let hook = self
            .verifying
            .lock()
            .unwrap()
            .take_if(|(number, _)| *number == header.frame_number);
        if let Some((_, hook)) = hook {
            println!("REACH mid-execution verify");
            hook();
        }
        TestFrameProver.verify_global_frame_header(header)
    }
    fn calculate_multi_proof(
        &self,
        challenge: &[u8; 32],
        difficulty: u32,
        ids: &[&[u8]],
        index: u32,
    ) -> Result<Vec<u8>> {
        TestFrameProver.calculate_multi_proof(challenge, difficulty, ids, index)
    }
    fn verify_multi_proof(
        &self,
        challenge: &[u8; 32],
        difficulty: u32,
        ids: &[&[u8]],
        solutions: &[&[u8]],
    ) -> Result<bool> {
        TestFrameProver.verify_multi_proof(challenge, difficulty, ids, solutions)
    }
}

fn declared_root(frame: &GlobalFrame) -> String {
    hex::encode(&frame.header.as_ref().unwrap().prover_tree_commitment)
}

/// An archive whose frame 1 carries a certified shard header, with the
/// application frame its publication ingests first: that moves the reward
/// the header credits, so a private execution of frame 1 that missed it
/// yields another prover root than the published one.
struct RewardedParent {
    rig: Rig,
    prover: Arc<HookedProver>,
    pipeline: Arc<GlobalFinalizationPipeline>,
    /// The pipeline's ingest, which the catch-up worker runs itself.
    ingest: SequencedIngest,
    /// What that ingest finds of frame 1's application frame: [`HELD`] at
    /// first.
    app_frame: Arc<std::sync::atomic::AtomicU8>,
    parent: GlobalFrame,
    global: Arc<quil_crypto::FalconSigner>,
    shard: quil_crypto::FalconSigner,
    history: fn(&quil_hypergraph::HypergraphCrdt),
}

/// The application frame [`RewardedParent`]'s ingest commits.
fn grow(crdt: &quil_hypergraph::HypergraphCrdt) -> quil_types::error::Result<()> {
    let (location, value) = app_data(2);
    crdt.add_vertex(&location, &value)?;
    crdt.commit(0).map(drop)
}

/// The frame number two shards of [`REWARDED_APP`] both commit at.
const SHARED_NUMBER: u64 = 500;

fn write_app(crdt: &quil_hypergraph::HypergraphCrdt, data: u8, value: u8, frame: u64) {
    let (location, _) = app_data(data);
    crdt.add_vertex(&location, &[value; 4096]).unwrap();
    crdt.commit(frame).unwrap();
}

/// One shard committed frame [`SHARED_NUMBER`], and the application grew
/// since.
fn grown_since(crdt: &quil_hypergraph::HypergraphCrdt) {
    write_app(crdt, 3, 3, SHARED_NUMBER);
    write_app(crdt, 4, 4, SHARED_NUMBER + 1);
}

/// Another shard's frame [`SHARED_NUMBER`], which writes nothing: shards
/// number their own frames, and the commit finds the application's roots as
/// the first shard's frame of that number left them.
fn ingest_empty_frame(crdt: &quil_hypergraph::HypergraphCrdt) -> quil_types::error::Result<()> {
    crdt.commit(SHARED_NUMBER).map(drop)
}

impl RewardedParent {
    fn new() -> Self {
        let rewarded = Self::ingesting(8, grow);
        assert_ne!(
            declared_root(&rewarded.child(false)),
            declared_root(&rewarded.child(true)),
            "the ingest moves the reward basis"
        );
        rewarded
    }

    /// A pipeline that queues at most `max_queued` finalized frames and whose
    /// ingest runs `ingest` once.
    fn ingesting(
        max_queued: usize,
        ingest: impl Fn(&quil_hypergraph::HypergraphCrdt) -> quil_types::error::Result<()>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        Self::ingesting_after(|_| {}, max_queued, ingest)
    }

    /// The same on a node whose application `history` wrote before frame 1.
    fn ingesting_after(
        history: fn(&quil_hypergraph::HypergraphCrdt),
        max_queued: usize,
        ingest: impl Fn(&quil_hypergraph::HypergraphCrdt) -> quil_types::error::Result<()>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        let global = Arc::new(quil_crypto::FalconSigner::generate());
        let shard = quil_crypto::FalconSigner::generate();
        let hooked = Arc::new(HookedProver::default());
        let fixture = rewarding_fixture(&global, &shard, false);
        history(&fixture.source.hypergraph);
        let rig = Rig::over_with_prover(global.clone(), fixture, None, None, hooked.clone());
        let mut parent = with_shard_header(state_frame(&rig.source, 1, 41, rig.genesis), &shard);
        parent.header.as_mut().unwrap().prover = vec![0x42; 32];
        certify(&mut parent, &rig.signer, 0);
        rig.put(&parent);
        let (pipeline, _) = pipeline(&rig, prover(&parent), max_queued);
        let app_frame = Arc::new(std::sync::atomic::AtomicU8::new(HELD));
        let ingest = {
            let crdt = rig.source.hypergraph.clone();
            let app_frame = app_frame.clone();
            let done = std::sync::atomic::AtomicBool::new(false);
            sequenced(move |_: &GlobalFrame| -> quil_types::error::Result<bool> {
                match app_frame.load(Ordering::SeqCst) {
                    MISSING => return Ok(false),
                    REFUSED => {
                        return Err(quil_types::error::QuilError::Store(
                            "the store refused the write".into(),
                        ))
                    }
                    _ => {}
                }
                if !done.swap(true, Ordering::SeqCst) {
                    ingest(&crdt)?;
                }
                Ok(true)
            })
        };
        let pipeline = Arc::new(pipeline.with_sequenced_ingest(ingest.clone()));
        Self {
            rig,
            prover: hooked,
            pipeline,
            ingest,
            app_frame,
            parent,
            global,
            shard,
            history,
        }
    }

    /// A node that executed frame 1, with or without the ingest first.
    fn executed(&self, ingested: bool) -> Fixture {
        let twin = rewarding_fixture(&self.global, &self.shard, ingested);
        (self.history)(&twin.source.hypergraph);
        twin.source.materialize(&self.parent).unwrap();
        twin
    }

    /// The child of frame 1 such a node proposes.
    fn child(&self, ingested: bool) -> GlobalFrame {
        let context = self.rig.context(&self.parent);
        state_frame(
            &self.executed(ingested).source,
            2,
            context.view,
            context.parent,
        )
    }

    /// Consensus finalizes frame 1 here and the finalization worker ingests
    /// its application frame; it cannot publish while the private execution
    /// this runs in holds the lease.
    fn finalize_and_ingest(&self) -> impl FnOnce() + Send + 'static {
        let (pipeline, parent) = (self.pipeline.clone(), self.parent.clone());
        let source = self.rig.source.clone();
        move || {
            assert!(pipeline.offer(parent));
            assert!(!matches!(
                pipeline.step(1),
                FinalizationStep::Published { .. }
            ));
            assert_eq!(source.last_materialized_frame(), 0);
        }
    }

    fn publish(&self) {
        assert!(matches!(
            self.pipeline.step(1),
            FinalizationStep::Published { .. }
        ));
    }
}

fn proposed(proposal: Option<(Digest, Vec<u8>)>) -> Option<GlobalFrame> {
    proposal.map(|(_, bytes)| crate::consensus_wire::decode_global_frame(&bytes).unwrap())
}

fn vote_on(
    seam: &GlobalSeamProposer,
    context: ProposalContext,
    child: &GlobalFrame,
) -> std::result::Result<bool, quil_cw_consensus::adapters::Deferral> {
    seam.verify_or_defer(
        context,
        id(child),
        Some(crate::consensus_wire::encode_global_frame(child).unwrap()),
    )
}

const DISCARDED: &str = "GLOBAL private execution discarded";

/// The wait for publication was checked once, before the leader prepared and
/// proved its proposal. A parent finalized after the check had its
/// application frames ingested while the leader still proved on a private
/// execution without them, and the proposal declared a prover root the
/// published parent does not have: the other archives refused it and the view
/// was lost (11 times in one archive's log, 34-68 s each). The leader discards
/// it and proposes again on the published state.
#[test]
fn a_leader_discards_a_proposal_whose_parent_was_finalized_while_it_proved() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rewarded = RewardedParent::new();
    let published_root = declared_root(&rewarded.child(true));
    let context = rewarded.rig.context(&rewarded.parent);
    let seam = rewarded.rig.seam(&rewarded.parent);

    rewarded
        .prover
        .while_proving(rewarded.finalize_and_ingest());
    if let Some(stale) = proposed(seam.propose_with_context(context)) {
        panic!(
            "STALE-PROPOSAL: proposed on prover root {}, the published parent has {published_root}",
            declared_root(&stale)
        );
    }
    assert_eq!(rewarded.prover.proofs(), 1, "the proposal was proved");
    assert!(
        !rewarded.rig.executor.busy(),
        "the lease is free to publish"
    );

    assert!(seam.propose_with_context(context).is_none());
    assert_eq!(
        rewarded.prover.proofs(),
        1,
        "until the parent publishes the leader waits instead of proving again"
    );

    rewarded.publish();
    let frame = proposed(seam.propose_with_context(context)).expect("then it proposes");
    assert_eq!(declared_root(&frame), published_root);

    let discarded = logs.lines_with(DISCARDED);
    assert_eq!(discarded.len(), 1, "one line per discard: {discarded:?}");
    for field in [
        "INFO",
        "role=\"proposal\"",
        "view=73",
        "parent=1",
        "published_at_start=0",
        "finalized_now=1",
        "lost_ms=",
        "ingest changed the size of 1 shards and the content of 1 applications",
    ] {
        assert!(discarded[0].contains(field), "no {field}: {}", discarded[0]);
    }
}

/// The parent also published before the proof returned (through the
/// materializer's own path, which does not take the execution lease):
/// nothing waits to publish any more, yet the proposal is as stale.
#[test]
fn a_leader_discards_a_proposal_whose_parent_published_while_it_proved() {
    let rewarded = RewardedParent::new();
    let published_root = declared_root(&rewarded.child(true));
    let context = rewarded.rig.context(&rewarded.parent);
    let seam = rewarded.rig.seam(&rewarded.parent);

    rewarded.prover.while_proving({
        let finalize = rewarded.finalize_and_ingest();
        let (source, clock) = (rewarded.rig.source.clone(), rewarded.rig.clock.clone());
        let parent = rewarded.parent.clone();
        move || {
            finalize();
            save(clock.as_ref(), &parent);
            source.materialize(&parent).unwrap();
        }
    });
    let first = proposed(seam.propose_with_context(context));
    assert_eq!(rewarded.rig.source.last_materialized_frame(), 1);
    assert_eq!(
        rewarded.rig.executor.sequenced_publication_wait(1).unwrap(),
        None,
        "nothing waits to publish"
    );
    if let Some(stale) = first {
        panic!(
            "STALE-AFTER-PUBLICATION: proposed on prover root {}, the published parent has {published_root}",
            declared_root(&stale)
        );
    }
    let frame = proposed(seam.propose_with_context(context)).expect("the retry proposes at once");
    assert_eq!(declared_root(&frame), published_root);
}

/// Frames 1 to 3 of an archive that holds them all, each certified.
fn three_frames(rig: &Rig) -> Vec<GlobalFrame> {
    let twin = Fixture::new(Some(rig.signer.public_key()));
    let mut frames = vec![certified_deploy(rig)];
    for (number, view) in [(2, 50), (3, 60)] {
        let parent = frames.last().unwrap();
        twin.source.materialize(parent).unwrap();
        let mut frame = state_frame(&twin.source, number, view, id(parent));
        certify_parent(
            &mut frame,
            &rig.signer,
            0,
            parent.header.as_ref().unwrap().rank,
        );
        frames.push(frame);
    }
    for frame in &frames {
        rig.put(frame);
    }
    frames
}

/// A rig over a [`HookedProver`], its [`three_frames`] and a pipeline whose
/// ingest is always ready.
fn chain_of_three() -> (
    Rig,
    Arc<HookedProver>,
    Vec<GlobalFrame>,
    Arc<GlobalFinalizationPipeline>,
) {
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let hooked = Arc::new(HookedProver::default());
    let fixture = Fixture::new(Some(signer.public_key()));
    let rig = Rig::over_with_prover(signer, fixture, None, None, hooked.clone());
    let frames = three_frames(&rig);
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let pipeline = Arc::new(sequenced_pipeline(&rig, &frames[0], &ready));
    (rig, hooked, frames, pipeline)
}

/// A parent nothing above the published frame is finalized for may finalize
/// only through the child: the leader proposes on it at the first attempt,
/// also once earlier frames were finalized and published. A leader on a
/// published parent keeps its proposal whatever is finalized meanwhile: it
/// executed nothing privately.
#[test]
fn a_leader_proposes_at_once_on_a_parent_that_only_its_child_finalizes() {
    let (rig, hooked, frames, pipeline) = chain_of_three();
    let seam = rig.seam(&frames[1]);
    let context = rig.context(&frames[1]);
    assert!(
        seam.propose_with_context(context).is_some(),
        "HELD-UNFINALIZED: nothing is finalized"
    );
    assert!(pipeline.offer(frames[0].clone()));
    assert!(matches!(
        pipeline.step(1),
        FinalizationStep::Published { .. }
    ));
    assert!(
        seam.propose_with_context(context).is_some(),
        "HELD-UNFINALIZED: frame 1 is finalized and published, its child 2 is not"
    );
    assert_eq!(hooked.proofs(), 2, "each at the first attempt");

    let seam = rig.seam(&frames[0]);
    hooked.while_proving({
        let (pipeline, next) = (pipeline.clone(), frames[1].clone());
        move || assert!(pipeline.offer(next))
    });
    assert!(
        seam.propose_with_context(rig.context(&frames[0])).is_some(),
        "DISCARDED-PUBLISHED-PARENT: the parent executed on the published state"
    );
}

/// Most finalizations during a proof ingest nothing the execution read
/// (197 of 1,614 proposals in three archives' logs preceded their parent's
/// publication, and most of those were accepted): the proposal is correct,
/// and a second proof would miss the leader timeout. It is sent at the first
/// attempt, whether one frame of its ancestry or the parent was finalized.
#[test]
fn a_leader_keeps_a_proposal_whose_ingest_changed_nothing() {
    use crate::outage::test_logs::CapturedLogs;
    for parent in [0, 2] {
        let logs = CapturedLogs::default();
        let _logs = logs.install();
        let (rig, hooked, frames, pipeline) = chain_of_three();
        let seam = rig.seam(&frames[parent]);
        hooked.while_proving({
            let (pipeline, frame) = (pipeline.clone(), frames[0].clone());
            move || {
                assert!(pipeline.offer(frame));
                assert!(!matches!(
                    pipeline.step(1),
                    FinalizationStep::Published { .. }
                ));
            }
        });
        let proposal = seam.propose_with_context(rig.context(&frames[parent]));
        assert!(
            proposal.is_some(),
            "HELD-UNCHANGED: the ingest of frame 1 changed nothing"
        );
        assert_eq!(hooked.proofs(), 1);
        assert_eq!(rig.source.last_materialized_frame(), 0);
        assert!(logs.lines_with(DISCARDED).is_empty());
    }
}

/// A finalized frame reached from its durable candidate, as after a restart:
/// the worker ingests it without any consensus report. With a full queue
/// nothing even records that it is finalized; the leader then proposes again
/// at once, on the state that ingest left, which is the published one.
#[test]
fn a_leader_discards_a_proposal_whose_parent_was_ingested_from_its_durable_candidate() {
    for max_queued in [8, 0] {
        let rewarded = RewardedParent::ingesting(max_queued, grow);
        let published_root = declared_root(&rewarded.child(true));
        let context = rewarded.rig.context(&rewarded.parent);
        let seam = rewarded.rig.seam(&rewarded.parent);
        rewarded.prover.while_proving({
            let (pipeline, parent) = (rewarded.pipeline.clone(), rewarded.parent.clone());
            let clock = rewarded.rig.clock.clone();
            move || {
                clock
                    .put_global_clock_frame_candidate(&parent, &crate::cw_global_seams::NoopTxn)
                    .unwrap();
                assert!(!matches!(
                    pipeline.step(1),
                    FinalizationStep::Published { .. } | FinalizationStep::Idle
                ));
            }
        });
        if let Some(stale) = proposed(seam.propose_with_context(context)) {
            panic!(
                "STALE-DURABLE: queue of {max_queued}: proposed on prover root {}, the published parent has {published_root}",
                declared_root(&stale)
            );
        }
        if max_queued > 0 {
            assert!(seam.propose_with_context(context).is_none(), "it waits");
            rewarded.publish();
        }
        let frame = proposed(seam.propose_with_context(context))
            .expect("DISCARDED-AGAIN: nothing was ingested since the last discard");
        assert_eq!(declared_root(&frame), published_root, "REUSED-STALE");
        assert_eq!(rewarded.prover.proofs(), 2);
    }
}

/// Consensus finalizes the parent from its certificate alone while the leader
/// proves on it: nothing is queued or ingested yet, though the body is in the
/// block store. The leader hands it over and waits for its ingest before it
/// decides.
#[test]
fn a_leader_discards_a_proposal_whose_finalized_parents_body_was_not_handed_over() {
    let rewarded = RewardedParent::new();
    let published_root = declared_root(&rewarded.child(true));
    let context = rewarded.rig.context(&rewarded.parent);
    let finalizer = finalizer_over(&rewarded.rig, &rewarded.pipeline);
    let seam = rewarded
        .rig
        .seam(&rewarded.parent)
        .with_finalizer(finalizer.clone());
    let (done, worker) = std::sync::mpsc::channel::<()>();
    rewarded.prover.while_proving({
        let (pipeline, parent) = (rewarded.pipeline.clone(), rewarded.parent.clone());
        move || {
            finalize_without_body(&finalizer, &parent);
            assert_eq!(pipeline.queued(), 0);
            // The finalization worker: it steps once the frame is queued.
            std::thread::spawn(move || {
                let _done = done;
                let started = std::time::Instant::now();
                while pipeline.queued() == 0 && started.elapsed() < Duration::from_secs(60) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                pipeline.step(1);
            });
        }
    });
    if let Some(stale) = proposed(seam.propose_with_context(context)) {
        panic!(
            "STALE-LATE-BODY: proposed on prover root {}, the published parent has {published_root}",
            declared_root(&stale)
        );
    }
    // The worker's step, and its `done`, ended.
    assert!(worker.recv().is_err());
    if rewarded.rig.source.last_materialized_frame() == 0 {
        rewarded.publish();
    }
    let frame = proposed(seam.propose_with_context(context)).expect("then it proposes");
    assert_eq!(declared_root(&frame), published_root);
}

/// The parent's ingest runs while the proof returns: the leader waits for it
/// rather than compare the state it is about to change.
#[test]
fn a_leader_waits_for_a_running_ingest_before_it_proposes() {
    let (began, running) = std::sync::mpsc::channel();
    let began = std::sync::Mutex::new(began);
    let rewarded = RewardedParent::ingesting(8, move |crdt| {
        began.lock().unwrap().send(()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        grow(crdt)
    });
    let published_root = declared_root(&rewarded.child(true));
    let seam = rewarded.rig.seam(&rewarded.parent);
    rewarded.prover.while_proving({
        let (pipeline, parent) = (rewarded.pipeline.clone(), rewarded.parent.clone());
        move || {
            std::thread::spawn(move || {
                pipeline.offer(parent);
                pipeline.step(1);
            });
            running.recv().unwrap();
        }
    });
    let context = rewarded.rig.context(&rewarded.parent);
    if let Some(stale) = proposed(seam.propose_with_context(context)) {
        panic!(
            "STALE-RUNNING-INGEST: proposed on prover root {}, the published parent has {published_root}",
            declared_root(&stale)
        );
    }
}

/// An ingest the catch-up worker runs on its own thread, held before its
/// first commit until it is released.
struct HeldIngest {
    began: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    release: std::sync::mpsc::Sender<()>,
    worker: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl HeldIngest {
    /// The held ingest, with what its closure calls before it commits.
    fn new() -> (Arc<Self>, impl Fn() + Send + Sync + 'static) {
        let (begin, began) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let ends = std::sync::Mutex::new((begin, released));
        let held = Self {
            began: std::sync::Mutex::new(began),
            release,
            worker: Default::default(),
        };
        (Arc::new(held), move || {
            let (begin, released) = &*ends.lock().unwrap();
            begin.send(()).unwrap();
            released.recv().unwrap();
        })
    }

    /// The catch-up worker ingests for `frame`, whose canonical record it
    /// found: no finalization of it was queued. Returns once the ingest runs.
    fn run(&self, ingest: &SequencedIngest, frame: &GlobalFrame) {
        let (ingest, frame) = (ingest.clone(), frame.clone());
        *self.worker.lock().unwrap() = Some(std::thread::spawn(move || {
            assert!(matches!(ingest(&frame), Ok(true)));
        }));
        self.began.lock().unwrap().recv().unwrap();
    }

    /// Let the ingest commit and end.
    fn finish(&self) {
        self.release.send(()).unwrap();
        let worker = self.worker.lock().unwrap().take().unwrap();
        worker.join().unwrap();
    }
}

/// A [`RewardedParent`] whose catch-up ingest is held before it commits.
fn held_catch_up() -> (Arc<RewardedParent>, Arc<HeldIngest>) {
    let (held, hold) = HeldIngest::new();
    let rewarded = RewardedParent::ingesting(8, move |crdt| {
        hold();
        grow(crdt)
    });
    (Arc::new(rewarded), held)
}

/// The catch-up worker ingests the application frames of a canonical record
/// itself, without the finalization pipeline. A leader whose parent that is
/// proved meanwhile on a state without them: nothing said an ingest ran, so
/// it compared the state before the first commit and proposed.
#[test]
fn a_leader_discards_a_proposal_made_during_an_uncommitted_catch_up_ingest() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let (rewarded, held) = held_catch_up();
    let published_root = declared_root(&rewarded.child(true));
    let context = rewarded.rig.context(&rewarded.parent);
    let seam = rewarded.rig.seam(&rewarded.parent);
    rewarded.prover.while_proving({
        let (held, ingest) = (held.clone(), rewarded.ingest.clone());
        let parent = rewarded.parent.clone();
        move || held.run(&ingest, &parent)
    });
    let stale = proposed(seam.propose_with_context(context));
    held.finish();
    if let Some(stale) = stale {
        panic!(
            "STALE-CATCH-UP-PROPOSAL: proposed on prover root {}, the published parent has {published_root}",
            declared_root(&stale)
        );
    }
    let discarded = logs.lines_with(DISCARDED);
    assert_eq!(discarded.len(), 1, "{discarded:?}");
    assert!(
        discarded[0].contains("the application frames of finalized frame 1 are not all ingested"),
        "{}",
        discarded[0]
    );
    let frame = proposed(seam.propose_with_context(context)).expect("once ingested it proposes");
    assert_eq!(declared_root(&frame), published_root);
}

/// The same for a vote, on a proposal that declares the published root and on
/// one that declares the stale root.
#[test]
fn a_vote_made_during_an_uncommitted_catch_up_ingest_is_retried() {
    for ingested in [true, false] {
        let (rewarded, held) = held_catch_up();
        let child = rewarded.child(ingested);
        let context = rewarded.rig.context(&rewarded.parent);
        let seam = rewarded.rig.seam(&rewarded.parent);
        rewarded.prover.while_verifying(1, {
            let (held, ingest) = (held.clone(), rewarded.ingest.clone());
            let parent = rewarded.parent.clone();
            move || held.run(&ingest, &parent)
        });
        let vote = vote_on(&seam, context, &child);
        held.finish();
        assert!(
            vote.is_err(),
            "STALE-CATCH-UP-VOTE: {vote:?} where the proposal declares the published root: {ingested}"
        );
        assert_eq!(
            vote_on(&seam, context, &child),
            Ok(ingested),
            "once ingested it votes"
        );
    }
}

/// What a [`RewardedParent`]'s ingest finds ([`RewardedParent::app_frame`]):
/// the application frame is missing, the store refuses the ingest, or it is
/// held and the ingest commits it.
const MISSING: u8 = 0;
const REFUSED: u8 = 1;
const HELD: u8 = 2;

/// Frame 1 was written canonically without a note that it is finalized (a
/// candidate write failed, or a descendant implied it once the clock was
/// ahead), and the catch-up worker's ingest of it found an application frame
/// missing, or failed, committing nothing. A proposal or vote executed over
/// the state before frame 1's application frames is stale until that ingest
/// completes or frame 1 publishes: nothing it read changed, yet the published
/// frame 1 differs from it.
#[test]
fn a_decision_waits_for_a_canonical_frame_whose_ingest_did_not_complete() {
    for outcome in [MISSING, REFUSED] {
        let rewarded = RewardedParent::new();
        rewarded.app_frame.store(outcome, Ordering::SeqCst);
        let published_root = declared_root(&rewarded.child(true));
        let stale_child = rewarded.child(false);
        let context = rewarded.rig.context(&rewarded.parent);
        let seam = rewarded.rig.seam(&rewarded.parent);
        rewarded.prover.while_proving({
            let (ingest, parent) = (rewarded.ingest.clone(), rewarded.parent.clone());
            move || {
                let ingested = ingest(&parent);
                assert!(!matches!(ingested, Ok(true)), "{ingested:?}");
            }
        });
        if let Some(stale) = proposed(seam.propose_with_context(context)) {
            panic!(
                "STALE-UNMARKED-INGEST: outcome {outcome}: proposed on prover root {}, the published parent has {published_root}",
                declared_root(&stale)
            );
        }
        assert_eq!(rewarded.rig.executor.finalized_frame(), 0, "noted nowhere");
        assert!(
            vote_on(&seam, context, &stale_child).is_err(),
            "STALE-UNMARKED-VOTE: outcome {outcome}: voted on the state before frame 1's ingest"
        );

        rewarded.app_frame.store(HELD, Ordering::SeqCst);
        assert!(matches!((rewarded.ingest)(&rewarded.parent), Ok(true)));
        let frame =
            proposed(seam.propose_with_context(context)).expect("once ingested it proposes");
        assert_eq!(declared_root(&frame), published_root);
        assert_eq!(vote_on(&seam, context, &stale_child), Ok(false));
    }
}

/// An ingest that did not complete and is no longer running cannot complete
/// within the settle wait (2 s): only another call or the frame's publication
/// ends it. The check of a decision made over the state before it refuses at
/// once, not after that wait, and names the frame it refuses for.
#[test]
fn the_check_after_a_failed_ingest_refuses_without_waiting() {
    const WELL_UNDER_SETTLE: Duration = Duration::from_secs(1);
    for outcome in [MISSING, REFUSED] {
        let rewarded = RewardedParent::new();
        rewarded.app_frame.store(outcome, Ordering::SeqCst);
        let captured = rewarded.rig.source.hypergraph.application_state().unwrap();
        assert!(!matches!((rewarded.ingest)(&rewarded.parent), Ok(true)));
        let since = std::time::Instant::now();
        let changed = rewarded.rig.executor.application_changed(&captured);
        let waited = since.elapsed();
        assert!(
            waited < WELL_UNDER_SETTLE,
            "WAITED-ON-FAILED-INGEST: outcome {outcome}: refused after {waited:?}"
        );
        let (finalized, why) = changed.expect("the ingest did not complete");
        assert_eq!(
            finalized, 1,
            "UNNAMED-FRAME: outcome {outcome}: refused for frame 1: {why}"
        );
    }
}

/// While the last ingest of a frame failed, every private execution above it
/// is discarded: a proposal or vote waits without executing, until that
/// ingest completes.
#[test]
fn a_decision_does_not_execute_while_the_last_ingest_failed() {
    use crate::outage::test_logs::CapturedLogs;
    for outcome in [MISSING, REFUSED] {
        let logs = CapturedLogs::default();
        let _logs = logs.install();
        let rewarded = RewardedParent::new();
        rewarded.app_frame.store(outcome, Ordering::SeqCst);
        let published_root = declared_root(&rewarded.child(true));
        let stale_child = rewarded.child(false);
        let context = rewarded.rig.context(&rewarded.parent);
        let seam = rewarded.rig.seam(&rewarded.parent);
        assert!(!matches!((rewarded.ingest)(&rewarded.parent), Ok(true)));
        for _ in 0..2 {
            assert!(proposed(seam.propose_with_context(context)).is_none());
            assert!(vote_on(&seam, context, &stale_child).is_err());
        }
        let discarded = logs.lines_with(DISCARDED);
        assert!(
            rewarded.prover.proofs() == 0 && discarded.is_empty(),
            "EXECUTED-AFTER-FAILED-INGEST: outcome {outcome}: {} proofs, {discarded:?}",
            rewarded.prover.proofs()
        );

        rewarded.app_frame.store(HELD, Ordering::SeqCst);
        assert!(matches!((rewarded.ingest)(&rewarded.parent), Ok(true)));
        let frame =
            proposed(seam.propose_with_context(context)).expect("once ingested it proposes");
        assert_eq!(declared_root(&frame), published_root);
    }
}

impl RewardedParent {
    /// Frame 1 reaches the canonical clock with no report to finalization, as
    /// from gossip or a poll; its ingest has not started.
    fn write_canonically(&self) -> impl FnOnce() + Send + 'static {
        let (clock, parent) = (self.rig.clock.clone(), self.parent.clone());
        move || save(clock.as_ref(), &parent)
    }

    /// The catch-up worker ingests for the canonical frame 1 and executes it.
    fn catch_up(&self) {
        assert!(matches!((self.ingest)(&self.parent), Ok(true)));
        self.rig.source.materialize(&self.parent).unwrap();
    }
}

/// The parent is written canonically while the leader proves on it, and the
/// worker has not begun its ingest: the proposal misses the application
/// frames that ingest will bring.
#[test]
fn a_leader_discards_a_proposal_whose_parent_became_canonical_while_it_proved() {
    let rewarded = RewardedParent::new();
    let published_root = declared_root(&rewarded.child(true));
    let context = rewarded.rig.context(&rewarded.parent);
    let seam = rewarded.rig.seam(&rewarded.parent);
    rewarded.prover.while_proving(rewarded.write_canonically());
    if let Some(stale) = proposed(seam.propose_with_context(context)) {
        panic!(
            "STALE-CANONICAL-PROPOSAL: proposed on prover root {}, the published parent has {published_root}",
            declared_root(&stale)
        );
    }
    assert!(seam.propose_with_context(context).is_none(), "it waits");
    assert_eq!(rewarded.prover.proofs(), 1, "without proving again");
    rewarded.catch_up();
    let frame = proposed(seam.propose_with_context(context)).expect("then it proposes");
    assert_eq!(declared_root(&frame), published_root);
}

/// The same for a vote.
#[test]
fn a_vote_whose_parent_became_canonical_while_it_executed_is_retried() {
    for ingested in [true, false] {
        let rewarded = RewardedParent::new();
        let child = rewarded.child(ingested);
        let context = rewarded.rig.context(&rewarded.parent);
        let seam = rewarded.rig.seam(&rewarded.parent);
        rewarded
            .prover
            .while_verifying(1, rewarded.write_canonically());
        let vote = vote_on(&seam, context, &child);
        assert!(
            vote.is_err(),
            "STALE-CANONICAL-VOTE: {vote:?} where the proposal declares the published root: {ingested}"
        );
        rewarded.catch_up();
        assert_eq!(
            vote_on(&seam, context, &child),
            Ok(ingested),
            "once published it votes"
        );
    }
}

/// A parent already canonical and not yet executed cannot be executed
/// privately: its execution base is behind the clock. The vote is retried
/// once the worker executed it, not declined, and tries no execution before.
#[test]
fn a_vote_on_a_canonical_parent_waits_for_its_publication() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rewarded = RewardedParent::new();
    let child = rewarded.child(true);
    let context = rewarded.rig.context(&rewarded.parent);
    let seam = rewarded.rig.seam(&rewarded.parent);
    rewarded.write_canonically()();
    let vote = vote_on(&seam, context, &child);
    assert!(
        vote.is_err(),
        "DECLINED-CANONICAL-PARENT: {vote:?} before frame 1 published"
    );
    assert!(seam.propose_with_context(context).is_none());
    let discarded = logs.lines_with(DISCARDED);
    assert!(
        discarded.is_empty(),
        "EXECUTED-BEHIND-THE-CLOCK: {discarded:?}"
    );
    rewarded.catch_up();
    assert_eq!(vote_on(&seam, context, &child), Ok(true));
}

impl RewardedParent {
    /// The canonical clock names frame 1 as its latest, whose header does not
    /// decode: every read of the head fails, not for want of a frame.
    fn break_head(&self) -> impl FnOnce() + Send + 'static {
        let db = self.rig.db.inner();
        move || {
            use quil_store::encoding;
            db.put(encoding::clock_global_frame_key(1), [0xff]).unwrap();
            db.put(encoding::clock_global_latest_index(), 1u64.to_be_bytes())
                .unwrap();
        }
    }

    /// How many rounds a check of a decision made on `captured` waited, and
    /// what it found.
    fn settle(&self, captured: &ApplicationState) -> (usize, Option<(u64, String)>) {
        settle(&self.rig, captured, || {})
    }
}

/// Check a decision made on `captured`, with `first` run in the first round
/// it waits: the rounds it waited, and what it found.
fn settle(
    rig: &Rig,
    captured: &ApplicationState,
    first: impl FnOnce() + Send + 'static,
) -> (usize, Option<(u64, String)>) {
    let rounds = Arc::new(AtomicUsize::new(0));
    let mut first = Some(first);
    rig.executor.while_settling({
        let rounds = rounds.clone();
        move || {
            rounds.fetch_add(1, Ordering::SeqCst);
            if let Some(first) = first.take() {
                first();
            }
        }
    });
    let changed = rig.executor.application_changed(captured);
    (rounds.load(Ordering::SeqCst), changed)
}

/// A canonical head that cannot be read may be a frame whose ingest has not
/// started: a decision over the state before it is refused once the wait
/// ends, not kept as if the clock held no frame.
#[test]
fn a_decision_is_refused_while_the_canonical_head_cannot_be_read() {
    let rewarded = RewardedParent::new();
    let captured = rewarded.rig.source.hypergraph.application_state().unwrap();
    let stale_child = rewarded.child(false);
    let context = rewarded.rig.context(&rewarded.parent);
    let seam = rewarded.rig.seam(&rewarded.parent);
    rewarded.prover.while_verifying(1, rewarded.break_head());
    let vote = vote_on(&seam, context, &stale_child);
    assert!(
        vote.is_err(),
        "STALE-UNREAD-HEAD: {vote:?} on the state before the unread head"
    );
    let (rounds, changed) = rewarded.settle(&captured);
    let (_, why) = changed.expect("STALE-UNREAD-HEAD: the head is unread");
    assert!(
        rounds > 0 && why.contains("canonical GLOBAL head could not be read"),
        "UNNAMED-UNREAD-HEAD: after {rounds} rounds: {why}"
    );
}

/// A latest index that names a frame without a record hides a canonical frame
/// as well: the clock is damaged, not empty. One that is no frame number hides
/// none: the stored frames tell the head, whose ingest has not started.
#[test]
fn a_decision_is_refused_while_the_canonical_index_names_no_frame() {
    let one = 1u64.to_be_bytes();
    for (case, stored, index, refusal) in [
        (
            "no record",
            false,
            &one[..],
            "canonical GLOBAL head could not be read",
        ),
        (
            "a short index",
            true,
            &one[..3],
            "application frames of finalized frame 1 are not all ingested",
        ),
    ] {
        let rewarded = RewardedParent::new();
        let captured = rewarded.rig.source.hypergraph.application_state().unwrap();
        if stored {
            rewarded.write_canonically()();
        }
        rewarded
            .rig
            .db
            .inner()
            .put(quil_store::encoding::clock_global_latest_index(), index)
            .unwrap();
        let (_, changed) = rewarded.settle(&captured);
        let Some((_, why)) = changed else {
            panic!("STALE-DAMAGED-HEAD: {case}: the decision stands as over an empty clock");
        };
        assert!(why.contains(refusal), "UNSEEN-HEAD: {case}: {why}");
    }
}

/// A head read that fails while proposals and votes wait for a canonical
/// frame does not show that the frame published: the wait's end is logged
/// once, when it did.
#[test]
fn a_failed_head_read_does_not_end_the_wait_for_publication() {
    use crate::outage::test_logs::CapturedLogs;
    use quil_store::encoding;
    const BEGAN: &str = "votes wait for this archive's finalized frames to publish";
    const ENDED: &str = "no longer wait: this archive published its finalized frames";
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rewarded = RewardedParent::new();
    let context = rewarded.rig.context(&rewarded.parent);
    let seam = rewarded.rig.seam(&rewarded.parent);
    rewarded.write_canonically()();
    assert!(seam.propose_with_context(context).is_none(), "it waits");
    assert_eq!(logs.lines_with(BEGAN).len(), 1, "premise: the wait began");

    // The clock's latest frame, 2, does not decode.
    let db = rewarded.rig.db.inner();
    let latest = encoding::clock_global_latest_index();
    db.put(encoding::clock_global_frame_key(2), [0xff]).unwrap();
    db.put(&latest, 2u64.to_be_bytes()).unwrap();
    assert!(seam.propose_with_context(context).is_none());
    let ended = logs.lines_with(ENDED);
    assert!(
        ended.is_empty(),
        "UNPUBLISHED-WAIT-ENDED: frame 1 is not published: {ended:?}"
    );

    db.delete(encoding::clock_global_frame_key(2)).unwrap();
    db.put(&latest, 1u64.to_be_bytes()).unwrap();
    rewarded.catch_up();
    assert!(seam.propose_with_context(context).is_some());
    assert_eq!(logs.lines_with(BEGAN).len(), 1, "one wait");
    let ended = logs.lines_with(ENDED);
    assert_eq!(ended.len(), 1, "UNLOGGED-END: {ended:?}");
}

/// A head read that failed once is made again while the check waits: once it
/// succeeds, and that frame's ingest completed, the decision stands.
#[test]
fn a_decision_stands_once_a_failed_head_read_succeeds() {
    let rewarded = RewardedParent::ingesting(8, |_| Ok(()));
    let captured = rewarded.rig.source.hypergraph.application_state().unwrap();
    rewarded.break_head()();
    let (repair, ingest) = (rewarded.write_canonically(), rewarded.ingest.clone());
    let parent = rewarded.parent.clone();
    let (rounds, changed) = settle(&rewarded.rig, &captured, move || {
        repair();
        assert!(matches!(ingest(&parent), Ok(true)));
    });
    assert_eq!(
        (rounds, changed),
        (1, None),
        "HEAD-READ-ONCE: the read succeeds after the first round"
    );
}

/// A clock that holds no frame has no canonical frame to wait for.
#[test]
fn a_decision_stands_at_once_over_an_empty_clock() {
    let rewarded = RewardedParent::new();
    let captured = rewarded.rig.source.hypergraph.application_state().unwrap();
    rewarded.rig.clock.delete_global_frame_range(0, 9).unwrap();
    rewarded
        .rig
        .db
        .inner()
        .delete(quil_store::encoding::clock_global_latest_index())
        .unwrap();
    assert!(
        matches!(
            rewarded.rig.clock.get_latest_global_clock_frame(),
            Err(quil_types::error::QuilError::NotFound(_))
        ),
        "premise: the clock is empty"
    );
    assert_eq!(
        rewarded.settle(&captured),
        (0, None),
        "WAITED-ON-NO-FRAME: nothing is canonical"
    );
}

/// A canonical frame's ingest that starts within the wait and changes nothing
/// leaves the decision correct: the check waits for it although no ingest
/// runs yet, rather than discard the decision.
#[test]
fn a_canonical_frame_whose_ingest_has_not_started_is_waited_for() {
    let rewarded = RewardedParent::ingesting(8, |_| Ok(()));
    let captured = rewarded.rig.source.hypergraph.application_state().unwrap();
    rewarded.write_canonically()();
    let (ingest, parent) = (rewarded.ingest.clone(), rewarded.parent.clone());
    let (rounds, changed) = settle(&rewarded.rig, &captured, move || {
        assert!(matches!(ingest(&parent), Ok(true)));
    });
    assert_eq!(
        (rounds, changed),
        (1, None),
        "UNSTARTED-NOT-WAITED-FOR: its ingest completes in the first round"
    );
}

/// Above a frame whose ingest failed none can start: that frame publishes
/// first. The check refuses at once, whether the higher frame is canonical or
/// noted as finalized.
#[test]
fn a_failed_ingest_below_a_higher_frame_is_not_waited_for() {
    for canonical in [true, false] {
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let rig = Rig::over(signer.clone(), Fixture::new(Some(signer.public_key())));
        let frames = three_frames(&rig);
        let ingest = sequenced(|_: &GlobalFrame| Ok(false));
        let (pipeline, _) = pipeline(&rig, prover(&frames[0]), 8);
        let _pipeline = pipeline.with_sequenced_ingest(ingest.clone());
        let captured = rig.source.hypergraph.application_state().unwrap();
        if canonical {
            save(rig.clock.as_ref(), &frames[0]);
            save(rig.clock.as_ref(), &frames[1]);
        } else {
            rig.executor.note_finalized(2);
        }
        assert!(matches!(ingest(&frames[0]), Ok(false)));
        let (rounds, changed) = settle(&rig, &captured, || {});
        assert_eq!(
            rounds, 0,
            "WAITED-BELOW-A-FAILED-INGEST: canonical: {canonical}"
        );
        let (finalized, why) = changed.expect("frame 1's ingest did not complete");
        assert_eq!(finalized, 2, "canonical: {canonical}: {why}");
    }
}

/// Finalization ingests again for a frame it holds: that retry needs no other
/// frame to publish first, so the check waits for it.
#[test]
fn the_retry_of_a_finalized_frames_failed_ingest_is_waited_for() {
    let rewarded = RewardedParent::ingesting(8, |_| Ok(()));
    let captured = rewarded.rig.source.hypergraph.application_state().unwrap();
    rewarded.app_frame.store(MISSING, Ordering::SeqCst);
    rewarded.rig.executor.note_finalized(1);
    assert!(matches!((rewarded.ingest)(&rewarded.parent), Ok(false)));
    let (ingest, parent) = (rewarded.ingest.clone(), rewarded.parent.clone());
    let app_frame = rewarded.app_frame.clone();
    let (rounds, changed) = settle(&rewarded.rig, &captured, move || {
        app_frame.store(HELD, Ordering::SeqCst);
        assert!(matches!(ingest(&parent), Ok(true)));
    });
    assert_eq!(
        (rounds, changed),
        (1, None),
        "RETRY-NOT-WAITED-FOR: it completes in the first round"
    );
}

/// The mark of an ingest that did not complete ends once its frame publishes
/// some other way (the legacy materializer executes it in place): it must not
/// hold the proposals above that frame for ever.
#[test]
fn a_published_frame_ends_the_wait_for_its_incomplete_ingest() {
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let hooked = Arc::new(HookedProver::default());
    let fixture = Fixture::new(Some(signer.public_key()));
    let rig = Rig::over_with_prover(signer, fixture, None, None, hooked.clone());
    let frames = three_frames(&rig);
    let ingest = sequenced(|_: &GlobalFrame| Ok(false));
    let (pipeline, _) = pipeline(&rig, prover(&frames[0]), 8);
    let _pipeline = pipeline.with_sequenced_ingest(ingest.clone());
    assert!(matches!(ingest(&frames[0]), Ok(false)));
    save(rig.clock.as_ref(), &frames[0]);
    rig.source.materialize(&frames[0]).unwrap();
    assert!(
        rig.seam(&frames[1])
            .propose_with_context(rig.context(&frames[1]))
            .is_some(),
        "HELD-AFTER-PUBLICATION: frame 1 published without its ingest"
    );
    assert_eq!(hooked.proofs(), 1, "at the first attempt");
}

/// The catch-up worker runs before GLOBAL consensus starts, and one ingest can
/// take minutes: an ingest begun before the pipeline existed counts as well.
#[test]
fn a_leader_discards_a_proposal_during_an_ingest_begun_before_the_pipeline() {
    let rig = Rig::new();
    let parent = certified_deploy(&rig);
    rig.put(&parent);
    let (held, hold) = HeldIngest::new();
    let ingest = sequenced(move |_: &GlobalFrame| {
        hold();
        Ok(true)
    });
    held.run(&ingest, &parent);
    let (pipeline, _) = pipeline(&rig, prover(&parent), 8);
    let _pipeline = pipeline.with_sequenced_ingest(ingest);
    let seam = rig.seam(&parent);
    let context = rig.context(&parent);
    let early = seam.propose_with_context(context);
    held.finish();
    assert!(
        early.is_none(),
        "EARLY-INGEST: proposed while frame 1's application frames were not ingested"
    );
    assert!(seam.propose_with_context(context).is_some());
}

/// An archive restarted with frame 1 and its certified child, frame 2, as
/// durable candidates: frame 1 is final through frame 2, and nothing was
/// queued in this process. `ancestor` changes frame 1's stored candidate.
fn restarted_below_a_durable_descendant(
    ancestor: impl FnOnce(&mut GlobalFrame),
) -> (
    [GlobalFrame; 2],
    Rig,
    GlobalFinalizationPipeline,
    Arc<AtomicBool>,
) {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let rank = parent.header.as_ref().unwrap().rank;
    let mut descendant = state_frame(&rig.source, 2, rank + 5, id(&parent));
    certify_parent(&mut descendant, &rig.signer, 0, rank);
    rig.put(&descendant);
    let mut stored = parent.clone();
    ancestor(&mut stored);
    for frame in [&stored, &descendant] {
        rig.clock
            .put_global_clock_frame_candidate(frame, &crate::cw_global_seams::NoopTxn)
            .unwrap();
    }
    let ready = Arc::new(AtomicBool::new(false));
    let pipeline = sequenced_pipeline(&rig, &parent, &ready);
    ([parent, descendant], rig, pipeline, ready)
}

/// After a restart only the store knows that a descendant finalized frame 1.
/// The worker publishes it once its application frames are ingested; until
/// then no proposal or vote may execute it without them.
#[test]
fn a_restarted_archive_waits_for_a_frame_its_durable_descendant_finalized() {
    let ([parent, descendant], rig, pipeline, ready) = restarted_below_a_durable_descendant(|_| {});
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    let seam = rig.seam(&parent).with_publication_priority(Duration::ZERO);
    assert!(
        matches!(pipeline.step(1), FinalizationStep::Retry(_)),
        "frame 1 waits for its application frames"
    );
    assert_eq!(pipeline.queued(), 0, "nothing was queued in this process");
    assert_eq!(
        rig.executor.sequenced_publication_wait(1).unwrap(),
        publishing(0, 2),
        "IMPLIED-NOT-NOTED: the archive does not know that frame 2 is final"
    );
    assert!(vote_on(&seam, context, &child).is_err(), "the vote waits");
    assert!(
        seam.propose_with_context(context).is_none(),
        "the proposal waits"
    );

    ready.store(true, Ordering::SeqCst);
    assert!(matches!(
        pipeline.step(1),
        FinalizationStep::Published { .. }
    ));
    // Frame 1 carries no certificate of its own, so frame 2 is not published
    // atomically over it: the worker executes it in place.
    let step = (0..8)
        .map(|_| pipeline.step(2))
        .find(|step| !matches!(step, FinalizationStep::Retry(_)));
    assert!(matches!(step, Some(FinalizationStep::Legacy)), "{step:?}");
    rig.source.materialize(&descendant).unwrap();
    assert!(pipeline.finish_legacy(&descendant));
    assert_eq!(rig.executor.sequenced_publication_wait(3).unwrap(), None);
    expected.source.materialize(&descendant).unwrap();
    let context = rig.context(&descendant);
    let child = state_frame(&expected.source, 3, context.view, context.parent);
    let seam = rig.seam(&descendant);
    assert_eq!(vote_on(&seam, context, &child), Ok(true));
    assert!(seam.propose_with_context(context).is_some());
}

/// A descendant above a chain that fails authentication never publishes, so
/// it must hold no proposal or vote: they would wait for ever.
#[test]
fn a_descendant_whose_chain_is_rejected_holds_nothing() {
    let ([parent, _], rig, pipeline, ready) = restarted_below_a_durable_descendant(|stored| {
        stored.requests.clear();
    });
    for ingested in [false, true] {
        ready.store(ingested, Ordering::SeqCst);
        for _ in 0..2 {
            assert!(!matches!(
                pipeline.step(1),
                FinalizationStep::Published { .. } | FinalizationStep::Legacy
            ));
        }
        assert_eq!(
            rig.executor.sequenced_publication_wait(1).unwrap(),
            None,
            "REJECTED-HOLDS: proposals and votes wait for a frame that never publishes"
        );
    }
    let seam = rig.seam(&parent);
    assert!(seam.propose_with_context(rig.context(&parent)).is_some());
}

/// A finalized frame whose ingest does not finish in time may still change
/// what the execution read: the proposal is discarded, and the next waits for
/// that frame to publish.
#[test]
fn a_leader_discards_a_proposal_whose_parents_ingest_does_not_finish() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let (rig, hooked, frames, pipeline) = chain_of_three();
    let seam = rig.seam(&frames[0]);
    let context = rig.context(&frames[0]);
    hooked.while_proving({
        let (pipeline, frame) = (pipeline.clone(), frames[0].clone());
        move || assert!(pipeline.offer(frame))
    });
    assert!(
        seam.propose_with_context(context).is_none(),
        "NOT-INGESTED: frame 1 is finalized, its application frames are not ingested"
    );
    let discarded = logs.lines_with(DISCARDED);
    assert_eq!(discarded.len(), 1, "{discarded:?}");
    assert!(
        discarded[0].contains("the application frames of finalized frame 1 are not all ingested"),
        "{}",
        discarded[0]
    );
    assert!(matches!(
        pipeline.step(1),
        FinalizationStep::Published { .. }
    ));
    assert!(seam.propose_with_context(context).is_some());
    assert_eq!(hooked.proofs(), 2);
}

/// The same for a vote: an execution whose parent's ingest changed nothing
/// answers at the first call, for and against, rather than defer until the
/// adapter's patience declines the vote.
#[test]
fn a_vote_whose_parents_ingest_changed_nothing_counts_at_once() {
    for correct in [true, false] {
        let rewarded = RewardedParent::ingesting(8, |_| Ok(()));
        let child = rewarded.child(!correct);
        let context = rewarded.rig.context(&rewarded.parent);
        let seam = rewarded.rig.seam(&rewarded.parent);
        rewarded
            .prover
            .while_verifying(1, rewarded.finalize_and_ingest());
        let vote = vote_on(&seam, context, &child);
        assert_eq!(
            vote,
            Ok(correct),
            "DEFERRED-UNCHANGED: the ingest of the parent changed nothing"
        );
        assert!(rewarded.prover.verifying.lock().unwrap().is_none());
        assert_eq!(rewarded.rig.source.last_materialized_frame(), 0);
    }
}

/// An empty application frame numbered as an earlier one of another shard of
/// its application writes nothing: the vote counts at the first call, for and
/// against.
#[test]
fn a_vote_counts_at_once_when_the_ingest_repeats_another_shards_frame_number() {
    for correct in [true, false] {
        let rewarded = RewardedParent::ingesting_after(grown_since, 8, ingest_empty_frame);
        let child = rewarded.child(false);
        let child = if correct {
            child
        } else {
            let mut other = child;
            other.header.as_mut().unwrap().prover_tree_commitment[0] ^= 1;
            other
        };
        let context = rewarded.rig.context(&rewarded.parent);
        let seam = rewarded.rig.seam(&rewarded.parent);
        rewarded
            .prover
            .while_verifying(1, rewarded.finalize_and_ingest());
        assert_eq!(
            vote_on(&seam, context, &child),
            Ok(correct),
            "DEFERRED-REPEATED: the ingest of the parent wrote nothing"
        );
        assert!(rewarded.prover.verifying.lock().unwrap().is_none());
        assert_eq!(rewarded.rig.source.last_materialized_frame(), 0);
    }
}

/// The same for a leader: it proposes at the first attempt.
#[test]
fn a_leader_proposes_at_once_when_the_ingest_repeats_another_shards_frame_number() {
    let rewarded = RewardedParent::ingesting_after(grown_since, 8, ingest_empty_frame);
    let context = rewarded.rig.context(&rewarded.parent);
    let seam = rewarded.rig.seam(&rewarded.parent);
    rewarded
        .prover
        .while_proving(rewarded.finalize_and_ingest());
    assert!(
        seam.propose_with_context(context).is_some(),
        "HELD-REPEATED: the ingest of the parent wrote nothing"
    );
    assert_eq!(rewarded.prover.proofs(), 1);
    assert_eq!(rewarded.rig.source.last_materialized_frame(), 0);
}

/// An ingest that replaces a value by another of its size changes content
/// only. The empty frame after it, numbered as the one the execution read,
/// does not bring the replaced content back: the proposal is discarded.
#[test]
fn a_leader_discards_a_proposal_whose_rewritten_content_an_empty_frame_follows() {
    let rewarded = RewardedParent::ingesting_after(
        |crdt| {
            // Until sizes are exact, an overwrite also counts its size again.
            crdt.activate_exact_sizes(&[REWARDED_APP]).unwrap();
            write_app(crdt, 3, 3, SHARED_NUMBER);
        },
        8,
        |crdt| {
            write_app(crdt, 3, 9, SHARED_NUMBER + 1);
            ingest_empty_frame(crdt)
        },
    );
    let context = rewarded.rig.context(&rewarded.parent);
    let seam = rewarded.rig.seam(&rewarded.parent);
    rewarded
        .prover
        .while_proving(rewarded.finalize_and_ingest());
    assert!(
        seam.propose_with_context(context).is_none(),
        "KEPT-REWRITTEN: the ingest replaced application content"
    );
    assert_eq!(rewarded.prover.proofs(), 1);
}

/// The vote path has the same gap: a voter whose parent was finalized after
/// its check executed the parent without the ingest, refused the correct
/// proposal and accepted the one no published execution reproduces. It asks
/// again instead, and judges both on the published state.
#[test]
fn a_vote_whose_parent_was_finalized_while_it_executed_waits_for_publication() {
    use crate::outage::test_logs::CapturedLogs;
    for ingested in [true, false] {
        let logs = CapturedLogs::default();
        let _logs = logs.install();
        let rewarded = RewardedParent::new();
        let child = rewarded.child(ingested);
        let context = rewarded.rig.context(&rewarded.parent);
        let seam = rewarded.rig.seam(&rewarded.parent);
        rewarded
            .prover
            .while_verifying(1, rewarded.finalize_and_ingest());
        let vote = vote_on(&seam, context, &child);
        assert!(
            rewarded.prover.verifying.lock().unwrap().is_none(),
            "the parent was finalized while the vote executed it"
        );
        assert!(
            vote.is_err(),
            "STALE-VOTE: {vote:?} on a proposal whose root is {} the published one",
            if ingested { "" } else { "not" }
        );
        assert!(
            logs.lines_with("declares a parent state other than")
                .is_empty(),
            "nothing is said of the proposer"
        );
        assert!(vote_on(&seam, context, &child).is_err(), "it waits");
        rewarded.publish();
        assert_eq!(vote_on(&seam, context, &child), Ok(ingested));
        let discarded = logs.lines_with(DISCARDED);
        assert_eq!(discarded.len(), 1, "{discarded:?}");
        assert!(discarded[0].contains("role=\"vote\""), "{}", discarded[0]);
    }
}

/// Deeper in the ancestry the stale execution fails instead: the parent
/// declares the published state of an ancestor the voter executed without
/// its ingest. That failure refuses nothing either.
#[test]
fn a_vote_whose_ancestor_was_finalized_while_it_executed_waits_for_publication() {
    let rewarded = RewardedParent::new();
    let twin = rewarded.executed(true);
    let mut parent = state_frame(&twin.source, 2, 50, id(&rewarded.parent));
    certify_parent(&mut parent, &rewarded.rig.signer, 0, 41);
    twin.source.materialize(&parent).unwrap();
    rewarded.rig.put(&parent);
    let context = rewarded.rig.context(&parent);
    let child = state_frame(&twin.source, 3, context.view, context.parent);
    let seam = rewarded.rig.seam(&parent);
    rewarded
        .prover
        .while_verifying(1, rewarded.finalize_and_ingest());
    let vote = vote_on(&seam, context, &child);
    assert!(
        vote.is_err(),
        "STALE-ANCESTOR-VOTE: {vote:?} on a correct proposal"
    );
    rewarded.publish();
    assert_eq!(
        vote_on(&seam, context, &child),
        Ok(true),
        "the parent itself is not finalized: the vote executes it at once"
    );
}

/// A finalizer over `pipeline`, as an archive's consensus host builds it.
fn finalizer_over(
    rig: &Rig,
    pipeline: &Arc<GlobalFinalizationPipeline>,
) -> Arc<crate::cw_global_seams::GlobalSeamFinalizer> {
    let (jobs, _) = tokio::sync::mpsc::unbounded_channel();
    Arc::new(
        crate::cw_global_seams::GlobalSeamFinalizer::new(
            rig.clock.clone(),
            jobs,
            Arc::new(|_, _| {}),
            None,
            vec![],
        )
        .with_pipeline(Some(pipeline.clone())),
    )
}

/// Consensus finalizes `frame` on this node from its certificate alone.
fn finalize_without_body(
    finalizer: &crate::cw_global_seams::GlobalSeamFinalizer,
    frame: &GlobalFrame,
) {
    use quil_cw_consensus::adapters::FrameFinalizer as _;
    finalizer.on_finalized(
        frame.header.as_ref().unwrap().rank,
        id(frame),
        None,
        None,
        false,
    );
}

/// The residual of the wait for publication, through the real reward path:
/// consensus finalized the parent here from its certificate alone, so the
/// finalizer queued nothing and nothing said the parent was finalized. Once
/// the body arrived, the leader executed the parent privately, without the
/// application frames its publication ingests, and proposed a prover root
/// the published execution did not reproduce; the other archives refused it
/// until the next view (about 1.5 an hour on one archive, 2026-10-31). The
/// leader now hands the arrived body to publication and proposes on the
/// published state.
#[test]
fn a_leader_holding_only_its_finalized_parents_certificate_proposes_on_the_published_state() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let global = Arc::new(quil_crypto::FalconSigner::generate());
    let shard = quil_crypto::FalconSigner::generate();
    let rig = Rig::over(global.clone(), rewarding_fixture(&global, &shard, false));
    let mut parent = with_shard_header(state_frame(&rig.source, 1, 41, rig.genesis), &shard);
    parent.header.as_mut().unwrap().prover = vec![0x42; 32];
    certify(&mut parent, &rig.signer, 0);
    let context = rig.context(&parent);
    let child_of = |extra: bool| {
        let twin = rewarding_fixture(&global, &shard, extra);
        twin.source.materialize(&parent).unwrap();
        state_frame(&twin.source, 2, context.view, context.parent)
    };
    let root = |child: &GlobalFrame| {
        child
            .header
            .as_ref()
            .unwrap()
            .prover_tree_commitment
            .clone()
    };
    let (private_root, finalized_root) = (root(&child_of(false)), root(&child_of(true)));
    assert_ne!(
        private_root, finalized_root,
        "the ingest moves the reward basis"
    );

    let (pipeline, _) = pipeline(&rig, prover(&parent), 8);
    let pipeline = Arc::new(pipeline.with_sequenced_ingest({
        let crdt = rig.source.hypergraph.clone();
        let done = std::sync::atomic::AtomicBool::new(false);
        sequenced(move |_: &GlobalFrame| -> quil_types::error::Result<bool> {
            if !done.swap(true, Ordering::SeqCst) {
                let (location, value) = app_data(2);
                crdt.add_vertex(&location, &value)?;
                crdt.commit(0)?;
            }
            Ok(true)
        })
    }));
    let finalizer = finalizer_over(&rig, &pipeline);
    let seam = rig.seam(&parent).with_finalizer(finalizer.clone());
    let finalized_child = child_of(true);
    let vote = |seam: &GlobalSeamProposer| {
        seam.verify_or_defer(
            context,
            id(&finalized_child),
            Some(crate::consensus_wire::encode_global_frame(&finalized_child).unwrap()),
        )
    };

    finalize_without_body(&finalizer, &parent);
    assert_eq!(pipeline.queued(), 0, "nothing to queue without the body");
    assert!(seam.propose_with_context(context).is_none(), "no body yet");
    assert!(vote(&seam).is_err(), "the vote waits for the body too");

    // The body arrives over the block channel.
    rig.put(&parent);
    for attempt in 0..3 {
        assert!(
            seam.propose_with_context(context).is_none(),
            "attempt {attempt}: the leader executed its finalized parent privately before publishing it"
        );
        assert!(vote(&seam).is_err(), "attempt {attempt}: the vote waits");
    }
    assert_eq!(
        pipeline.queued(),
        1,
        "the arrived body is queued to publish"
    );
    assert_eq!(rig.source.last_materialized_frame(), 0);
    assert!(!rig.executor.busy(), "waiting takes no lease");

    assert!(matches!(
        pipeline.step(1),
        FinalizationStep::Published { .. }
    ));
    assert_eq!(
        vote(&seam),
        Ok(true),
        "then it votes on the published state"
    );
    let (_, bytes) = seam
        .propose_with_context(context)
        .expect("and proposes on it");
    let proposed = crate::consensus_wire::decode_global_frame(&bytes).unwrap();
    assert_eq!(
        hex::encode(root(&proposed)),
        hex::encode(&finalized_root),
        "the proposal declares the published root, not the private one {}",
        hex::encode(&private_root)
    );

    let began = logs.lines_with("holds only the certificate of: executing above it first");
    assert_eq!(began.len(), 1, "one line for the wait: {began:?}");
    assert!(
        began[0].contains("INFO") && began[0].contains("finalized_view=41"),
        "{}",
        began[0]
    );
    let ended = logs.lines_with("its body arrived and was queued to publish");
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert!(
        ended[0].contains("INFO")
            && ended[0].contains("finalized_view=41")
            && ended[0].contains("waited_ms=")
            && ended[0].contains("past_patience=false"),
        "{}",
        ended[0]
    );
    assert!(logs
        .lines_with("stop waiting for a finalized frame")
        .is_empty());
}

/// The bound: a finalized body that never arrives holds proposals and votes
/// at most the patience after its finalization, with one warning when it
/// runs out; then they proceed as before, so GLOBAL never waits on a body no
/// peer delivers. Its publication by the archive poller later ends it.
#[test]
fn a_finalized_body_that_never_arrives_holds_proposals_and_votes_only_until_the_patience() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let parent = certified_deploy(&rig);
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let pipeline = Arc::new(sequenced_pipeline(&rig, &parent, &ready));
    let finalizer = finalizer_over(&rig, &pipeline);
    let patience = Duration::from_millis(300);
    let seam = rig
        .seam(&parent)
        .with_finalizer(finalizer.clone())
        .with_unheld_patience(patience);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();

    finalize_without_body(&finalizer, &parent);
    let started = std::time::Instant::now();
    assert!(seam.propose_with_context(context).is_none());
    let waiting = seam.verify_or_defer(context, id(&child), Some(encoded.clone()));
    if started.elapsed() < patience {
        assert!(waiting.is_err(), "within the patience the vote waits");
    }
    std::thread::sleep(patience + Duration::from_millis(50));
    assert_eq!(
        seam.verify_or_defer(context, id(&child), Some(encoded.clone())),
        Ok(false),
        "past the patience the vote no longer waits: without the body it cannot check the proposal"
    );
    assert!(
        seam.propose_with_context(context).is_none(),
        "nor build one"
    );
    let stopped = logs.lines_with("stop waiting for a finalized frame");
    assert_eq!(
        stopped.len(),
        1,
        "one warning when the patience runs out: {stopped:?}"
    );
    assert!(
        stopped[0].contains("WARN")
            && stopped[0].contains("finalized_view=41")
            && stopped[0].contains("action=\"check\""),
        "{}",
        stopped[0]
    );

    // A copy that later turns up (here the parent as a durable candidate,
    // which the unheld check does not read) is executed as before.
    rig.clock
        .put_global_clock_frame_candidate(&parent, &crate::cw_global_seams::NoopTxn)
        .unwrap();
    assert_eq!(
        seam.verify_or_defer(context, id(&child), Some(encoded)),
        Ok(true),
        "past the patience a vote executes the parent as before"
    );
    assert_eq!(rig.source.last_materialized_frame(), 0);

    // The archive poller publishes it.
    assert!(pipeline.offer_synced(&parent));
    assert!(matches!(
        pipeline.step(1),
        FinalizationStep::Published { .. }
    ));
    assert!(seam.propose_with_context(context).is_some());
    let ended = logs.lines_with("held only the certificate of: it published");
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert!(ended[0].contains("past_patience=true"), "{}", ended[0]);
    assert_eq!(
        logs.lines_with("stop waiting for a finalized frame").len(),
        1,
        "warned once"
    );
}

/// The archive poller publishing the frame ends the wait at once, and a
/// node whose publication ingests nothing never waits: there a private
/// execution reproduces the published one.
#[test]
fn publication_ends_the_wait_for_a_finalized_body_and_only_ingesting_archives_wait() {
    let rig = Rig::new();
    let parent = certified_deploy(&rig);
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let queue = Arc::new(sequenced_pipeline(&rig, &parent, &ready));
    let finalizer = finalizer_over(&rig, &queue);
    let seam = rig.seam(&parent).with_finalizer(finalizer.clone());
    let context = rig.context(&parent);
    finalize_without_body(&finalizer, &parent);
    assert!(seam.propose_with_context(context).is_none());
    assert!(queue.offer_synced(&parent));
    assert!(matches!(queue.step(1), FinalizationStep::Published { .. }));
    assert!(
        seam.propose_with_context(context).is_some(),
        "published: the proposal no longer waits, well within the patience"
    );

    let rig = Rig::new();
    let parent = certified_deploy(&rig);
    rig.clock
        .put_global_clock_frame_candidate(&parent, &crate::cw_global_seams::NoopTxn)
        .unwrap();
    let (plain, _) = pipeline(&rig, prover(&parent), 8);
    let finalizer = finalizer_over(&rig, &Arc::new(plain));
    let seam = rig.seam(&parent).with_finalizer(finalizer.clone());
    finalize_without_body(&finalizer, &parent);
    assert!(
        seam.propose_with_context(rig.context(&parent)).is_some(),
        "without sequenced ingest the parent is executed at once"
    );
}

/// A frame's digest does not cover its body, and the block store keeps
/// the first body that arrives under it: one with its requests cut,
/// arriving first, does not keep the body that matches its header from
/// publication.
#[test]
fn a_finalized_body_is_queued_to_publish_though_another_came_first() {
    let rig = Rig::new();
    let parent = certified_deploy(&rig);
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let queue = Arc::new(sequenced_pipeline(&rig, &parent, &ready));
    let finalizer = finalizer_over(&rig, &queue);
    let seam = rig.seam(&parent).with_finalizer(finalizer.clone());
    let context = rig.context(&parent);
    finalize_without_body(&finalizer, &parent);
    let mut cut = parent.clone();
    cut.requests.clear();
    rig.blocks.put(
        id(&parent),
        crate::consensus_wire::encode_global_frame(&cut).unwrap(),
    );
    assert!(seam.propose_with_context(context).is_none());
    assert_eq!(queue.queued(), 0, "a body with its requests cut is refused");
    rig.put(&parent);
    assert!(seam.propose_with_context(context).is_none());
    assert_eq!(
        queue.queued(),
        1,
        "the body that matches its header is queued to publish"
    );
}

/// A finalization whose atomic attempts fail and then recover: an operator
/// sees the first failure, with its reason, and the end with its duration,
/// and nothing for the failures between.
#[test]
fn a_retry_episode_logs_its_first_failure_and_its_end() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let (pipeline, _) = pipeline(&rig, prover(&input), 8);
    pipeline.offer(input);

    let reader = rig.source.execution_manager.hold_engines_for_test();
    for _ in 0..2 {
        assert!(matches!(pipeline.step(1), FinalizationStep::Retry(_)));
    }
    drop(reader);
    assert!(logs.lines_with("retry episode ended").is_empty());
    assert!(matches!(
        pipeline.step(1),
        FinalizationStep::Published { .. }
    ));

    let first = logs.lines_with("atomic GLOBAL finalization unavailable; retrying");
    assert_eq!(first.len(), 1, "one line per episode: {first:?}");
    assert!(
        first[0].contains(" INFO ")
            && first[0].contains("frame=1")
            && first[0].contains("attempt=1")
            && first[0].contains("execution branch engines: busy elsewhere"),
        "{}",
        first[0]
    );
    let ended = logs.lines_with("retry episode ended");
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert!(
        ended[0].contains(" INFO ")
            && ended[0].contains("frame=1")
            && ended[0].contains("attempts=2")
            && ended[0].contains("duration_ms=")
            && ended[0].contains("outcome=\"published\""),
        "{}",
        ended[0]
    );
    assert!(logs.lines_with("legacy materializer").is_empty());
}

/// A gossip validation or RPC cost query holding the engines fails a capture
/// at once, without executing. Retries within the patience are not counted:
/// three of them spanned 300 ms and sent the frame to the legacy path.
#[test]
fn a_source_busy_for_a_moment_is_waited_out_without_the_legacy_path() {
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let (pipeline, _) = pipeline(&rig, prover(&input), 8);
    pipeline.offer(input.clone());
    let reader = rig.source.execution_manager.hold_engines_for_test();
    for _ in 0..10 {
        assert!(matches!(pipeline.step(1), FinalizationStep::Retry(_)));
    }
    assert_eq!(rig.source.execution_counts().atomic_failed, 10);
    assert!(rig.clock.get_global_clock_frame(1).is_err());
    drop(reader);
    let FinalizationStep::Published { frame, .. } = pipeline.step(1) else {
        panic!("expected publication once the reader let go");
    };
    assert_eq!(frame, input);
    assert!(!pipeline.attempted(1));
}

/// The bound: a source still busy past the patience counts again, the frame
/// goes to the legacy path as before and the node goes on past it.
#[test]
fn a_source_busy_past_its_patience_goes_to_the_legacy_path_and_recovers() {
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let patience = Duration::from_millis(50);
    let (pipeline, _) = pipeline_with_busy_patience(&rig, prover(&input), 8, patience);
    pipeline.offer(input.clone());
    let reader = rig.source.execution_manager.hold_engines_for_test();
    assert!(matches!(pipeline.step(1), FinalizationStep::Retry(_)));
    std::thread::sleep(patience * 2);
    for _ in 0..2 {
        assert!(matches!(pipeline.step(1), FinalizationStep::Retry(_)));
    }
    assert!(matches!(pipeline.step(1), FinalizationStep::Legacy));
    assert_eq!(rig.source.execution_counts().atomic_failed, 4);
    drop(reader);
    assert_eq!(rig.clock.get_global_clock_frame(1).unwrap(), input);
    rig.source.materialize(&input).unwrap();
    assert_eq!(rig.source.last_materialized_frame(), 1);
    assert!(pipeline.finish_legacy(&input));
}

/// Holds a forest read on another thread, as a sync diff or split check does,
/// until `until` returns.
fn hold_forest(rig: &Rig, until: impl FnOnce() + Send + 'static) -> std::thread::JoinHandle<()> {
    let crdt = rig.source.hypergraph.clone();
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let _forest = crdt.hold_forest_for_test();
        held_tx.send(()).unwrap();
        until();
    });
    held_rx.recv().unwrap();
    reader
}

/// A forest reader that outlasts the adoption locks' 500 ms patience used to
/// discard the executed frame. It is waited out, and the wait keeps no lock
/// that the registry's readers (leader selection, RPC) need: the forest is
/// released only once reads begun during the wait have completed. How long
/// the wait lasts is the next test's.
#[test]
fn a_forest_reader_past_the_lock_patience_does_not_discard_the_executed_frame() {
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let (pipeline, _) = pipeline(&rig, prover(&input), 8);
    pipeline.offer(input);
    let (release, released) = std::sync::mpsc::channel::<()>();
    let reader = hold_forest(&rig, move || {
        let _ = released.recv();
    });
    let registry = rig.source.prover_registry.clone();
    let (outcome_tx, outcome) = std::sync::mpsc::channel();
    quil_hypergraph::HypergraphCrdt::on_forest_wait_for_test(move || {
        // On another thread: a read here would deadlock on a lock kept by
        // this one.
        let (read_tx, read) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for _ in 0..3 {
                let _ = read_tx.send(registry.get_provers(&[]).is_ok());
            }
        });
        // Only a read that the wait blocks runs into this limit.
        let completed = (0..3).all(|_| read.recv_timeout(Duration::from_secs(60)) == Ok(true));
        drop(release);
        reader.join().unwrap();
        outcome_tx.send(completed).unwrap();
    });

    let step = pipeline.step(1);

    assert_eq!(
        outcome.try_recv(),
        Ok(true),
        "registry reads begun during the forest wait must complete before it ends; {step:?}"
    );
    assert!(
        matches!(step, FinalizationStep::Published { .. }),
        "{step:?}"
    );
    assert_eq!(rig.source.execution_counts().atomic_failed, 0);
}

/// The bound: a reader held past the wait fails the attempt with the lock's
/// name, the attempts run out, and the frame executes in place once it goes.
#[test]
fn a_forest_reader_past_the_wait_names_the_lock_and_the_frame_recovers_in_place() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let (pipeline, _) = pipeline(&rig, prover(&input), 8);
    pipeline.offer(input.clone());
    let (release, released) = std::sync::mpsc::channel::<()>();
    let reader = hold_forest(&rig, move || {
        let _ = released.recv();
    });
    let started = std::time::Instant::now();
    for _ in 0..2 {
        assert!(matches!(pipeline.step(1), FinalizationStep::Retry(_)));
    }
    assert!(matches!(pipeline.step(1), FinalizationStep::Legacy));
    let waited = started.elapsed();
    assert!(
        waited >= quil_types::lock_patience::FOREST_READER_PATIENCE * 3,
        "each attempt waits: {waited:?}"
    );
    assert_eq!(
        logs.lines_with("is busy or poisoned: forest").len(),
        2,
        "the first failure's line and the legacy warning"
    );
    drop(release);
    reader.join().unwrap();
    rig.source.materialize(&input).unwrap();
    assert_eq!(rig.source.last_materialized_frame(), 1);
    assert!(pipeline.finish_legacy(&input));
}

/// Attempts that run out warn with their count and time, and the episode ends
/// once the frame has executed in place.
#[test]
fn an_exhausted_retry_episode_warns_and_ends_when_the_frame_executes_in_place() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let old = certified_deploy(&rig);
    rig.source.materialize(&old).unwrap();
    let mut stored = old.clone();
    stored
        .header
        .as_mut()
        .unwrap()
        .public_key_signature_bls48581 = None;
    save(rig.clock.as_ref(), &stored);
    let mut next = state_frame(&rig.source, 2, 73, id(&old));
    certify_parent(&mut next, &rig.signer, 0, old.header.as_ref().unwrap().rank);
    let (pipeline, _) = pipeline(&rig, prover(&next), 8);
    pipeline.offer(next.clone());
    for _ in 0..2 {
        assert!(matches!(pipeline.step(2), FinalizationStep::Retry(_)));
    }
    assert!(matches!(pipeline.step(2), FinalizationStep::Legacy));

    assert_eq!(
        logs.lines_with("atomic GLOBAL finalization unavailable; retrying")
            .len(),
        1
    );
    let warned = logs.lines_with("through the legacy materializer");
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(
        warned[0].contains(" WARN ")
            && warned[0].contains("frame=2")
            && warned[0].contains("attempts=3")
            && warned[0].contains("waited_ms="),
        "{}",
        warned[0]
    );
    assert!(logs.lines_with("retry episode ended").is_empty());

    rig.source.materialize(&next).unwrap();
    assert!(pipeline.finish_legacy(&next));
    let ended = logs.lines_with("retry episode ended");
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert!(
        ended[0].contains("frame=2")
            && ended[0].contains("attempts=3")
            && ended[0].contains("outcome=\"canonical record\""),
        "{}",
        ended[0]
    );
}

/// A frame another path executed ends its episode when the worker moves on.
#[test]
fn a_retry_episode_ends_when_its_frame_is_passed() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let (pipeline, _) = pipeline(&rig, prover(&input), 8);
    pipeline.offer(input);
    let reader = rig.source.execution_manager.hold_engines_for_test();
    assert!(matches!(pipeline.step(1), FinalizationStep::Retry(_)));
    drop(reader);
    assert!(pipeline.attempted(1));

    pipeline.prune_through(0);
    assert!(pipeline.attempted(1), "not passed yet");
    pipeline.prune_through(1);
    assert!(!pipeline.attempted(1));
    let ended = logs.lines_with("retry episode ended");
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert!(ended[0].contains("outcome=\"passed\""), "{}", ended[0]);
}

// Alt shard updates reach execution unverified: GLOBAL validation skips their
// type. These use only APIs of the base they were first run on.

fn alt_update(key: u8, root_len: usize) -> quil_types::proto::global::AltShardUpdate {
    quil_types::proto::global::AltShardUpdate {
        public_key: vec![key; 3],
        frame_number: 1,
        vertex_adds_root: vec![1; root_len],
        vertex_removes_root: vec![2; root_len],
        hyperedge_adds_root: vec![3; root_len],
        hyperedge_removes_root: vec![4; root_len],
        signature: vec![9; 1],
    }
}

fn alt_bundle(
    updates: &[quil_types::proto::global::AltShardUpdate],
) -> quil_types::proto::global::MessageBundle {
    quil_types::proto::global::MessageBundle {
        requests: updates
            .iter()
            .map(|update| quil_types::proto::global::MessageRequest {
                request: Some(
                    quil_types::proto::global::message_request::Request::AltShardUpdate(
                        update.clone(),
                    ),
                ),
                ..Default::default()
            })
            .collect(),
        timestamp: 1,
    }
}

fn alt_raw(updates: &[quil_types::proto::global::AltShardUpdate]) -> Vec<u8> {
    crate::consensus_wire::proto_message_bundle_to_canonical_bytes_at(&alt_bundle(updates), None)
        .unwrap()
}

/// The certified frame after genesis carrying `updates`, on `rig`'s chain.
fn alt_frame(rig: &Rig, updates: &[quil_types::proto::global::AltShardUpdate]) -> GlobalFrame {
    let mut frame = state_frame(&rig.source, 1, 41, rig.genesis);
    frame.header.as_mut().unwrap().prover = vec![0x42; 32];
    frame.requests.push(alt_bundle(updates));
    body_root(&mut frame);
    certify(&mut frame, &rig.signer, 0);
    frame
}

fn alt_commit(store: &dyn quil_types::store::HypergraphStore, key: u8) -> Vec<u8> {
    let address = quil_crypto::poseidon::hash_bytes_to_32(&[key; 3]).unwrap();
    store.get_latest_alt_shard_commit(&address).unwrap().0
}

/// A bad root in a certified frame publishes atomically like any other frame,
/// and the chain goes on from it.
#[test]
fn a_certified_frame_with_a_bad_alt_shard_root_publishes_atomically() {
    let rig = Rig::new();
    let input = alt_frame(&rig, &[alt_update(7, 1)]);
    let (pipeline, _) = pipeline(&rig, prover(&input), 8);
    assert!(pipeline.offer(input.clone()));
    match pipeline.step(1) {
        FinalizationStep::Published { .. } => {}
        other => panic!(
            "one unauthenticated alt shard update with a bad root failed the atomic publication \
             of a certified GLOBAL frame: {other:?}"
        ),
    }
    assert_eq!(rig.source.last_materialized_frame(), 1);
    let mut next = state_frame(&rig.source, 2, 73, id(&input));
    certify_parent(&mut next, &rig.signer, 0, 41);
    assert!(pipeline.offer(next));
    assert!(
        matches!(pipeline.step(2), FinalizationStep::Published { .. }),
        "the frame after it did not publish"
    );
}

/// Votes and proposals over a frame not yet published execute it first.
#[test]
fn a_vote_and_a_proposal_prepare_over_a_bad_alt_shard_root() {
    let rig = Rig::new();
    let parent = alt_frame(&rig, &[alt_update(7, 1)]);
    rig.put(&parent);
    let context = rig.context(&parent);
    for for_proposal in [false, true] {
        if let Err(error) =
            rig.executor
                .prepare(context, 1, &rig.blocks, &rig.verifier, for_proposal)
        {
            panic!(
                "one unauthenticated alt shard update with a bad root stops every \
                 {} over its frame: {error}",
                if for_proposal { "proposal" } else { "vote" }
            );
        }
    }
}

/// Atomic and in-place execution of such a frame agree, with the same state as
/// a frame without it, and none of its updates stored: the outcome of a build
/// without the check, which reaches it in place. Mixed builds cannot split on it.
#[test]
fn a_bad_alt_shard_root_changes_no_root_and_stores_none_of_its_frames_updates() {
    let updates = [alt_update(7, 64), alt_update(8, 1)];
    let body = |number: u64, root: [u8; 32], with: bool| {
        let mut input = frame(number, root);
        if with {
            input.requests = vec![alt_bundle(&updates)];
        }
        input
    };
    let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    let plain = Fixture::new(Some(&key));
    let in_place = Fixture::new(Some(&key));
    let atomic = Fixture::new(Some(&key));
    let root = plain
        .source
        .capture_execution_branch(limits())
        .unwrap()
        .prover_root()
        .unwrap();
    plain.source.materialize(&body(1, root, false)).unwrap();
    in_place.source.materialize(&body(1, root, true)).unwrap();
    let forest_root = |fixture: &Fixture| {
        fixture
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap()
    };
    let (plain_root, in_place_root) = (forest_root(&plain), forest_root(&in_place));
    let mut branch = atomic.source.capture_execution_branch(limits()).unwrap();
    let atomic_root = match branch.materialize(&body(1, root, true)) {
        Ok(result) => result.prover_root,
        Err(error) => panic!(
            "one unauthenticated alt shard update with a bad root failed atomic execution: {error}"
        ),
    };
    assert_eq!(
        in_place_root, plain_root,
        "alt shard records entered a root"
    );
    assert_eq!(
        atomic_root, plain_root,
        "atomic and in-place execution split"
    );
    let store = branch.execution.hypergraph_store();
    for key in [7, 8] {
        for (how, commit) in [
            ("in place", alt_commit(in_place.store.as_ref(), key)),
            ("atomically", alt_commit(store.as_ref(), key)),
        ] {
            assert!(
                commit.is_empty(),
                "a frame with a bad root stored update {key} {how}, unlike a build without the \
                 check"
            );
        }
    }
}

/// Only a root no commit can hold changes anything: storable updates persist as
/// before, atomically and in place, beside one skipped for an empty key.
#[test]
fn storable_alt_shard_updates_persist_as_before() {
    let mut empty_key = alt_update(0, 1);
    empty_key.public_key.clear();
    let updates = [empty_key, alt_update(7, 64), alt_update(8, 74)];
    let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    let in_place = Fixture::new(Some(&key));
    let atomic = Fixture::new(Some(&key));
    let mut branch = atomic.source.capture_execution_branch(limits()).unwrap();
    let mut input = frame(1, branch.prover_root().unwrap());
    input.requests = vec![alt_bundle(&updates)];
    in_place.source.materialize(&input).unwrap();
    branch.materialize(&input).unwrap();
    let store = branch.execution.hypergraph_store();
    for (key, len) in [(7, 64), (8, 74)] {
        assert_eq!(alt_commit(store.as_ref(), key).len(), len);
        assert_eq!(alt_commit(in_place.store.as_ref(), key).len(), len);
    }
}

/// The collector, a leader's only input, refuses them, and goes on admitting
/// other messages.
#[test]
fn a_leader_proposes_no_alt_shard_update_its_verifier_refuses() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let forged = [
        ("a bad root", alt_raw(&[alt_update(7, 1)])),
        ("a forged key and signature", alt_raw(&[alt_update(8, 64)])),
        (
            "a bad one in a bundle",
            alt_raw(&[alt_update(9, 64), alt_update(10, 1)]),
        ),
    ];
    for (what, raw) in &forged {
        assert!(
            !matches!(
                rig.collector.add_message_outcome(1, raw.clone()),
                crate::message_collector::SubmitOutcome::Accepted
            ),
            "the mempool held an unauthenticated alt shard update with {what}"
        );
    }
    let kept = crate::consensus_wire::proto_message_bundle_to_canonical_bytes_at(
        &parent.requests[0],
        None,
    )
    .unwrap();
    assert!(
        matches!(
            rig.collector.add_message_outcome(1, kept.clone()),
            crate::message_collector::SubmitOutcome::Accepted
        ),
        "a refusal must not stop the messages after it"
    );
    let lease = rig
        .executor
        .prepare(rig.context(&parent), 1, &rig.blocks, &rig.verifier, true)
        .unwrap();
    let messages = lease.prove(&[]).unwrap().state.messages;
    assert!(
        !messages
            .iter()
            .flat_map(|bundle| &bundle.requests)
            .any(|request| matches!(
                request.request,
                Some(quil_types::proto::global::message_request::Request::AltShardUpdate(_))
            )),
        "a leader proposed an unauthenticated alt shard update"
    );
}

/// The value of `name` in `line`, if it is written.
fn logged_field(line: &str, name: &str) -> Option<u64> {
    let value = line
        .split_whitespace()
        .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))?;
    Some(value.parse().unwrap())
}

/// Consensus notarizes and finalizes `frame` on this node, `voting` after the
/// first vote.
fn finalize_after(
    finalizer: &crate::cw_global_seams::GlobalSeamFinalizer,
    frame: &GlobalFrame,
    voting: Duration,
) -> u64 {
    use quil_cw_consensus::adapters::FrameFinalizer as _;
    let view = frame.header.as_ref().unwrap().rank;
    let bytes = crate::consensus_wire::encode_global_frame(frame).unwrap();
    let length = bytes.len() as u64;
    finalizer.on_votes(view, false);
    std::thread::sleep(voting);
    finalizer.on_votes(view, true);
    finalizer.on_finalized(view, id(frame), Some(bytes), None, true);
    length
}

/// A published frame's line carries what each stage measured, from the
/// proposer to the publication, and leaves out what this node did not see:
/// frame 1 was not proposed by this process, frame 2 was.
#[test]
fn a_published_frame_logs_what_each_stage_of_its_turn_cost() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rewarded = RewardedParent::new();
    let finalizer = finalizer_over(&rewarded.rig, &rewarded.pipeline);
    let seam = rewarded
        .rig
        .seam(&rewarded.parent)
        .with_finalizer(finalizer.clone());
    let span = Duration::from_millis(40);

    let parent_bytes = finalize_after(&finalizer, &rewarded.parent, span);
    rewarded.publish();

    rewarded
        .prover
        .while_proving(move || std::thread::sleep(span));
    let context = rewarded.rig.context(&rewarded.parent);
    let mut child = proposed(seam.propose_with_context(context)).expect("it proposes frame 2");
    certify_parent(&mut child, &rewarded.rig.signer, 0, context.parent_view);
    let child_bytes = finalize_after(&finalizer, &child, span);
    assert!(matches!(
        rewarded.pipeline.step(2),
        FinalizationStep::Published { .. }
    ));

    let lines = logs.lines_with("GLOBAL frame published atomically");
    assert_eq!(lines.len(), 2, "one line per frame: {lines:?}");
    let (first, second) = (&lines[0], &lines[1]);
    for (line, frame, bytes, headers) in [(first, 1, parent_bytes, 1), (second, 2, child_bytes, 0)]
    {
        assert!(
            line.contains("INFO") && line.contains("role=\"leader\""),
            "{line}"
        );
        for (name, want) in [
            ("frame", frame),
            ("bytes", bytes),
            ("headers", headers),
            ("storage_proofs", 0),
            ("shield_batches", 0),
        ] {
            assert_eq!(logged_field(line, name), Some(want), "{name} in {line}");
        }
        for name in ["execute_ms", "publish_ms"] {
            assert!(
                logged_field(line, name).is_some(),
                "UNMEASURED-PUBLICATION: no {name} in {line}"
            );
        }
    }
    assert!(
        logged_field(first, "reward_ms").is_some(),
        "UNMEASURED-REWARDS: {first}"
    );
    for name in ["build_ms", "vdf_ms", "quorum_ms"] {
        assert_eq!(logged_field(first, name), None, "{name} in {first}");
    }
    assert_eq!(
        logged_field(second, "reward_ms"),
        None,
        "no header, no rewards: {second}"
    );
    assert!(logged_field(second, "build_ms").is_some(), "{second}");
    for name in ["vdf_ms", "quorum_ms"] {
        assert!(
            logged_field(second, name) >= Some(40),
            "UNMEASURED-TURN: {name} below the 40 ms it took in {second}"
        );
    }
}

/// A finalized frame the worker executed in place has its line too, without
/// the times of a publication it did not make.
#[test]
fn a_frame_executed_from_its_canonical_record_logs_its_turn() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let (pipeline, _) = pipeline(&rig, prover(&input), 8);
    assert!(pipeline.offer(input.clone()));
    assert!(pipeline.finish_legacy(&input));
    assert!(!pipeline.finish_legacy(&input));
    let lines = logs.lines_with("GLOBAL frame executed from its canonical record");
    assert_eq!(lines.len(), 1, "one line for the frame: {lines:?}");
    assert_eq!(logged_field(&lines[0], "frame"), Some(1));
    for name in ["execute_ms", "publish_ms", "reward_ms", "processed"] {
        assert_eq!(logged_field(&lines[0], name), None, "{name}: {lines:?}");
    }
}

/// The turn lines of frames executed from their canonical record.
fn record_lines(logs: &crate::outage::test_logs::CapturedLogs) -> Vec<String> {
    logs.lines_with("GLOBAL frame executed from its canonical record")
}

/// `frame`'s body at height `number`, under a view of its own.
fn at_height(frame: &GlobalFrame, number: u64) -> GlobalFrame {
    let mut frame = frame.clone();
    let header = frame.header.as_mut().unwrap();
    header.frame_number = number;
    header.rank = number;
    frame
}

/// A finalization past the admission window is written canonically, never
/// queued: it has its turn line once it executes. A record that sync wrote has
/// none, nor has one this node finds at its start and finalizes again.
#[test]
fn a_frame_finalized_past_the_queues_reach_logs_its_turn_once() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let past = GlobalFinalizationLimits::default().max_ahead + 1;
    let late = at_height(&certified_deploy(&rig), past);
    let pipeline = default_pipeline(&rig);
    let bytes = finalize_after(&finalizer_over(&rig, &pipeline), &late, Duration::ZERO);
    assert_eq!(pipeline.queued(), 0, "past the queue's reach");
    assert!(rig.clock.get_global_clock_frame(past).is_ok(), "canonical");
    assert!(record_lines(&logs).is_empty(), "not executed yet");

    assert!(!pipeline.finish_legacy(&late), "announced when written");
    let lines = record_lines(&logs);
    assert_eq!(lines.len(), 1, "LATE-TURN-UNLOGGED: {lines:?}");
    assert_eq!(logged_field(&lines[0], "frame"), Some(past));
    assert_eq!(logged_field(&lines[0], "bytes"), Some(bytes));
    assert!(!pipeline.finish_legacy(&late));
    assert_eq!(record_lines(&logs).len(), 1, "one line for the frame");

    let synced = at_height(&late, past + 1);
    save(rig.clock.as_ref(), &synced);
    assert!(!pipeline.finish_legacy(&synced));
    let restarted = default_pipeline(&rig);
    finalize_after(&finalizer_over(&rig, &restarted), &late, Duration::ZERO);
    assert!(!restarted.finish_legacy(&late));
    assert_eq!(record_lines(&logs).len(), 1, "history has no line");
}

/// A pipeline with the limits a node runs with.
fn default_pipeline(rig: &Rig) -> Arc<GlobalFinalizationPipeline> {
    let announcer = FinalizedFrameAnnouncer::new(Arc::new(|_, _| {}), None, vec![]);
    Arc::new(GlobalFinalizationPipeline::new(
        rig.executor.clone(),
        rig.verifier.clone(),
        rig.clock.clone(),
        announcer,
        GlobalFinalizationLimits::default(),
    ))
}

/// An ancestor its certified descendant finalizes is never queued: executed
/// from the canonical record this node writes of it, it has its line too.
#[test]
fn an_ancestor_finalized_by_its_descendant_logs_its_turn_once() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let ancestor = rig.deploy();
    rig.clock
        .put_global_clock_frame_candidate(&ancestor, &crate::cw_global_seams::NoopTxn)
        .unwrap();
    let rank = ancestor.header.as_ref().unwrap().rank;
    let mut descendant = state_frame(&rig.source, 2, rank + 5, id(&ancestor));
    certify_parent(&mut descendant, &rig.signer, 0, rank);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    assert!(pipeline.offer(descendant));
    assert!(matches!(
        pipeline.step_within(1, 0),
        FinalizationStep::Legacy
    ));
    assert!(!pipeline.finish_legacy(&ancestor), "it was not queued");
    let lines = record_lines(&logs);
    assert_eq!(lines.len(), 1, "IMPLIED-TURN-UNLOGGED: {lines:?}");
    assert_eq!(logged_field(&lines[0], "frame"), Some(1));
    assert!(!pipeline.finish_legacy(&ancestor));
    assert_eq!(record_lines(&logs).len(), 1, "one line for the frame");
}

/// A node catching up executes many finalized frames from their canonical
/// records: their lines stop at the bound and go on in the next interval.
#[test]
fn a_catch_up_logs_a_bounded_number_of_turns() {
    use crate::global_turn::{MAX_RECORD_LINES, RECORD_INTERVAL};
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let input = certified_deploy(&rig);
    let (pipeline, _) = pipeline(&rig, vec![], 8);
    let start = std::time::Instant::now();
    let bound = u64::from(MAX_RECORD_LINES);
    let execute = |number: u64, now| {
        let frame = at_height(&input, number);
        assert!(pipeline.offer(frame.clone()));
        assert!(pipeline.finish_canonical_at(&frame, None, now), "announced");
    };
    for number in 1..=3 * bound {
        execute(number, start);
    }
    let lines = record_lines(&logs).len() as u64;
    assert_eq!(lines, bound, "UNBOUNDED-TURNS: {lines} lines");
    execute(3 * bound + 1, start + RECORD_INTERVAL);
    let lines = record_lines(&logs);
    assert_eq!(
        lines.len() as u64,
        bound + 1,
        "the next interval logs again"
    );
    assert_eq!(
        logged_field(lines.last().unwrap(), "frame"),
        Some(3 * bound + 1)
    );
}

/// A node asked to vote on another member's proposal: its line says so and
/// times the quorum, which it knows only from having been asked.
#[test]
fn a_voters_published_frame_logs_its_role_and_time_to_quorum() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rewarded = RewardedParent::new();
    let finalizer = finalizer_over(&rewarded.rig, &rewarded.pipeline);
    let seam = rewarded
        .rig
        .seam(&rewarded.parent)
        .with_finalizer(finalizer.clone());
    finalize_after(&finalizer, &rewarded.parent, Duration::ZERO);
    rewarded.publish();

    let context = rewarded.rig.context(&rewarded.parent);
    let mut child = rewarded.child(true);
    assert_eq!(vote_on(&seam, context, &child), Ok(true));
    certify_parent(&mut child, &rewarded.rig.signer, 0, context.parent_view);
    finalize_after(&finalizer, &child, Duration::from_millis(40));
    assert!(matches!(
        rewarded.pipeline.step(2),
        FinalizationStep::Published { .. }
    ));

    let lines = logs.lines_with("GLOBAL frame published atomically");
    assert_eq!(lines.len(), 2, "one line per frame: {lines:?}");
    let line = &lines[1];
    assert_eq!(logged_field(line, "frame"), Some(2), "{line}");
    assert!(line.contains("role=\"voter\""), "UNNAMED-VOTER: {line}");
    assert!(
        logged_field(line, "quorum_ms") >= Some(40),
        "UNTIMED-QUORUM: below the 40 ms it took in {line}"
    );
    for name in ["build_ms", "vdf_ms"] {
        assert_eq!(logged_field(line, name), None, "{name} in {line}");
    }
}

/// A canonical record published atomically: the line has the publication's
/// times and counts.
#[test]
fn a_canonical_record_published_atomically_logs_its_times_and_counts() {
    use crate::frame_materializer::CanonicalAttempt;
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rewarded = RewardedParent::new();
    let (pipeline, frame) = (&rewarded.pipeline, &rewarded.parent);
    assert!(pipeline.offer(frame.clone()));
    rewarded.write_canonically()();
    assert!(matches!((rewarded.ingest)(frame), Ok(true)));
    let result = match rewarded
        .rig
        .source
        .materialize_canonical_atomically(frame, limits())
    {
        CanonicalAttempt::Published(result) => result,
        other => panic!("not published atomically: {other:?}"),
    };
    assert!(pipeline.finish_canonical(frame, Some(&result)));

    let lines = logs.lines_with("GLOBAL frame executed from its canonical record");
    assert_eq!(lines.len(), 1, "one line for the frame: {lines:?}");
    for (name, want) in [
        ("processed", Some(result.processed as u64)),
        ("skipped", Some(result.skipped as u64)),
        ("execute_ms", result.times.execute_ms),
        ("publish_ms", result.times.publish_ms),
        ("reward_ms", result.times.reward_ms),
    ] {
        assert!(want.is_some(), "the publication measured no {name}");
        assert_eq!(
            logged_field(&lines[0], name),
            want,
            "UNLOGGED-RESULT: {name} in {lines:?}"
        );
    }
}
