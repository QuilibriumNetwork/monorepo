use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

use quil_forest::storage_health;
use quil_forest::StoreRole;
use quil_lifecycle::Supervisor;

pub(crate) struct RuntimeState {
    pub message_collector: Arc<quil_engine::message_collector::MessageCollector>,
    pub prover_registry: Arc<quil_execution::SharedProverRegistry>,
    pub prover_only_flag: Arc<std::sync::atomic::AtomicBool>,
    pub global_event_distributor: Arc<dyn quil_types::consensus::EventDistributor>,
    pub coverage_monitor: Arc<quil_engine::coverage::CoverageMonitor>,
    pub halt_state: Arc<quil_engine::halt_state::HaltState>,
    pub remote_worker_manager_for_halt:
        Arc<std::sync::OnceLock<Arc<quil_engine::remote_worker::RemoteWorkerManager>>>,
}

/// The node's GLOBAL message collector. Only a node taking part in GLOBAL
/// consensus collects from it: elsewhere it refuses every message. Its ranks
/// keep room for shard frame headers and storage epoch proofs, and cap
/// persistent-sector capacity messages.
fn global_message_collector(
    consensus_participant: bool,
) -> Arc<quil_engine::message_collector::MessageCollector> {
    let collector = Arc::new(quil_engine::message_collector::MessageCollector::new());
    collector.set_class_shares();
    if !consensus_participant {
        collector.set_no_proposer();
    }
    collector
}

/// How often the GLOBAL collector logs the refusal counts left since its
/// last lines ([`drain_counts_left`]).
const COUNTS_LEFT_EVERY: Duration = Duration::from_secs(30);

/// Every [`COUNTS_LEFT_EVERY`], log the refusal counts `collector` holds
/// since its last lines, if a line is due
/// (`MessageCollector::report_counts_left_at`, at tokio's clock): only a
/// finalization logs them otherwise, and a GLOBAL stall finalizes nothing.
/// Runs until cancelled.
async fn drain_counts_left(
    collector: Arc<quil_engine::message_collector::MessageCollector>,
) -> anyhow::Result<()> {
    let mut every = tokio::time::interval(COUNTS_LEFT_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        every.tick().await;
        collector.report_counts_left_at(tokio::time::Instant::now().into_std());
    }
}

/// The wait after the first failed startup load of the prover registry;
/// it doubles after each failure up to [`REGISTRY_RETRY_MAX`].
const REGISTRY_RETRY_MIN: Duration = Duration::from_secs(5);
const REGISTRY_RETRY_MAX: Duration = Duration::from_secs(300);

/// Load the prover registry from the master store at startup with `load`
/// (which returns the provers it loaded), retrying after a failure with a
/// backoff from `retry.0` doubling up to `retry.1`, until a load succeeds
/// or `token` is cancelled. A failed load never fails the task: every
/// later refresh retries too, the work that reads the registry waits for
/// its first load ([`super::archive_sync::await_registry_load`]), and each
/// failure tells the operator what to check, or for a corrupt block which
/// store to move aside. A panicking load fails the task, which stops the
/// node: retrying it could only meet the lock the panic poisoned.
async fn load_registry_at_startup<F>(
    load: F,
    token: CancellationToken,
    retry: (Duration, Duration),
) -> anyhow::Result<()>
where
    F: Fn() -> anyhow::Result<usize> + Send + Sync + 'static,
{
    let load = Arc::new(load);
    let started = Instant::now();
    let mut wait = retry.0;
    let mut attempt: u32 = 0;
    loop {
        attempt = attempt.saturating_add(1);
        let once = load.clone();
        let error = match tokio::task::spawn_blocking(move || (*once)()).await {
            Ok(Ok(provers)) if attempt == 1 => {
                info!(provers, "prover registry loaded (background)");
                return Ok(());
            }
            Ok(Ok(provers)) => {
                info!(
                    provers,
                    attempts = attempt,
                    waited_secs = started.elapsed().as_secs(),
                    "prover registry loaded (background) after failed loads; the work that waited for it \
                     resumes"
                );
                return Ok(());
            }
            Ok(Err(error)) => format!("{error:#}"),
            // A panic may leave the registry's lock poisoned, and every
            // retry would then fail on it: the task fails, which stops the
            // node for its service manager to restart it.
            Err(error) => {
                return Err(anyhow::anyhow!("prover registry load panicked: {error}"));
            }
        };
        let class = storage_health::error_class(&error);
        let error = storage_health::redact_paths(&error);
        let (retry_in_secs, waited_secs) = (wait.as_secs(), started.elapsed().as_secs());
        if class == "CORRUPTION" {
            error!(
                scope = "this node",
                store = "master",
                error_class = class,
                attempt,
                retry_in_secs,
                waited_secs,
                %error,
                "prover registry load failed: a block of the master store {}, so consensus, worker allocation and \
                 proving wait for the registry; {}; retrying meanwhile",
                storage_health::CORRUPTION_CAUSE,
                storage_health::corruption_next_step(Some(StoreRole::Master)),
            );
        } else {
            error!(
                scope = "this node",
                store = "master",
                error_class = class,
                attempt,
                retry_in_secs,
                waited_secs,
                %error,
                "prover registry load failed: consensus, worker allocation and proving wait for the registry; \
                 check this node's disk and the error; retrying"
            );
        }
        tokio::select! {
            _ = token.cancelled() => return Ok(()),
            _ = tokio::time::sleep(wait) => {}
        }
        wait = wait.saturating_mul(2).min(retry.1);
    }
}

/// The coverage thresholds of `network`, with the overrides a test network
/// sets in the environment `var` reads. Mainnet takes none: each changes which
/// shards an archive splits or merges there.
///
/// - `QUIL_SPLIT_MAX_PROVERS`: a shard with more Active provers than this
///   splits. A localnet fields fewer than the default.
/// - `QUIL_MIN_PROVERS`: a pair merges when both shards have fewer Active
///   provers than this. The default is above anything a localnet fields, so a
///   fresh split would merge straight back, and a restart makes every shard
///   look starved for a couple of epochs; 0 stops merges.
/// - `QUIL_MAX_SPLITS_PER_EPOCH`: the splits one epoch may hold, more than a
///   localnet's few shards reach.
fn coverage_thresholds(
    network: u8,
    var: impl Fn(&str) -> Option<String>,
) -> quil_engine::coverage::CoverageThresholds {
    let mut thresholds = quil_engine::coverage::CoverageThresholds::mainnet();
    for (name, value) in [
        ("QUIL_SPLIT_MAX_PROVERS", &mut thresholds.max_provers),
        ("QUIL_MIN_PROVERS", &mut thresholds.min_provers),
        (
            "QUIL_MAX_SPLITS_PER_EPOCH",
            &mut thresholds.max_splits_per_epoch,
        ),
    ] {
        let Some(set) = var(name).and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        if network == 0 {
            tracing::warn!(
                name,
                set,
                used = *value,
                "a shard split or merge override is ignored on mainnet: it is for test networks; \
                 remove it from this node's environment"
            );
            continue;
        }
        tracing::warn!(
            name,
            set,
            "shard split or merge override active (test networks only)"
        );
        *value = set;
    }
    thresholds
}

pub(crate) fn init(
    sup: &mut Supervisor<anyhow::Error>,
    network: u8,
    consensus_participant: bool,
    hg_store: Arc<quil_store::RocksHypergraphStore>,
    shard_engines: Arc<
        parking_lot::RwLock<
            std::collections::HashMap<Vec<u8>, quil_engine::app_engine::AppEngineHandle>,
        >,
    >,
) -> RuntimeState {
    // ---------------------------------------------------------------
    // 5c. Message collector + consensus event loop
    // ---------------------------------------------------------------
    let message_collector = global_message_collector(consensus_participant);

    // The consensus event loop is optional — it runs only when this node
    // has a BLS proving key and is an active prover. For now we create
    // the prover registry and message collector, but defer the full
    // HotStuff event loop until the node has synced enough state to
    // determine its role. The consensus components are ready to be
    // wired when this node becomes an active prover.
    let prover_registry = Arc::new(quil_execution::SharedProverRegistry::new());
    {
        let pr = prover_registry.clone();
        let hs = hg_store.clone();
        // Run in background — don't block P2P startup. The registry
        // populates asynchronously; consensus won't start until it's ready.
        // Supervised as a startup task that retries a failed load rather
        // than fail: a failure would stop the node, and its service manager
        // would restart it into the same failure.
        sup.spawn_startup_task("prover-registry-refresh", move |token| {
            load_registry_at_startup(
                move || {
                    pr.refresh_from_store(hs.as_ref())?;
                    Ok(pr.distinct_provers())
                },
                token,
                (REGISTRY_RETRY_MIN, REGISTRY_RETRY_MAX),
            )
        });
    }

    // ---------------------------------------------------------------
    // 5d. Coverage monitor + worker allocator + worker threads
    // ---------------------------------------------------------------
    let prover_only_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let global_event_distributor: Arc<dyn quil_types::consensus::EventDistributor> =
        Arc::new(quil_engine::event_distributor::InMemoryEventDistributor::new());
    let coverage_thresholds = coverage_thresholds(network, |name| std::env::var(name).ok());
    let coverage_monitor = Arc::new(quil_engine::coverage::CoverageMonitor::new(
        prover_registry.clone() as Arc<dyn quil_types::consensus::ProverRegistry>,
        global_event_distributor.clone(),
        coverage_thresholds,
        prover_only_flag.clone(),
    ));

    // Shared halt state — written by the coverage-event subscriber
    // below, read by the lifecycle `join_proposal_ready` gate and by
    // the periodic eviction scheduler. Needs to exist before any
    // consumer references it.
    let halt_state = Arc::new(quil_engine::halt_state::HaltState::new());

    // Spawn subscriber: drains ControlEvents from the in-memory
    // distributor and updates `halt_state` on CoverageHalt /
    // CoverageResume. The separate shard orchestration subscriber is
    // wired below once the prover pipeline exists.
    {
        let mut rx = global_event_distributor.subscribe("halt-state");
        let hs = halt_state.clone();
        sup.run_until_cancelled("halt-state-subscriber", move |_token| async move {
            loop {
                let Some(event) = rx.recv().await else { break };
                match (event.event_type, &event.data) {
                    (
                        quil_types::consensus::ControlEventType::CoverageHalt,
                        quil_types::consensus::ControlEventData::Coverage { filter, duration },
                    ) => {
                        if hs.apply(&event) {
                            info!(
                                filter = hex::encode(filter),
                                duration_frames = *duration,
                                halted_count = hs.halted_count(),
                                "coverage halt entered"
                            );
                            quil_engine::metrics::inc_coverage_halts_entered();
                            quil_engine::metrics::set_halted_shards(hs.halted_count() as u64);
                        }
                    }
                    (
                        quil_types::consensus::ControlEventType::Halt,
                        quil_types::consensus::ControlEventData::Alert { message },
                    ) => {
                        // Hard halt — ALL shards stop. This is a fire
                        // alarm, not a per-shard coverage issue.
                        // Permanent for this process lifetime; operator
                        // must restart after the alert is resolved.
                        error!(
                            message = %message,
                            "GLOBAL ALERT — hard halt, stopping all shard engines"
                        );
                        hs.hard_halt();
                    }
                    (
                        quil_types::consensus::ControlEventType::CoverageResume,
                        quil_types::consensus::ControlEventData::Coverage { filter, .. },
                    ) => {
                        if hs.apply(&event) {
                            info!(
                                filter = hex::encode(filter),
                                halted_count = hs.halted_count(),
                                "coverage halt resumed"
                            );
                            quil_engine::metrics::inc_coverage_resumes();
                            quil_engine::metrics::set_halted_shards(hs.halted_count() as u64);
                        }
                    }
                    (
                        quil_types::consensus::ControlEventType::ShardSplitEligible,
                        quil_types::consensus::ControlEventData::ShardSplit { filter, proposed },
                    ) => {
                        info!(
                            filter = hex::encode(filter),
                            proposed = proposed.len(),
                            "shard split eligible (orchestration pending)"
                        );
                    }
                    (
                        quil_types::consensus::ControlEventType::ShardMergeEligible,
                        quil_types::consensus::ControlEventData::ShardMerge { filters, parent },
                    ) => {
                        info!(
                            filter_count = filters.len(),
                            parent = hex::encode(parent),
                            "shard merge eligible (orchestration pending)"
                        );
                    }
                    (quil_types::consensus::ControlEventType::CoverageWarn, _) => {
                        debug!("coverage warn");
                        quil_engine::metrics::inc_coverage_warns();
                    }
                    _ => {}
                }
            }
            Ok(())
        });
    }

    // Broadcast halt-state changes to every active app shard engine
    // AND every standalone worker process. In-process thread-mode
    // engines receive via the `shard_engines` map; standalone workers
    // receive via the `SetHalted` DataIPC RPC, looked up through
    // `remote_worker_manager_for_halt` (populated later by the
    // cluster-mode branch of the worker_manager setup).
    //
    // Two firings:
    //   1. Edge-triggered: when `halt_state.watch_any_halted()` flips,
    //      push the new value immediately.
    //   2. Periodic resync (every 30s) while a halt is active: covers
    //      worker reconnects and the initial-connect race where a
    //      worker boots mid-halt and would otherwise stay halted=false
    //      until the next edge transition.
    let remote_worker_manager_for_halt: Arc<
        std::sync::OnceLock<Arc<quil_engine::remote_worker::RemoteWorkerManager>>,
    > = Arc::new(std::sync::OnceLock::new());
    {
        let mut rx = halt_state.watch_any_halted();
        let engines = shard_engines.clone();
        let remote_mgr_cell = remote_worker_manager_for_halt.clone();
        let halt_state_for_periodic = halt_state.clone();
        sup.run_until_cancelled("halt-state-broadcaster", move |_token| async move {
            let mut periodic = tokio::time::interval(std::time::Duration::from_secs(30));
            periodic.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    res = rx.changed() => {
                        if res.is_err() { break; }
                        let halted = *rx.borrow();
                        // Scope the read guard: parking_lot::RwLockReadGuard
                        // is !Send, so it must drop before any .await.
                        let count = {
                            let map = engines.read();
                            let n = map.len();
                            for (_filter, handle) in map.iter() {
                                handle.set_halted(halted);
                            }
                            n
                        };
                        if let Some(mgr) = remote_mgr_cell.get() {
                            mgr.broadcast_set_halted(halted).await;
                        }
                        info!(
                            halted,
                            engines = count,
                            "broadcast halt state to app shard engines"
                        );
                    }
                    _ = periodic.tick() => {
                        let halted = halt_state_for_periodic.any_halted();
                        if !halted {
                            continue;
                        }
                        // Re-push to every engine + remote worker so a
                        // freshly-connected worker picks up the halt.
                        {
                            let map = engines.read();
                            for (_filter, handle) in map.iter() {
                                handle.set_halted(true);
                            }
                        }
                        if let Some(mgr) = remote_mgr_cell.get() {
                            mgr.broadcast_set_halted(true).await;
                        }
                    }
                }
            }
            Ok(())
        });
    }

    // Wire prover-only mode into the message collector
    // (the collector checks this flag on each add_message call)
    let mc_prover_only = message_collector.clone();
    let pof = prover_only_flag.clone();
    sup.run_until_cancelled("prover-only-mode-poll", move |_token| async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            interval.tick().await;
            mc_prover_only.set_prover_only_mode(pof.load(std::sync::atomic::Ordering::Relaxed));
        }
    });

    let mc_counts_left = message_collector.clone();
    sup.run_until_cancelled("global-counts-left", move |_token| {
        drain_counts_left(mc_counts_left)
    });

    RuntimeState {
        message_collector,
        prover_registry,
        prover_only_flag,
        global_event_distributor,
        coverage_monitor,
        halt_state,
        remote_worker_manager_for_halt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::log_capture::Capture;
    use quil_engine::message_collector::{Refusal, SubmitOutcome};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// The thresholds of `network` with every override set to `value`, as
    /// (max provers, min provers, splits an epoch).
    fn overridden(network: u8, value: &str) -> (u64, u64, u64) {
        let set = coverage_thresholds(network, |_| Some(value.to_string()));
        (set.max_provers, set.min_provers, set.max_splits_per_epoch)
    }

    /// An override left in a mainnet archive's environment stopped its splits
    /// at 0 and lifted the cap at 1000.
    #[test]
    fn mainnet_takes_no_coverage_override() {
        let capture = Capture::default();
        let _guard = capture.install();
        let mainnet = quil_engine::coverage::CoverageThresholds::mainnet();
        let mainnet = (
            mainnet.max_provers,
            mainnet.min_provers,
            mainnet.max_splits_per_epoch,
        );
        for value in ["0", "1000"] {
            assert_eq!(
                overridden(0, value),
                mainnet,
                "MAINNET-OVERRIDE: {value} changed a mainnet threshold"
            );
            let set = value.parse().unwrap();
            assert_eq!(overridden(1, value), (set, set, set), "a test network");
        }
        assert_eq!(overridden(1, "many"), mainnet, "not a number");
    }

    const CORRUPT: &str =
        "Corruption: block checksum mismatch: stored = 1, computed = 2, type = 1 in \
                           /var/lib/node/store/128010.sst offset 0 size 4011";

    /// A corrupt block of the master store failed the startup load of the
    /// prover registry, and with it the node, which its service manager
    /// restarted into the same failure every 15 s. The load is retried
    /// instead, each failure naming the store to move aside, without its
    /// path.
    #[tokio::test]
    async fn a_failed_startup_registry_load_is_retried_not_fatal() {
        let capture = Capture::default();
        let _guard = capture.install();
        let calls = Arc::new(AtomicU32::new(0));
        let counted = calls.clone();
        let loaded = load_registry_at_startup(
            move || {
                if counted.fetch_add(1, Ordering::SeqCst) < 2 {
                    anyhow::bail!(CORRUPT);
                }
                Ok(7)
            },
            CancellationToken::new(),
            (Duration::from_millis(1), Duration::from_millis(2)),
        )
        .await;
        assert!(loaded.is_ok(), "startup_load_failed_the_task: {loaded:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        let failed = capture.lines_with("prover registry load failed");
        assert_eq!(failed.len(), 2, "{failed:?}");
        for line in &failed {
            assert!(
                line.contains("ERROR") && line.contains("CORRUPTION"),
                "{line}"
            );
            assert!(
                line.contains("move the master store's directory aside"),
                "{line}"
            );
            assert!(
                line.contains("db.path") && !line.contains("/var/lib/node"),
                "{line}"
            );
        }
        assert_eq!(capture.lines_with("prover registry loaded").len(), 1);
    }

    /// A load that keeps failing ends with the node's shutdown, not with
    /// a task failure.
    #[tokio::test]
    async fn a_failing_startup_registry_load_ends_on_shutdown() {
        let token = CancellationToken::new();
        let cancel = token.clone();
        let loaded = load_registry_at_startup(
            move || {
                cancel.cancel();
                anyhow::bail!("IO error: Input/output error")
            },
            token,
            (Duration::from_secs(60), Duration::from_secs(60)),
        );
        let loaded = tokio::time::timeout(Duration::from_secs(30), loaded)
            .await
            .expect("ends once the node shuts down");
        assert!(loaded.is_ok(), "startup_load_failed_the_task: {loaded:?}");
    }

    /// A panic in the load can poison the registry's lock, so every retry
    /// would fail on it for as long as the node ran: the first panic fails
    /// the task, which stops the node for a clean restart, and is never
    /// retried.
    #[tokio::test]
    async fn a_panicking_startup_registry_load_fails_the_task() {
        let calls = Arc::new(AtomicU32::new(0));
        let counted = calls.clone();
        let loaded = load_registry_at_startup(
            move || {
                if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                    panic!("installing the loaded registry");
                }
                Ok(7)
            },
            CancellationToken::new(),
            (Duration::from_millis(1), Duration::from_millis(2)),
        )
        .await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "panicked_load_retried: {loaded:?}"
        );
        let error = loaded.expect_err("panicked_load_retried: the task did not fail");
        assert!(format!("{error:#}").contains("panicked"), "{error:#}");
    }

    /// A regular node's collector told submitters "accepted", held what they
    /// sent for good, and at its cap stayed full until a restart.
    #[test]
    fn only_a_consensus_participants_collector_holds_messages() {
        let regular = global_message_collector(false);
        assert_eq!(
            regular.add_message_outcome(1, b"prover-op".to_vec()),
            SubmitOutcome::Filtered(Refusal::NoProposer),
            "a regular node accepted a message no frame of its would carry"
        );
        assert_eq!(regular.pending_totals(), (0, 0));

        let participant = global_message_collector(true);
        assert_eq!(
            participant.add_message_outcome(1, b"prover-op".to_vec()),
            SubmitOutcome::Accepted
        );
        assert_eq!(participant.pending_count(1), 1);
    }

    /// The GLOBAL collector keeps class shares: shard frame headers and
    /// storage epoch proofs keep room in each rank, which capacity messages
    /// filled on 2026-11-08.
    #[test]
    fn the_global_collector_keeps_class_shares() {
        for participant in [true, false] {
            assert!(
                global_message_collector(participant).class_shares(),
                "class-share global-shares: the GLOBAL collector (participant: {participant}) keeps no room for shard headers and storage epoch proofs"
            );
        }
    }

    /// A GLOBAL storage epoch proof `bytes` long settling a seat of
    /// `epoch`, which must be settled as epoch `epoch + 2` begins.
    fn settlement(epoch: u64, bytes: usize) -> Vec<u8> {
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            SeatProof, StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
        };
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let member = [1u8; 32];
        let proof = StorageEpochProof {
            member,
            seats: vec![SeatProof {
                shard_filter: member.to_vec(),
                epoch,
                settles: true,
                ..Default::default()
            }],
            proof: vec![1; bytes],
        };
        CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
                inner_bytes: proof.to_canonical_bytes(),
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// Through a GLOBAL stall, the count of proofs refused past their
    /// window within a minute of the last line stayed unlogged: only a
    /// finalization logged it. The counts-left timer logs it once that
    /// minute has passed, though no frame finalizes.
    #[tokio::test(start_paused = true)]
    async fn the_global_collector_logs_a_late_count_left_through_a_stall() {
        use quil_engine::message_collector::Provenance;
        use quil_execution::global_intrinsic::storage_seat::settlement_window;
        const LINE: &str = "refused storage epoch proofs that arrived after their window";
        let capture = Capture::default();
        let _guard = capture.install();
        let collector = global_message_collector(true);
        let epoch = 1478;
        collector.note_finalized_frame(settlement_window(epoch).1 - 1);
        for peer in [&b"a"[..], b"b"] {
            assert_eq!(
                collector.add_message_outcome_by(
                    1,
                    settlement(epoch, 64),
                    Provenance::Prover,
                    peer
                ),
                SubmitOutcome::Filtered(Refusal::WindowEnded),
                "a proof past its window was not refused"
            );
        }
        assert_eq!(
            capture.lines_with(LINE).len(),
            1,
            "the first refusal is logged at once, the second left"
        );
        let drain = tokio::spawn(drain_counts_left(collector.clone()));
        tokio::time::sleep(Duration::from_secs(59)).await;
        let quiet = capture.lines_with(LINE).len();
        tokio::time::sleep(Duration::from_secs(41)).await;
        let lines = capture.lines_with(LINE);
        drain.abort();
        eprintln!(
            "REACH window-ended timer quiet={quiet} lines={}",
            lines.len()
        );
        assert_eq!(quiet, 1, "window-ended timer: two lines within a minute");
        assert_eq!(
            lines.len(),
            2,
            "window-ended timer: a count left over a minute is not logged through a GLOBAL stall"
        );
        assert!(lines[1].contains("refused=1"), "{}", lines[1]);
    }

    #[test]
    fn archives_and_localnet_regulars_take_part_in_global_consensus() {
        assert!(super::super::global_consensus_participant(true, 0));
        assert!(super::super::global_consensus_participant(false, 99));
        assert!(!super::super::global_consensus_participant(false, 0));
        assert!(!super::super::global_consensus_participant(false, 1));
    }
}
