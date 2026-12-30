//! Explicit token-suite policy for token-engine integration.
//! There is no default policy and no fallback to the old confidential suite.
use super::{custom_mint, state::SnapshotLimits};
use crate::verification_scope::{
    pinned_verdict, residual_error, ResidualOperation, VerificationScope,
};
use crate::{domains, hypergraph_state::HypergraphState, token_engine::*};
use quil_forest::{execution_clock, HoldDenied};
use quil_lattice_ct::confidential::relation::backend::{
    worker_client::{ClientError, WorkerVerifier},
    worker_process::{WorkerClock, WorkerError},
    worker_request::WorkerRequest,
    worker_starts::StartReport,
};
#[cfg(test)]
use quil_lattice_ct::confidential::relation::membership::IDENTITY_BYTES;
use quil_lattice_ct::confidential::{
    custom_mint::CustomMint,
    mint::Mint,
    mint_claim::MintClaim,
    pending_claim::PendingClaim,
    pending_create::PendingCreate,
    relation::backend::native::NativeBudget,
    shield::AnyShield,
    transfer::{CompileLimits, Transfer},
};
use quil_types::error::{QuilError, Result};

#[derive(Clone, Copy)]
pub struct TokenPolicy {
    pub network: [u8; 32],
    pub limits: CompileLimits,
    pub snapshots: SnapshotLimits,
    pub native_budget: NativeBudget,
}

impl TokenPolicy {
    /// The network-agreed token policy, keyed by the p2p network byte
    /// like `network_identifier`. Circuit limits match the node witness RPC
    /// (four inputs, two outputs, depth 32); the hot-path coin cap is the
    /// tree capacity, since the accumulator appends incrementally. The
    /// native budget is submission accounting, not an RSS cap.
    pub fn for_network(network: u8) -> Self {
        Self {
            network: super::state::network_identifier(network),
            limits: CompileLimits {
                max_inputs: 4,
                max_outputs: 2,
                max_depth: 32,
            },
            snapshots: SnapshotLimits {
                max_coins: 1 << 32,
                max_depth: 32,
                max_nodes: 1 << 34,
            },
            native_budget: NativeBudget {
                max_native_bytes: 24 << 30,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A materialization put off for background verification reads as
    /// `PROOF_VERIFICATION_PENDING`, distinct from a busy worker.
    #[test]
    fn a_deferred_materialization_is_recognizably_pending() {
        let pending =
            QuilError::ExecutionUnavailable(super::super::PROOF_VERIFICATION_PENDING.into());
        assert!(super::super::is_proof_verification_pending(&pending));
        assert!(!super::super::is_proof_worker_busy(&pending));
        let busy = QuilError::ExecutionUnavailable(super::super::PROOF_WORKER_BUSY.into());
        assert!(!super::super::is_proof_verification_pending(&busy));
        assert!(!super::super::is_proof_verification_pending(
            &QuilError::InvalidArgument(super::super::PROOF_VERIFICATION_PENDING.into())
        ));
    }

    /// Each size class is estimated from its own measurements, so a slow
    /// batch shield does not price a transfer like itself, and a class not
    /// measured yet takes the mean of all.
    #[test]
    fn verification_is_estimated_per_size_class() {
        // A 96-source shield and a transfer fall in different classes.
        assert_ne!(verify_class(600 * 1024), verify_class(40 * 1024));
        assert_eq!(verify_class(0), 0);
        assert_eq!(verify_class(2048), 1);
        assert_eq!(verify_class(usize::MAX), VERIFY_CLASSES - 1);
        // A class's first measurement is its estimate, then a 1/4-weighted
        // mean; an unmeasured class takes the overall mean.
        let first = ewma_next(0, 300_000_000);
        assert_eq!(estimate_from(first, 8.0), 300.0);
        assert_eq!(estimate_from(ewma_next(first, 100_000_000), 8.0), 250.0);
        assert_eq!(estimate_from(0, 8.0), 8.0);
    }

    /// `LEVEL message field=value ...` of each event logged while `run` runs.
    pub(super) fn logged(run: impl FnOnce()) -> Vec<String> {
        use std::sync::{Arc, Mutex};
        struct Recorder(Arc<Mutex<Vec<String>>>);
        impl tracing::Subscriber for Recorder {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                struct Fields(String);
                impl tracing::field::Visit for Fields {
                    fn record_debug(
                        &mut self,
                        field: &tracing::field::Field,
                        value: &dyn std::fmt::Debug,
                    ) {
                        self.0.push_str(&format!(" {}={:?}", field.name(), value));
                    }
                }
                let mut fields = Fields(event.metadata().level().to_string());
                event.record(&mut fields);
                self.0.lock().unwrap().push(fields.0);
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }
        let lines = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(Recorder(lines.clone()), run);
        let lines = lines.lock().unwrap().clone();
        lines
    }

    /// A long verification logs once that it runs long, warns once when it
    /// overruns, and logs its end; a short one logs nothing. Its result is
    /// returned as is.
    #[test]
    fn a_long_verification_reports_its_progress_and_end() {
        let long = std::time::Duration::from_millis(100);
        let application = [5u8; 32];
        let count = |lines: &[String], level: &str, text: &str| {
            lines
                .iter()
                .filter(|line| line.starts_with(level) && line.contains(text))
                .count()
        };
        let lines = logged(|| {
            let result = watched_verification_every(long, long * 2, &application, 2048, |_| {
                std::thread::sleep(long * 4);
                7u32
            });
            assert_eq!(result, 7);
        });
        assert_eq!(count(&lines, "INFO", "running long"), 1, "{lines:?}");
        assert_eq!(
            count(&lines, "WARN", "overran twice its estimate"),
            1,
            "{lines:?}"
        );
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("WARN")).count(),
            1,
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|line| line.starts_with("INFO")
                && line.contains("confidential proof verification finished")
                && line.contains("operation_bytes=2048")),
            "{lines:?}"
        );
        // Long but within its estimate: no warning.
        let within = logged(|| {
            watched_verification_every(long, long * 10, &application, 2048, |_| {
                std::thread::sleep(long * 2)
            });
        });
        assert_eq!(
            within.iter().filter(|l| l.starts_with("WARN")).count(),
            0,
            "{within:?}"
        );
        assert_eq!(count(&within, "INFO", "running long"), 1, "{within:?}");
        let quick = logged(|| {
            assert!(watched_verification_every(
                long,
                long * 2,
                &application,
                2048,
                |_| true
            ));
        });
        assert!(quick.is_empty(), "{quick:?}");
    }

    /// The finish line of a long verification carries how long its worker ran
    /// and the CPU time it used, which leaves out the wait before it.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_long_verifications_end_carries_its_workers_cpu_time() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let script = directory.path().join("computing.sh");
        // Computes for a while, then waits.
        let body =
            "cat > /dev/null\ni=0\nwhile [ $i -lt 200000 ]; do i=$((i+1)); done\nsleep 1\nexit 80";
        std::fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let limit = std::time::Duration::from_secs(60);
        let worker = WorkerVerifier::new(script, 30, limit).unwrap();
        let policy = TokenPolicy::for_network(1);
        let request = WorkerRequest {
            network: policy.network,
            application: domains::QUIL_TOKEN,
            limits: policy.limits,
            submission_bytes: policy.native_budget.max_native_bytes,
            transaction: &[1; 2048],
        };
        let long = std::time::Duration::from_millis(100);
        let began = std::time::Instant::now();
        let lines = logged(|| {
            let verdict = watched_verification_every(long, limit, &[5; 32], 2048, |clock| {
                std::thread::sleep(long * 5);
                worker.verify_clocked(&request, limit, clock)
            });
            assert!(verdict.unwrap());
        });
        let took = began.elapsed().as_millis() as u64;
        let end = lines
            .iter()
            .find(|line| line.contains("confidential proof verification finished"))
            .expect("a finish line");
        let field = |name: &str| {
            end.split(' ').find_map(|word| {
                let value = word.strip_prefix(name)?.strip_prefix('=')?;
                value.parse::<u64>().ok()
            })
        };
        let (ran, cpu) = (field("worker_ms"), field("cpu_ms"));
        assert!(
            ran.is_some_and(|ran| ran >= 1_000 && ran + 500 <= took),
            "TAG-RAN-UNLOGGED: a worker started 500 ms into {took} ms: {end}"
        );
        assert!(
            cpu.is_some_and(|cpu| cpu > 0 && ran.is_some_and(|ran| cpu + 500 <= ran)),
            "TAG-CPU-UNLOGGED: a worker that computed, then slept 1 s: {end}"
        );
    }

    /// The overrun warning comes at twice the estimate, never before the
    /// floor; an operation is known to fit a budget only once its size class
    /// is measured.
    #[test]
    fn overruns_and_fits_follow_the_measured_estimate() {
        assert_eq!(overrun_after(8.0), VERIFY_OVERRUN_FLOOR);
        assert_eq!(overrun_after(600.0), std::time::Duration::from_secs(1200));
        assert!(
            !known_to_fit(0, 12.0),
            "an unmeasured class is not known to fit"
        );
        assert!(known_to_fit(8_000_000, 12.0));
        assert!(!known_to_fit(300_000_000, 12.0));
    }

    /// An operation of [`BACKGROUND_VERIFY_BYTES`] or more, or a batch
    /// shield, is never known to fit a budget, however fast its size class
    /// measured; its estimate is at least its structure's floor.
    #[test]
    fn large_operations_and_batch_shields_never_fit_by_measurement() {
        record_duration(2048, std::time::Duration::from_secs(1));
        assert!(operation_known_to_fit(2048, 0.0, 12.0));
        assert!(
            !operation_known_to_fit(2048, 13.0, 12.0),
            "a floor above the budget never fits"
        );
        assert!(
            !operation_known_to_fit(2048, 13.0, 120.0),
            "a floor above one slot's budget fits that of many"
        );
        assert_eq!(estimated_operation_secs(2048, 30.0), 30.0);
        assert_eq!(
            estimated_operation_secs(2048, 0.0),
            estimated_verify_secs(2048)
        );
        let large = BACKGROUND_VERIFY_BYTES << 3;
        record_duration(large, std::time::Duration::from_secs(1));
        assert!(verification_known_to_fit(large, 12.0));
        assert!(
            !operation_known_to_fit(large, 0.0, 12.0),
            "a large operation fits by measurement"
        );
        // A batch shield by its tags; a single shield or a transfer has no
        // floor.
        let tagged = |version: &[u8]| {
            let mut bytes = TYPE_LATTICE_SHIELD.to_be_bytes().to_vec();
            bytes.extend_from_slice(version);
            bytes.resize(76, 0);
            bytes
        };
        let batch = tagged(b"QCT3SH\0\x03");
        let single = tagged(b"QCT3SH\0\x02");
        assert_eq!(
            verify_floor_secs(&batch, TYPE_LATTICE_SHIELD),
            BATCH_SHIELD_FLOOR_SECS
        );
        assert_eq!(verify_floor_secs(&single, TYPE_LATTICE_SHIELD), 0.0);
        assert_eq!(verify_floor_secs(&batch, TYPE_LATTICE_TRANSACTION), 0.0);
        assert!(!operation_known_to_fit(
            2048,
            verify_floor_secs(&batch, TYPE_LATTICE_SHIELD),
            24.0
        ));
    }

    /// A refused admission reads as `PROOF_WORKER_BUSY`, which callers tell
    /// apart from other worker failures.
    #[test]
    fn a_refused_admission_is_recognizably_busy() {
        use quil_lattice_ct::confidential::relation::backend::worker_client::ClientError;
        let busy =
            QuilError::ExecutionUnavailable(format!("token proof worker: {:?}", ClientError::Busy));
        assert!(super::super::is_proof_worker_busy(&busy));
        let crashed = QuilError::ExecutionUnavailable(format!(
            "token proof worker: {:?}",
            ClientError::Poisoned
        ));
        assert!(!super::super::is_proof_worker_busy(&crashed));
        assert!(!super::super::is_proof_worker_busy(
            &QuilError::InvalidArgument(super::super::PROOF_WORKER_BUSY.into())
        ));
    }

    /// A verification killed at its deadline reads as `PROOF_WORKER_TIMEOUT`,
    /// distinct from a busy worker and from other worker failures.
    #[test]
    fn a_timed_out_verification_is_recognizably_timed_out() {
        use quil_lattice_ct::confidential::relation::backend::worker_client::ClientError;
        let unavailable = |error: ClientError| {
            QuilError::ExecutionUnavailable(format!("token proof worker: {error:?}"))
        };
        let timeout = unavailable(ClientError::Process(WorkerError::Timeout));
        assert!(super::super::is_proof_worker_timeout(&timeout));
        assert!(!super::super::is_proof_worker_busy(&timeout));
        assert!(!super::super::is_proof_worker_timeout(&unavailable(
            ClientError::Busy
        )));
        assert!(!super::super::is_proof_worker_timeout(&unavailable(
            ClientError::Process(WorkerError::UnexpectedExit(Some(1)))
        )));
        assert!(!super::super::is_proof_worker_timeout(
            &QuilError::InvalidArgument(super::super::PROOF_WORKER_TIMEOUT.into())
        ));
    }

    /// Every worker error without a verdict is a failure of the worker, but a
    /// busy one and one past its deadline, which end by themselves. Control:
    /// `QUIL_MUTATION_TIMEOUT_IS_A_CRASH`.
    #[test]
    fn a_failed_proof_worker_is_told_from_a_busy_or_late_one() {
        use quil_lattice_ct::confidential::relation::backend::worker_client::ClientError;
        let of = |error| no_verdict_error(NoVerdict::Failed(error));
        let failed = super::super::is_proof_worker_failed;
        for waits in [
            ClientError::Busy,
            ClientError::Process(WorkerError::Timeout),
        ] {
            let error = of(waits);
            assert!(super::super::proof_unanswered(&error), "{error}");
            assert!(!failed(&error), "{error}");
        }
        for crashed in [
            ClientError::Configuration,
            ClientError::Poisoned,
            ClientError::Process(WorkerError::UnexpectedExit(None)),
            ClientError::Process(WorkerError::UnexpectedExit(Some(1))),
            ClientError::Process(WorkerError::Allocation),
        ] {
            let error = of(crashed);
            assert!(failed(&error), "{error}");
            assert!(!super::super::proof_unanswered(&error), "{error}");
        }
        for other in [
            QuilError::ExecutionUnavailable("backend stopped".into()),
            QuilError::InvalidArgument("token proof worker: Poisoned".into()),
            residual_error(1),
        ] {
            assert!(!failed(&other), "{other}");
        }
    }

    /// Callers verifying one operation at the same time share a single
    /// verification; an attempt that ends without a verdict leaves the next
    /// caller to verify, and only the caller whose attempt failed sees it.
    #[test]
    fn concurrent_verifications_of_one_operation_share_one_attempt() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let runs = AtomicUsize::new(0);
        let key = [0xa5; 32];
        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        verdict_once(key, || {
                            runs.fetch_add(1, SeqCst);
                            std::thread::sleep(std::time::Duration::from_millis(50));
                            Ok::<bool, &str>(true)
                        })
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(results.iter().all(|r| *r == Ok(true)));
        assert_eq!(runs.load(SeqCst), 1);

        let attempts = AtomicUsize::new(0);
        let key = [0x5a; 32];
        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        verdict_once(key, || {
                            let attempt = attempts.fetch_add(1, SeqCst);
                            std::thread::sleep(std::time::Duration::from_millis(30));
                            if attempt == 0 {
                                Err("busy")
                            } else {
                                Ok(false)
                            }
                        })
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(
            attempts.load(SeqCst),
            2,
            "the failed attempt, then one more"
        );
        assert_eq!(results.iter().filter(|r| **r == Err("busy")).count(), 1);
        assert_eq!(results.iter().filter(|r| **r == Ok(false)).count(), 3);
    }

    /// A caller that finds an operation's verification running in another
    /// caller and waits for it reports the verdict as joined, not as its own
    /// verification, so an archive pass that waited for the background
    /// pre-verification says so; a later caller finds it cached.
    #[test]
    fn a_caller_waiting_for_another_verification_reports_it_joined() {
        use std::sync::mpsc;
        let key = [0x3c; 32];
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        std::thread::scope(|scope| {
            let first = scope.spawn(move || {
                verdict_once_from(key, || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok::<bool, &str>(true)
                })
            });
            started_rx.recv().unwrap();
            let second = scope.spawn(move || {
                verdict_once_from(key, || -> std::result::Result<bool, &str> {
                    panic!("a second caller verified an operation already being verified")
                })
            });
            // Release the first verification only once the second caller
            // waits for it; a hang fails at the cap.
            let cap = std::time::Instant::now() + std::time::Duration::from_secs(120);
            while !IN_FLIGHT_WAITERS.lock().unwrap().contains(&key) {
                assert!(
                    std::time::Instant::now() < cap,
                    "the second caller never waited for the running verification"
                );
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            release_tx.send(()).unwrap();
            assert_eq!(first.join().unwrap(), Ok((true, VerdictSource::Verified)));
            assert_eq!(
                second.join().unwrap(),
                Ok((true, VerdictSource::Joined)),
                "a caller that waited for another's verification did not report it joined"
            );
        });
        assert_eq!(
            verdict_once_from(key, || -> std::result::Result<bool, &str> {
                panic!("a cached verdict was verified again")
            }),
            Ok((true, VerdictSource::Cached))
        );
    }

    #[test]
    fn verdict_cache_keys_every_input_and_capacity_follows_budget_and_ewma() {
        let limits = CompileLimits {
            max_inputs: 4,
            max_outputs: 2,
            max_depth: 32,
        };
        let budget = NativeBudget {
            max_native_bytes: 1 << 30,
        };
        let key = verdict_key(&[1; 32], &[2; 32], b"tx", limits, budget);
        assert_ne!(key, verdict_key(&[3; 32], &[2; 32], b"tx", limits, budget));
        assert_ne!(key, verdict_key(&[1; 32], &[4; 32], b"tx", limits, budget));
        assert_ne!(key, verdict_key(&[1; 32], &[2; 32], b"ty", limits, budget));
        assert_ne!(
            key,
            verdict_key(
                &[1; 32],
                &[2; 32],
                b"tx",
                CompileLimits {
                    max_depth: 1,
                    ..limits
                },
                budget
            )
        );
        assert_ne!(
            key,
            verdict_key(
                &[1; 32],
                &[2; 32],
                b"tx",
                limits,
                NativeBudget {
                    max_native_bytes: 1
                }
            )
        );
        assert_eq!(cached_verdict(&key), None);
        record_verdict(key, false);
        assert_eq!(cached_verdict(&key), Some(false));
        record_verdict(key, true);
        assert_eq!(cached_verdict(&key), Some(true));
        // Capacity: concurrency × budget / mean duration, at least one.
        set_verification_budget_secs(6);
        VERIFY_EWMA_MICROS.store(3_000_000, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(frame_verification_capacity(1), 2);
        assert_eq!(frame_verification_capacity(4), 8);
        VERIFY_EWMA_MICROS.store(60_000_000, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(frame_verification_capacity(1), 1);
        record_duration(1, std::time::Duration::from_secs(20));
        assert!(verification_ewma_secs() < 60.0 && verification_ewma_secs() > 20.0);
        VERIFY_EWMA_MICROS.store(8_000_000, std::sync::atomic::Ordering::Relaxed);
        // Request shapes mirror dispatch: transfers use the policy limits,
        // shields/claims/custom mints single-input depth-1 shapes.
        let policy = TokenPolicy::for_network(1);
        let quil = domains::QUIL_TOKEN;
        assert_eq!(
            policy
                .worker_request_shape(&quil, TYPE_LATTICE_TRANSACTION)
                .map(|s| s.1),
            Some(policy.limits)
        );
        assert_eq!(
            policy
                .worker_request_shape(&quil, TYPE_LATTICE_SHIELD)
                .map(|s| s.1.max_depth),
            Some(1)
        );
        assert_eq!(
            policy
                .worker_request_shape(&quil, TYPE_LATTICE_MINT)
                .map(|s| s.1.max_inputs),
            Some(policy.limits.max_inputs)
        );
        assert!(policy
            .worker_request_shape(&quil, TYPE_LATTICE_MINT_CLAIM)
            .is_none());
    }
    use quil_lattice_ct::confidential::{
        shield::{Shield, ShieldStatement},
        transfer::{parameter_context, Output, MEMO_BYTES},
        AmountOpening, CommitmentKey,
    };

    #[test]
    fn self_paid_quil_fee_rejects_underpayment_before_dispatch_in_both_venues() {
        use crate::{
            engines::{ExecutionMode, TokenExecutionEngine},
            message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest},
        };
        use num_bigint::BigInt;
        use quil_types::{crypto::NoopInclusionProver, execution::ShardExecutionEngine};
        use std::sync::Arc;
        let policy = TokenPolicy::for_network(1);
        let application = domains::QUIL_TOKEN;
        let context = parameter_context(&policy.network, &application);
        let mut proof = vec![0; 40];
        proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
        // Structural fixture only. It must never reach proof verification on
        // an insufficient fee, and a sufficient claimed fee cannot admit it.
        let mut tx = Shield {
            statement: ShieldStatement {
                network: policy.network,
                application,
                transparent_address: [3; 32],
                owner_public_key: [4; 57],
                amount: 1_000_000,
                fee: 2,
                outputs: vec![Output {
                    commitment: CommitmentKey::derive(&context)
                        .commit(10, &AmountOpening::from_seed(&context, &[2; 32])),
                    owner: [5; IDENTITY_BYTES],
                    memo: [6; MEMO_BYTES],
                }],
            },
            signature: [0; 114],
            proof,
        };
        let bytes = tx.encode().unwrap();
        assert!(policy
            .check_self_paid_fee(&application, &bytes, TYPE_LATTICE_SHIELD, &BigInt::from(0))
            .is_ok());
        for multiplier in [
            BigInt::from(-1),
            BigInt::from(1),
            BigInt::from(u128::MAX) + 1u8,
        ] {
            assert!(policy
                .check_self_paid_fee(&application, &bytes, TYPE_LATTICE_SHIELD, &multiplier)
                .is_err());
        }
        // The charge is the staged state growth (one coin and one marker), not
        // the payload length.
        let cost = u128::from(super::super::cost::state_growth(&bytes).unwrap());
        assert_eq!(
            cost,
            u128::from(
                super::super::cost::shape_growth(
                    &context,
                    super::super::cost::Shape {
                        coins: 1,
                        markers: 1,
                        escrow: false
                    }
                )
                .unwrap()
            )
        );
        for (fee, accepted) in [
            (cost * 3 - 1, false),
            (cost * 3, true),
            (cost * 3 + 1, true),
        ] {
            tx.statement.fee = fee;
            let encoded = tx.encode().unwrap();
            assert_eq!(encoded.len(), bytes.len());
            assert_eq!(
                policy
                    .check_self_paid_fee(
                        &application,
                        &encoded,
                        TYPE_LATTICE_SHIELD,
                        &BigInt::from(3)
                    )
                    .is_ok(),
                accepted
            );
        }
        // Mint claims cannot turn a historical fee into a new debit; the mint
        // itself is charged (it pays out of the minted amount).
        assert!(policy
            .check_self_paid_fee(&application, &[], TYPE_LATTICE_MINT, &BigInt::from(1))
            .is_err());
        assert!(policy
            .check_self_paid_fee(&application, &[], TYPE_LATTICE_MINT_CLAIM, &BigInt::from(1))
            .is_ok());
        for mode in [ExecutionMode::Application, ExecutionMode::Global] {
            let db = quil_store::RocksDb::open_in_memory().unwrap();
            let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
                Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
                Arc::new(NoopInclusionProver),
            ));
            let state = HypergraphState::new(crdt.clone());
            let stubs = crate::testing::NoopExecutionCrypto::new();
            let engine = TokenExecutionEngine::new_with_state(
                mode,
                Arc::new(NoopInclusionProver),
                crdt,
                stubs.key_manager,
                stubs.clock_store,
            )
            .with_token_proofs(policy)
            .unwrap();
            let request = CanonicalMessageRequest::wrap(bytes.clone()).unwrap();
            let bundle = CanonicalMessageBundle {
                requests: vec![Some(request.clone())],
                timestamp: 0,
            };
            for message in [
                request.to_canonical_bytes().unwrap(),
                bundle.to_canonical_bytes().unwrap(),
            ] {
                let error = engine
                    .process_message(1, &BigInt::from(1), &application, &message)
                    .unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("QUIL fee below operation's dynamic cost"),
                    "{error}"
                );
                let output_address = crate::token_intrinsic::state::create_coin(
                    &context,
                    1,
                    &tx.statement.outputs[0],
                    0,
                )
                .unwrap()
                .0;
                assert!(state
                    .get(
                        &application,
                        &output_address,
                        &crate::hypergraph_state::vertex_adds_discriminator().unwrap()
                    )
                    .unwrap()
                    .is_none());
                assert!(crate::token_intrinsic::roots::read_current(
                    &state,
                    &policy.network,
                    &application
                )
                .unwrap()
                .is_none());
            }
            // Overpayment is not proof verification: this fixture still fails.
            let funded = CanonicalMessageRequest::wrap(tx.encode().unwrap())
                .unwrap()
                .to_canonical_bytes()
                .unwrap();
            assert!(engine
                .process_message(1, &BigInt::from(1), &application, &funded)
                .is_err());
        }
    }

    /// Every QUIL operation that carries a self-paid fee is charged at the
    /// GLOBAL vote of one, so that is the only price a wallet is ever quoted
    /// for QUIL (`token_fee_provider`). Each priced type is either relayed —
    /// committed by the global frame, and priced at its vote by the shard that
    /// merely carries it — or barred from the application venue outright.
    ///
    /// Adding a QUIL type that is priced AND executes in the app venue would
    /// reintroduce the split-only failure this pins: an archive quoting the
    /// global vote while an app shard charges its own, so every submission is
    /// skipped as `QUIL fee below operation's dynamic cost`.
    #[test]
    fn every_priced_quil_operation_is_charged_at_the_global_vote() {
        use crate::engines::ExecutionMode;
        let policy = TokenPolicy::for_network(1);
        let application = domains::QUIL_TOKEN;
        // The types `check_self_paid_fee` prices (its own match arm).
        for tp in [
            TYPE_LATTICE_TRANSACTION,
            TYPE_LATTICE_PENDING,
            TYPE_LATTICE_MINT,
            TYPE_LATTICE_PENDING_CLAIM,
            TYPE_LATTICE_SHIELD,
            TYPE_LATTICE_SETTLEMENT,
        ] {
            let relayed = super::super::spend_entries::commits_globally(&application, tp);
            let app_venue_barred = policy
                .check_venue(ExecutionMode::Application, &application, tp)
                .is_err();
            assert!(relayed || app_venue_barred,
                "QUIL type {tp:#06x} is priced but executes in the app venue at that shard's own fee vote");
        }
        // The QUIL reward mint is the barred one, and it is barred everywhere
        // but the global venue.
        assert!(!super::super::spend_entries::commits_globally(
            &application,
            TYPE_LATTICE_MINT
        ));
        assert!(policy
            .check_venue(ExecutionMode::Application, &application, TYPE_LATTICE_MINT)
            .is_err());
        assert!(policy
            .check_venue(ExecutionMode::Global, &application, TYPE_LATTICE_MINT)
            .is_ok());
        // A settlement is the converse: app-venue only, yet relayed, so the
        // global commit still prices it.
        assert!(super::super::spend_entries::commits_globally(
            &application,
            TYPE_LATTICE_SETTLEMENT
        ));
        assert!(policy
            .check_venue(ExecutionMode::Global, &application, TYPE_LATTICE_SETTLEMENT)
            .is_err());
    }

    #[test]
    fn network_policy_is_compiled_per_network_and_matches_wallet_limits() {
        for network in [0u8, 1, 7] {
            let policy = TokenPolicy::for_network(network);
            assert_eq!(
                policy.network,
                super::super::state::network_identifier(network)
            );
            assert_eq!(
                (
                    policy.limits.max_inputs,
                    policy.limits.max_outputs,
                    policy.limits.max_depth
                ),
                (4, 2, 32)
            );
            assert_eq!(policy.snapshots.max_depth, 32);
            assert!(policy.snapshots.max_coins >= 1 << 32);
            // A stateless engine still refuses the policy: token admission needs state.
            let stubs = crate::testing::NoopExecutionCrypto::new();
            let stateless = crate::engines::TokenExecutionEngine::new(
                crate::engines::ExecutionMode::Application,
                std::sync::Arc::new(quil_types::crypto::NoopInclusionProver),
                stubs.key_manager,
                stubs.clock_store,
            );
            assert!(stateless.with_token_proofs(policy).is_err());
        }
        assert_ne!(
            TokenPolicy::for_network(0).network,
            TokenPolicy::for_network(1).network
        );
    }

    #[test]
    fn pending_preflight_checks_domain_dimensions_and_fee() {
        use quil_lattice_ct::confidential::{
            memo::EscrowRecoveryMemo,
            mint::FALCON_PUBLIC_BYTES,
            pending_claim::EscrowPolicy,
            pending_create::PendingCreateStatement,
            relation::membership::{Node, NODE_BYTES},
            transfer::TransferStatement,
        };
        let network = [1; 32];
        let application = domains::QUIL_TOKEN;
        let context = parameter_context(&network, &application);
        let policy = TokenPolicy {
            network,
            limits: CompileLimits {
                max_inputs: 2,
                max_outputs: 2,
                max_depth: 3,
            },
            snapshots: SnapshotLimits {
                max_coins: 8,
                max_depth: 3,
                max_nodes: 24,
            },
            native_budget: NativeBudget {
                max_native_bytes: 0,
            },
        };
        let output = Output {
            owner: [2; IDENTITY_BYTES],
            memo: [3; MEMO_BYTES],
            commitment: CommitmentKey::derive(&context)
                .commit(4, &AmountOpening::from_seed(&context, &[5; 32])),
        };
        let mut proof = vec![0; 40];
        proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
        let mut tx = PendingCreate {
            statement: PendingCreateStatement {
                funding: TransferStatement {
                    network,
                    application,
                    depth: 1,
                    root: Node::from_bytes(&[0; NODE_BYTES]).unwrap(),
                    images: vec![[6; IDENTITY_BYTES]],
                    fee: 2,
                    outputs: vec![output],
                },
                policy: EscrowPolicy {
                    recipient: [7; FALCON_PUBLIC_BYTES],
                    refund: [8; FALCON_PUBLIC_BYTES],
                    refund_after_global_frame: 100,
                },
                refund_recovery: EscrowRecoveryMemo {
                    owner: [9; IDENTITY_BYTES],
                    ciphertext: [10; MEMO_BYTES],
                },
            },
            proof,
        };
        // Framing/policy only: the placeholder proof is not admitted here.
        let bytes = tx.encode().unwrap();
        assert!(policy
            .preflight(&application, &bytes, TYPE_LATTICE_PENDING)
            .is_ok());
        assert!(policy
            .preflight(&application, &bytes, TYPE_LATTICE_TRANSACTION)
            .is_err());
        assert!(policy
            .preflight(&[11; 32], &bytes, TYPE_LATTICE_PENDING)
            .is_err());
        assert!(TokenPolicy {
            network: [12; 32],
            ..policy
        }
        .preflight(&application, &bytes, TYPE_LATTICE_PENDING)
        .is_err());
        for limits in [
            CompileLimits {
                max_inputs: 0,
                ..policy.limits
            },
            CompileLimits {
                max_outputs: 0,
                ..policy.limits
            },
            CompileLimits {
                max_depth: 0,
                ..policy.limits
            },
        ] {
            assert!(TokenPolicy { limits, ..policy }
                .preflight(&application, &bytes, TYPE_LATTICE_PENDING)
                .is_err());
        }
        // QUIL fees have no compiled minimum: the dynamic charge is checked at
        // execution against the staged state growth, so a fee of 1 preflights.
        tx.statement.funding.fee = 1;
        assert!(policy
            .preflight(&application, &tx.encode().unwrap(), TYPE_LATTICE_PENDING)
            .is_ok());
        tx.statement.funding.application = [11; 32];
        assert!(policy
            .preflight(&[11; 32], &tx.encode().unwrap(), TYPE_LATTICE_PENDING)
            .is_err());
        tx.statement.funding.fee = 0;
        assert!(policy
            .preflight(&[11; 32], &tx.encode().unwrap(), TYPE_LATTICE_PENDING)
            .is_ok());
    }

    #[test]
    fn dispatch_preflight_enforces_suite_context_dimensions_and_fee_asset() {
        let network = [1; 32];
        let application = domains::QUIL_TOKEN;
        let context = parameter_context(&network, &application);
        let key = CommitmentKey::derive(&context);
        let opening = AmountOpening::from_seed(&context, &[2; 32]);
        let policy = TokenPolicy {
            network,
            limits: CompileLimits {
                max_inputs: 2,
                max_outputs: 2,
                max_depth: 3,
            },
            snapshots: SnapshotLimits {
                max_coins: 8,
                max_depth: 3,
                max_nodes: 24,
            },
            native_budget: NativeBudget {
                max_native_bytes: 0,
            },
        };
        let mut proof = vec![0; 40];
        proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
        // Structural-only fixture: authorization and native proof are not valid.
        let mut tx = Shield {
            statement: ShieldStatement {
                network,
                application,
                transparent_address: [3; 32],
                owner_public_key: [4; 57],
                amount: 12,
                fee: 2,
                outputs: vec![Output {
                    commitment: key.commit(10, &opening),
                    owner: [5; IDENTITY_BYTES],
                    memo: [6; MEMO_BYTES],
                }],
            },
            signature: [0; 114],
            proof,
        };
        let bytes = tx.encode().unwrap();
        let stubs = crate::testing::NoopExecutionCrypto::new();
        let stateless = crate::engines::TokenExecutionEngine::new(
            crate::engines::ExecutionMode::Application,
            std::sync::Arc::new(quil_types::crypto::NoopInclusionProver),
            stubs.key_manager,
            stubs.clock_store,
        );
        assert!(stateless.with_token_proofs(policy).is_err());
        assert!(policy
            .preflight(&application, &bytes, TYPE_LATTICE_SHIELD)
            .is_ok());
        assert!(policy
            .preflight(&[9; 32], &bytes, TYPE_LATTICE_SHIELD)
            .is_err());
        assert!(policy
            .preflight(&domains::GLOBAL, &bytes, TYPE_LATTICE_SHIELD)
            .is_err());
        assert!(policy
            .preflight(&application[..31], &bytes, TYPE_LATTICE_SHIELD)
            .is_err());
        for tp in [
            TYPE_LATTICE_MINT,
            TYPE_LATTICE_PENDING,
            TYPE_LATTICE_PENDING_CLAIM,
        ] {
            assert!(policy.preflight(&application, &bytes, tp).is_err());
        }
        let mut old_version = bytes.clone();
        old_version[4..12].fill(0);
        assert!(policy
            .preflight(&application, &old_version, TYPE_LATTICE_SHIELD)
            .is_err());
        let mut constrained = policy;
        constrained.limits.max_outputs = 0;
        assert!(constrained
            .preflight(&application, &bytes, TYPE_LATTICE_SHIELD)
            .is_err());
        tx.statement.fee = 1;
        assert!(policy
            .preflight(&application, &tx.encode().unwrap(), TYPE_LATTICE_SHIELD)
            .is_ok());
        tx.statement.application = [7; 32];
        assert!(policy
            .preflight(&[7; 32], &tx.encode().unwrap(), TYPE_LATTICE_SHIELD)
            .is_err());
        tx.statement.fee = 0;
        assert!(policy
            .preflight(&[7; 32], &tx.encode().unwrap(), TYPE_LATTICE_SHIELD)
            .is_ok());
    }
}

pub fn is_confidential_type(tp: u32) -> bool {
    matches!(
        tp,
        TYPE_LATTICE_TRANSACTION
            | TYPE_LATTICE_SHIELD
            | TYPE_LATTICE_MINT
            | TYPE_LATTICE_PENDING
            | TYPE_LATTICE_PENDING_CLAIM
            | TYPE_LATTICE_MINT_CLAIM
            | TYPE_LATTICE_SETTLEMENT
    )
}

fn invalid(message: &str) -> QuilError {
    QuilError::InvalidArgument(format!("token dispatcher: {message}"))
}

/// Verdicts of completed worker verifications, keyed by every input the
/// verdict depends on (network, application, limits, native budget and the
/// exact operation bytes). A verdict is a pure function of that key, so a
/// pre-pass can verify a frame's operations concurrently and the sequential
/// materialization loop consumes the results. Accepted and rejected verdicts
/// are kept apart, each bounded by [`VERDICT_CACHE_ENTRIES`] and evicting its
/// oldest entry when full: rejections never displace an accepted verdict a
/// proposal or frame still needs (one took minutes to compute), and a full
/// cache never forgets everything at once.
static VERDICTS: std::sync::Mutex<Option<Verdicts>> = std::sync::Mutex::new(None);
const VERDICT_CACHE_ENTRIES: usize = 4096;

/// One side of the verdict cache: keys in insertion order.
#[derive(Default)]
struct VerdictSet {
    keys: std::collections::HashSet<[u8; 32]>,
    order: std::collections::VecDeque<[u8; 32]>,
}

impl VerdictSet {
    fn insert(&mut self, key: [u8; 32], capacity: usize) {
        if !self.keys.insert(key) {
            return;
        }
        self.order.push_back(key);
        while self.order.len() > capacity.max(1) {
            if let Some(oldest) = self.order.pop_front() {
                self.keys.remove(&oldest);
            }
        }
    }

    fn remove(&mut self, key: &[u8; 32]) {
        if self.keys.remove(key) {
            self.order.retain(|held| held != key);
        }
    }
}

#[derive(Default)]
struct Verdicts {
    accepted: VerdictSet,
    rejected: VerdictSet,
}
/// Exponentially weighted mean of one worker verification's wall time, in
/// microseconds; seeds at 8 s until measured.
static VERIFY_EWMA_MICROS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(8_000_000);
/// Proof-verification seconds a shard proposal may schedule per frame.
static VERIFY_BUDGET_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(6);

pub fn set_verification_budget_secs(secs: u64) {
    VERIFY_BUDGET_SECS.store(secs.clamp(1, 10), std::sync::atomic::Ordering::Relaxed);
}

/// Measured mean wall time of one worker verification.
pub fn verification_ewma_secs() -> f64 {
    VERIFY_EWMA_MICROS.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e6
}

/// Confidential operations a proposal may carry so that their verification,
/// `concurrency` at a time at the measured mean duration, fits the budget.
pub fn frame_verification_capacity(concurrency: usize) -> usize {
    let budget = VERIFY_BUDGET_SECS.load(std::sync::atomic::Ordering::Relaxed) as f64;
    let per_op = verification_ewma_secs().max(0.05);
    ((concurrency.max(1) as f64 * budget / per_op).floor() as usize).max(1)
}

/// Proof-verification seconds a shard proposal may schedule per frame.
pub fn verification_budget_secs() -> f64 {
    VERIFY_BUDGET_SECS.load(std::sync::atomic::Ordering::Relaxed) as f64
}

/// Size classes of the per-operation estimate: an operation's bytes in powers
/// of two from 1 KiB. A 96-source batch shield verifies for minutes and a
/// transfer for seconds; one mean over both priced the shield as a transfer
/// and the transfers as shields.
const VERIFY_CLASSES: usize = 16;
/// Exponentially weighted wall time of one worker verification per size
/// class, in microseconds; 0 until a verification of that class is measured.
static VERIFY_CLASS_EWMA_MICROS: [std::sync::atomic::AtomicU64; VERIFY_CLASSES] =
    [const { std::sync::atomic::AtomicU64::new(0) }; VERIFY_CLASSES];

fn verify_class(operation_bytes: usize) -> usize {
    ((operation_bytes / 1024).max(1).ilog2() as usize).min(VERIFY_CLASSES - 1)
}

/// Estimated wall time of verifying one confidential operation of
/// `operation_bytes` bytes: the measured mean of its size class, or the mean
/// of all classes until one of its class is measured.
pub fn estimated_verify_secs(operation_bytes: usize) -> f64 {
    estimate_from(
        VERIFY_CLASS_EWMA_MICROS[verify_class(operation_bytes)]
            .load(std::sync::atomic::Ordering::Relaxed),
        verification_ewma_secs(),
    )
}

/// A class's estimate: its measured mean (`class_micros`), or `mean_secs`
/// until it has one.
fn estimate_from(class_micros: u64, mean_secs: f64) -> f64 {
    if class_micros > 0 {
        class_micros as f64 / 1e6
    } else {
        mean_secs
    }
}

/// Whether verifying one confidential operation of `operation_bytes` bytes
/// is known to take at most `budget_secs`: its size class was measured on
/// this node and its estimate fits. A class not measured yet is not known
/// to fit: the first 96-source batch shield a node saw was estimated at the
/// 8 s mean of transfers and verified for minutes (devnet, 2026-10-29).
pub fn verification_known_to_fit(operation_bytes: usize, budget_secs: f64) -> bool {
    known_to_fit(
        VERIFY_CLASS_EWMA_MICROS[verify_class(operation_bytes)]
            .load(std::sync::atomic::Ordering::Relaxed),
        budget_secs,
    )
}

/// [`verification_known_to_fit`] of a class whose measured mean is
/// `class_micros` (0: not measured).
fn known_to_fit(class_micros: u64, budget_secs: f64) -> bool {
    class_micros > 0 && class_micros as f64 / 1e6 <= budget_secs
}

/// Operations of at least this many bytes verify in the background before
/// a frame carries them, whatever this node measured: batch shields are
/// about 170-210 KiB and verified for 95-470 s (mainnet and devnet,
/// 2026-10-29..31); proofs of the other operations are tens of KiB.
pub const BACKGROUND_VERIFY_BYTES: usize = 128 << 10;
/// Least worker time a batch shield takes to verify, whatever its size:
/// 95-470 s measured (mainnet and devnet, 2026-10-29..31). Its proof does
/// not grow with its sources.
const BATCH_SHIELD_FLOOR_SECS: f64 = 60.0;

/// The least worker time verifying one confidential operation of type `tp`
/// takes by its structure, which no measurement lowers:
/// [`BATCH_SHIELD_FLOOR_SECS`] for a batch shield (read from its type and
/// version tags), zero for the others, whose dimensions the policy bounds.
pub fn verify_floor_secs(bytes: &[u8], tp: u32) -> f64 {
    if tp == TYPE_LATTICE_SHIELD && quil_lattice_ct::confidential::shield::is_batch(bytes) {
        BATCH_SHIELD_FLOOR_SECS
    } else {
        0.0
    }
}

/// Whether a confidential operation of `operation_bytes` bytes, taking at
/// least `floor_secs` by its structure ([`verify_floor_secs`]), is long: of
/// at least [`BACKGROUND_VERIFY_BYTES`], or its floor is above one worker
/// slot's budget. The one definition for what a leader holds for its
/// committee and what verifies in the background, so whatever is held is
/// also offered. It counts neither this node's slots nor its measurements,
/// so every node calls the same operations long.
pub fn is_long_operation(operation_bytes: usize, floor_secs: f64) -> bool {
    operation_bytes >= BACKGROUND_VERIFY_BYTES || floor_secs > verification_budget_secs()
}

/// Whether verifying one confidential operation of `operation_bytes` bytes,
/// taking at least `floor_secs` by its structure ([`verify_floor_secs`]),
/// is known to take at most `budget_secs`, the budget of one worker slot or
/// more: it is not long ([`is_long_operation`]), and its size class was
/// measured and fits ([`verification_known_to_fit`]).
pub fn operation_known_to_fit(operation_bytes: usize, floor_secs: f64, budget_secs: f64) -> bool {
    !is_long_operation(operation_bytes, floor_secs)
        && verification_known_to_fit(operation_bytes, budget_secs)
}

/// Estimated wall time of verifying one confidential operation of
/// `operation_bytes` bytes taking at least `floor_secs` by its structure.
pub fn estimated_operation_secs(operation_bytes: usize, floor_secs: f64) -> f64 {
    estimated_verify_secs(operation_bytes).max(floor_secs)
}

/// The next exponentially weighted mean after `micros`, 1/4 weight on the
/// newest; the first measurement (`previous` 0) is taken as is.
fn ewma_next(previous: u64, micros: u64) -> u64 {
    if previous == 0 {
        micros.max(1)
    } else {
        (previous - previous / 4 + micros / 4).max(1)
    }
}

fn verdict_key(
    network: &[u8; 32],
    application: &[u8; 32],
    bytes: &[u8],
    limits: CompileLimits,
    budget: NativeBudget,
) -> [u8; 32] {
    use sha3::Digest;
    let mut hash = sha3::Sha3_256::new();
    hash.update(b"quil/token/verdict/v1\0");
    hash.update(network);
    hash.update(application);
    for value in [
        limits.max_inputs,
        limits.max_outputs,
        limits.max_depth,
        budget.max_native_bytes,
    ] {
        hash.update((value as u64).to_le_bytes());
    }
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
    hash.finalize().into()
}

/// The verdict a pin keeps ([`VerdictPin`](crate::verification_scope::VerdictPin)),
/// else the cached one.
fn cached_verdict(key: &[u8; 32]) -> Option<bool> {
    if let Some(accepted) = pinned_verdict(key) {
        return Some(accepted);
    }
    let cache = VERDICTS.lock().ok()?;
    let verdicts = cache.as_ref()?;
    if verdicts.accepted.keys.contains(key) {
        Some(true)
    } else if verdicts.rejected.keys.contains(key) {
        Some(false)
    } else {
        None
    }
}

fn record_verdict(key: [u8; 32], accepted: bool) {
    if let Ok(mut cache) = VERDICTS.lock() {
        let verdicts = cache.get_or_insert_with(Verdicts::default);
        let (into, other) = if accepted {
            (&mut verdicts.accepted, &mut verdicts.rejected)
        } else {
            (&mut verdicts.rejected, &mut verdicts.accepted)
        };
        other.remove(&key);
        into.insert(key, VERDICT_CACHE_ENTRIES);
    }
}

/// Verdict keys whose worker verification is running in this process. The
/// shards a node works for carry the same submissions, so their
/// materializations and pre-passes often verify one operation at the same
/// moment; each would take its own worker slot, and those left waiting give
/// up as `Busy` and fail their frames. The first verifies; the rest wait for
/// its verdict. Each key maps to its verification's deadline, which a waiter
/// holds its own view to.
static IN_FLIGHT: std::sync::Mutex<
    Option<std::collections::HashMap<[u8; 32], std::time::Instant>>,
> = std::sync::Mutex::new(None);
static IN_FLIGHT_DONE: std::sync::Condvar = std::sync::Condvar::new();
/// Callers waiting for another's verification of a key (tests).
#[cfg(test)]
static IN_FLIGHT_WAITERS: std::sync::Mutex<Vec<[u8; 32]>> = std::sync::Mutex::new(Vec::new());

/// Why a caller has no verdict.
#[derive(Debug, PartialEq, Eq)]
enum NoVerdict<E> {
    /// The verification would outlast what the caller's view may be held for
    /// ([`VerificationScope`]); it was not run, or not waited for.
    Denied(HoldDenied),
    Failed(E),
}

/// [`verdict_admitted`] of a caller without a view and a bound of no matter.
#[cfg(test)]
fn verdict_once_from<E>(
    key: [u8; 32],
    verify: impl FnOnce() -> std::result::Result<bool, E>,
) -> std::result::Result<(bool, VerdictSource), E> {
    verdict_admitted(key, std::time::Duration::ZERO, verify).map_err(|error| match error {
        NoVerdict::Failed(error) => error,
        NoVerdict::Denied(denied) => panic!("a hold without a view: {denied:?}"),
    })
}

#[cfg(test)]
fn verdict_once<E>(
    key: [u8; 32],
    verify: impl FnOnce() -> std::result::Result<bool, E>,
) -> std::result::Result<bool, E> {
    verdict_once_from(key, verify).map(|(accepted, _)| accepted)
}

/// Hold the calling thread's captured view, if it executes on one, until
/// `deadline`.
fn hold_view<E>(
    deadline: std::time::Instant,
) -> std::result::Result<Option<quil_forest::ViewHold>, NoVerdict<E>> {
    VerificationScope::current().map_or(Ok(None), |scope| {
        scope.hold(deadline).map_err(NoVerdict::Denied)
    })
}

fn keep_verdict(key: [u8; 32], accepted: bool, computed: bool) {
    if let Some(scope) = VerificationScope::current() {
        scope.keep(key, accepted, computed);
    }
}

/// Where [`verdict_admitted`] found a verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VerdictSource {
    /// Cached when this caller looked.
    Cached,
    /// Computed by another caller's verification, which this one found
    /// running and waited for.
    Joined,
    /// Computed by this caller.
    Verified,
}

/// The cached verdict for `key`, or `verify`'s, run by one caller at a time,
/// and where it came from. A caller that finds it running waits, and runs it
/// itself only if that attempt produced no verdict (a busy worker, say).
/// `verify` ends within `timeout` of starting. A caller on a captured view
/// holds it to the end of the verification it runs or waits for, or gives up.
fn verdict_admitted<E>(
    key: [u8; 32],
    timeout: std::time::Duration,
    verify: impl FnOnce() -> std::result::Result<bool, E>,
) -> std::result::Result<(bool, VerdictSource), NoVerdict<E>> {
    struct Claim([u8; 32]);
    impl Drop for Claim {
        fn drop(&mut self) {
            let mut flight = IN_FLIGHT.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(keys) = flight.as_mut() {
                keys.remove(&self.0);
            }
            drop(flight);
            IN_FLIGHT_DONE.notify_all();
        }
    }
    let (claim, deadline) = {
        let mut flight = IN_FLIGHT.lock().unwrap_or_else(|e| e.into_inner());
        let mut waited = false;
        loop {
            if let Some(accepted) = cached_verdict(&key) {
                let source = if waited {
                    VerdictSource::Joined
                } else {
                    VerdictSource::Cached
                };
                keep_verdict(key, accepted, false);
                return Ok((accepted, source));
            }
            let running = match flight.get_or_insert_default().entry(key) {
                std::collections::hash_map::Entry::Vacant(vacant) => {
                    let deadline = execution_clock() + timeout;
                    vacant.insert(deadline);
                    break (Claim(key), deadline);
                }
                std::collections::hash_map::Entry::Occupied(running) => *running.get(),
            };
            // Every wait asks again: the next claimer has its own deadline.
            let _held = hold_view(running)?;
            waited = true;
            #[cfg(test)]
            IN_FLIGHT_WAITERS.lock().unwrap().push(key);
            flight = IN_FLIGHT_DONE
                .wait(flight)
                .unwrap_or_else(|e| e.into_inner());
            #[cfg(test)]
            {
                let mut waiters = IN_FLIGHT_WAITERS.lock().unwrap();
                if let Some(at) = waiters.iter().position(|waiting| *waiting == key) {
                    waiters.swap_remove(at);
                }
            }
        }
    };
    let _held = hold_view(deadline)?;
    let accepted = verify().map_err(NoVerdict::Failed)?;
    record_verdict(key, accepted);
    keep_verdict(key, accepted, true);
    drop(claim);
    Ok((accepted, VerdictSource::Verified))
}

fn record_duration(operation_bytes: usize, elapsed: std::time::Duration) {
    let micros = elapsed.as_micros().min(u64::MAX as u128) as u64;
    let previous = VERIFY_EWMA_MICROS.load(std::sync::atomic::Ordering::Relaxed);
    // 1/4 weight on the newest observation.
    let next = previous - previous / 4 + micros / 4;
    VERIFY_EWMA_MICROS.store(next.max(1), std::sync::atomic::Ordering::Relaxed);
    let class = &VERIFY_CLASS_EWMA_MICROS[verify_class(operation_bytes)];
    let previous = class.load(std::sync::atomic::Ordering::Relaxed);
    class.store(
        ewma_next(previous, micros),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// A verification running this long logs that it is running, once.
const LONG_VERIFY: std::time::Duration = std::time::Duration::from_secs(60);
/// A long verification warns once when it has run twice its estimate, and
/// at least this long: a 96-source batch shield verifies for 5-8 min on a
/// loaded node, longer while the node verifies another (devnet,
/// 2026-10-29).
const VERIFY_OVERRUN_FLOOR: std::time::Duration = std::time::Duration::from_secs(900);

/// A verification of a size class measured on this node stops after this many
/// times the class's mean, at least [`VERIFY_TIMEOUT_FLOOR`], at most the
/// configured `proofWorker.wallTimeoutSecs`. A stuck child held its queue thread
/// for the whole 1800 s (2026-11-01: a shard stalled 1855 s), and a verification
/// beside three others takes twice as long as alone (125 s, 65 s).
const VERIFY_TIMEOUT_MULTIPLE: f64 = 6.0;
/// The least a measured class's verification is given: a class also holds
/// smaller operations than the longest (a 180 KiB one-source shield and a
/// 175 KiB 96-source one), and a loaded node took 5-8 min (devnet, 2026-10-29).
const VERIFY_TIMEOUT_FLOOR: std::time::Duration = VERIFY_OVERRUN_FLOOR;
/// Operations whose verification timed out, remembered so their next attempt
/// gets the whole configured deadline; past it the oldest is forgotten.
const TIMED_OUT_ENTRIES: usize = 1024;
static TIMED_OUT: std::sync::Mutex<Option<VerdictSet>> = std::sync::Mutex::new(None);

/// The deadline of a verification whose size class measures `class_micros` (0:
/// not yet), when the node may give it at most `ceiling`. An unmeasured class,
/// and an operation that already timed out, get `ceiling`: only accepted
/// verdicts teach the estimate, so a deadline that never grew would refuse a
/// slower node's verifications for good.
fn verify_timeout(
    class_micros: u64,
    floor: std::time::Duration,
    ceiling: std::time::Duration,
    timed_out: bool,
) -> std::time::Duration {
    if class_micros == 0 || timed_out {
        return ceiling;
    }
    std::time::Duration::from_secs_f64(class_micros as f64 / 1e6 * VERIFY_TIMEOUT_MULTIPLE)
        .max(floor)
        .min(ceiling)
}

fn timed_out_before(key: &[u8; 32]) -> bool {
    TIMED_OUT
        .lock()
        .ok()
        .is_some_and(|set| set.as_ref().is_some_and(|set| set.keys.contains(key)))
}

fn note_timed_out(key: [u8; 32], timed_out: bool) {
    if let Ok(mut set) = TIMED_OUT.lock() {
        let set = set.get_or_insert_with(VerdictSet::default);
        if timed_out {
            set.insert(key, TIMED_OUT_ENTRIES);
        } else {
            set.remove(&key);
        }
    }
}

/// When a verification estimated at `estimate_secs` has overrun.
fn overrun_after(estimate_secs: f64) -> std::time::Duration {
    std::time::Duration::from_secs_f64((2.0 * estimate_secs).max(0.0)).max(VERIFY_OVERRUN_FLOOR)
}

/// Watch one verification while `verify` runs it: an info line once it has
/// run [`LONG_VERIFY`], one warning if it overruns ([`overrun_after`]), and
/// an info line with its duration when a long one ends. `verify` records its
/// worker process in the clock it is given: beside `secs`, the lines carry how
/// long that process ran (`worker_ms`; the rest of `secs` waited for memory
/// and a slot) and the CPU time it used (`cpu_ms`; far below `worker_ms`, the
/// worker was starved of CPU).
fn watched_verification<T: Send>(
    application: &[u8; 32],
    operation_bytes: usize,
    verify: impl FnOnce(&WorkerClock) -> T + Send,
) -> T {
    let estimate = estimated_verify_secs(operation_bytes);
    watched_verification_every(
        LONG_VERIFY,
        overrun_after(estimate),
        application,
        operation_bytes,
        verify,
    )
}

/// [`watched_verification`] reporting a long verification at `long` and an
/// overrun at `overrun`. The verification runs on a scoped thread and the
/// reports come from the calling thread, so they carry its span and
/// subscriber.
fn watched_verification_every<T: Send>(
    long: std::time::Duration,
    overrun: std::time::Duration,
    application: &[u8; 32],
    operation_bytes: usize,
    verify: impl FnOnce(&WorkerClock) -> T + Send,
) -> T {
    let start = std::time::Instant::now();
    let estimate = estimated_verify_secs(operation_bytes);
    let clock = &WorkerClock::default();
    let worker_ms = || clock.times().map(|times| times.ran.as_millis() as u64);
    let cpu_ms = || Some(clock.times()?.cpu?.as_millis() as u64);
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let result = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("proof-verify".into())
            .spawn_scoped(scope, move || {
                let _ = sender.send(verify(clock));
            })
            .expect("spawn a proof verification thread");
        let (mut reported_long, mut warned) = (false, false);
        loop {
            let next_report = match (reported_long, warned) {
                (false, _) => Some(long),
                (true, false) => Some(overrun.max(long)),
                (true, true) => None,
            };
            let received = match next_report {
                Some(at) => receiver.recv_timeout(at.saturating_sub(start.elapsed())),
                None => receiver
                    .recv()
                    .map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected),
            };
            match received {
                Ok(result) => break Some(result),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    let elapsed = start.elapsed();
                    if !reported_long {
                        reported_long = true;
                        tracing::info!(
                            scope = "this node's proof worker",
                            application = %hex::encode(&application[..8]),
                            operation_bytes,
                            secs = elapsed.as_secs(),
                            worker_ms = worker_ms(),
                            cpu_ms = cpu_ms(),
                            estimate_secs = estimate.round() as u64,
                            overrun_warn_secs = overrun.as_secs(),
                            "confidential proof verification running long; it logs its end"
                        );
                    } else {
                        warned = true;
                        tracing::warn!(
                            scope = "this node's proof worker",
                            application = %hex::encode(&application[..8]),
                            operation_bytes,
                            secs = elapsed.as_secs(),
                            worker_ms = worker_ms(),
                            cpu_ms = cpu_ms(),
                            estimate_secs = estimate.round() as u64,
                            action = "a proposal leaves the operation out until it verifies, and a frame \
                                      carrying it waits for it; if this repeats for every operation, check \
                                      this node's CPU (cpu_ms far below worker_ms: the worker gets too \
                                      little) and proofWorker settings (worker_ms far below secs, or absent: \
                                      it waited for memory or a slot)",
                            "confidential proof verification overran twice its estimate"
                        );
                    }
                }
                // The verifying thread panicked: the scope re-raises it.
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break None,
            }
        }
    });
    let result =
        result.expect("a scope whose thread panicked re-raises the panic before returning");
    let elapsed = start.elapsed();
    if elapsed >= long {
        tracing::info!(
            scope = "this node's proof worker",
            application = %hex::encode(&application[..8]),
            operation_bytes,
            secs = elapsed.as_secs(),
            worker_ms = worker_ms(),
            cpu_ms = cpu_ms(),
            estimate_secs = estimate.round() as u64,
            "confidential proof verification finished"
        );
    }
    result
}

thread_local! {
    static CACHED_ONLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While the returned guard lives, confidential operations executed on this
/// thread use cached verdicts only: one not cached fails as
/// `ExecutionUnavailable` ([`crate::manager::NOT_VERIFIED_HERE_YET`])
/// instead of being verified. A GLOBAL leader executes the ancestors of its
/// proposal so, under its execution lease, and scopes it to that one call:
/// a proof any sender chooses never holds the lease while it verifies. The
/// guard restores the previous setting when dropped.
pub fn cached_only() -> CachedOnly {
    CachedOnly(CACHED_ONLY.with(|flag| flag.replace(true)))
}

/// Whether this thread executes with cached verdicts only ([`cached_only`]).
pub fn executing_cached_only() -> bool {
    CACHED_ONLY.with(std::cell::Cell::get)
}

/// The scope of [`cached_only`].
#[must_use = "cached-only execution ends when the guard is dropped"]
pub struct CachedOnly(bool);

impl Drop for CachedOnly {
    fn drop(&mut self) {
        let previous = self.0;
        CACHED_ONLY.with(|flag| flag.set(previous));
    }
}

/// The error of an operation a cached-only execution may not verify.
pub(crate) fn not_verified_here_yet() -> QuilError {
    QuilError::ExecutionUnavailable(format!(
        "{} (cached-only execution)",
        crate::manager::NOT_VERIFIED_HERE_YET
    ))
}

/// The trusted client reconstructs the amount relation inside its child. Local
/// admission/resource failures must never become deterministic invalidity.
pub(crate) fn verify_in_worker(
    worker: &WorkerVerifier,
    network: &[u8; 32],
    application: &[u8; 32],
    bytes: &[u8],
    limits: CompileLimits,
    budget: NativeBudget,
) -> Result<()> {
    let request = VerdictRequest {
        worker,
        network,
        application,
        bytes,
        limits,
        budget,
    };
    let accepted = if executing_cached_only() {
        // Ahead of a view's admission: whatever scope is current too, this
        // verifies nothing, waits for nobody and leaves its owner nothing.
        // The record of what this execution missed takes the operation.
        let key = request.key();
        let accepted = cached_verdict(&key).ok_or_else(|| {
            crate::manager::stopped_at(application, bytes);
            not_verified_here_yet()
        })?;
        keep_verdict(key, accepted, false);
        accepted
    } else {
        request.verdict().map_err(no_verdict_error)?.0
    };
    if !accepted {
        return Err(invalid("invalid amount proof"));
    }
    Ok(())
}

/// The execution error of a verification without a verdict.
fn no_verdict_error(error: NoVerdict<ClientError>) -> QuilError {
    match error {
        NoVerdict::Denied(_) => residual_error(1),
        NoVerdict::Failed(error) => {
            QuilError::ExecutionUnavailable(format!("{}{error:?}", super::PROOF_WORKER_ERROR))
        }
    }
}

/// Everything one worker verification depends on.
#[derive(Clone, Copy)]
struct VerdictRequest<'a> {
    worker: &'a WorkerVerifier,
    network: &'a [u8; 32],
    application: &'a [u8; 32],
    bytes: &'a [u8],
    limits: CompileLimits,
    budget: NativeBudget,
}

impl VerdictRequest<'_> {
    fn key(&self) -> [u8; 32] {
        verdict_key(
            self.network,
            self.application,
            self.bytes,
            self.limits,
            self.budget,
        )
    }

    /// The deadline this node gives it now, at least `floor` for a measured
    /// size class. A timeout is local unavailability like a busy worker, never
    /// a verdict: the queue retries it, up to its failure bound, and the next
    /// attempt gets the whole configured deadline, so at worst this takes what
    /// a fixed deadline took.
    fn timeout(&self, floor: std::time::Duration) -> std::time::Duration {
        verify_timeout(
            VERIFY_CLASS_EWMA_MICROS[verify_class(self.bytes.len())]
                .load(std::sync::atomic::Ordering::Relaxed),
            floor,
            self.worker.wall_timeout(),
            timed_out_before(&self.key()),
        )
    }

    /// Its verdict, cached or verified. One that would outlast what the
    /// caller's view may be held for is left to the view's owner.
    fn verdict(&self) -> std::result::Result<(bool, VerdictSource), NoVerdict<ClientError>> {
        let timeout = self.timeout(VERIFY_TIMEOUT_FLOOR);
        let verdict = verdict_admitted(self.key(), timeout, || worker_verdict(self, timeout));
        if let Err(NoVerdict::Denied(denied)) = &verdict {
            self.leave(*denied);
        }
        verdict
    }

    fn leave(&self, denied: HoldDenied) {
        let Some(scope) = VerificationScope::current() else {
            return;
        };
        let (worker, bytes) = (self.worker.clone(), self.bytes.to_vec());
        let (network, application) = (*self.network, *self.application);
        let (limits, budget) = (self.limits, self.budget);
        scope.leave(
            ResidualOperation {
                key: self.key(),
                lanes: self.worker.concurrency(),
                verify: Box::new(move || {
                    VerdictRequest {
                        worker: &worker,
                        network: &network,
                        application: &application,
                        bytes: &bytes,
                        limits,
                        budget,
                    }
                    .verdict()
                    .map(|_| ())
                    .map_err(no_verdict_error)
                }),
            },
            denied,
        );
    }
}

/// Log a worker that did not start, or one that did after such failures, as
/// often as [`WorkerVerifier::starts`] reports it. An outcome that says
/// nothing of a start (a busy worker) logs nothing.
fn report_start(
    worker: &WorkerVerifier,
    application: &[u8; 32],
    outcome: &std::result::Result<bool, ClientError>,
) {
    let now = std::time::Instant::now();
    let (report, error) = match outcome {
        Err(ClientError::Process(WorkerError::Start(error))) => {
            (worker.starts().failed(now), Some(error))
        }
        Ok(_)
        | Err(ClientError::Process(
            WorkerError::Timeout | WorkerError::UnexpectedExit(_) | WorkerError::MemoryLimit { .. },
        )) => (worker.starts().started(now), None),
        Err(_) => return,
    };
    let Some(report) = report else {
        return;
    };
    // An execution manager that runs no app shard's engine executes GLOBAL
    // frames.
    let shard = worker
        .starts()
        .shard()
        .map_or_else(|| "GLOBAL".to_owned(), hex::encode);
    let path = worker.executable().display();
    let application = hex::encode(&application[..8]);
    match (report, error) {
        (StartReport::Failing { failed, lasted }, Some(error)) => tracing::warn!(
            scope = "this node's proof worker",
            %path,
            %shard,
            %application,
            reason = %error,
            failed_starts = failed,
            failing_secs = lasted.as_secs(),
            action = start_action(worker.runs_own_image(), error),
            "the proof worker does not start: this node cannot verify confidential operations"
        ),
        (StartReport::Recovered { failed, lasted }, _) => tracing::info!(
            scope = "this node's proof worker",
            %path,
            %shard,
            %application,
            failed_starts = failed,
            failing_secs = lasted.as_secs(),
            "the proof worker starts again"
        ),
        (StartReport::Failing { .. }, None) => {}
    }
}

/// What the operator does about a worker that failed to start with `error`:
/// a file at fault is put back, anything else is the machine's limits.
fn start_action(own_image: bool, error: &std::io::Error) -> &'static str {
    use std::io::ErrorKind::{NotFound, PermissionDenied};
    let file = matches!(error.kind(), NotFound | PermissionDenied)
        // ENOEXEC: no program of this machine. ETXTBSY: still being written.
        || matches!(error.raw_os_error(), Some(8 | 26));
    match (file, own_image) {
        (true, true) => "restart the node; if this returns, check that /proc is mounted and the node may run its file",
        (true, false) => "put the program of this node's version back at path, executable by the node's user, or \
                          correct proofWorker.path and restart the node",
        (false, _) => "retried at each verification; if this repeats, free memory or raise the node's process and \
                       open-file limits, then restart the node",
    }
}

/// One worker verification within `timeout`; the wall time of an accepted one
/// is recorded. Only accepted verdicts teach the estimates: a rejected
/// operation may stop at any point of its verification (a decoding failure
/// ends it in milliseconds), so its time says nothing of what a valid
/// operation of its size takes, and a few such samples priced a class
/// verifying for minutes as fitting the frame budget.
fn worker_verdict(
    request: &VerdictRequest<'_>,
    timeout: std::time::Duration,
) -> std::result::Result<bool, ClientError> {
    let VerdictRequest {
        worker,
        network,
        application,
        bytes,
        limits,
        budget,
    } = *request;
    let key = request.key();
    let start = std::time::Instant::now();
    let outcome = watched_verification(application, bytes.len(), |clock| {
        worker.verify_clocked(
            &WorkerRequest {
                network: *network,
                application: *application,
                limits,
                submission_bytes: budget.max_native_bytes,
                transaction: bytes,
            },
            timeout,
            clock,
        )
    });
    report_start(worker, application, &outcome);
    if matches!(outcome, Err(ClientError::Process(WorkerError::Timeout))) {
        note_timed_out(key, true);
        tracing::warn!(
            scope = "this node's proof worker",
            application = %hex::encode(&application[..8]),
            operation_bytes = bytes.len(),
            timeout_secs = timeout.as_secs(),
            ceiling_secs = worker.wall_timeout().as_secs(),
            estimate_secs = estimated_verify_secs(bytes.len()).round() as u64,
            action = "retried with the whole proofWorker.wallTimeoutSecs; if this repeats, check this \
                      node's CPU and memory and the proof worker",
            "confidential proof verification timed out and its child was killed"
        );
    }
    let accepted = outcome?;
    note_timed_out(key, false);
    if accepted {
        record_duration(bytes.len(), start.elapsed());
    }
    Ok(accepted)
}

#[cfg(test)]
#[path = "dispatch_estimate_tests.rs"]
mod estimate_tests;

#[cfg(test)]
#[path = "dispatch_timeout_tests.rs"]
mod timeout_tests;

#[cfg(test)]
#[path = "dispatch_start_tests.rs"]
mod start_tests;

#[cfg(test)]
#[path = "dispatch_hold_tests.rs"]
mod hold_tests;

/// What [`TokenPolicy::preverify`] made of one operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preverified {
    /// Its verdict was cached already.
    Cached,
    /// Verified now by this caller; cached.
    Verified,
    /// Verified by a concurrent caller in this process (a background
    /// pre-verification, say) that it found running and waited for; cached.
    Joined,
    /// No worker slot within the admission wait; nothing cached.
    Busy,
    /// The worker failed (timeout, crash, resource cap); nothing cached.
    Unavailable,
    /// No worker proof to verify (mint claims, unknown types, operations
    /// dispatch refuses before native work).
    NotApplicable,
}

impl TokenPolicy {
    /// The worker request `dispatch` would issue for one confidential
    /// operation, so a pre-pass fills the verdict cache with the same key.
    /// Operations without a proof (mint claims) and unknown types yield `None`.
    pub(crate) fn worker_request_shape(
        &self,
        address: &[u8],
        tp: u32,
    ) -> Option<([u8; 32], CompileLimits)> {
        let application = self.application(address).ok()?;
        let limits = match tp {
            TYPE_LATTICE_TRANSACTION | TYPE_LATTICE_PENDING | TYPE_LATTICE_SETTLEMENT => {
                self.limits
            }
            TYPE_LATTICE_SHIELD | TYPE_LATTICE_PENDING_CLAIM => CompileLimits {
                max_inputs: 1,
                max_outputs: self.limits.max_outputs,
                max_depth: 1,
            },
            TYPE_LATTICE_MINT if application != domains::QUIL_TOKEN => CompileLimits {
                max_inputs: 1,
                max_outputs: self.limits.max_outputs,
                max_depth: 1,
            },
            TYPE_LATTICE_MINT => CompileLimits {
                max_inputs: self.limits.max_inputs,
                max_outputs: self.limits.max_outputs,
                max_depth: 1,
            },
            _ => return None,
        };
        Some((application, limits))
    }

    /// Whether one confidential operation needs no worker verification
    /// before it executes: its verdict is cached, it carries no worker proof
    /// (mint claims, unknown types), or dispatch refuses it before native
    /// work ([`Self::preflight`]: encoding, context, dimensions, fee).
    pub fn verdict_cached(&self, address: &[u8], bytes: &[u8], tp: u32) -> bool {
        self.verdict_known(address, bytes, tp) || self.preflight(address, bytes, tp).is_err()
    }

    /// Whether one confidential operation's verdict is cached, or it carries
    /// no worker proof.
    pub(crate) fn verdict_known(&self, address: &[u8], bytes: &[u8], tp: u32) -> bool {
        let Some((application, limits)) = self.worker_request_shape(address, tp) else {
            return true;
        };
        cached_verdict(&verdict_key(
            &self.network,
            &application,
            bytes,
            limits,
            self.native_budget,
        ))
        .is_some()
    }

    /// Whether one confidential operation's proof is cached as rejected: the
    /// worker verified it and found it invalid. Operations carrying no
    /// worker proof never are.
    pub fn verdict_rejected(&self, address: &[u8], bytes: &[u8], tp: u32) -> bool {
        let Some((application, limits)) = self.worker_request_shape(address, tp) else {
            return false;
        };
        cached_verdict(&verdict_key(
            &self.network,
            &application,
            bytes,
            limits,
            self.native_budget,
        )) == Some(false)
    }

    /// Whether one confidential operation passed verification here: its
    /// verdict is an accepted one, or it carries no worker proof and dispatch
    /// does not refuse it before native work.
    pub(crate) fn verdict_accepted(&self, address: &[u8], bytes: &[u8], tp: u32) -> bool {
        let Some((application, limits)) = self.worker_request_shape(address, tp) else {
            return self.preflight(address, bytes, tp).is_ok();
        };
        self.preflight(address, bytes, tp).is_ok()
            && cached_verdict(&verdict_key(
                &self.network,
                &application,
                bytes,
                limits,
                self.native_budget,
            )) == Some(true)
    }

    /// Whether a worker accepted one confidential operation's proof here.
    /// Unlike [`Self::verdict_accepted`], never for an operation carrying no
    /// worker proof (mint claims, unknown types): anyone writes those freely.
    pub(crate) fn proof_accepted(&self, address: &[u8], bytes: &[u8], tp: u32) -> bool {
        self.worker_request_shape(address, tp).is_some()
            && self.verdict_accepted(address, bytes, tp)
    }

    /// Verify one confidential operation ahead of materialization so the
    /// verdict is cached. The outcome only reports what happened: busy
    /// workers, invalid proofs and unknown types are all re-handled by
    /// `dispatch`.
    pub fn preverify(
        &self,
        worker: &WorkerVerifier,
        address: &[u8],
        bytes: &[u8],
        tp: u32,
    ) -> Preverified {
        let Some((application, limits)) = self.worker_request_shape(address, tp) else {
            return Preverified::NotApplicable;
        };
        let key = verdict_key(
            &self.network,
            &application,
            bytes,
            limits,
            self.native_budget,
        );
        if let Some(accepted) = cached_verdict(&key) {
            keep_verdict(key, accepted, false);
            return Preverified::Cached;
        }
        // Dispatch refuses it before native work: nothing to verify.
        if self.preflight(address, bytes, tp).is_err() {
            return Preverified::NotApplicable;
        }
        let request = VerdictRequest {
            worker,
            network: &self.network,
            application: &application,
            bytes,
            limits,
            budget: self.native_budget,
        };
        match request.verdict() {
            Ok((_, VerdictSource::Cached)) => Preverified::Cached,
            Ok((_, VerdictSource::Joined)) => Preverified::Joined,
            Ok((_, VerdictSource::Verified)) => Preverified::Verified,
            Err(NoVerdict::Failed(ClientError::Busy)) => Preverified::Busy,
            Err(_) => Preverified::Unavailable,
        }
    }

    /// Whether verifying `operations`, `lanes` at once, fits what the calling
    /// thread's captured view may still be held for. If not, all of them that
    /// a worker would verify are left to the view's owner. Always fits
    /// without a view.
    pub(crate) fn admit_together(
        &self,
        worker: &WorkerVerifier,
        operations: &[(Vec<u8>, Vec<u8>, u32)],
        lanes: usize,
    ) -> bool {
        let Some(scope) = VerificationScope::current().filter(|scope| scope.is_under_view()) else {
            return true;
        };
        let shapes: Vec<_> = operations
            .iter()
            .filter(|(address, bytes, tp)| !self.verdict_cached(address, bytes, *tp))
            .filter_map(|(address, bytes, tp)| {
                let (application, limits) = self.worker_request_shape(address, *tp)?;
                Some((application, bytes, limits))
            })
            .collect();
        let requests: Vec<_> = shapes
            .iter()
            .map(|(application, bytes, limits)| VerdictRequest {
                worker,
                network: &self.network,
                application,
                bytes: bytes.as_slice(),
                limits: *limits,
                budget: self.native_budget,
            })
            .collect();
        let distinct: std::collections::HashSet<_> =
            requests.iter().map(VerdictRequest::key).collect();
        let longest = requests
            .iter()
            .map(|request| request.timeout(VERIFY_TIMEOUT_FLOOR))
            .max()
            .unwrap_or_default();
        if scope.fits(distinct.len(), lanes, longest) {
            return true;
        }
        for request in &requests {
            request.leave(HoldDenied::Window);
        }
        false
    }
}

impl TokenPolicy {
    pub(crate) fn check_venue(
        &self,
        mode: crate::engines::ExecutionMode,
        address: &[u8],
        tp: u32,
    ) -> Result<()> {
        // Claims mutate application state. Like transfers, they may execute
        // through the global materializer's uncovered-application route. Only
        // the QUIL reward mint debits global rewards and needs the global venue;
        // custom-token issuance (same type prefix) is application state.
        if tp == TYPE_LATTICE_MINT
            && address == domains::QUIL_TOKEN.as_slice()
            && mode != crate::engines::ExecutionMode::Global
        {
            return Err(invalid("reward mint requires serialized global execution"));
        }
        // A settlement's record reaches GLOBAL state only through the QUIL
        // shard's certified frame header; the global venue has no such relay.
        if tp == TYPE_LATTICE_SETTLEMENT && mode != crate::engines::ExecutionMode::Application {
            return Err(invalid("settlement requires QUIL shard execution"));
        }
        // A globally executed application's outputs are placed inline; only an
        // app shard takes deliveries.
        if tp == super::constants::TYPE_COIN_DELIVERY
            && mode != crate::engines::ExecutionMode::Application
        {
            return Err(invalid("deliveries are applied by app shards"));
        }
        Ok(())
    }

    fn application(&self, address: &[u8]) -> Result<[u8; 32]> {
        let address = address
            .try_into()
            .map_err(|_| invalid("application must be 32 bytes"))?;
        if address == domains::GLOBAL || address == domains::COMPUTE {
            return Err(invalid("system domain is not a token application"));
        }
        Ok(address)
    }

    /// Check a QUIL operation's own dynamic charge before dispatch/staging.
    /// The charge is the shared world-state-growth price (`crate::pricing`)
    /// applied to the bytes this operation's admission stages
    /// (`super::cost`); there is no compiled minimum. The typed fee is only a
    /// claim here: dispatch must still verify the bound proof and debit. No
    /// surplus is credited to another operation or domain. A reward mint pays
    /// the same charge out of the minted amount (outputs = reward − fee), so a
    /// prover with no coins can still mint; the mint claim is exempt because
    /// the authorization already paid. Cross-domain settlement is separate.
    pub(crate) fn check_self_paid_fee(
        &self,
        address: &[u8],
        bytes: &[u8],
        tp: u32,
        multiplier: &num_bigint::BigInt,
    ) -> Result<()> {
        use num_bigint::{BigInt, Sign};
        if multiplier.sign() == Sign::Minus {
            return Err(invalid("negative fee multiplier"));
        }
        if address != domains::QUIL_TOKEN.as_slice()
            || !matches!(
                tp,
                TYPE_LATTICE_TRANSACTION
                    | TYPE_LATTICE_PENDING
                    | TYPE_LATTICE_MINT
                    | TYPE_LATTICE_PENDING_CLAIM
                    | TYPE_LATTICE_SHIELD
                    | TYPE_LATTICE_SETTLEMENT
            )
        {
            return Ok(());
        }
        // Keep arbitrary-precision multiplication: a charge beyond u128 must
        // reject rather than truncate to a fee the transaction can represent.
        let required = multiplier * BigInt::from(super::cost::state_growth(bytes)?);
        let paid = super::wire::fee(bytes)?;
        if BigInt::from(paid) < required {
            return Err(super::below_dynamic_cost(
                super::QUIL_FEE_BELOW_COST,
                paid,
                &required,
            ));
        }
        Ok(())
    }

    fn check_fee(&self, application: &[u8; 32], fee: u128) -> Result<()> {
        // QUIL fees are priced dynamically at execution (`check_self_paid_fee`).
        // Custom-token conservation must not treat those units as QUIL gas.
        if application != &domains::QUIL_TOKEN && fee != 0 {
            return Err(invalid("custom-token outflow cannot pay a QUIL fee"));
        }
        Ok(())
    }

    /// Cheap domain, version, dimensions and fee checks before native work.
    /// Authorization and proof validity are checked by dispatch, not here.
    pub(crate) fn preflight(&self, address: &[u8], bytes: &[u8], tp: u32) -> Result<()> {
        let application = self.application(address)?;
        match tp {
            super::constants::TYPE_COIN_DELIVERY => {
                super::delivery::CoinDelivery::decode(bytes, &self.network, &application)?;
                Ok(())
            }
            TYPE_LATTICE_PENDING_CLAIM => {
                let tx = PendingClaim::decode(bytes, &self.network, &application)
                    .map_err(|_| invalid("invalid pending claim encoding or context"))?;
                if self.limits.max_inputs < 1
                    || tx.statement.outputs.len() > self.limits.max_outputs
                {
                    return Err(invalid("pending claim exceeds configured dimensions"));
                }
                self.check_fee(&application, tx.statement.fee)
            }
            TYPE_LATTICE_MINT_CLAIM => {
                let tx = MintClaim::decode(bytes, &self.network, &application)
                    .map_err(|_| invalid("invalid mint claim encoding or context"))?;
                if application != domains::QUIL_TOKEN || tx.outputs.len() > self.limits.max_outputs
                {
                    return Err(invalid("unsupported mint claim application or dimensions"));
                }
                // The fee was paid by the globally authorized mint. Do not
                // impose today's fee floor on a previously paid authorization.
                Ok(())
            }
            TYPE_LATTICE_MINT if application != domains::QUIL_TOKEN => {
                // Custom-token issuance: policy authorization happens in
                // dispatch against the deployed configuration.
                let tx = CustomMint::decode(bytes, &self.network, &application)
                    .map_err(|_| invalid("invalid custom mint encoding or context"))?;
                if tx.statement.outputs.len() > self.limits.max_outputs {
                    return Err(invalid("custom mint exceeds configured dimensions"));
                }
                self.check_fee(&application, 0)
            }
            TYPE_LATTICE_MINT => {
                let tx = Mint::decode(bytes, &self.network, &application)
                    .map_err(|_| invalid("invalid mint encoding or context"))?;
                if tx.statement.claims.len() > self.limits.max_inputs
                    || tx.statement.outputs.len() > self.limits.max_outputs
                {
                    return Err(invalid("mint exceeds configured dimensions"));
                }
                self.check_fee(&application, tx.statement.fee)
            }
            TYPE_LATTICE_TRANSACTION => {
                let tx = Transfer::decode(bytes, &self.network, &application)
                    .map_err(|_| invalid("invalid transfer encoding or context"))?;
                let s = &tx.statement;
                if s.images.len() > self.limits.max_inputs
                    || s.outputs.len() > self.limits.max_outputs
                    || usize::from(s.depth) > self.limits.max_depth
                {
                    return Err(invalid("transfer exceeds configured dimensions"));
                }
                self.check_fee(&application, s.fee)
            }
            TYPE_LATTICE_PENDING => {
                let tx = PendingCreate::decode(bytes, &self.network, &application)
                    .map_err(|_| invalid("invalid pending creation encoding or context"))?;
                let s = &tx.statement.funding;
                if s.images.len() > self.limits.max_inputs
                    || s.outputs.len() > self.limits.max_outputs
                    || usize::from(s.depth) > self.limits.max_depth
                {
                    return Err(invalid("pending creation exceeds configured dimensions"));
                }
                self.check_fee(&application, s.fee)
            }
            // Structural only: whether a batch is active at the executing
            // frame is decided at execution.
            TYPE_LATTICE_SHIELD => {
                let tx = AnyShield::decode(bytes, &self.network, &application)
                    .map_err(|_| invalid("invalid shield encoding or context"))?;
                if tx.outputs().len() > self.limits.max_outputs {
                    return Err(invalid("shield exceeds configured dimensions"));
                }
                self.check_fee(&application, tx.fee())
            }
            TYPE_LATTICE_SETTLEMENT => {
                let tx = quil_lattice_ct::confidential::settlement::Settlement::decode(
                    bytes,
                    &self.network,
                    &application,
                )
                .map_err(|_| invalid("invalid settlement encoding or context"))?;
                let s = &tx.statement.funding;
                if application != domains::QUIL_TOKEN
                    || s.images.len() > self.limits.max_inputs
                    || s.outputs.len() > self.limits.max_outputs
                    || usize::from(s.depth) > self.limits.max_depth
                {
                    return Err(invalid("settlement application or dimensions unsupported"));
                }
                self.check_fee(&application, tx.statement.fee)
            }
            _ => Err(invalid(
                "operation has not been integrated with the token suite",
            )),
        }
    }

    /// App-shard venue of an operation that commits through the global frame:
    /// verify everything provable from the operation and write nothing. The
    /// frame relays its spend entry.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dispatch_for_commit(
        &self,
        state: &HypergraphState,
        context: quil_types::execution::FrameExecutionContext,
        clock: &dyn quil_types::store::ClockStore,
        address: &[u8],
        bytes: &[u8],
        tp: u32,
        worker: Option<&WorkerVerifier>,
        paid: Option<custom_mint::PaidMintAllowance>,
    ) -> Result<()> {
        self.preflight(address, bytes, tp)?;
        let application = self.application(address)?;
        if !super::spend_entries::commits_globally(&application, tp) {
            return Err(invalid(
                "operation does not commit through the global frame",
            ));
        }
        if super::global_commit::canonical_owners_active(context.finalized_global_frame) {
            super::spend_entries::check_owners(&self.network, &application, tp, bytes)?;
        }
        if tp == TYPE_LATTICE_MINT {
            custom_mint::verify_custom_mint_with_worker(
                state,
                &self.network,
                &application,
                bytes,
                self.limits.max_outputs,
                self.native_budget,
                worker,
                paid,
            )?;
            return Ok(());
        }
        super::commit_verify::verify_for_commit(
            state,
            clock,
            context,
            &self.network,
            &application,
            tp,
            bytes,
            self.limits,
            self.native_budget,
            worker,
        )
    }

    /// Global venue of an operation that commits through the global frame: the
    /// global materializer is both executor and committer, so it verifies,
    /// commits, and places the outputs in one pass. What the commit refuses
    /// from GLOBAL state alone (a root GLOBAL does not hold, a consumed
    /// marker, a claimed escrow, ...) it refuses before the proof, with the
    /// commit's own error: either refusal fails the operation, so only the
    /// proof work changes.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dispatch_commit_inline(
        &self,
        state: &HypergraphState,
        context: quil_types::execution::FrameExecutionContext,
        clock: &dyn quil_types::store::ClockStore,
        address: &[u8],
        bytes: &[u8],
        tp: u32,
        worker: Option<&WorkerVerifier>,
        paid: Option<custom_mint::PaidMintAllowance>,
    ) -> Result<()> {
        self.preflight(address, bytes, tp)?;
        let application = self.application(address)?;
        if let Some(refused) = super::commit_apply::refused_before_proof(
            state,
            context.frame_number,
            &self.network,
            &application,
            tp,
            bytes,
        ) {
            return Err(refused);
        }
        self.dispatch_for_commit(state, context, clock, address, bytes, tp, worker, paid)?;
        super::commit_apply::commit_and_place(
            state,
            context.frame_number,
            &self.network,
            &application,
            tp,
            bytes,
            self.snapshots,
        )?;
        Ok(())
    }

    /// Apply a delivery of a committed output. `shard_store`: see
    /// [`super::delivery::verify_and_apply`].
    pub(crate) fn dispatch_delivery(
        &self,
        state: &HypergraphState,
        context: quil_types::execution::FrameExecutionContext,
        clock: &dyn quil_types::store::ClockStore,
        address: &[u8],
        bytes: &[u8],
        shard_store: bool,
    ) -> Result<()> {
        let application = self.application(address)?;
        super::delivery::verify_and_apply(
            state,
            context,
            clock,
            &self.network,
            &application,
            bytes,
            shard_store,
            self.snapshots,
        )?;
        Ok(())
    }

    /// Global materialization owns reward serialization and routing. The cited
    /// frame must precede this frame; app-frame counters are never used here.
    /// Non-QUIL applications carry custom issuance under the same type prefix.
    pub(crate) fn dispatch_global_mint(
        &self,
        state: &HypergraphState,
        frame: u64,
        clock: &dyn quil_types::store::ClockStore,
        address: &[u8],
        bytes: &[u8],
        worker: Option<&WorkerVerifier>,
    ) -> Result<()> {
        if self.application(address)? != domains::QUIL_TOKEN {
            // Custom issuance commits through the global frame
            // (`dispatch_for_commit` / `dispatch_commit_inline`).
            return Err(invalid("custom issuance commits through the global frame"));
        }
        self.preflight(address, bytes, TYPE_LATTICE_MINT)?;
        let finalized = frame
            .checked_sub(1)
            .ok_or_else(|| invalid("mint requires a prior global frame"))?;
        if super::global_commit::canonical_owners_active(Some(finalized)) {
            super::spend_entries::check_owners(
                &self.network,
                &domains::QUIL_TOKEN,
                TYPE_LATTICE_MINT,
                bytes,
            )?;
        }
        super::mint::verify_mint_from_clock_with_worker(
            state,
            clock,
            &self.network,
            &self.application(address)?,
            finalized,
            bytes,
            self.limits.max_inputs,
            self.limits.max_outputs,
            self.native_budget,
            worker,
        )?
        .authorize_global(state, frame)?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "dispatch_admission_tests.rs"]
mod admission_tests;
