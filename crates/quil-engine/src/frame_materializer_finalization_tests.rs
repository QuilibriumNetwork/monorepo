//! Real Falcon finalizations over fixture VDF/execution crypto. These exercise
//! the live owners and retained caches, without reopening the database.
use super::*;

#[test]
fn busy_publication_locks_refuse_the_batch_without_advancing_public_state() {
    for busy in ["snapshot", "clock", "registry"] {
        let rig = Rig::new();
        let mut frame = rig.deploy();
        certify(&mut frame, &rig.signer, 0);
        let before = rig.db.inner().latest_sequence_number();
        let run = || rig.executor.finalize_frame(&frame, &rig.verifier);
        let result = match busy {
            "snapshot" => {
                let _held = rig
                    .source
                    .hypergraph
                    .prepare_snapshot_publication(vec![7; 32], 0)
                    .unwrap();
                run()
            }
            "clock" => {
                let _held = rig.clock.prepare_execution_publication().unwrap();
                run()
            }
            // Its readers are waited for after the commit instead.
            "registry" => {
                let _held = rig
                    .source
                    .eviction_registry
                    .as_ref()
                    .unwrap()
                    .hold_writer_for_tests();
                run()
            }
            _ => unreachable!(),
        };
        assert!(result.is_err(), "accepted while {busy} was busy");
        assert_eq!(rig.db.inner().latest_sequence_number(), before);
        assert_eq!(rig.source.last_materialized_frame(), 0);
        assert_eq!(rig.source.current_frame.as_ref().unwrap().materialized(), 0);
        assert!(rig
            .source
            .execution_manager
            .global_venue_fee_snapshot(1)
            .unwrap()
            .is_none());
        assert!(run().unwrap().is_some());
    }
}

/// The commit is done and its prover root readable, but a reader still holds
/// the registry of the frame before.
#[test]
fn a_vote_waits_until_a_committed_frame_is_wholly_published() {
    let rig = Rig::new();
    let mut parent = rig.deploy();
    certify(&mut parent, &rig.signer, 0);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    rig.put(&parent);
    let seam = rig.seam(&parent);
    let vote = || {
        let bytes = crate::consensus_wire::encode_global_frame(&child).unwrap();
        seam.verify_or_defer(context, id(&child), Some(bytes))
    };
    let registry = rig.source.eviction_registry.as_ref().unwrap().clone();
    let (executor, verifier) = (rig.executor.clone(), rig.verifier.clone());
    std::thread::scope(|scope| {
        let reader = registry.hold_reader_for_tests();
        let publication = scope.spawn(|| executor.finalize_frame(&parent, &verifier));
        while rig.source.hypergraph.prover_root_at(1).is_none() {
            assert!(
                !publication.is_finished(),
                "a reader of the registry stopped the commit"
            );
            std::thread::yield_now();
        }
        assert!(
            vote().is_err(),
            "voted on a frame whose publication is under way"
        );
        assert!(!publication.is_finished(), "premise: the registry is held");
        drop(reader);
        assert!(publication.join().unwrap().unwrap().is_some());
    });
    assert_eq!(vote(), Ok(true), "then it votes on the published state");
}

#[test]
fn finalized_deployment_adopts_live_state_and_supports_the_next_frame_and_replay() {
    let rig = Rig::paying();
    let expected = rig.expected();
    rig.clock.warm_global_frame_cache().unwrap();
    let genesis = rig.clock.get_latest_global_clock_frame().unwrap();
    rig.source
        .hypergraph
        .publish_snapshot_capturing(vec![99; 32], 0)
        .unwrap();
    let old_view = rig
        .source
        .hypergraph
        .acquire_snapshot(&[99; 32])
        .unwrap()
        .db_snapshot
        .unwrap();
    let mut input = rig.paid_deploy();
    certify(&mut input, &rig.signer, 0);
    expected.source.materialize(&input).unwrap();
    let current = rig.source.current_frame.as_ref().unwrap().clone();
    let registry = rig.source.eviction_registry.as_ref().unwrap().clone();
    let fee_manager = rig.source.execution_manager.clone();
    for leader in [[1; 32], [2; 32]] {
        let state = ForkTarget {
            root: vec![77; 32],
            frame: 0,
        };
        rig.source.note_declared_state_at(
            DeclaredState::refused(state, Some(leader)),
            std::time::Instant::now()
                .checked_sub(FORK_TARGET_AGE)
                .unwrap(),
        );
    }
    assert!(rig.source.fork_target().is_some(), "SETUP: due");
    let result = rig
        .executor
        .finalize_frame(&input, &rig.verifier)
        .unwrap()
        .unwrap();
    assert_eq!((result.processed, result.skipped), (1, 0));
    assert_eq!(
        result.prover_root,
        expected
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap()
    );
    assert_eq!(rig.source.last_materialized_frame(), 1);
    assert_eq!(current.materialized(), 1);
    assert_eq!(rig.clock.get_latest_global_clock_frame().unwrap(), input);
    assert_eq!(rig.clock.get_global_clock_frame(0).unwrap(), genesis);
    assert_eq!(
        rig.source.hypergraph.total_size(),
        expected.source.hypergraph.total_size()
    );
    assert_eq!(
        rig.source.hypergraph.global_commitments_checked().unwrap(),
        expected
            .source
            .hypergraph
            .global_commitments_checked()
            .unwrap()
    );
    assert!(fee_manager.global_venue_fee_snapshot(1).unwrap().is_some());
    assert!(!rig.source.prover_root_mismatch_detected());
    assert_eq!(rig.source.fork_target(), None);
    let addresses = |registry: &dyn ProverRegistry| {
        registry
            .get_active_provers(&[], 1)
            .unwrap()
            .into_iter()
            .map(|p| p.address)
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        addresses(registry.as_ref()),
        addresses(expected.source.prover_registry.as_ref())
    );
    let new_view = rig
        .source
        .hypergraph
        .acquire_snapshot(&result.prover_root)
        .unwrap()
        .db_snapshot
        .unwrap();
    let cursor_key = quil_store::encoding::global_materialized_cursor_key();
    assert_eq!(
        old_view.read_record(&cursor_key).unwrap(),
        Some(0u64.to_be_bytes().to_vec())
    );
    assert_eq!(
        new_view.read_record(&cursor_key).unwrap(),
        Some(1u64.to_be_bytes().to_vec())
    );
    let after_commit = rig.db.inner().latest_sequence_number();
    assert!(rig
        .executor
        .finalize_frame(&input, &rig.verifier)
        .unwrap()
        .is_none());
    assert_eq!(rig.db.inner().latest_sequence_number(), after_commit);
    assert_eq!(
        rig.source.hypergraph.total_size(),
        expected.source.hypergraph.total_size()
    );
    // Fresh proposal preparation must see the new providers and local receipt.
    assert!(rig
        .executor
        .prepare(rig.context(&input), 1, &rig.blocks, &rig.verifier, true)
        .is_ok());
    let mut next = state_frame(&rig.source, 2, 73, id(&input));
    certify_parent(
        &mut next,
        &rig.signer,
        0,
        input.header.as_ref().unwrap().rank,
    );
    assert!(rig
        .executor
        .finalize_frame(&next, &rig.verifier)
        .unwrap()
        .is_some());
    assert_eq!(current.materialized(), 2);
    assert_eq!(rig.clock.get_latest_global_clock_frame().unwrap(), next);
    assert_eq!(
        fee_manager
            .global_venue_fee_snapshot(2)
            .unwrap()
            .unwrap()
            .frame_number,
        2
    );
    assert!(rig
        .source
        .capture_execution_branch(limits())
        .unwrap()
        .completed_checkpoint()
        .unwrap()
        .unwrap()
        .matches_frame(&next)
        .unwrap());
}

#[test]
fn finalization_rejects_certificates_parent_coordinates_and_substituted_state() {
    for invalid in [
        "no-cert",
        "epoch",
        "view",
        "parent-view",
        "parent-digest",
        "pre-state",
        "body",
        "height",
        "vdf",
    ] {
        let rig = Rig::new();
        let mut frame = rig.deploy();
        match invalid {
            "epoch" => certify(&mut frame, &rig.signer, 1),
            "parent-view" => certify_parent(&mut frame, &rig.signer, 0, 1),
            "no-cert" => {}
            _ => certify(&mut frame, &rig.signer, 0),
        }
        match invalid {
            "view" => frame.header.as_mut().unwrap().rank += 1,
            "parent-digest" => frame.header.as_mut().unwrap().parent_selector = vec![7; 32],
            "pre-state" => frame.header.as_mut().unwrap().prover_tree_commitment[0] ^= 1,
            "body" => frame.requests.clear(),
            "height" => frame.header.as_mut().unwrap().frame_number += 1,
            "vdf" => {
                frame.header.as_mut().unwrap().output[0] = 0xfe;
                certify(&mut frame, &rig.signer, 0);
            }
            _ => {}
        }
        let before = rig.db.inner().latest_sequence_number();
        assert!(
            rig.executor.finalize_frame(&frame, &rig.verifier).is_err(),
            "accepted {invalid}"
        );
        assert_eq!(
            rig.db.inner().latest_sequence_number(),
            before,
            "wrote for {invalid}"
        );
        assert_eq!(rig.source.last_materialized_frame(), 0);
        assert_eq!(rig.source.current_frame.as_ref().unwrap().materialized(), 0);
        assert_eq!(
            rig.clock
                .get_latest_global_clock_frame()
                .unwrap()
                .header
                .unwrap()
                .frame_number,
            0
        );
    }
}

#[test]
fn repeated_finalization_cannot_substitute_another_body_at_the_completed_height() {
    let rig = Rig::new();
    let mut frame = rig.deploy();
    certify(&mut frame, &rig.signer, 0);
    rig.executor.finalize_frame(&frame, &rig.verifier).unwrap();
    frame.requests.clear();
    body_root(&mut frame);
    certify(&mut frame, &rig.signer, 0);
    // The fixture VDF does not bind fields, so this reaches the execution receipt
    // check rather than being rejected merely by cryptography or body hashing.
    let before = rig.db.inner().latest_sequence_number();
    assert!(rig.executor.finalize_frame(&frame, &rig.verifier).is_err());
    assert_eq!(rig.db.inner().latest_sequence_number(), before);
}

#[test]
fn receipt_less_certified_head_is_authenticated_by_its_certified_child() {
    let rig = Rig::new();
    let mut old = rig.deploy();
    certify(&mut old, &rig.signer, 0);
    rig.source.materialize(&old).unwrap();
    save(rig.clock.as_ref(), &old);
    rig.db
        .inner()
        .delete(quil_store::encoding::global_execution_checkpoint_key())
        .unwrap();
    let mut next = state_frame(&rig.source, 2, 73, id(&old));
    certify_parent(&mut next, &rig.signer, 0, old.header.as_ref().unwrap().rank);
    let before = rig.db.inner().latest_sequence_number();
    // No receipt to replay against, and a child declaring another parent
    // state is refused without publishing anything.
    assert!(rig.executor.finalize_frame(&old, &rig.verifier).is_err());
    let mut substituted = next.clone();
    substituted.header.as_mut().unwrap().prover_tree_commitment[0] ^= 1;
    certify_parent(
        &mut substituted,
        &rig.signer,
        0,
        old.header.as_ref().unwrap().rank,
    );
    assert!(rig
        .executor
        .finalize_frame(&substituted, &rig.verifier)
        .is_err());
    assert_eq!(rig.db.inner().latest_sequence_number(), before);
    assert_eq!(rig.source.last_materialized_frame(), 1);
    // The certified child whose parent roots equal the local state publishes
    // and leaves a receipt.
    assert!(rig
        .executor
        .finalize_frame(&next, &rig.verifier)
        .unwrap()
        .is_some());
    assert_eq!(rig.source.last_materialized_frame(), 2);
    assert!(rig
        .db
        .inner()
        .get(quil_store::encoding::global_execution_checkpoint_key())
        .unwrap()
        .is_some());
    assert!(rig
        .executor
        .finalize_frame(&next, &rig.verifier)
        .unwrap()
        .is_none());
}

// Execution timing records a publication once its batch commits: the
// abandoned attempt executed the frame, yet counts only as abandoned.
#[test]
fn intervening_write_abandons_publication_and_a_fresh_attempt_can_succeed() {
    use crate::execution_summary::{take_abandoned, take_observed, ExecutionRole};
    let fixture = Fixture::new(None);
    let input = frame(
        1,
        fixture
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap(),
    );
    let root = fixture
        .source
        .hypergraph
        .global_commitments_checked()
        .unwrap();
    let notifications = fixture.notifications.load(Ordering::SeqCst);
    take_observed();
    take_abandoned();
    let result = fixture
        .source
        .materialize_atomically(&input, limits(), |_| {
            fixture
                .db
                .inner()
                .put(b"external-maintenance", b"changed")
                .unwrap();
            Ok(true)
        });
    assert!(result.is_err());
    let observed = take_observed();
    assert!(observed.is_empty(), "abandoned_recorded: {observed:?}");
    assert_eq!(
        take_abandoned(),
        [(1, ExecutionRole::Publication)],
        "abandoned_uncounted"
    );
    assert_eq!(fixture.source.last_materialized_frame(), 0);
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 0);
    assert_eq!(fixture.current.materialized(), 0);
    assert_eq!(fixture.notifications.load(Ordering::SeqCst), notifications);
    assert_eq!(
        fixture
            .source
            .hypergraph
            .global_commitments_checked()
            .unwrap(),
        root
    );
    assert!(fixture
        .source
        .execution_manager
        .global_venue_fee_snapshot(1)
        .unwrap()
        .is_none());
    assert!(fixture.clock.get_global_clock_frame(1).is_err());
    assert!(fixture.source.hypergraph.acquire_snapshot(&[]).is_none());
    assert!(fixture
        .source
        .materialize_atomically(&input, limits(), |_| Ok(true))
        .unwrap()
        .is_some());
    assert_eq!(fixture.current.materialized(), 1);
    assert_eq!(
        take_observed(),
        [(1, ExecutionRole::Publication)],
        "published_recorded"
    );
    let abandoned = take_abandoned();
    assert!(abandoned.is_empty(), "published_abandoned: {abandoned:?}");
    assert_eq!(
        fixture.notifications.load(Ordering::SeqCst),
        notifications + 1
    );
}

/// Atomic publication holds the canonical frame lock through its branch's
/// execution, so the lines that wait behind it name it throughout. The
/// branch's materializer named itself "execution in place" in the one
/// holder slot and cleared it at its end: a decline then read the lock as
/// released before its holder was read while publication still held it.
#[test]
fn atomic_publication_stays_the_named_frame_lock_holder_through_its_branch() {
    use crate::frame_materializer::tests::{frame_lock_sites, FrameLockSeen};
    fn site<'a>(seen: &'a [FrameLockSeen], at: &str) -> &'a FrameLockSeen {
        let found: Vec<_> = seen.iter().filter(|site| site.at == at).collect();
        assert_eq!(found.len(), 1, "one {at}: {seen:?}");
        found[0]
    }
    let fixture = Fixture::new(None);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    let input = frame(1, root);
    let (published, seen) = frame_lock_sites(|| {
        fixture
            .source
            .materialize_atomically(&input, limits(), |_| Ok(true))
    });
    assert!(published.unwrap().is_some());
    let publication = "frame lock held by atomic publication at GLOBAL frame 1 for ";
    let branch = site(&seen, "tentative execution in place");
    assert!(
        !branch.named && branch.held.contains(publication),
        "the branch's execution names nothing; publication stays named: {branch:?}"
    );
    let after = site(&seen, "after the branch's execution");
    assert!(
        after.named && after.held.contains(publication),
        "publication is still named after its branch's execution: {after:?}"
    );
}

// Execution timing classes each execution by what it is for. A finalized
// frame's publication runs in a private branch, as a proposal's parent
// execution does, yet its effects are kept: it counts as committed, so its
// overruns warn and its time and types reach the interval summary.
#[test]
fn execution_timing_counts_a_publication_as_committed() {
    use crate::execution_summary::{take_observed, ExecutionRole};
    let fixture = Fixture::new(None);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    let input = frame(1, root);
    take_observed();

    let mut proposal = fixture.source.capture_execution_branch(limits()).unwrap();
    proposal.materialize(&input).unwrap();
    let mut child = proposal.capture_child(limits()).unwrap();
    child
        .materialize(&frame(2, child.prover_root().unwrap()))
        .unwrap();
    drop((proposal, child));
    assert_eq!(
        take_observed(),
        [(1, ExecutionRole::Proposal), (2, ExecutionRole::Proposal)],
        "proposal_role"
    );

    assert!(fixture
        .source
        .materialize_atomically(&input, limits(), |_| Ok(true))
        .unwrap()
        .is_some());
    assert_eq!(
        take_observed(),
        [(1, ExecutionRole::Publication)],
        "publication_role"
    );

    let in_place = Fixture::new(None);
    in_place.source.materialize(&input).unwrap();
    assert_eq!(
        take_observed(),
        [(1, ExecutionRole::InPlace)],
        "in_place_role"
    );
}

#[test]
fn consensus_candidate_writes_during_execution_do_not_abandon_publication() {
    let rig = Rig::paying();
    let mut input = rig.paid_deploy();
    certify(&mut input, &rig.signer, 0);
    let mut next = input.clone();
    let header = next.header.as_mut().unwrap();
    header.frame_number = 2;
    header.rank = 9;
    header.output = vec![5; 516];
    let result = rig
        .source
        .materialize_atomically(&input, limits(), |_| {
            // The next view's candidate lands after capture, as it would while
            // this frame executes.
            rig.clock
                .put_global_clock_frame_candidate(&next, &crate::cw_global_seams::NoopTxn)?;
            Ok(true)
        })
        .unwrap()
        .unwrap();
    assert_eq!((result.processed, result.skipped), (1, 0));
    assert_eq!(rig.source.last_materialized_frame(), 1);
    assert_eq!(rig.clock.get_latest_global_clock_frame().unwrap(), input);
    assert_eq!(
        rig.clock
            .get_global_clock_frame_candidate(2, id(&next).as_ref())
            .unwrap(),
        next
    );
    // A general write in the same window still abandons the attempt.
    let mut later = state_frame(&rig.source, 2, 73, id(&input));
    certify_parent(
        &mut later,
        &rig.signer,
        0,
        input.header.as_ref().unwrap().rank,
    );
    let before = rig.db.inner().latest_sequence_number();
    assert!(rig
        .source
        .materialize_atomically(&later, limits(), |_| {
            rig.db
                .inner()
                .put(b"external-maintenance", b"changed")
                .unwrap();
            Ok(true)
        })
        .is_err());
    assert_eq!(rig.db.inner().latest_sequence_number(), before + 1);
    assert_eq!(rig.source.last_materialized_frame(), 1);
}

#[test]
fn application_data_ingested_between_global_frames_keeps_the_executed_base() {
    // Archives ingest application frames between GLOBAL frames. That moves
    // bucket roots and world size, not the GLOBAL-owned prover tree. Binding
    // them in the receipt halted GLOBAL on the first state-changing ingest.
    let rig = Rig::new();
    let mut input = rig.deploy();
    certify(&mut input, &rig.signer, 0);
    assert!(rig
        .executor
        .finalize_frame(&input, &rig.verifier)
        .unwrap()
        .is_some());
    // The next leader declared its state before the ingest reached it.
    let mut next = state_frame(&rig.source, 2, 73, id(&input));
    certify_parent(
        &mut next,
        &rig.signer,
        0,
        input.header.as_ref().unwrap().rank,
    );
    let buckets = rig.source.hypergraph.global_commitments_checked().unwrap();
    let size = rig.source.hypergraph.total_size();
    let location = quil_hypergraph::addressing::Location {
        app_address: [0x11; 32],
        data_address: [0x22; 32],
    };
    rig.source
        .hypergraph
        .add_vertex(&location, b"ingested application data")
        .unwrap();
    rig.source.hypergraph.commit(1).unwrap();
    assert!(
        rig.source.hypergraph.global_commitments_checked().unwrap() != buckets
            || rig.source.hypergraph.total_size() != size,
        "the ingest must move non-GLOBAL-owned state"
    );
    assert!(rig
        .executor
        .prepare(rig.context(&input), 1, &rig.blocks, &rig.verifier, false)
        .is_ok());
    assert!(rig
        .executor
        .finalize_frame(&next, &rig.verifier)
        .unwrap()
        .is_some());
    assert_eq!(rig.source.last_materialized_frame(), 2);
}

#[test]
fn a_prover_tree_reconciled_after_divergence_keeps_the_certified_base_usable() {
    // A diverged archive re-syncs its prover tree from peers, outside
    // execution, leaving a stale receipt. Refusing on it halted GLOBAL live
    // once two of four archives had reconciled.
    let rig = Rig::new();
    let mut input = rig.deploy();
    certify(&mut input, &rig.signer, 0);
    assert!(rig
        .executor
        .finalize_frame(&input, &rig.verifier)
        .unwrap()
        .is_some());
    let key = quil_crypto::FalconSigner::generate().public_key().to_vec();
    crate::genesis::seed_active_prover_on_filter(&rig.source.hypergraph, &key, 1000, 2, &[])
        .unwrap();
    // As the reconcile does once converged.
    rig.source.record_current_prover_root();
    // The network's next frame declares the reconciled prover tree.
    let mut next = state_frame(&rig.source, 2, 73, id(&input));
    certify_parent(
        &mut next,
        &rig.signer,
        0,
        input.header.as_ref().unwrap().rank,
    );
    assert!(rig
        .executor
        .prepare(rig.context(&input), 1, &rig.blocks, &rig.verifier, false)
        .is_ok());
    assert!(rig
        .executor
        .finalize_frame(&next, &rig.verifier)
        .unwrap()
        .is_some());
    assert_eq!(rig.source.last_materialized_frame(), 2);
}

/// A frame's storage epoch proofs are logged by outcome once, with the same
/// counts, whether it is published from a branch or executed in place. An
/// execution that publishes nothing logs none: a proposal's, or a
/// publication abandoned after it executed.
#[test]
fn a_published_frame_logs_its_storage_epoch_proofs_once_whichever_path_ran_it() {
    use quil_execution::global_intrinsic::storage_epoch_proof::{SeatProof, StorageEpochProof};
    use quil_types::proto::global::{message_request::Request, MessageBundle, MessageRequest};
    const LINE: &str = "storage epoch proofs in this GLOBAL frame by outcome";
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let proof = |shard: u8| {
        let proof = StorageEpochProof {
            member: [1; 32],
            seats: vec![SeatProof {
                shard_filter: vec![shard; 35],
                epoch: 3,
                settles: true,
                ..Default::default()
            }],
            proof: vec![0; 200],
        };
        MessageBundle {
            requests: vec![MessageRequest {
                request: Some(Request::StorageEpochProof(proof.to_canonical_bytes())),
                timestamp: 0,
            }],
            timestamp: 0,
        }
    };
    let with_proofs = |fixture: &Fixture| {
        // What an archive installs; without it no proof can be judged.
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
        let root = fixture
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap();
        let mut input = frame(1, root);
        input.requests = vec![proof(7), proof(8)];
        input
    };
    let counts = |line: &str| {
        let fields = line.find(" frame=1 ").expect("the frame");
        line[fields..].to_owned()
    };

    let in_place = Fixture::new(None);
    in_place
        .source
        .materialize(&with_proofs(&in_place))
        .unwrap();
    let executed = logs.lines_with(LINE);
    assert_eq!(executed.len(), 1, "in_place_line: {executed:?}");
    assert!(executed[0].contains(" proofs=2 "), "{}", executed[0]);

    let fixture = Fixture::new(None);
    let input = with_proofs(&fixture);
    let mut proposal = fixture.source.capture_execution_branch(limits()).unwrap();
    proposal.materialize(&input).unwrap();
    drop(proposal);
    let logged = logs.lines_with(LINE).len();
    assert_eq!(logged, 1, "proposal_logged_proofs");
    let abandoned = fixture
        .source
        .materialize_atomically(&input, limits(), |_| {
            fixture.db.inner().put(b"external", b"changed").unwrap();
            Ok(true)
        });
    assert!(abandoned.is_err());
    let logged = logs.lines_with(LINE).len();
    assert_eq!(logged, 1, "abandoned_logged_proofs");

    assert!(fixture
        .source
        .materialize_atomically(&input, limits(), |_| Ok(true))
        .unwrap()
        .is_some());
    let published = logs.lines_with(LINE);
    assert_eq!(published.len(), 2, "publication_line: {published:?}");
    assert_eq!(counts(&published[1]), counts(&published[0]));
}

fn store_canonical(fixture: &Fixture, frame: &GlobalFrame) {
    let txn = fixture.clock.new_transaction(false).unwrap();
    fixture
        .clock
        .put_global_clock_frame(frame, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
}

fn execution_record(fixture: &Fixture, key: Vec<u8>) -> Option<Vec<u8>> {
    fixture.db.inner().get(key).unwrap()
}

/// An archive that publishes a GLOBAL frame atomically indexes the sealed state
/// the frame's seal names, also while the seal of another shard cannot be read.
#[test]
fn a_sealed_root_is_indexed_through_atomic_publication() {
    use crate::frame_materializer::sealed_root_tests as sealing;
    use crate::frame_materializer::CanonicalAttempt;
    use quil_types::store::HypergraphStore;
    let fixture = Fixture::new(None);
    let crdt = fixture.source.hypergraph.clone();
    let app = [0x42; 32];
    sealing::write(&crdt, app, 0, 1, 1);
    let shard = sealing::Split::renewed(&crdt, app);
    let roots = sealing::shard_roots(&crdt, &shard.origin);
    let submission = shard.seal(roots);
    sealing::accept(&crdt, &submission);
    sealing::applied(&crdt, &shard.origin, sealing::SEALED_AT);
    let unread = sealing::sealed_half(&crdt, [0x43; 32]);
    sealing::unreadable_cursor(&fixture.db, &unread);
    let key = quil_store::encoding::owed_sealed_shards_key();
    crdt.settle_sealed_shards(&key, 8, std::slice::from_ref(&unread), &[], &[])
        .unwrap();
    fixture.advance_checkpoint(sealing::SEAL_FRAME);
    let root = crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap();
    let mut input = frame(sealing::SEAL_FRAME + 1, root);
    input.requests = sealing::carrying(&submission).requests;
    store_canonical(&fixture, &input);

    match fixture
        .source
        .materialize_canonical_atomically(&input, limits())
    {
        CanonicalAttempt::Published(_) => {}
        other => panic!("not published atomically: {other:?}"),
    }
    let entry = fixture
        .store
        .get_root_version("vertex", "adds", &shard.origin, &roots[0])
        .unwrap();
    assert!(entry.is_some(), "the publication left the root unindexed");
    assert_eq!(crdt.owed_sealed_shards(&key).unwrap(), Some(vec![unread]));
}

// A frame stored canonically before execution (sync ahead of the cursor, or
// the finalization fallback) executes in a branch and publishes state,
// receipt and cursor together, instead of writing its effects in place.
#[test]
fn a_canonical_frame_executes_atomically_and_then_replays() {
    use crate::frame_materializer::CanonicalAttempt;
    let fixture = Fixture::new(None);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    let input = frame(1, root);
    assert!(
        matches!(
            fixture
                .source
                .materialize_canonical_atomically(&input, limits()),
            CanonicalAttempt::Unavailable(_)
        ),
        "a frame that is not canonical is not executed"
    );
    store_canonical(&fixture, &input);
    // The canonical clock is ahead of execution, as after a sync.
    store_canonical(&fixture, &frame(2, [7; 32]));
    let mut other = input.clone();
    other.header.as_mut().unwrap().output = vec![9; 516];
    assert!(
        matches!(
            fixture
                .source
                .materialize_canonical_atomically(&other, limits()),
            CanonicalAttempt::Unavailable(_)
        ),
        "another body at the canonical height is refused"
    );
    assert!(
        matches!(
            fixture
                .source
                .materialize_canonical_atomically(&frame(2, [7; 32]), limits()),
            CanonicalAttempt::Unavailable(_)
        ),
        "only the next height executes"
    );
    match fixture
        .source
        .materialize_canonical_atomically(&input, limits())
    {
        CanonicalAttempt::Published(result) => assert_eq!(result.skipped, 0),
        other => panic!("expected publication, got {other:?}"),
    }
    assert_eq!(fixture.source.last_materialized_frame(), 1);
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 1);
    assert_eq!(fixture.current.materialized(), 1);
    assert!(execution_record(
        &fixture,
        quil_store::encoding::global_execution_checkpoint_key()
    )
    .is_some());
    assert!(execution_record(
        &fixture,
        quil_store::encoding::global_execution_pending_key()
    )
    .is_none());
    assert_eq!(fixture.clock.get_global_clock_frame(1).unwrap(), input);
    assert_eq!(
        fixture
            .clock
            .get_latest_global_clock_frame()
            .unwrap()
            .header
            .unwrap()
            .frame_number,
        2,
        "the canonical clock is not rewritten"
    );
    assert!(matches!(
        fixture
            .source
            .materialize_canonical_atomically(&input, limits()),
        CanonicalAttempt::Replayed
    ));
}

// A frame committing to another parent prover root than the one recorded for
// the cursor can only fail in a branch. An archive replaying below the head
// captured three times a frame, ~5 s each, to find that out (2026-10-12).
#[test]
fn a_canonical_frame_on_another_parent_root_is_refused_without_a_capture() {
    use crate::frame_materializer::CanonicalAttempt;
    let fixture = Fixture::new(None);
    let input = frame(1, [7; 32]);
    store_canonical(&fixture, &input);
    // A capture would wait out the held frame lock and report it instead.
    let held = fixture.source.frame_execution.lock().unwrap();
    match fixture
        .source
        .materialize_canonical_atomically(&input, limits())
    {
        CanonicalAttempt::Unavailable(error) => {
            assert!(
                error
                    .to_string()
                    .contains("tentative parent prover root mismatch"),
                "{error}"
            )
        }
        other => panic!("expected the recorded root to refuse the frame, got {other:?}"),
    }
    drop(held);
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 0);
}

// The in-place path's unfinished-execution marker refuses every retry. A
// canonical attempt that fails at publication leaves no marker, no cursor
// change and no receipt, and a later attempt succeeds.
#[test]
fn a_failed_canonical_attempt_leaves_nothing_to_recover() {
    use crate::frame_materializer::CanonicalAttempt;
    let fixture = Fixture::new(None);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    let input = frame(1, root);
    store_canonical(&fixture, &input);
    {
        let _held = fixture.clock.prepare_execution_publication().unwrap();
        assert!(matches!(
            fixture
                .source
                .materialize_canonical_atomically(&input, limits()),
            CanonicalAttempt::Unavailable(_)
        ));
    }
    assert_eq!(fixture.source.last_materialized_frame(), 0);
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 0);
    assert!(execution_record(
        &fixture,
        quil_store::encoding::global_execution_pending_key()
    )
    .is_none());
    assert!(execution_record(
        &fixture,
        quil_store::encoding::global_execution_checkpoint_key()
    )
    .is_none());
    assert!(matches!(
        fixture
            .source
            .materialize_canonical_atomically(&input, limits()),
        CanonicalAttempt::Published(_)
    ));
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 1);
}

// A finalized frame has to execute: capping its reads only discarded six
// attempts at the split at 837360 and pushed it onto the in-place path.
#[test]
fn a_finalized_frame_is_not_refused_for_what_it_reads() {
    use crate::frame_materializer::CanonicalAttempt;
    let fixture = Fixture::new(None);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    let input = frame(1, root);
    store_canonical(&fixture, &input);
    let mut capped = limits();
    capped.execution.state.overlay.max_read_bytes = 64;
    match fixture
        .source
        .materialize_canonical_atomically(&input, capped)
    {
        CanonicalAttempt::Unavailable(error) => {
            assert!(
                error
                    .to_string()
                    .contains("overlay read byte limit: 64 bytes allowed"),
                "{error}"
            )
        }
        other => panic!("expected the read cap to refuse the frame, got {other:?}"),
    }
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 0);
    let lifted = capped.for_finalized_frame();
    assert_eq!(
        lifted.execution.state.overlay.max_delta_bytes,
        capped.execution.state.overlay.max_delta_bytes
    );
    assert!(matches!(
        fixture
            .source
            .materialize_canonical_atomically(&input, lifted),
        CanonicalAttempt::Published(_)
    ));
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 1);
}

/// A final frame publishes under the delta caps members executed it under
/// as a parent, whatever one frame's budget is, and no lower record cap.
#[test]
fn a_finalized_frame_publishes_under_its_voters_write_caps() {
    let limits = crate::frame_materializer::GlobalParentLimits::default();
    let voted = limits.ancestry_branch().execution.state.overlay;
    let published = limits.finalized_branch().execution.state.overlay;
    assert_eq!(published.max_delta_bytes, voted.max_delta_bytes);
    assert_eq!(published.max_delta_entries, voted.max_delta_entries);
    assert!(published.max_record_bytes >= voted.max_record_bytes);
    assert_eq!(published.max_read_bytes, u64::MAX);
    assert_eq!(published.max_read_operations, u64::MAX);
}

// Publication locks are held briefly by readers and writers on a busy
// archive. Giving up on the first conflict threw away the executed frame
// three times per frame on one archive, then ran it in place.
#[test]
fn a_canonical_attempt_waits_out_a_brief_lock_holder() {
    use crate::frame_materializer::CanonicalAttempt;
    let fixture = Fixture::new(None);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    let input = frame(1, root);
    store_canonical(&fixture, &input);
    let clock = fixture.clock.clone();
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let _held = clock.prepare_execution_publication().unwrap();
        held_tx.send(()).unwrap();
        // Longer than executing the frame takes, shorter than the patience.
        std::thread::sleep(std::time::Duration::from_millis(250));
    });
    held_rx.recv().unwrap();
    let started = std::time::Instant::now();
    let split = crate::stage_clock::tests::split_of(|| {
        let attempt = fixture
            .source
            .materialize_canonical_atomically(&input, limits());
        assert!(
            matches!(attempt, CanonicalAttempt::Published(_)),
            "{attempt:?} after {:?}",
            started.elapsed()
        );
    });
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(100),
        "the lock was contended"
    );
    let writer = split
        .iter()
        .flat_map(|step| &step.locks)
        .find(|wait| wait.lock == "GLOBAL frame writer")
        .unwrap_or_else(|| panic!("LOCK-HOLDER: no wait for the writer in {split:?}"));
    assert_eq!(
        writer.holder.as_deref(),
        Some("execution publication"),
        "LOCK-HOLDER: who held the writer"
    );
    holder.join().unwrap();
    assert_eq!(read_cursor(fixture.store.as_ref()).unwrap(), 1);
}

/// A fixture whose frame 1 is stored and ready to publish.
fn stored_frame() -> (Fixture, GlobalFrame) {
    let fixture = Fixture::new(None);
    let crdt = &fixture.source.hypergraph;
    let root = crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap();
    let input = frame(1, root);
    store_canonical(&fixture, &input);
    (fixture, input)
}

/// Publishes `input` on this thread. Returns how its clock split the
/// publication, and what its own store writes took.
fn split_publication(
    fixture: &Fixture,
    input: &GlobalFrame,
) -> (Vec<crate::stage_clock::StepSplit>, std::time::Duration) {
    use crate::frame_materializer::CanonicalAttempt;
    let written = quil_forest::thread_store_write_time();
    let split = crate::stage_clock::tests::split_of(|| {
        let attempt = fixture
            .source
            .materialize_canonical_atomically(input, limits());
        assert!(
            matches!(attempt, CanonicalAttempt::Published(_)),
            "premise: published: {attempt:?}"
        );
    });
    (split, quil_forest::thread_store_write_time() - written)
}

/// A publication that waits for the store's write barrier reports the wait
/// as one for that lock, and as no part of its commit.
#[test]
fn a_publication_waiting_for_the_write_barrier_reports_lock_time() {
    // The barrier is taken by another thread just before the publication
    // needs it. If this thread came for it only after the hold, a longer
    // one follows.
    for hold_ms in [200, 800, 3200, 12_800] {
        let (fixture, input) = stored_frame();
        let db = fixture.db.inner();
        let (holder_tx, holder_rx) = std::sync::mpsc::channel();
        quil_hypergraph::HypergraphCrdt::on_forest_wait_for_test(move || {
            let (held_tx, held_rx) = std::sync::mpsc::channel();
            let holder = std::thread::spawn(move || {
                let _held = db.lock_writes().unwrap();
                held_tx.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(hold_ms));
            });
            held_rx.recv().unwrap();
            holder_tx.send(holder).unwrap();
        });
        let barrier = quil_forest::thread_barrier_wait();
        let (split, written) = split_publication(&fixture, &input);
        let barrier = quil_forest::thread_barrier_wait() - barrier;
        holder_rx.try_recv().unwrap().join().unwrap();
        // Reached the barrier after the hold: nothing to tell.
        if barrier < std::time::Duration::from_millis(20) {
            continue;
        }
        let committed: std::time::Duration = split.iter().map(|step| step.commit).sum();
        assert_eq!(
            committed, written,
            "LOCK-NOT-STORE: a wait of {barrier:?} counted as store time: {split:?}"
        );
        let publish = split.iter().find(|step| step.step == "publish").unwrap();
        let waited = publish
            .locks
            .iter()
            .find(|wait| wait.lock == quil_forest::WRITE_BARRIER)
            .map(|wait| wait.waited)
            .unwrap_or_default();
        assert!(
            waited >= barrier / 2,
            "LOCK-TIME: waited {barrier:?} for the barrier, reported {waited:?}: {split:?}"
        );
        return;
    }
    panic!("premise: the publication never waited for the barrier");
}

/// A publication whose commit is slow reports store time, and no lock.
#[test]
fn a_publication_with_a_slow_commit_reports_store_time() {
    const SLOW: std::time::Duration = std::time::Duration::from_millis(400);
    let (fixture, input) = stored_frame();
    let gate = fixture.db.inner().gate_next_execution_commit();
    let slow = std::thread::spawn(move || {
        gate.entered();
        std::thread::sleep(SLOW);
        gate.release();
    });
    let (split, _) = split_publication(&fixture, &input);
    slow.join().unwrap();
    let publish = split.iter().find(|step| step.step == "publish");
    let publish = publish.expect("STORE-TIME: the commit is in no step");
    assert!(
        publish.commit >= SLOW,
        "STORE-TIME: a commit of {SLOW:?} or more reported as {split:?}"
    );
    assert!(
        publish.lock_wait() < SLOW,
        "STORE-NOT-LOCK: a slow commit reported as a lock wait: {split:?}"
    );
}

/// GLOBAL prover-tree state for an epoch boundary pass at the first frame of
/// `epoch`: prover 0x57 (seniority 10_000), whose confirmed leave departs
/// there and leaves its shard three provers, a halt-risk departure charged
/// 7_200.
fn seed_boundary_departure(crdt: &Arc<quil_hypergraph::HypergraphCrdt>, epoch: u64) {
    seed_departure(crdt, epoch, true);
}

/// [`seed_boundary_departure`]; unless `writable`, the departing allocation
/// holds keys under the field the pass writes there, so the state refuses it.
fn seed_departure(crdt: &Arc<quil_hypergraph::HypergraphCrdt>, epoch: u64, writable: bool) {
    use quil_execution::global_intrinsic::materialize::{
        create_allocation_vertex_tree, create_prover_vertex_tree,
    };
    use quil_execution::global_schema::write_field;
    use quil_execution::prover_registry::vertex_tree_to_blob;
    use quil_types::consensus::epoch_start_frame;
    let state = quil_execution::hypergraph_state::HypergraphState::new(crdt.clone());
    let va = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
    let domain = &quil_execution::global_schema::GLOBAL_INTRINSIC_ADDRESS[..];
    let put = |address: &[u8; 32], tree: &quil_tries::VectorCommitmentTree| {
        state
            .set(domain, address, &va, 0, vertex_tree_to_blob(tree))
            .unwrap();
    };
    let prover_class = "prover:Prover";
    let allocation_class = "allocation:ProverAllocation";
    let boundary = epoch_start_frame(epoch);
    let filter = vec![0x35u8; 64];
    let prover = |address: &[u8; 32], seniority: u64| {
        let mut tree = create_prover_vertex_tree(&[0xCDu8; 57], 0).unwrap();
        write_field(&mut tree, prover_class, "Status", &[1]).unwrap();
        write_field(
            &mut tree,
            prover_class,
            "Seniority",
            &seniority.to_be_bytes(),
        )
        .unwrap();
        put(address, &tree);
    };
    let departing = [0x57u8; 32];
    prover(&departing, 10_000);
    let mut leaving = create_allocation_vertex_tree(&departing, &filter, 0).unwrap();
    let leave = epoch_start_frame(epoch - 2) + 10;
    let confirm = epoch_start_frame(epoch - 1) + 5;
    write_field(&mut leaving, allocation_class, "Status", &[3]).unwrap();
    write_field(
        &mut leaving,
        allocation_class,
        "LeaveFrameNumber",
        &leave.to_be_bytes(),
    )
    .unwrap();
    write_field(
        &mut leaving,
        allocation_class,
        "LeaveConfirmFrameNumber",
        &confirm.to_be_bytes(),
    )
    .unwrap();
    write_field(
        &mut leaving,
        allocation_class,
        "Epoch",
        &(epoch - 2).to_be_bytes(),
    )
    .unwrap();
    if !writable {
        let key =
            quil_execution::global_schema::field_key(allocation_class, "LeavePenaltyFrameNumber")
                .unwrap();
        for tail in [0x00u8, 0x04] {
            let mut under = key.clone();
            under.push(tail);
            leaving
                .insert(&under, &[1], &[], &num_bigint::BigInt::from(1u64))
                .unwrap();
        }
    }
    put(&[0xA7u8; 32], &leaving);
    for i in 0..3u8 {
        let member = [0xB0u8 + i; 32];
        prover(&member, 0);
        let mut allocation = create_allocation_vertex_tree(&member, &filter, 0).unwrap();
        write_field(&mut allocation, allocation_class, "Status", &[1]).unwrap();
        write_field(
            &mut allocation,
            allocation_class,
            "LastActiveFrameNumber",
            &boundary.to_be_bytes(),
        )
        .unwrap();
        write_field(
            &mut allocation,
            allocation_class,
            "Epoch",
            &epoch.to_be_bytes(),
        )
        .unwrap();
        put(&[0xC0u8 + i; 32], &allocation);
    }
    state.commit().unwrap();
}

/// The epoch whose first frame runs the registry pass in these tests.
const PENALTY_EPOCH: u64 = 940;

/// Activate the seniority penalties from [`PENALTY_EPOCH`] in this process;
/// returns that epoch's first frame.
fn activate_penalties() -> u64 {
    use quil_types::consensus::{
        epoch_start_frame, init_seniority_penalty_epoch, init_seniority_succession_epoch,
    };
    std::env::set_var("QUIL_SENIORITY_PENALTY_EPOCH", PENALTY_EPOCH.to_string());
    std::env::set_var("QUIL_SENIORITY_SUCCESSION_EPOCH", PENALTY_EPOCH.to_string());
    assert_eq!(init_seniority_penalty_epoch(1), PENALTY_EPOCH);
    assert_eq!(init_seniority_succession_epoch(1), PENALTY_EPOCH);
    epoch_start_frame(PENALTY_EPOCH)
}

// A boundary frame executed atomically runs its epoch boundary pass in the
// branch and publishes it with the frame: the root of the frame executed in
// place, charge included.
#[test]
fn a_boundary_frame_executed_atomically_runs_its_pass_as_in_place() {
    use crate::frame_materializer::CanonicalAttempt;
    const EPOCH: u64 = PENALTY_EPOCH;
    let boundary = activate_penalties();
    let after_boundary = |atomic: bool| -> ([u8; 32], u64) {
        let fixture = Fixture::seeded(None, |crdt| seed_boundary_departure(crdt, EPOCH));
        fixture.advance_checkpoint(boundary - 1);
        let root = fixture
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap();
        let input = frame(boundary, root);
        if atomic {
            store_canonical(&fixture, &input);
            match fixture
                .source
                .materialize_canonical_atomically(&input, limits())
            {
                CanonicalAttempt::Published(_) => {}
                other => panic!("the boundary frame did not execute atomically: {other:?}"),
            }
        } else {
            fixture.source.materialize(&input).unwrap();
        }
        let seniority = fixture
            .source
            .eviction_registry
            .as_ref()
            .unwrap()
            .get_prover_info(&[0x57u8; 32])
            .unwrap()
            .unwrap()
            .seniority;
        let root = fixture
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap();
        (root, seniority)
    };
    let in_place = after_boundary(false);
    assert_eq!(in_place.1, 2_800, "the pass charges in place");
    assert_eq!(
        after_boundary(true).0,
        in_place.0,
        "DIVERGES: the boundary pass executed atomically differs from in place"
    );
}

/// The alt shard key the boundary frame of [`boundary_frames`] updates.
const ALT_SHARD_KEY: [u8; 57] = [0x3Au8; 57];

/// The certified frame before the boundary and the boundary frame over it,
/// both as `rig`'s clock holds them. `rig` executed up to the first.
fn boundary_frames(rig: &Rig, boundary: u64) -> GlobalFrame {
    use quil_types::proto::global::{message_request::Request, AltShardUpdate, MessageRequest};
    let mut before = state_frame(&rig.source, boundary - 1, 40, rig.genesis);
    certify(&mut before, &rig.signer, 0);
    save(rig.clock.as_ref(), &before);
    let mut frame = state_frame(&rig.source, boundary, 41, id(&before));
    frame
        .requests
        .push(quil_types::proto::global::MessageBundle {
            requests: vec![MessageRequest {
                request: Some(Request::AltShardUpdate(AltShardUpdate {
                    public_key: ALT_SHARD_KEY.to_vec(),
                    frame_number: boundary,
                    vertex_adds_root: vec![1; 64],
                    vertex_removes_root: vec![2; 64],
                    hyperedge_adds_root: vec![3; 64],
                    hyperedge_removes_root: vec![4; 64],
                    signature: vec![5; 74],
                })),
                ..Default::default()
            }],
            ..Default::default()
        });
    body_root(&mut frame);
    certify_parent(&mut frame, &rig.signer, 0, 40);
    frame
}

/// An archive that executed up to the frame before the boundary, whose pass
/// the state refuses unless `writable`.
fn before_boundary(
    signer: &Arc<quil_crypto::FalconSigner>,
    boundary: u64,
    writable: bool,
) -> Fixture {
    let fixture = Fixture::seeded(Some(signer.public_key()), |crdt| {
        seed_departure(crdt, PENALTY_EPOCH, writable)
    });
    fixture.advance_checkpoint(boundary - 1);
    fixture
}

type PhaseRoots = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// What completing the boundary frame leaves for the frames after it.
#[derive(Debug, PartialEq)]
struct Completed {
    prover_root: Option<Vec<u8>>,
    world_size: Option<u64>,
    live_root: [u8; 32],
    alt_shard: Option<PhaseRoots>,
    snapshot: bool,
    cursor: u64,
}

fn completed(rig: &Rig, number: u64) -> Completed {
    let crdt = &rig.source.hypergraph;
    let shard = quil_crypto::poseidon::hash_bytes_to_32(&ALT_SHARD_KEY).unwrap();
    let live_root = crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap();
    Completed {
        prover_root: crdt.prover_root_at(number),
        world_size: crdt.world_size_at(number),
        live_root,
        alt_shard: rig
            .source
            .hypergraph_store
            .get_latest_alt_shard_commit(&shard)
            .ok(),
        snapshot: crdt.acquire_snapshot(&live_root).is_some(),
        cursor: rig.source.last_materialized_frame(),
    }
}

/// `rig`'s proposal over `parent`, which it must make and vote for.
fn proposed_and_voted(rig: &Rig, parent: &GlobalFrame, case: &str) -> GlobalFrame {
    rig.put(parent);
    let context = rig.context(parent);
    let seam = rig.seam(parent);
    let (digest, bytes) = seam
        .propose_with_context(context)
        .unwrap_or_else(|| panic!("DIVERGES: {case}: no proposal over the boundary frame"));
    assert!(
        seam.verify_with_context(context, digest, Some(bytes.clone())),
        "DIVERGES: {case}: no vote over the boundary frame"
    );
    crate::consensus_wire::decode_global_frame(&bytes).unwrap()
}

/// Fail every boundary stage commit on this thread until cleared.
fn fail_boundary_stages(fail: bool) {
    use crate::frame_materializer::tests::{set_stage_commit_fault, StageCommitFault};
    let fault: StageCommitFault =
        Box::new(|| Err(QuilError::Store("injected boundary commit fault".into())));
    set_stage_commit_fault(fail.then_some(fault));
}

/// Wait out the hold's first wait and retry it in place.
fn recover_held(rig: &Rig, boundary: u64) {
    use crate::frame_materializer::{HeldBoundary, BOUNDARY_PASS_HOLD_FIRST_WAIT};
    std::thread::sleep(BOUNDARY_PASS_HOLD_FIRST_WAIT);
    match rig.source.retry_held_boundary_pass() {
        HeldBoundary::Recovered(recovered) => assert_eq!(recovered.frame, boundary),
        other => panic!("SETUP: the held frame did not recover: {other:?}"),
    }
}

/// How an archive got past a boundary frame a fault interrupted.
#[derive(Clone, Copy, Debug)]
enum Interrupted {
    /// Held by a local fault, recovered in place once it cleared.
    WhileRunning,
    /// Stopped while held; the fault held the next process at startup too.
    HeldAtStartup,
    /// Stopped while held; the next process recovers the frame at startup.
    AtStartup,
}

/// An archive that executed `frame` (the boundary) through `interrupted`.
fn recovered_archive(
    signer: &Arc<quil_crypto::FalconSigner>,
    boundary: u64,
    interrupted: Interrupted,
) -> (Rig, GlobalFrame) {
    let rig = Rig::over(signer.clone(), before_boundary(signer, boundary, true));
    let frame = boundary_frames(&rig, boundary);
    save(rig.clock.as_ref(), &frame);
    fail_boundary_stages(true);
    assert!(rig.source.materialize(&frame).is_err());
    assert_eq!(rig.source.boundary_held_frame(), Some(boundary));
    assert!(
        rig.source.hypergraph.prover_root_at(boundary).is_none(),
        "SETUP: a held frame has no completed root"
    );
    let rig = match interrupted {
        Interrupted::WhileRunning => {
            fail_boundary_stages(false);
            recover_held(&rig, boundary);
            rig
        }
        Interrupted::HeldAtStartup | Interrupted::AtStartup => {
            let db = rig.db.clone();
            drop(rig);
            let held = matches!(interrupted, Interrupted::HeldAtStartup);
            fail_boundary_stages(held);
            // As an archive starts: recover, seed the cursor, re-seed its root.
            let fixture = Fixture::restarted(db);
            assert_eq!(fixture.source.recover_unfinished_execution().is_err(), held);
            fixture.source.seed_cursor(boundary);
            fixture.source.record_current_prover_root();
            let recorded = fixture.source.hypergraph.prover_root_at(boundary);
            let rig = Rig::over(signer.clone(), fixture);
            save(rig.clock.as_ref(), &frame);
            if held {
                assert_eq!(
                    recorded, None,
                    "DIVERGES: a frame held at startup recorded the root from before its pass"
                );
                fail_boundary_stages(false);
                recover_held(&rig, boundary);
            }
            rig
        }
    };
    fail_boundary_stages(false);
    (rig, frame)
}

/// The boundary frame recovered through `interrupted` leaves what an archive
/// that never held leaves, and the next frame is proposed, voted and
/// executed over it with the same result.
fn assert_recovery_completes_as_a_normal_run(interrupted: Interrupted) {
    let boundary = activate_penalties();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let normal = Rig::over(signer.clone(), before_boundary(&signer, boundary, true));
    let frame = boundary_frames(&normal, boundary);
    save(normal.clock.as_ref(), &frame);
    normal.source.materialize(&frame).unwrap();
    let expected = completed(&normal, boundary);
    assert_eq!(
        expected.prover_root.as_deref(),
        Some(&expected.live_root[..]),
        "SETUP: a normal run records its post-state root"
    );
    assert_ne!(
        expected.live_root.to_vec(),
        frame.header.as_ref().unwrap().prover_tree_commitment,
        "SETUP: the boundary pass changes the state"
    );
    assert_eq!(
        expected.alt_shard.as_ref().map(|roots| roots.0.as_slice()),
        Some(&[1; 64][..]),
        "SETUP: a normal run stores the frame's alt shard records"
    );

    let (rig, same) = recovered_archive(&signer, boundary, interrupted);
    assert_eq!(id(&same), id(&frame));
    assert_eq!(
        completed(&rig, boundary),
        expected,
        "DIVERGES: {interrupted:?}: recovery left other records than a normal run"
    );

    let mut next = proposed_and_voted(&normal, &frame, "normal run");
    let own = proposed_and_voted(&rig, &frame, "after recovery");
    let state = |frame: &GlobalFrame| {
        let h = frame.header.clone().unwrap();
        (
            h.frame_number,
            h.parent_selector,
            h.prover_tree_commitment,
            h.prover_tree_aux_roots,
            h.global_commitments,
            h.world_state_size,
        )
    };
    assert_eq!(
        state(&own),
        state(&next),
        "DIVERGES: {interrupted:?}: the proposal after recovery declares another state"
    );
    certify_parent(&mut next, &signer, 0, 41);
    for archive in [&normal, &rig] {
        assert!(archive
            .executor
            .finalize_frame(&next, &archive.verifier)
            .unwrap()
            .is_some());
    }
    assert_eq!(
        completed(&rig, boundary + 1),
        completed(&normal, boundary + 1),
        "DIVERGES: {interrupted:?}: the frame after recovery executed to another state"
    );
}

/// A boundary frame held while running and recovered in place completes as a
/// normal run completes it.
#[test]
fn a_boundary_frame_recovered_in_place_completes_as_a_normal_run() {
    assert_recovery_completes_as_a_normal_run(Interrupted::WhileRunning);
}

/// A boundary frame held at startup records no root until its pass ran; then
/// it completes as a normal run completes it.
#[test]
fn a_boundary_frame_held_at_startup_completes_as_a_normal_run() {
    assert_recovery_completes_as_a_normal_run(Interrupted::HeldAtStartup);
}

/// A boundary frame recovered at startup at once completes as a normal run
/// completes it.
#[test]
fn a_boundary_frame_recovered_at_startup_completes_as_a_normal_run() {
    assert_recovery_completes_as_a_normal_run(Interrupted::AtStartup);
}

/// List `rig`'s GLOBAL prover tree as partly pulled, as the first write of a
/// pull does, or unlist it, as a pull that ends whole does.
fn list_partly_pulled(rig: &Rig, listed: bool) {
    let mut key = b"quil/forest-sync/incomplete/v1/".to_vec();
    key.extend_from_slice(&32u16.to_be_bytes());
    key.extend_from_slice(&[0xff; 32]);
    let store = rig.db.inner();
    if listed {
        store
            .put(&key, [quil_hypergraph::crdt::SYNC_INSTALL_SCOPE, 0, 0])
            .unwrap();
    } else {
        store.delete(&key).unwrap();
    }
    assert_eq!(
        rig.source.prover_tree_unfinished().unwrap(),
        listed,
        "SETUP: the listing"
    );
}

/// A boundary frame committed, a local fault held its pass, and a pull then
/// wrote part of the prover tree. Its recovery, in place or by the next
/// process at startup, ends the hold with no pass and no root of that mix, and
/// the state a whole pull brings is adopted.
fn assert_recovery_leaves_a_partly_pulled_tree(restarts: bool) {
    use crate::frame_materializer::ReconciledHead;
    let boundary = activate_penalties();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let rig = Rig::over(signer.clone(), before_boundary(&signer, boundary, true));
    let frame = boundary_frames(&rig, boundary);
    save(rig.clock.as_ref(), &frame);
    fail_boundary_stages(true);
    let refused = rig.source.materialize(&frame).is_err();
    fail_boundary_stages(false);
    assert!(refused, "SETUP: the boundary pass fails");
    assert_eq!(rig.source.boundary_held_frame(), Some(boundary));
    list_partly_pulled(&rig, true);
    let live_root = |rig: &Rig| {
        rig.source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap()
    };
    let mixed = live_root(&rig);
    let rig = if restarts {
        let db = rig.db.clone();
        drop(rig);
        let fixture = Fixture::restarted(db);
        let recovered = fixture.source.recover_unfinished_execution().unwrap();
        assert!(recovered.is_some(), "SETUP: the marker stood");
        Rig::over(signer.clone(), fixture)
    } else {
        recover_held(&rig, boundary);
        rig
    };
    assert_eq!(
        live_root(&rig),
        mixed,
        "PASS_ON_MIX: the boundary pass ran on a partly pulled tree"
    );
    assert_eq!(
        rig.source.hypergraph.prover_root_at(boundary),
        None,
        "ROOT_OF_MIX: the root of a partly pulled tree was recorded as the frame's"
    );
    assert_eq!(
        rig.source.execution_held_frame(),
        None,
        "STILL_HELD: the hold keeps back the pull that repairs the tree"
    );
    assert_eq!(rig.source.last_materialized_frame(), boundary);
    assert!(rig.source.prover_tree_unfinished().unwrap());

    list_partly_pulled(&rig, false);
    assert_eq!(
        rig.source
            .adopt_reconciled_head(boundary, [&live_root(&rig), &[], &[], &[]])
            .unwrap(),
        ReconciledHead::Adopted {
            from: boundary,
            to: boundary
        }
    );
    assert_eq!(
        rig.source.hypergraph.prover_root_at(boundary),
        Some(live_root(&rig).to_vec()),
        "the adoption records the root the pull brought"
    );
}

/// The retry in place, which the worker runs before it waits for the pull.
#[test]
fn a_held_boundary_frame_recovered_in_place_runs_no_pass_on_a_partly_pulled_tree() {
    assert_recovery_leaves_a_partly_pulled_tree(false);
}

/// The recovery at startup.
#[test]
fn a_held_boundary_frame_recovered_at_startup_runs_no_pass_on_a_partly_pulled_tree() {
    assert_recovery_leaves_a_partly_pulled_tree(true);
}

/// A state that refuses the boundary pass refuses it however the frame
/// executes: in place, published from a branch, or as the unfinalized parent
/// of a proposal. Every way goes on with the same root, and the next frame is
/// proposed and voted.
#[test]
fn a_refused_boundary_pass_gives_one_root_in_place_and_in_a_branch() {
    use crate::frame_materializer::CanonicalAttempt;
    let boundary = activate_penalties();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let archive = || {
        let rig = Rig::over(signer.clone(), before_boundary(&signer, boundary, false));
        let frame = boundary_frames(&rig, boundary);
        (rig, frame)
    };

    let (in_place, frame) = archive();
    save(in_place.clock.as_ref(), &frame);
    in_place.source.materialize(&frame).unwrap();
    let expected = in_place.source.hypergraph.prover_root_at(boundary);
    assert!(expected.is_some());
    let marker = |rig: &Rig| {
        rig.source
            .hypergraph
            .read_execution_record(&quil_store::encoding::global_boundary_pass_key())
            .unwrap()
    };
    let refused = marker(&in_place);
    assert_ne!(
        refused.as_ref().and_then(|marker| marker.last()).unwrap()
            & quil_execution::prover_registry::BOUNDARY_PASS_PENALTIES_REFUSED,
        0,
        "SETUP: the state refuses the penalty stage"
    );
    let next = proposed_and_voted(&in_place, &frame, "in place");
    assert_eq!(
        Some(next.header.as_ref().unwrap().prover_tree_commitment.clone()),
        expected
    );

    let (published, frame) = archive();
    save(published.clock.as_ref(), &frame);
    match published
        .source
        .materialize_canonical_atomically(&frame, limits())
    {
        CanonicalAttempt::Published(_) => {}
        other => panic!("DIVERGES: a refused pass failed its frame's publication: {other:?}"),
    }
    assert_eq!(
        published.source.hypergraph.prover_root_at(boundary),
        expected,
        "DIVERGES: a refused pass published another root than in place"
    );
    assert_eq!(
        marker(&published),
        refused,
        "DIVERGES: a refused pass was not recorded as refused by the publication"
    );
    proposed_and_voted(&published, &frame, "published from a branch");

    let (tentative, frame) = archive();
    let over_parent = proposed_and_voted(&tentative, &frame, "unfinalized parent");
    assert_eq!(
        Some(over_parent.header.unwrap().prover_tree_commitment),
        expected,
        "DIVERGES: a refused pass gave an unfinalized parent another root than in place"
    );
    assert_eq!(tentative.source.last_materialized_frame(), boundary - 1);
    assert_eq!(
        marker(&tentative),
        None,
        "a branch recorded its refusal in the node's own state"
    );
}

/// A frame published from a branch logs the penalties of the epoch before
/// it once, as one executed in place does.
#[test]
fn a_frame_published_from_a_branch_logs_the_last_epochs_penalties() {
    use crate::frame_materializer::CanonicalAttempt;
    const LINE: &str = "seniority penalties in the last epoch";
    let boundary = activate_penalties();
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();
    let fixture = Fixture::seeded(None, |crdt| seed_boundary_departure(crdt, PENALTY_EPOCH));
    let next_epoch = quil_types::consensus::epoch_start_frame(PENALTY_EPOCH + 1);
    for number in [boundary, next_epoch] {
        assert!(logs.lines_with(LINE).is_empty());
        fixture.advance_checkpoint(number - 1);
        let root = fixture
            .source
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
            .unwrap();
        let input = frame(number, root);
        store_canonical(&fixture, &input);
        match fixture
            .source
            .materialize_canonical_atomically(&input, limits())
        {
            CanonicalAttempt::Published(_) => {}
            other => panic!("SETUP: frame {number} did not publish: {other:?}"),
        }
    }
    assert_eq!(
        logs.lines_with(LINE).len(),
        1,
        "DIVERGES: a frame published from a branch did not log the epoch's penalties"
    );
}
