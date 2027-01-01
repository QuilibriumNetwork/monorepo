//! The start of a member whose head is not the frame the network's frames
//! extend: refused until the shard is re-anchored, which only the replays of
//! a shard sync bring about.
use super::anchor_wait_tests::install_policy;
use super::tests::shared_db_manager;
use super::*;
use crate::app_handoff::successor_tests::{commit, global_state, outflow_records};
use quil_cw_consensus::handoff::{Checkpoint, Session};
use quil_execution::global_intrinsic::handoff;
use quil_types::crypto::Signer as _;
use quil_types::proto::global::AppShardFrame;

/// The member's cursor, and the frame at which its head left the network's.
const HEAD: u64 = 6;

/// Frame `number` over `parent` at view `rank`, over an empty shard, its
/// output the one its header produces.
pub(super) fn frame(filter: &[u8], number: u64, rank: u64, parent: [u8; 32]) -> AppShardFrame {
    let mut header = quil_types::proto::global::FrameHeader {
        address: filter.to_vec(),
        frame_number: number,
        rank,
        parent_selector: parent.to_vec(),
        state_roots: vec![vec![0; 32]; 4],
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
        header.fee_multiplier_vote,
        header.timestamp,
        &header.storage_attestation_root,
        quil_execution::global_intrinsic::frame_header::fee_total_from_bytes(&header.fee_total),
        &header.settlements,
        &header.accumulator,
        &header.spends,
    )
    .to_vec();
    AppShardFrame {
        header: Some(header),
        ..Default::default()
    }
}

/// The parent selector a child of `frame` carries.
fn identity(frame: &AppShardFrame) -> [u8; 32] {
    quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output).unwrap()
}

fn sync_requests(events: &mut mpsc::UnboundedReceiver<AppEngineEvent>) -> usize {
    std::iter::from_fn(|| events.try_recv().ok())
        .filter(|event| matches!(event, AppEngineEvent::ShardDataBootstrapRequested { .. }))
        .count()
}

/// GLOBAL committed frame 7 over another frame 6 than this member holds at
/// its cursor. Each start is refused and asks for one shard sync, whose
/// replays do not link: persisting, they re-anchor the shard, and the member
/// starts on the network's frame. Without the request nothing replayed, and
/// the start was refused for good. A walk that lacks a frame asks for none:
/// its own next batch reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_refused_on_a_foreign_head_asks_for_the_sync_that_ends_it() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Discard);
    let filter =
        quil_forest::encode_shard_bit_path(&quil_execution::domains::QUIL_TOKEN, &[false, true]);
    let signer = quil_crypto::FalconSigner::generate();
    let public = signer.public_key().to_vec();
    let falcon = || {
        Box::new(quil_crypto::FalconSigner::from_bytes(
            signer.private_key(),
            signer.public_key(),
        ))
    };
    let session = Session {
        chain_id: [7; 32],
        filter: filter.clone(),
        generation: 1,
        genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
        base_frame: 0,
        authorization: [0; 32],
        members: vec![public.clone()],
    };
    let mut parent = session.genesis;
    let network: Vec<AppShardFrame> = (1..=HEAD + 1)
        .map(|number| {
            let mut frame = frame(&filter, number, number, parent);
            parent = identity(&frame);
            let certificate = crate::test_support::certify_proposal(
                &session,
                std::slice::from_ref(&signer),
                number,
                number - 1,
                parent,
            );
            frame.header.as_mut().unwrap().public_key_signature_bls48581 =
                Some(quil_types::proto::keys::Bls48581AggregateSignature {
                    signature: quil_cw_consensus::app_cert::wrap_cert_for_header(&certificate),
                    ..Default::default()
                });
            frame
        })
        .collect();
    let at = |number: u64| network[number as usize - 1].clone();

    let (global, state) = global_state();
    commit(&global, &state, 1);
    handoff::initialize(&state, 2, &session).unwrap();
    commit(&global, &state, 2);
    let executed = Checkpoint {
        frame: HEAD + 1,
        view: HEAD + 1,
        digest: identity(&at(HEAD + 1)),
        state_roots: [[0; 32]; 4],
        history_root: [0; 32],
    };
    handoff::record_session_tip(&state, 3, &session.id().unwrap(), &executed).unwrap();
    commit(&global, &state, 3);

    let (_db, clock, manager) = shared_db_manager();
    clock.discard_app_frame_history(0).unwrap();
    let txn = clock.new_transaction(false).unwrap();
    let anchor = quil_types::proto::global::GlobalFrame {
        header: Some(quil_types::proto::global::GlobalFrameHeader {
            frame_number: 9,
            output: vec![9; 516],
            ..Default::default()
        }),
        ..Default::default()
    };
    clock.put_global_clock_frame(&anchor, txn.as_ref()).unwrap();
    txn.commit().unwrap();
    // This member's frame 6 is of a later view than the network's.
    let foreign = frame(&filter, HEAD, HEAD + 4, identity(&at(HEAD - 1)));
    for number in 1..=HEAD {
        let held = if number == HEAD {
            foreign.clone()
        } else {
            at(number)
        };
        crate::app_handoff::commit_clock_head(clock.as_ref(), &filter, &held, number).unwrap();
    }
    manager
        .crdt()
        .commit_with_frame_cursor_and_records(
            HEAD,
            &quil_store::encoding::consensus_materialized_cursor_key(&filter),
            &outflow_records(&filter, HEAD),
        )
        .unwrap();

    let serving = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let source: DeliveryFrameSource = {
        let (serving, network) = (serving.clone(), network.clone());
        Arc::new(move |_, number| {
            let served = network
                .get(number as usize - 1)
                .filter(|_| serving.load(std::sync::atomic::Ordering::Acquire))
                .cloned();
            Box::pin(async move { served })
        })
    };
    let address = quil_crypto::poseidon::hash_bytes_to_32(&public)
        .unwrap()
        .to_vec();
    let seat = super::started_leader_tests::seated(public.clone(), address.clone(), filter.clone());
    let (event_tx, mut events) = mpsc::unbounded_channel();
    let deps = AppEngineDeps {
        delivery_frame_source: Some(source),
        clock_store: clock.clone(),
        global_anchor_store: Some(clock.clone()),
        global_hypergraph: Some(global),
        prover_registry: Arc::new(crate::test_support::TestProverRegistry::with_prover(seat)),
        frame_prover: Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        message_collector: Arc::new(MessageCollector::new()),
        fee_manager: Arc::new(crate::fees::InMemoryDynamicFeeManager::new(10)),
        local_prover_address: address,
        local_bls_pubkey: public,
        bls_signer: falcon(),
        reward_greedy: false,
        min_active_provers_for_propose: 1,
        coverage_publish: None,
        hypergraph: Some(manager.crdt()),
        storage_source_hypergraph: None,
        topology: None,
        execution_engine: Some(manager),
        inclusion_prover: Some(Arc::new(quil_tries::ShaInclusionProver)),
        kv_db: None,
        // No journal on disk, so the seat votes at once.
        db_config: quil_config::DbConfig {
            path: String::new(),
            worker_path_prefix: String::new(),
            ..Default::default()
        },
        unified_cutover_hook: None,
    };
    let (mut engine, _handle) = AppConsensusEngine::new(1, filter.clone(), deps, event_tx);
    engine
        .data_ready
        .store(true, std::sync::atomic::Ordering::Release);
    engine.set_materialized_frame(HEAD);
    engine.shard_frame_number = HEAD;

    // No peer serves the frames that tell.
    let unread = refusal(engine.start_consensus_cw(falcon()).await);
    assert!(unread.contains("historical frame 6"), "{unread}");
    assert_eq!(
        sync_requests(&mut events),
        0,
        "OTHER-REFUSAL-ASKS: {unread}"
    );
    serving.store(true, std::sync::atomic::Ordering::Release);
    for attempt in 1..=2 {
        let foreign = refusal(engine.start_consensus_cw(falcon()).await);
        assert!(
            foreign.contains("frame 6 is not the one the network's frames extend"),
            "{foreign}"
        );
        assert_eq!(
            sync_requests(&mut events),
            1,
            "FOREIGN-HEAD-UNASKED: attempt {attempt}"
        );
    }

    // What that sync replays: the network's next frame.
    for _ in 0..REPLAY_MISMATCH_FAILURES {
        let unlinked = engine
            .replay_archive_frame_with(at(HEAD + 1), None, |_| Ok(true))
            .await
            .unwrap_err()
            .to_string();
        assert!(unlinked.contains(UNLINKED), "{unlinked}");
    }
    *engine
        .replay_mismatch
        .since
        .as_mut()
        .expect("the replays failed") -= REPLAY_MISMATCH_PERSISTS;
    engine
        .replay_archive_frame_with(at(HEAD + 1), None, |_| Ok(true))
        .await
        .unwrap_err();
    let owed = crate::app_handoff::read_reanchor_marker(clock.as_ref(), &filter)
        .unwrap()
        .expect("the replays owe a re-anchor");
    let waiting = refusal(engine.start_consensus_cw(falcon()).await);
    assert!(waiting.contains(REANCHOR_IN_PROGRESS), "{waiting}");

    crate::off_runtime::checks::forget();
    engine
        .rebase_for_reanchor(&owed, HEAD + 1, Some(&at(HEAD)))
        .unwrap();
    let host = engine
        .start_consensus_cw(falcon())
        .await
        .unwrap_or_else(|error| panic!("refused on the network's own frame: {error}"));
    crate::off_runtime::checks::assert_off_the_runtime(2);
    host.shutdown_and_join().await.unwrap();
}

/// The text of a start's refusal.
fn refusal<T>(started: Result<T>) -> String {
    match started {
        Ok(_) => panic!("FOREIGN-HEAD-STARTED"),
        Err(error) => error.to_string(),
    }
}
