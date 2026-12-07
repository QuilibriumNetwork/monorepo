//! A finalized shard frame this worker had not verified, anchored to a
//! GLOBAL frame its store does not hold yet. These tests use only
//! interfaces of the release base, so they show its outcome there.
use super::*;
use quil_types::proto::global::{AppShardFrame, FrameHeader, GlobalFrame, GlobalFrameHeader};

/// The GLOBAL frames' VDF output, from which ρ_N derives.
const GLOBAL_OUTPUT: [u8; 516] = [1; 516];

pub(super) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

pub(super) fn global(number: u64) -> GlobalFrame {
    GlobalFrame {
        header: Some(GlobalFrameHeader {
            frame_number: number,
            output: GLOBAL_OUTPUT.to_vec(),
            timestamp: now_ms(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// An engine on `clock` with no executor; its events.
pub(super) fn build(
    clock: Arc<quil_store::testing::InMemoryClockStore>,
) -> (
    AppConsensusEngine,
    AppEngineHandle,
    mpsc::UnboundedReceiver<AppEngineEvent>,
) {
    let (events, received) = mpsc::unbounded_channel();
    let private = [7; 57];
    let public = quil_crypto::Ed448Signer::derive_public(&private).unwrap();
    let deps = AppEngineDeps {
        delivery_frame_source: None,
        clock_store: clock,
        global_anchor_store: None,
        global_hypergraph: None,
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
        execution_engine: None,
        inclusion_prover: None,
        kv_db: None,
        db_config: Default::default(),
        unified_cutover_hook: None,
    };
    let (engine, handle) = AppConsensusEngine::new(
        1,
        quil_execution::domains::QUIL_TOKEN.to_vec(),
        deps,
        events,
    );
    (engine, handle, received)
}

/// Shard frame `number` anchored to GLOBAL frame `anchor`, its output
/// derived from that frame's output.
pub(super) fn anchored(number: u64, anchor: u64) -> Vec<u8> {
    anchored_with_requests_root(number, anchor, Vec::new())
}

/// [`anchored`], committing to the requests root `requests_root`.
pub(super) fn anchored_with_requests_root(
    number: u64,
    anchor: u64,
    requests_root: Vec<u8>,
) -> Vec<u8> {
    let mut header = FrameHeader {
        requests_root,
        address: quil_execution::domains::QUIL_TOKEN.to_vec(),
        frame_number: number,
        rank: number,
        global_frame_number: anchor,
        fee_multiplier_vote: 100,
        timestamp: now_ms(),
        state_roots: vec![vec![number as u8; 32]; 4],
        ..Default::default()
    };
    header.output = quil_crypto::porep::deterministic_app_frame_output(
        &header.parent_selector,
        &header.requests_root,
        &header.state_roots,
        &quil_crypto::porep::derive_storage_beacon(anchor, &GLOBAL_OUTPUT),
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
    prost::Message::encode_to_vec(&AppShardFrame {
        header: Some(header),
        ..Default::default()
    })
}

/// The frames the engine published as finalized.
pub(super) fn produced(received: &mut mpsc::UnboundedReceiver<AppEngineEvent>) -> Vec<u64> {
    let mut frames = Vec::new();
    while let Ok(event) = received.try_recv() {
        if let AppEngineEvent::FullFrameProduced { frame_number, .. } = event {
            frames.push(frame_number);
        }
    }
    frames
}

/// A frame whose GLOBAL anchor arrives after it finalized is applied once
/// it does, not dropped: dropping it left the worker behind its shard until
/// a shard sync, which needs the same GLOBAL frame.
#[tokio::test]
async fn a_finalized_frame_waits_for_its_global_frame() {
    let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
    clock.seed_frame(global(99));
    let (mut engine, _handle, mut received) = build(clock.clone());
    engine.frame_validator();
    engine
        .handle_cw_finalized_frame(&anchored(5, 100), &[], false, Vec::new())
        .await;
    clock.seed_frame(global(100));
    engine
        .handle_cw_finalized_frame(&anchored(6, 100), &[], false, Vec::new())
        .await;
    println!("REACH anchor_wait");
    let frames = produced(&mut received);
    assert!(
        frames.contains(&6),
        "anchor_wait_setup: a frame whose anchor is held is applied: {frames:?}"
    );
    assert!(
        frames.contains(&5),
        "anchor_wait_dropped: the frame that waited for its anchor is applied: {frames:?}"
    );
}
