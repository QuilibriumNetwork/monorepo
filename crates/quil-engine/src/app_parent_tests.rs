//! Private execution of an unfinalized selected application parent over real
//! RocksDB stores. Proposal validation is injected; the canonical and branch
//! voter checks are the production closures.
use super::*;
use quil_types::proto::global::{FrameHeader, GlobalFrame, GlobalFrameHeader};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const RANK: u64 = 5;

struct Rig {
    db: Arc<quil_store::RocksDb>,
    clock: Arc<quil_store::RocksClockStore>,
    manager: Arc<quil_execution::ExecutionEngineManager>,
    materialized: Arc<AtomicU64>,
    outflows: Arc<FrameOutflows>,
    blocks: BlockStore,
    filter: Vec<u8>,
}

fn rig() -> Rig {
    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
    let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
    let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
    let prover = Arc::new(quil_tries::ShaInclusionProver);
    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(store, prover.clone()));
    crdt.set_forest(quil_forest::Forest::with_namespace(
        db.inner(),
        quil_store::FOREST_NAMESPACE,
    ));
    crdt.set_unified_tree(true);
    crdt.warm_sizes(&[]).unwrap();
    let crypto = quil_execution::testing::NoopExecutionCrypto::new();
    let manager = Arc::new(quil_execution::ExecutionEngineManager::new_with_shards(
        prover,
        crypto.key_manager,
        crdt.clone(),
        crypto.circuit_compiler,
        clock.clone(),
        Arc::new(quil_execution::hypergraph_intrinsic::CrdtHypergraphConfigResolver::new(crdt)),
        false,
        None,
        None,
    ));
    Rig {
        db,
        clock,
        manager,
        materialized: Arc::new(AtomicU64::new(0)),
        outflows: Arc::new(std::sync::Mutex::new(Default::default())),
        blocks: BlockStore::new(),
        filter: quil_execution::domains::QUIL_TOKEN.to_vec(),
    }
}

fn leader(rig: &Rig, anchor: Arc<dyn ClockStore>) -> Arc<AppLeaderProvider> {
    leader_with(
        rig,
        anchor,
        Arc::new(crate::test_support::TestProverRegistry::new()),
    )
}

fn leader_with(
    rig: &Rig,
    anchor: Arc<dyn ClockStore>,
    registry: Arc<dyn ProverRegistry>,
) -> Arc<AppLeaderProvider> {
    let fees = Arc::new(crate::fees::InMemoryDynamicFeeManager::new(10));
    leader_with_fees(rig, anchor, registry, fees)
}

fn leader_with_fees(
    rig: &Rig,
    anchor: Arc<dyn ClockStore>,
    registry: Arc<dyn ProverRegistry>,
    fee_manager: Arc<dyn quil_types::consensus::DynamicFeeManager>,
) -> Arc<AppLeaderProvider> {
    Arc::new(AppLeaderProvider {
        filter: rig.filter.clone(),
        clock_store: rig.clock.clone(),
        delivery_operations: Default::default(),
        frame_outflows: rig.outflows.clone(),
        global_anchor_store: anchor,
        frame_prover: Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        prover_registry: registry,
        message_collector: Arc::new(MessageCollector::new()),
        mempool: Arc::new(MessageCollector::new()),
        fee_manager,
        local_prover_address: vec![1; 32],
        local_public_key: vec![],
        current_difficulty: Arc::new(AtomicU32::new(0)),
        reward_greedy: false,
        hypergraph: Some(rig.manager.crdt()),
        storage_source_hypergraph: None,
        global_hypergraph: None,
        shard_drain: None,
        execution_engine: Some(rig.manager.clone()),
        inclusion_prover: Some(Arc::new(quil_tries::ShaInclusionProver)),
        app_address: rig.filter.clone(),
        halted: Arc::new(AtomicBool::new(false)),
        min_active_provers_for_propose: 1,
        shard_mat_frame: rig.materialized.clone(),
        frame_requests: Arc::new(std::sync::Mutex::new(Default::default())),
        kv_db: None,
        frame_attestations: Arc::new(std::sync::Mutex::new(Default::default())),
        replicas_retired_below: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        routing_seen: Arc::new(std::sync::Mutex::new(Default::default())),
        instance_committee_fp: None,
        committee_members: 1,
        session_genesis: None,
        under_session: false,
        session_closing: Arc::new(AtomicBool::new(false)),
        private_parent: false,
    })
}

fn canonical_check(rig: &Rig) -> AppRequestsRootCheck {
    build_requests_root_check(
        rig.manager.clone(),
        Arc::new(quil_tries::ShaInclusionProver),
        rig.manager.crdt(),
        rig.filter.clone(),
        rig.materialized.clone(),
        rig.outflows.clone(),
        rig.clock.clone(),
        rig.filter.clone(),
        None,
        None,
    )
}

fn executor(
    rig: &Rig,
    anchor: Arc<dyn ClockStore>,
    valid: bool,
    parent_check: AppRequestsRootCheck,
) -> AppParentExecutor {
    executor_with(
        rig,
        anchor,
        Arc::new(move |_: &AppShardFrame| Ok(valid)),
        parent_check,
    )
}

fn executor_with(
    rig: &Rig,
    anchor: Arc<dyn ClockStore>,
    validate: ProposalValidation,
    parent_check: AppRequestsRootCheck,
) -> AppParentExecutor {
    let led = leader(rig, anchor.clone());
    executor_full(rig, anchor, validate, parent_check, led)
}

fn executor_led(
    rig: &Rig,
    anchor: Arc<dyn ClockStore>,
    valid: bool,
    parent_check: AppRequestsRootCheck,
    led: Arc<AppLeaderProvider>,
) -> AppParentExecutor {
    executor_full(
        rig,
        anchor,
        Arc::new(move |_: &AppShardFrame| Ok(valid)),
        parent_check,
        led,
    )
}

fn executor_full(
    rig: &Rig,
    anchor: Arc<dyn ClockStore>,
    validate: ProposalValidation,
    parent_check: AppRequestsRootCheck,
    led: Arc<AppLeaderProvider>,
) -> AppParentExecutor {
    executor_at_base(rig, anchor, validate, parent_check, led, None)
}

/// [`executor_full`] under a committee session's base frame and genesis.
fn executor_at_base(
    rig: &Rig,
    anchor: Arc<dyn ClockStore>,
    validate: ProposalValidation,
    parent_check: AppRequestsRootCheck,
    led: Arc<AppLeaderProvider>,
    session_base: Option<(u64, [u8; 32])>,
) -> AppParentExecutor {
    let executor = AppParentExecutor::new(
        rig.filter.clone(),
        rig.filter.clone(),
        rig.manager.clone(),
        rig.manager.crdt(),
        rig.clock.clone(),
        anchor.clone(),
        rig.outflows.clone(),
        Arc::new(quil_tries::ShaInclusionProver),
        validate,
        parent_check,
        rig.materialized.clone(),
        led,
        session_base,
    );
    executor.bind_blocks(rig.blocks.clone());
    executor
}

fn genesis() -> [u8; 32] {
    quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap()
}

fn parent(rig: &Rig, global_frame_number: u64) -> (AppShardFrame, Digest) {
    let frame = AppShardFrame {
        header: Some(FrameHeader {
            address: rig.filter.clone(),
            frame_number: 1,
            rank: RANK,
            output: vec![9; 32],
            parent_selector: digest_from_identity(genesis()).as_ref().to_vec(),
            global_frame_number,
            ..Default::default()
        }),
        ..Default::default()
    };
    let digest = app_frame_digest(&frame).unwrap();
    (frame, digest)
}

fn offer(rig: &Rig, frame: &AppShardFrame) -> Digest {
    let digest = app_frame_digest(frame).unwrap();
    rig.blocks.put(digest, prost::Message::encode_to_vec(frame));
    digest
}

fn cursor(crdt: &quil_hypergraph::HypergraphCrdt, filter: &[u8]) -> Option<u64> {
    crdt.capture_committed_shard(filter)
        .unwrap()
        .records
        .read_record(&quil_store::encoding::consensus_materialized_cursor_key(
            filter,
        ))
        .unwrap()
        .map(|bytes| u64::from_be_bytes(bytes.as_slice().try_into().unwrap()))
}

/// The child a leader over the branch would build, with the deterministic
/// output the proposal validator recomputes (zero GLOBAL anchor).
fn child_of(rig: &Rig, prepared: &PrivateAppParent, parent: Digest) -> AppShardFrame {
    child_at(rig, prepared, parent, RANK + 1)
}

/// [`child_of`] at view `rank`: over `prepared`'s state, naming `parent`.
fn child_at(rig: &Rig, prepared: &PrivateAppParent, parent: Digest, rank: u64) -> AppShardFrame {
    child_with(rig, prepared, parent, rank, 0, &[])
}

/// [`child_of`] at `rank`, anchored at `global_frame_number` and carrying
/// `requests`.
fn child_with(
    rig: &Rig,
    prepared: &PrivateAppParent,
    parent: Digest,
    rank: u64,
    global_frame_number: u64,
    requests: &[quil_types::proto::global::MessageBundle],
) -> AppShardFrame {
    child_on(
        rig,
        &prepared.crdt,
        prepared.manager.as_ref(),
        prepared.outflows.as_ref(),
        prepared.clock.as_ref(),
        (prepared.frame_number, parent),
        (rank, global_frame_number, requests),
    )
}

/// The frame at `(rank, global_frame_number, requests)` above the frame
/// `(number, digest)`, over that frame's state.
fn child_on(
    rig: &Rig,
    crdt: &quil_hypergraph::HypergraphCrdt,
    manager: &quil_execution::ExecutionEngineManager,
    outflows: &FrameOutflows,
    clock: &dyn ClockStore,
    (parent_number, parent): (u64, Digest),
    (rank, global_frame_number, requests): (u64, u64, &[quil_types::proto::global::MessageBundle]),
) -> AppShardFrame {
    let number = parent_number + 1;
    let zero = vec![0u8; if crdt.has_forest() { 32 } else { 64 }];
    let state_roots = [
        ("vertex", "adds"),
        ("vertex", "removes"),
        ("hyperedge", "adds"),
        ("hyperedge", "removes"),
    ]
    .iter()
    .map(|(set, phase)| {
        let root = crdt.sub_shard_commitment_for_filter(set, phase, &rig.filter);
        if root.is_empty() {
            zero.clone()
        } else {
            root
        }
    })
    .collect();
    let canonical: Vec<Vec<u8>> = requests
        .iter()
        .map(|bundle| crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).unwrap())
        .collect();
    let requests_root = compute_requests_root(
        &canonical,
        &rig.filter,
        number,
        Some(manager),
        Some(&quil_tries::ShaInclusionProver),
        crdt.has_forest(),
    )
    .unwrap();
    let mut header = FrameHeader {
        address: rig.filter.clone(),
        frame_number: number,
        rank,
        parent_selector: parent.as_ref().to_vec(),
        global_frame_number,
        requests_root,
        state_roots,
        fee_total: materialized_fee_total(outflows, clock, &rig.filter, number - 1)
            .unwrap()
            .to_be_bytes()
            .to_vec(),
        settlements: settlement_relay(outflows, clock, &rig.filter, number).unwrap(),
        accumulator: accumulator_field(outflows, clock, &rig.filter, number).unwrap(),
        spends: spend_relay(outflows, clock, &rig.filter, number).unwrap(),
        ..Default::default()
    };
    header.output = proposal_output(&header);
    AppShardFrame {
        header: Some(header),
        requests: requests.to_vec(),
        ..Default::default()
    }
}

/// The output the proposal validator recomputes for `header`.
fn proposal_output(header: &FrameHeader) -> Vec<u8> {
    quil_crypto::porep::deterministic_app_frame_output(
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
}

#[test]
fn the_seam_leader_waits_before_a_private_parent_and_voters_use_it_at_once() {
    use crate::cw_app_seams::AppSeamProposer;
    use quil_cw_consensus::adapters::{GlobalProposer as _, ProposalContext};
    let rig = rig();
    let parents = Arc::new(executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    ));
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let validator = || {
        Arc::new(BlsAppFrameValidator::new(
            Arc::new(crate::test_support::TestProverRegistry::default()),
            Arc::new(quil_crypto::FalconKeyConstructor),
            Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        ))
    };
    let seam = |private: bool| {
        let proposer = AppSeamProposer::new(
            leader(&rig, rig.clock.clone()),
            validator(),
            Arc::new(|_| None),
            rig.filter.clone(),
            Some(canonical_check(&rig)),
            Arc::new(AtomicBool::new(true)),
        );
        proposer.note_frame(digest, 1);
        if private {
            proposer.with_private_parents(parents.clone(), true)
        } else {
            proposer
        }
    };
    let leader_seam = seam(true);
    let context = ProposalContext {
        epoch: 0,
        view: RANK + 1,
        parent_view: RANK,
        parent: digest,
        leader: None,
    };
    // A plain host keeps waiting for the canonical parent before executing it.
    for _ in 0..12 {
        assert!(leader_seam.propose_with_context(context).is_none());
        assert!(leader_seam.propose_retry().is_some());
        assert!(parents.prepared.lock().unwrap().is_none());
    }
    // Then it builds on a private execution (this rig has no active provers,
    // so the proposal itself is declined after the parent is prepared).
    assert!(leader_seam.propose_with_context(context).is_none());
    let prepared = parents
        .prepared
        .lock()
        .unwrap()
        .clone()
        .expect("parent executed privately");
    let child = child_of(&rig, &prepared, digest);
    let child_digest = app_frame_digest(&child).unwrap();
    let bytes = prost::Message::encode_to_vec(&child);
    // A voter checks the child against the private parent at once.
    let voter = seam(true);
    assert!(voter.verify_with_context(context, child_digest, Some(bytes.clone())));
    // Without private parents the vote is refused.
    assert!(!seam(false).verify_with_context(context, child_digest, Some(bytes)));
}

fn validator() -> Arc<BlsAppFrameValidator> {
    Arc::new(BlsAppFrameValidator::new(
        Arc::new(crate::test_support::TestProverRegistry::default()),
        Arc::new(quil_crypto::FalconKeyConstructor),
        Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
    ))
}

/// A host's proposer over `parents`, bound as the host binds it, with its
/// re-sends going to `sent`.
fn seam(
    rig: &Rig,
    led: Arc<AppLeaderProvider>,
    parents: Arc<AppParentExecutor>,
    sent: Arc<Sent>,
) -> crate::cw_app_seams::AppSeamProposer {
    seam_with(validator(), rig, led, parents, sent)
}

/// [`seam`], judging proposals by `validator`.
fn seam_with(
    validator: Arc<BlsAppFrameValidator>,
    rig: &Rig,
    led: Arc<AppLeaderProvider>,
    parents: Arc<AppParentExecutor>,
    sent: Arc<Sent>,
) -> crate::cw_app_seams::AppSeamProposer {
    let proposer = seam_without_parents(validator, rig, led);
    crate::cw_app_seams::bind_private_parents(proposer, Some(parents), &rig.blocks, sent, false)
}

/// A proposer that executes no parent privately: it judges every proposal by
/// the canonical state.
fn seam_without_parents(
    validator: Arc<BlsAppFrameValidator>,
    rig: &Rig,
    led: Arc<AppLeaderProvider>,
) -> crate::cw_app_seams::AppSeamProposer {
    crate::cw_app_seams::AppSeamProposer::new(
        led,
        validator,
        Arc::new(
            |state: &quil_consensus::models::State<crate::app_types::AppShardState>| {
                Some(crate::cw_app_seams::app_frame_from_state(
                    state,
                    Vec::new(),
                    Vec::new(),
                ))
            },
        ),
        rig.filter.clone(),
        Some(canonical_check(rig)),
        Arc::new(AtomicBool::new(true)),
    )
    .with_readiness(Some(crate::app_engine::build_readiness_check(
        rig.manager.clone(),
        rig.filter.clone(),
        rig.filter.clone(),
        None,
    )))
}

/// What a leader sends on the block channel: digest, bytes, and whether to
/// the whole committee.
#[derive(Default)]
struct Sent(std::sync::Mutex<Vec<(Digest, Vec<u8>, bool)>>);

impl quil_cw_consensus::adapters::FrameSink for Sent {
    fn broadcast(
        &self,
        digest: Digest,
        bytes: Vec<u8>,
        recipients: quil_cw_consensus::adapters::Recipients<
            quil_cw_consensus::falcon_base::FalconPublicKey,
        >,
    ) {
        let all = matches!(recipients, quil_cw_consensus::adapters::Recipients::All);
        self.0.lock().unwrap().push((digest, bytes, all));
    }
}

/// A rig whose shard has this node's prover active, so a leader proposes.
fn active_registry() -> Arc<crate::test_support::TestProverRegistry> {
    Arc::new(crate::test_support::TestProverRegistry::with_prover(
        quil_types::consensus::ProverInfo {
            public_key: Vec::new(),
            address: vec![1; 32],
            status: quil_types::consensus::ProverStatus::Active,
            kick_frame_number: 0,
            allocations: Vec::new(),
            available_storage: 0,
            seniority: 0,
            delegate_address: Vec::new(),
        },
    ))
}

/// Store an empty GLOBAL frame `number`.
fn put_global(store: &quil_store::RocksClockStore, number: u64) {
    let txn = store.new_transaction(false).unwrap();
    store
        .put_global_clock_frame(
            &GlobalFrame {
                header: Some(GlobalFrameHeader {
                    frame_number: number,
                    output: vec![7; 516],
                    ..Default::default()
                }),
                requests: vec![],
            },
            txn.as_ref(),
        )
        .unwrap();
    txn.commit().unwrap();
}

/// A member that missed a notarized parent's body refuses every child of it:
/// no peer serves bodies and archives hold only finalized frames. Once the
/// body arrives on the block channel, stored as peer ingress stores it, the
/// same member checks the child in full and votes for it. Unchanged by the
/// re-send itself: it shows an earlier release takes the re-sent body.
#[test]
fn a_member_missing_the_parent_body_votes_once_the_body_arrives() {
    use quil_cw_consensus::adapters::{GlobalProposer as _, ProposalContext};
    let holder = rig();
    let holder_parents = executor(
        &holder,
        holder.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&holder, 0);
    offer(&holder, &frame);
    let child = child_of(
        &holder,
        &holder_parents.prepare(digest, RANK).unwrap(),
        digest,
    );
    let child_digest = app_frame_digest(&child).unwrap();
    let bytes = prost::Message::encode_to_vec(&child);
    let context = ProposalContext {
        epoch: 0,
        view: RANK + 1,
        parent_view: RANK,
        parent: digest,
        leader: None,
    };

    let member = rig();
    let led = leader(&member, member.clock.clone());
    let parents = Arc::new(executor_led(
        &member,
        member.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
        led.clone(),
    ));
    let voter = seam(&member, led, parents.clone(), Arc::new(Sent::default()));
    assert!(!voter.verify_with_context(context, child_digest, Some(bytes.clone())));
    let missing = parents
        .prepare(digest, RANK)
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert!(
        missing.contains("selected parent body is not available"),
        "{missing}"
    );
    offer(&member, &frame);
    assert!(voter.verify_with_context(context, child_digest, Some(bytes)));
}

/// A leader building on an unfinalized parent after a nullified view queues
/// the parent's unfinalized chain, oldest first, for the whole committee
/// with its proposal. Right after the parent's view it sends nothing: every
/// member that voted for the parent holds it.
#[test]
fn a_leader_after_a_nullified_view_resends_the_unfinalized_chain() {
    use quil_cw_consensus::adapters::{GlobalProposer as _, ProposalContext};
    let rig = rig();
    let led = leader_with(&rig, rig.clock.clone(), active_registry());
    let parents = Arc::new(executor_led(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
        led.clone(),
    ));
    let (first, first_digest) = parent(&rig, 0);
    offer(&rig, &first);
    let second = child_of(
        &rig,
        &parents.prepare(first_digest, RANK).unwrap(),
        first_digest,
    );
    let second_digest = offer(&rig, &second);
    let sent = Arc::new(Sent::default());
    let proposer = seam(&rig, led, parents, sent.clone());
    proposer.note_frame(second_digest, 2);
    let next = ProposalContext {
        epoch: 0,
        view: RANK + 2,
        parent_view: RANK + 1,
        parent: second_digest,
        leader: None,
    };
    assert!(
        proposer.propose_with_context(next).is_some(),
        "the leader proposes over the private parent"
    );
    assert!(
        sent.0.lock().unwrap().is_empty(),
        "nothing re-sent right after the parent's view"
    );
    let later = ProposalContext {
        view: RANK + 4,
        ..next
    };
    assert!(proposer.propose_with_context(later).is_some());
    let encoded = |frame: &AppShardFrame| prost::Message::encode_to_vec(frame);
    assert_eq!(
        *sent.0.lock().unwrap(),
        vec![
            (first_digest, encoded(&first), true),
            (second_digest, encoded(&second), true)
        ],
    );
}

/// Nothing is re-sent by a turn that proposes nothing, though it executed
/// the parent after a nullified view: a declined turn is asked again every
/// 250 ms.
#[test]
fn a_declined_turn_resends_nothing() {
    use quil_cw_consensus::adapters::{GlobalProposer as _, ProposalContext};
    let rig = rig();
    let led = leader(&rig, rig.clock.clone());
    let parents = Arc::new(executor_led(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
        led.clone(),
    ));
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let sent = Arc::new(Sent::default());
    let proposer = seam(&rig, led, parents.clone(), sent.clone());
    proposer.note_frame(digest, 1);
    let context = ProposalContext {
        epoch: 0,
        view: RANK + 2,
        parent_view: RANK,
        parent: digest,
        leader: None,
    };
    // This rig has no active provers: each turn is declined after the parent
    // executed privately.
    for _ in 0..3 {
        assert!(proposer.propose_with_context(context).is_none());
    }
    assert!(
        parents.prepared.lock().unwrap().is_some(),
        "the parent executed privately"
    );
    assert!(sent.0.lock().unwrap().is_empty());
}

/// The leader over a private parent reads the operations the engine fetched,
/// those fetched after it was built too: without them it proposes no delivery
/// from another shard's frame.
#[test]
fn a_private_parents_leader_reads_the_fetched_operations() {
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let prepared = executor.prepare(digest, RANK).unwrap();
    let canonical = leader(&rig, rig.clock.clone());
    let private = canonical.for_parent(&prepared, RANK + 1).unwrap();
    let bytes = [0, 0, 5, 18, 1, 2, 3];
    let tx_id = quil_execution::token_intrinsic::global_commit_tx_id(&bytes);
    let source = [0x22; 35];
    canonical
        .delivery_operations
        .hold_for_test(&source, 7, &bytes);
    for (name, leader) in [("canonical", canonical.as_ref()), ("private", &private)] {
        let operation = leader.delivery_operations.operation(
            leader.clock_store.as_ref(),
            leader.global_anchor_store.as_ref(),
            &source,
            7,
            &tx_id,
        );
        assert_eq!(
            operation,
            Some((0x0512, bytes.to_vec())),
            "the {name} leader lacks the engine's fetched operation"
        );
    }
}

#[test]
fn an_unfinalized_parent_executes_privately_without_touching_canonical_state() {
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    assert!(!executor.is_canonical_parent(digest).unwrap());
    assert!(executor
        .is_canonical_parent(digest_from_identity(genesis()))
        .unwrap());
    let sequence = rig.db.inner().latest_sequence_number();
    let prepared = executor.prepare(digest, RANK).unwrap();
    assert_eq!(
        (prepared.base, prepared.frame_number, prepared.view),
        (0, 1, RANK)
    );
    assert_eq!(cursor(&prepared.crdt, &rig.filter), Some(1));
    assert_eq!(
        prepared
            .clock
            .get_latest_shard_clock_frame(&rig.filter)
            .unwrap()
            .header,
        frame.header
    );
    assert_eq!(
        materialized_fee_total(&prepared.outflows, prepared.clock.as_ref(), &rig.filter, 1),
        Some(0)
    );
    // Nothing canonical changed: no cursor, frame, outflow or database write.
    assert_eq!(cursor(&rig.manager.crdt(), &rig.filter), None);
    assert!(rig
        .clock
        .get_shard_clock_frame(&rig.filter, 1, false)
        .is_err());
    assert!(rig.outflows.lock().unwrap().get(&1).is_none());
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    // One execution serves the leader and every vote until canonical passes it.
    assert!(Arc::ptr_eq(
        &prepared,
        &executor.prepare(digest, RANK).unwrap()
    ));
    assert!(executor.prepare(digest, RANK + 1).is_err());
    assert!(executor.leader_for(&prepared, RANK + 1).is_ok());
    executor.retire_through(0);
    let again = executor.prepare(digest, RANK).unwrap();
    executor.retire_through(1);
    assert!(executor.prepared.lock().unwrap().is_none());
    assert!(!Arc::ptr_eq(
        &again,
        &executor.prepare(digest, RANK).unwrap()
    ));
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
}

/// A retained parent can outlive its execution view while canonical
/// materialization stays at the same base. Rebuild it from authenticated
/// bodies instead of returning the unusable cache entry forever.
#[test]
fn a_closed_or_failed_private_parent_is_rebuilt_without_canonical_writes() {
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let sequence = rig.db.inner().latest_sequence_number();
    let prepared = executor.prepare(digest, RANK).unwrap();
    assert!(Arc::ptr_eq(
        &prepared,
        &executor.prepare(digest, RANK).unwrap()
    ));
    prepared._branch.overlay().close();
    let fresh = executor.prepare(digest, RANK).unwrap();
    assert!(!Arc::ptr_eq(&prepared, &fresh));
    assert_eq!(cursor(&fresh.crdt, &rig.filter), Some(1));
    assert!(fresh._branch.overlay().ensure_readable().is_ok());
    assert!(Arc::ptr_eq(
        &fresh,
        &executor.prepare(digest, RANK).unwrap()
    ));

    fresh._branch.overlay().record_execution_failure();
    let recovered = executor.prepare(digest, RANK).unwrap();
    assert!(!Arc::ptr_eq(&fresh, &recovered));
    assert_eq!(cursor(&recovered.crdt, &rig.filter), Some(1));
    assert!(recovered._branch.overlay().ensure_readable().is_ok());
    assert!(Arc::ptr_eq(
        &recovered,
        &executor.prepare(digest, RANK).unwrap()
    ));
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    assert!(cursor(&rig.manager.crdt(), &rig.filter).is_none());
    assert!(rig
        .clock
        .get_shard_clock_frame(&rig.filter, 1, false)
        .is_err());
}

/// A restart can leave several frames notarized but not finalized above the
/// materialized tip (e.g. 5403 and 5404 above 5402, with every member
/// abstaining). The chain up to the selected parent executes privately,
/// oldest first, without touching canonical state; a missing link or views
/// that do not rise refuse it.
#[test]
fn an_unfinalized_chain_above_the_tip_executes_privately() {
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (first, first_digest) = parent(&rig, 0);
    offer(&rig, &first);
    // The second frame is a real child of the first: its requests root is
    // checked against the branch the first leaves behind.
    let second = child_of(
        &rig,
        &executor.prepare(first_digest, RANK).unwrap(),
        first_digest,
    );
    let second_digest = offer(&rig, &second);
    let sequence = rig.db.inner().latest_sequence_number();
    let prepared = executor.prepare(second_digest, RANK + 1).unwrap();
    assert_eq!(
        (prepared.base, prepared.frame_number, prepared.view),
        (0, 2, RANK + 1)
    );
    assert_eq!(
        prepared.request_free_below,
        vec![true],
        "the frame between counts toward a session's drain"
    );
    assert_eq!(cursor(&prepared.crdt, &rig.filter), Some(2));
    assert_eq!(
        prepared
            .clock
            .get_shard_clock_frame(&rig.filter, 1, false)
            .unwrap()
            .header,
        first.header
    );
    assert_eq!(
        prepared
            .clock
            .get_latest_shard_clock_frame(&rig.filter)
            .unwrap()
            .header,
        second.header
    );
    assert_eq!(
        materialized_fee_total(&prepared.outflows, prepared.clock.as_ref(), &rig.filter, 2),
        Some(0)
    );
    assert_eq!(cursor(&rig.manager.crdt(), &rig.filter), None);
    assert!(rig
        .clock
        .get_shard_clock_frame(&rig.filter, 1, false)
        .is_err());
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    // The second frame's requests root is checked against the branch.
    let mut forged = second.clone();
    let header = forged.header.as_mut().unwrap();
    header.requests_root = vec![7; 32];
    header.output = vec![12; 32];
    let forged_digest = offer(&rig, &forged);
    assert!(executor.prepare(forged_digest, RANK + 1).is_err());
    // Views must rise along the chain.
    let mut stale = second.clone();
    let header = stale.header.as_mut().unwrap();
    header.rank = RANK;
    header.output = vec![11; 32];
    let stale_digest = offer(&rig, &stale);
    assert!(executor.prepare(stale_digest, RANK).is_err());
    // A node holding the second frame but not the first cannot walk down.
    let other = self::rig();
    let lone = self::executor(
        &other,
        other.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    assert!(lone.prepare(offer(&other, &second), RANK + 1).is_err());
}

#[test]
fn only_a_validated_child_of_the_materialized_tip_is_executed() {
    let rig = rig();
    let accept = || Arc::new(|_: &AppShardFrame| Ok(())) as AppRequestsRootCheck;
    let sequence = rig.db.inner().latest_sequence_number();
    let executor = executor(&rig, rig.clock.clone(), true, accept());
    // The tip itself uses the canonical path.
    assert!(executor
        .prepare(digest_from_identity(genesis()), 0)
        .is_err());
    // An unknown body cannot be executed.
    let (frame, digest) = parent(&rig, 0);
    assert!(executor.prepare(digest, RANK).is_err());
    let mut variants = Vec::new();
    for field in 0..4u8 {
        let mut bad = frame.clone();
        let header = bad.header.as_mut().unwrap();
        // An identity of its own: a block store keeps the first body that
        // arrives under one.
        header.output = vec![20 + field; 32];
        match field {
            0 => header.frame_number = 2,
            1 => header.parent_selector = vec![3; 32],
            2 => header.rank = 0,
            _ => header.address = vec![4; 32],
        }
        variants.push(bad);
    }
    for bad in &variants {
        let digest = offer(&rig, bad);
        let rank = bad.header.as_ref().unwrap().rank;
        assert!(executor.prepare(digest, rank).is_err());
    }
    offer(&rig, &frame);
    // The selected view must be the parent's own.
    assert!(executor.prepare(digest, RANK + 1).is_err());
    let invalid = self::executor(&rig, rig.clock.clone(), false, accept());
    assert!(invalid.prepare(digest, RANK).is_err());
    let refused = self::executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Err(("refused", String::new()))),
    );
    assert!(refused.prepare(digest, RANK).is_err());
    // Canonical materialization in progress refuses a private copy.
    rig.materialized.store(1, Ordering::SeqCst);
    assert!(executor.prepare(digest, RANK).is_err());
    rig.materialized.store(0, Ordering::SeqCst);
    assert!(executor.prepare(digest, RANK).is_ok());
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
}

/// Bodies other members delivered first under the selected parent's digest,
/// which does not cover the body, do not keep this member from executing the
/// parent's own body: a member's later bodies under a digest are not held, so
/// they cannot crowd the leader's out, a member's copy of a body already held
/// adds none, and the walk tries the held bodies in arrival order.
#[test]
fn a_validated_child_is_executed_though_other_bodies_came_first_under_its_digest() {
    let rig = rig();
    let accept = Arc::new(|_: &AppShardFrame| Ok(())) as AppRequestsRootCheck;
    let executor = executor(&rig, rig.clock.clone(), true, accept);
    let (frame, digest) = parent(&rig, 0);
    // Each member's faults differ from every other member's, so each holds
    // a body of its own.
    let bad = |round: u8, field: u8| {
        let mut bad = frame.clone();
        let header = bad.header.as_mut().unwrap();
        match field {
            0 => header.frame_number = 2 + u64::from(round),
            1 => header.parent_selector = vec![3 + round; 32],
            2 => header.rank = u64::from(round),
            _ => header.address = vec![4 + round; 32],
        }
        prost::Message::encode_to_vec(&bad)
    };
    for round in 0..3u8 {
        for field in 0..4 {
            rig.blocks.put_from(digest, bad(round, field), &[round]);
            assert!(executor.prepare(digest, RANK).is_err(), "fault {field}");
        }
    }
    assert_eq!(
        rig.blocks.candidates(&digest).len(),
        3,
        "one body per member"
    );
    // Another member's copy of a held body is not held again.
    rig.blocks.put_from(digest, bad(0, 0), b"relay");
    assert!(executor.prepare(digest, RANK).is_err());
    assert_eq!(rig.blocks.candidates(&digest).len(), 3);
    rig.blocks
        .put_from(digest, prost::Message::encode_to_vec(&frame), b"leader");
    assert_eq!(rig.blocks.candidates(&digest).len(), 4);
    assert!(
        executor.prepare(digest, RANK).is_ok(),
        "the leader's body held beside the others was never executed"
    );
}

#[test]
fn a_child_is_checked_against_the_private_parent_state() {
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let prepared = executor.prepare(digest, RANK).unwrap();
    let child = child_of(&rig, &prepared, digest);
    assert!((prepared.check)(&child).is_ok());
    // The canonical checks, one height behind, refuse it.
    assert!((canonical_check(&rig))(&child).is_err());
    // A child declaring another fee total is refused on the branch too.
    let mut changed = child.clone();
    changed.header.as_mut().unwrap().fee_total = 7u128.to_be_bytes().to_vec();
    assert_eq!(
        (prepared.check)(&changed).map_err(|(reason, _)| reason),
        Err("fee total differs")
    );
}

/// GLOBAL frames 0 through `through`, each with a distinct size and output.
fn hold_global_frames(rig: &Rig, through: u64) {
    for number in 0..=through {
        let txn = rig.clock.new_transaction(false).unwrap();
        rig.clock
            .put_global_clock_frame(
                &GlobalFrame {
                    header: Some(GlobalFrameHeader {
                        frame_number: number,
                        world_state_size: 1000 + number,
                        output: vec![number as u8; 516],
                        ..Default::default()
                    }),
                    requests: vec![],
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
    }
}

/// `frame` committed to the canonical shard clock, not executed.
fn commit_canonical_parent(rig: &Rig, frame: &AppShardFrame) {
    let header = frame.header.as_ref().unwrap();
    let selector = quil_crypto::poseidon::hash_bytes_to_32(&header.output)
        .unwrap()
        .to_vec();
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .stage_shard_clock_frame(&selector, frame, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .commit_shard_clock_frame(
            &rig.filter,
            header.frame_number,
            &selector,
            txn.as_ref(),
            false,
        )
        .unwrap();
    txn.commit().unwrap();
}

/// Execution judges a shard frame's rules by its GLOBAL anchor, which the
/// shard's leader picks among the GLOBAL frames its voters hold. A leader
/// anchoring below its parent's anchor reaches back to rules the chain has
/// left: from the config replay frame on, an owner's update signed before
/// it applies again. Voters refuse such a child, and one anchored at its
/// parent's anchor, on a private branch and on the canonical state alike,
/// and still vote for one anchored above the parent's anchor, as honest
/// leaders anchor (the cadence gate).
#[test]
fn a_child_anchored_below_its_parent_is_refused() {
    const PARENT_ANCHOR: u64 = 4;
    const FLOOR: &str = "not anchored above the parent frame's anchor";
    let rig = rig();
    hold_global_frames(&rig, 6);
    // The parent runs under the config replay rules; an anchor one below
    // it would not.
    quil_execution::config_replay::set_config_replay_frame_for_thread(Some(PARENT_ANCHOR));
    assert!(
        quil_execution::config_replay::config_replay_guarded_at(PARENT_ANCHOR)
            && !quil_execution::config_replay::config_replay_guarded_at(PARENT_ANCHOR - 1),
        "harness: the parent's anchor must be the first guarded frame"
    );
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&rig, PARENT_ANCHOR);
    offer(&rig, &frame);
    let prepared = executor.prepare(digest, RANK).unwrap();
    let anchored = |anchor: u64| {
        let mut child = child_of(&rig, &prepared, digest);
        child.header.as_mut().unwrap().global_frame_number = anchor;
        child
    };
    for anchor in [0, 1, PARENT_ANCHOR - 1, PARENT_ANCHOR] {
        let verdict = (prepared.check)(&anchored(anchor)).map_err(|(reason, _)| reason);
        eprintln!("REACH anchor-floor anchor {anchor}: {verdict:?}");
        assert_eq!(
            verdict,
            Err(FLOOR),
            "VULNERABLE: a voter passed a child anchored at {anchor}, not above its parent's \
             anchor {PARENT_ANCHOR}"
        );
    }
    for anchor in [PARENT_ANCHOR + 1, PARENT_ANCHOR + 2] {
        assert_eq!(
            (prepared.check)(&anchored(anchor)).map_err(|(reason, _)| reason),
            Ok(()),
            "a voter refused a child anchored at {anchor}, above its parent's anchor"
        );
    }
    let below = anchored(PARENT_ANCHOR - 1);
    let above = anchored(PARENT_ANCHOR + 1);
    drop(prepared);

    // The canonical state at the parent: the same floor.
    commit_canonical_parent(&rig, &frame);
    rig.materialized.store(1, Ordering::SeqCst);
    let canonical = canonical_check(&rig);
    assert_eq!(
        canonical(&below).map_err(|(reason, _)| reason),
        Err(FLOOR),
        "VULNERABLE: a voter on the canonical state passed a child anchored below its parent"
    );
    assert_ne!(
        canonical(&above).map_err(|(reason, _)| reason),
        Err(FLOOR),
        "a voter on the canonical state refused a child anchored above its parent"
    );
}

/// A member holding no header for the parent frame has no anchor floor to
/// judge a child by: the floor passes it (the other checks still judge it)
/// rather than nullify every view while the header is missing. Once the
/// member holds the header, the same child meets the floor.
#[test]
fn a_child_of_a_parent_without_a_held_header_passes_the_anchor_floor() {
    const PARENT_ANCHOR: u64 = 4;
    const FLOOR: &str = "not anchored above the parent frame's anchor";
    let rig = rig();
    hold_global_frames(&rig, 6);
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&rig, PARENT_ANCHOR);
    offer(&rig, &frame);
    let prepared = executor.prepare(digest, RANK).unwrap();
    let mut below = child_of(&rig, &prepared, digest);
    below.header.as_mut().unwrap().global_frame_number = PARENT_ANCHOR - 1;
    drop(prepared);

    // At the parent frame, without its header.
    rig.materialized.store(1, Ordering::SeqCst);
    let canonical = canonical_check(&rig);
    let verdict = canonical(&below).map_err(|(reason, _)| reason);
    eprintln!("REACH anchor-floor absent parent: {verdict:?}");
    assert_ne!(
        verdict,
        Err(FLOOR),
        "HALT: a voter without the parent frame's header refused a child by the anchor floor"
    );
    commit_canonical_parent(&rig, &frame);
    assert_eq!(
        canonical(&below).map_err(|(reason, _)| reason),
        Err(FLOOR),
        "harness: the child must meet the floor once the parent's header is held"
    );
}

/// The leader's cadence gate and the voters' floor are one rule: no child
/// anchors below its parent, and an anchored child of a frame past genesis
/// anchors above it. A child of genesis may share its anchor, and an
/// unanchored child of an unanchored parent passes, as leaders propose.
#[test]
fn the_anchor_floor_is_strict_past_genesis_for_an_anchored_child() {
    for (anchor, parent_frame, parent_anchor, under) in [
        (0, 1, 4, true),
        (3, 1, 4, true),
        (4, 1, 4, true),
        (5, 1, 4, false),
        (3, 0, 4, true),
        (4, 0, 4, false),
        (5, 0, 4, false),
        (0, 0, 0, false),
        (0, 1, 0, false),
        (1, 1, 0, false),
    ] {
        assert_eq!(
            under_anchor_floor(anchor, parent_frame, parent_anchor),
            under,
            "the anchor floor misjudged anchor {anchor} under parent frame {parent_frame} \
             anchored at {parent_anchor}"
        );
    }
}

/// A voter whose store fails to give the parent frame's header cannot tell
/// whether a child breaks the anchor floor or names another storage beacon:
/// it refuses the child while the read fails, naming the store, and votes for
/// it once the row reads. One damaged in place is refused alike.
/// Control: `QUIL_MUTATION_PARENT_HEADER_READ_ERROR_PASSES`.
#[test]
fn a_parent_header_the_store_fails_to_read_refuses_the_proposal() {
    use crate::cw_app_seams::RECORDS_UNREADABLE;
    let frames = committed_number();
    let member = frames.member();
    let check = canonical_check(&member);
    assert_eq!(check(&frames.parent), Ok(()), "setup: a sound child");
    let key = quil_store::encoding::clock_shard_frame_key(&member.filter, 1);
    let refused = |fault: &str| {
        for view in ["first", "second"] {
            let (reason, detail) = check(&frames.parent)
                .expect_err(&format!("FLOOR-SKIPPED: {fault}, {view} view: it passed"));
            assert_eq!(reason, RECORDS_UNREADABLE, "{detail}");
            assert!(
                detail.contains("frame 2, parent frame header")
                    && detail.contains(crate::frame_validator::STORE_READ_FAILED),
                "{detail}"
            );
        }
    };
    let unreadable = quil_store::testing::UnreadableValue::new(&member.db.inner(), &key);
    refused("a failed read");
    unreadable.repair();
    assert_eq!(check(&frames.parent), Ok(()), "the header reads again");
    let held = member.db.inner().get(&key).unwrap().expect("a stored row");
    member.db.inner().put(&key, [0xff; 16]).unwrap();
    refused("a damaged row");
    member.db.inner().put(&key, &held).unwrap();
    assert_eq!(check(&frames.parent), Ok(()), "the row is sound again");
}

/// A member of [`committed_number`] whose shard holds two vertices, a frame
/// that declares its root, and what damages that root.
fn over_a_held_root(
    frames: &CommittedNumber,
) -> (
    Arc<Rig>,
    AppShardFrame,
    impl Fn() -> crate::test_damage::UnreadRoot,
) {
    let member = frames.member();
    let app: [u8; 32] = member.filter[..32].try_into().unwrap();
    let crdt = member.manager.crdt();
    for key in [0x01, 0x81] {
        let vertex = quil_hypergraph::addressing::Location {
            app_address: app,
            data_address: [key; 32],
        };
        crdt.add_vertex(&vertex, &[key; 48]).unwrap();
    }
    crdt.commit(2).unwrap();
    let mut honest = frames.parent.clone();
    let header = honest.header.as_mut().unwrap();
    header.state_roots[0] = crdt.sub_shard_commitment_for_filter("vertex", "adds", &member.filter);
    assert_ne!(header.state_roots[0], vec![0; 32], "setup: a root is held");
    header.output = proposal_output(header);
    let db = member.db.inner();
    let damage = move || {
        crate::test_damage::UnreadRoot::new(db.clone(), &app, quil_forest::Phase::VertexAdds)
    };
    (member, honest, damage)
}

/// A root this voter cannot read is no zero root: a proposal that declares
/// zero for it is refused, as is the honest one, until the root reads. Each
/// refusal counts to the member's recovery from a state unlike the others'.
/// Control: `QUIL_MUTATION_UNREAD_ROOT_IS_ZERO`.
#[test]
fn a_zero_root_does_not_stand_for_one_that_cannot_be_read() {
    use crate::cw_app_seams::{PRE_STATE_DIFFERS, RECORDS_UNREADABLE};
    let frames = committed_number();
    let (member, honest, damage) = over_a_held_root(&frames);
    let mismatches = Arc::new(AtomicU64::new(0));
    let check = build_requests_root_check(
        member.manager.clone(),
        Arc::new(quil_tries::ShaInclusionProver),
        member.manager.crdt(),
        member.filter.clone(),
        member.materialized.clone(),
        member.outflows.clone(),
        member.clock.clone(),
        member.filter.clone(),
        None,
        Some(mismatches.clone()),
    );
    let zero = &frames.parent;
    let judged = |frame: &AppShardFrame| check(frame).map_err(|(reason, _)| reason);
    assert_eq!(judged(&honest), Ok(()), "setup");
    assert_eq!(judged(zero), Err(PRE_STATE_DIFFERS), "setup");
    assert_eq!(mismatches.swap(0, Ordering::SeqCst), 1, "setup");
    let unread = damage();
    assert_eq!(
        judged(zero),
        Err(RECORDS_UNREADABLE),
        "ZERO-ROOT: a declared zero root stood for one the store does not give"
    );
    let (reason, detail) = check(&honest).expect_err("no root to check it against");
    assert_eq!(reason, RECORDS_UNREADABLE, "{detail}");
    assert!(
        detail.contains(crate::frame_validator::STORE_READ_FAILED)
            && detail.contains("move the worker store's directory aside"),
        "{detail}"
    );
    assert_eq!(
        mismatches.load(Ordering::SeqCst),
        2,
        "each refusal counts to the member's recovery"
    );
    unread.mend();
    assert_eq!(judged(&honest), Ok(()), "ROOT-STICKS: the row reads");
    assert_eq!(judged(zero), Err(PRE_STATE_DIFFERS));
}

/// A voter whose store fails says so once for its shard, whichever leaders
/// propose, with what an operator can do, and says when it votes again: by the
/// check of the proposal and, where parents execute privately, by the read of
/// the materialized tip before it.
/// Controls: `QUIL_MUTATION_STORE_FAULT_WARNS_PER_LEADER`,
/// `QUIL_MUTATION_STORE_FAULT_END_UNSAID`.
#[test]
fn a_store_fault_is_warned_once_for_its_shard_and_its_end_is_told() {
    use quil_cw_consensus::adapters::GlobalProposer as _;
    let frames = committed_number();
    let (member, honest, damage) = over_a_held_root(&frames);
    let led = leader(&member, member.clock.clone());
    let by_check = seam_without_parents(validator(), &member, led);
    by_check.note_frame(app_frame_digest(&frames.tip).unwrap(), 1);
    let (_, by_tip) = voter_over(&member, valid());
    let digest = offer(&member, &honest);
    for (voter, cause) in [
        (&by_check, "this node's store failed to give a record"),
        (&by_tip, "this node's materialized tip is unreadable"),
    ] {
        let ask = |leader: u8| {
            let context = quil_cw_consensus::adapters::ProposalContext {
                epoch: 0,
                view: RANK + 1,
                parent_view: RANK,
                parent: app_frame_digest(&frames.tip).unwrap(),
                leader: Some([leader; 32]),
            };
            voter
                .verify_or_defer(
                    context,
                    digest,
                    Some(prost::Message::encode_to_vec(&honest)),
                )
                .ok()
        };
        let unread = damage();
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let installed = logs.install();
        for leader in 1..=3 {
            assert_eq!(ask(leader), Some(false), "{cause}: leader {leader}");
        }
        let warned = logs.lines_with("refused to vote for a shard proposal");
        assert_eq!(warned.len(), 1, "one line for the shard: {warned:?}");
        for part in [
            " WARN ",
            &hex::encode(&member.filter),
            cause,
            "check this node's disk",
            "move the worker store's directory aside",
        ] {
            assert!(warned[0].contains(part), "no {part:?} in {}", warned[0]);
        }
        unread.mend();
        for _ in 0..2 {
            assert_eq!(ask(4), Some(true), "VOTE-STICKS: {cause}");
        }
        let told = logs.lines_with("voting on shard proposals resumes");
        assert_eq!(told.len(), 1, "the end is told once: {told:?}");
        drop(installed);
    }
}

/// A registry whose one prover, this node, is active on the shard.
fn one_active_prover(rig: &Rig) -> Arc<crate::test_support::TestProverRegistry> {
    use quil_types::consensus::{ProverAllocationInfo, ProverInfo, ProverStatus};
    let allocation = ProverAllocationInfo {
        status: ProverStatus::Active,
        confirmation_filter: rig.filter.clone(),
        rejection_filter: Vec::new(),
        join_frame_number: 0,
        leave_frame_number: 0,
        pause_frame_number: 0,
        resume_frame_number: 0,
        kick_frame_number: 0,
        join_confirm_frame_number: 0,
        join_reject_frame_number: 0,
        leave_confirm_frame_number: 0,
        leave_reject_frame_number: 0,
        last_active_frame_number: 0,
        last_signed_frame_number: 0,
        epoch: 0,
        ring: 0,
        vertex_address: Vec::new(),
    };
    Arc::new(crate::test_support::TestProverRegistry::with_prover(
        ProverInfo {
            public_key: Vec::new(),
            address: vec![1; 32],
            status: ProverStatus::Active,
            kick_frame_number: 0,
            allocations: vec![allocation],
            available_storage: 0,
            seniority: 0,
            delegate_address: Vec::new(),
        },
    ))
}

/// The leader's cadence gate is the voters' floor: a leader whose GLOBAL
/// store yields no frame (anchor 0) declines to extend an anchored parent,
/// a frame its committee would refuse, and proposes once it anchors above
/// the parent's anchor.
#[test]
fn a_leader_extends_an_anchored_parent_only_from_above_its_anchor() {
    use quil_consensus::leader_provider::LeaderProvider as _;
    const PARENT_ANCHOR: u64 = 4;
    let rig = rig();
    let (frame, _) = parent(&rig, PARENT_ANCHOR);
    commit_canonical_parent(&rig, &frame);
    rig.materialized.store(1, Ordering::SeqCst);
    let held = rig.clock.get_latest_shard_clock_frame(&rig.filter).unwrap();
    assert_eq!(
        held.header.map(|h| (h.frame_number, h.global_frame_number)),
        Some((1, PARENT_ANCHOR)),
        "harness: the leader's shard head must be the anchored parent"
    );
    let registry = one_active_prover(&rig);
    let parent_id: quil_consensus::models::Identity =
        quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output)
            .unwrap()
            .to_vec();
    let propose_at = |anchor: u64| {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let store = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        if anchor > 0 {
            put_global(&store, anchor);
        }
        let resolved = crate::app_engine::resolve_global_anchor(&*store).unwrap().0;
        assert_eq!(
            resolved, anchor,
            "harness: the proposal anchors where the test says"
        );
        let led = leader_with(&rig, store, registry.clone());
        led.prove_next_state(RANK + 1, &rig.filter, 1, &parent_id)
    };
    let declined = match propose_at(0) {
        Ok(_) => panic!(
            "VULNERABLE: a leader without a GLOBAL anchor proposed a child of a parent anchored \
             at {PARENT_ANCHOR}"
        ),
        Err(error) => error.to_string(),
    };
    eprintln!("REACH anchor-floor leader at anchor 0: {declined}");
    assert!(
        declined.contains("cadence gate"),
        "VULNERABLE: a leader without a GLOBAL anchor reached past the cadence gate under a \
         parent anchored at {PARENT_ANCHOR}: {declined}"
    );
    let proposed = propose_at(PARENT_ANCHOR + 1)
        .map(|state| state.state.global_frame_number)
        .map_err(|error| error.to_string());
    assert_eq!(
        proposed,
        Ok(PARENT_ANCHOR + 1),
        "HALT: a leader anchored above its parent's anchor did not propose"
    );
}

/// A leader whose store does not give a root of the shard has no state to
/// build on: it lets its view go, and proposes again once the row reads.
#[test]
fn a_leader_does_not_propose_over_a_root_it_cannot_read() {
    use quil_consensus::leader_provider::LeaderProvider as _;
    let rig = rig();
    let app: [u8; 32] = rig.filter[..32].try_into().unwrap();
    let crdt = rig.manager.crdt();
    for key in [0x01, 0x81] {
        let vertex = quil_hypergraph::addressing::Location {
            app_address: app,
            data_address: [key; 32],
        };
        crdt.add_vertex(&vertex, &[key; 48]).unwrap();
    }
    crdt.commit(1).unwrap();
    let committed = crdt.sub_shard_commitment_for_filter("vertex", "adds", &rig.filter);
    let (frame, _) = parent(&rig, 0);
    commit_canonical_parent(&rig, &frame);
    rig.materialized.store(1, Ordering::SeqCst);
    let parent_id: quil_consensus::models::Identity =
        quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output)
            .unwrap()
            .to_vec();
    let registry = one_active_prover(&rig);
    let propose = || {
        leader_with(&rig, rig.clock.clone(), registry.clone())
            .prove_next_state(RANK + 1, &rig.filter, 1, &parent_id)
            .map(|state| state.state.state_roots)
    };
    let healthy = propose().expect("harness: the leader proposes over a store that reads");
    assert_eq!(
        healthy,
        [committed, vec![0; 32], vec![0; 32], vec![0; 32]],
        "the committed root, and three phases without one"
    );

    let unread =
        crate::test_damage::UnreadRoot::new(rig.db.inner(), &app, quil_forest::Phase::VertexAdds);
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _installed = logs.install();
    for turn in ["first", "second"] {
        let proposed = propose();
        assert!(
            matches!(proposed, Err(QuilError::NoVote(_))),
            "ZERO-ROOT: the {turn} turn proposed {proposed:?}"
        );
    }
    let named = logs.lines_with(crate::app_engine::PARENT_ROOTS);
    assert_eq!(named.len(), 1, "ROOT-SILENT: one line for both turns");
    for part in [
        " WARN ",
        &hex::encode(&rig.filter),
        "frame=2",
        "cannot be read",
        "if it stays: stop the node, move the worker store's directory aside",
    ] {
        assert!(named[0].contains(part), "no {part:?} in {}", named[0]);
    }
    unread.mend();
    assert_eq!(
        propose().expect("ROOT-STICKS: the row reads"),
        healthy,
        "the proposal is what it was"
    );
    let named = logs.lines_with(crate::app_engine::PARENT_ROOTS);
    assert_eq!(named.len(), 2, "one more line, for the end: {named:?}");
    assert!(
        named[1].contains("succeeded after failures"),
        "{}",
        named[1]
    );
}

/// A proposer without replicas seeds its store before its storage proof. A
/// seed that waits for GLOBAL's view of the shard is no failure and is told
/// once; a store of its own that cannot be read is a failure.
#[test]
fn a_proposers_seed_tells_a_wait_for_global_from_a_failure() {
    use quil_consensus::leader_provider::LeaderProvider as _;
    const WAITS: &str = "this shard's seed waits";
    const FAILED: &str = "copy of the shard's data into the worker's own store failed";
    let _policy = HandoffPolicy::install();
    for (case, damaged) in [("wait", false), ("damaged", true)] {
        let rig = rig();
        let (frame, _) = parent(&rig, 4);
        commit_canonical_parent(&rig, &frame);
        rig.materialized.store(1, Ordering::SeqCst);
        put_global(&rig.clock, 5);
        let parent_id: quil_consensus::models::Identity =
            quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output)
                .unwrap()
                .to_vec();
        let mut led = leader_with(&rig, rig.clock.clone(), one_active_prover(&rig));
        let provider = Arc::get_mut(&mut led).unwrap();
        provider.kv_db = Some(rig.db.clone());
        provider.storage_source_hypergraph = Some(Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(quil_hypergraph::testing::StubProver),
        )));
        if damaged {
            let cursor = quil_store::encoding::consensus_materialized_cursor_key(&rig.filter);
            rig.db.inner().put(cursor, b"bad").unwrap();
        } else {
            // GLOBAL state that no frame has committed to yet.
            provider.global_hypergraph =
                Some(crate::app_handoff::successor_tests::global_state().0);
        }
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let installed = logs.install();
        for _ in 0..2 {
            led.prove_next_state(RANK + 1, &rig.filter, 1, &parent_id)
                .unwrap_or_else(|error| panic!("harness: {case}: no proposal: {error}"));
        }
        drop(installed);
        let (waits, failures) = (logs.lines_with(WAITS), logs.lines_with(FAILED));
        let (told, silent) = if damaged {
            (&failures, &waits)
        } else {
            (&waits, &failures)
        };
        let level = if damaged { " WARN " } else { " INFO " };
        assert!(
            told.len() == 1 && told[0].contains(level) && silent.is_empty(),
            "PROPOSER-SEED-MISREPORTED: {case}: waits {waits:?}, failures {failures:?}"
        );
    }
}

/// A committee handoff policy, the one before it back once dropped.
struct HandoffPolicy(Option<quil_types::consensus::CommitteeHandoffPolicy>);

impl HandoffPolicy {
    fn install() -> Self {
        use quil_types::consensus as rules;
        let before = Self(rules::committee_handoff_policy());
        rules::set_committee_handoff_policy(Some(rules::CommitteeHandoffPolicy {
            activation_frame: 0,
            chain_id: [7; 32],
            legacy_history: rules::LegacyHistory::Migrate,
            membership_boundary_frame: u64::MAX,
            first_session_boundary_frame: u64::MAX,
        }));
        before
    }
}

impl Drop for HandoffPolicy {
    fn drop(&mut self) {
        quil_types::consensus::set_committee_handoff_policy(self.0);
    }
}

/// Commits a vertex the first time a proposal asks for its fee, which is after
/// it has read its parent's roots.
struct CommitsMeanwhile {
    fees: crate::fees::InMemoryDynamicFeeManager,
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    vertex: std::sync::Mutex<Option<quil_hypergraph::addressing::Location>>,
}

impl CommitsMeanwhile {
    fn commit(&self) {
        if let Some(vertex) = self.vertex.lock().unwrap().take() {
            self.crdt.add_vertex(&vertex, &[7; 48]).unwrap();
            self.crdt.commit(2).unwrap();
        }
    }
}

impl quil_types::consensus::DynamicFeeManager for CommitsMeanwhile {
    fn add_frame_fee_vote(&self, filter: &[u8], frame: u64, vote: u64) -> Result<()> {
        self.fees.add_frame_fee_vote(filter, frame, vote)
    }
    fn get_next_fee_multiplier(&self, filter: &[u8]) -> Result<u64> {
        self.commit();
        self.fees.get_next_fee_multiplier(filter)
    }
    fn get_vote_history(&self, filter: &[u8]) -> Result<Vec<u64>> {
        self.commit();
        self.fees.get_vote_history(filter)
    }
    fn get_average_window_size(&self, filter: &[u8]) -> Result<usize> {
        self.commit();
        self.fees.get_average_window_size(filter)
    }
    fn prune_old_data(&self, max_age: u64) -> Result<()> {
        self.fees.prune_old_data(max_age)
    }
    fn rewind_to_frame(&self, filter: &[u8], frame: u64) -> Result<usize> {
        self.fees.rewind_to_frame(filter, frame)
    }
}

/// A snapshot is published under a proposal's root only while the shard still
/// has that root; the proposal states what it read either way.
#[test]
fn a_leader_publishes_no_snapshot_of_a_shard_that_moved_on() {
    use quil_consensus::leader_provider::LeaderProvider as _;
    let rig = rig();
    let crdt = rig.manager.crdt();
    let vertex = |key: u8| quil_hypergraph::addressing::Location {
        app_address: rig.filter[..32].try_into().unwrap(),
        data_address: [key; 32],
    };
    crdt.add_vertex(&vertex(0x01), &[1; 48]).unwrap();
    crdt.commit(1).unwrap();
    let root = || crdt.sub_shard_commitment_for_filter("vertex", "adds", &rig.filter);
    let before = root();
    let (frame, _) = parent(&rig, 0);
    commit_canonical_parent(&rig, &frame);
    rig.materialized.store(1, Ordering::SeqCst);
    let parent_id: quil_consensus::models::Identity =
        quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output)
            .unwrap()
            .to_vec();
    let fees = Arc::new(CommitsMeanwhile {
        fees: crate::fees::InMemoryDynamicFeeManager::new(10),
        crdt: crdt.clone(),
        vertex: std::sync::Mutex::new(Some(vertex(0x81))),
    });
    let leader = leader_with_fees(&rig, rig.clock.clone(), one_active_prover(&rig), fees);
    let propose = || {
        let state = leader.prove_next_state(RANK + 1, &rig.filter, 1, &parent_id);
        state.unwrap().state.state_roots[0].clone()
    };

    assert_eq!(propose(), before, "the roots the proposal read");
    let after = root();
    assert_ne!(after, before, "harness: nothing was committed meanwhile");
    assert!(
        crdt.acquire_snapshot(&before).is_none(),
        "NEWER-DATA: a snapshot of the new state under the old root"
    );
    assert!(crdt.acquire_snapshot(&after).is_none());

    assert_eq!(propose(), after);
    assert!(
        crdt.acquire_snapshot(&after).is_some(),
        "NO-SNAPSHOT: the shard has the root the proposal states"
    );
}

/// Snapshots skipped because a commit runs are told in one line for the
/// shard, not one a proposal, and a later line counts those in between.
#[test]
fn snapshots_skipped_for_a_running_commit_are_counted_in_one_line() {
    use quil_consensus::leader_provider::LeaderProvider as _;
    let rig = rig();
    let crdt = rig.manager.crdt();
    let vertex = quil_hypergraph::addressing::Location {
        app_address: rig.filter[..32].try_into().unwrap(),
        data_address: [1; 32],
    };
    crdt.add_vertex(&vertex, &[1; 48]).unwrap();
    crdt.commit(1).unwrap();
    let (frame, _) = parent(&rig, 0);
    commit_canonical_parent(&rig, &frame);
    rig.materialized.store(1, Ordering::SeqCst);
    let parent_id: quil_consensus::models::Identity =
        quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output)
            .unwrap()
            .to_vec();
    let leader = leader_with(&rig, rig.clock.clone(), one_active_prover(&rig));
    let propose = || {
        let state = leader.prove_next_state(RANK + 1, &rig.filter, 1, &parent_id);
        state.unwrap().state.state_roots[0].clone()
    };
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let installed = logs.install();
    let told = || logs.lines_with("published no snapshot of their shard root");

    let root = {
        let _commit = crdt.hold_commit_lock();
        for _ in 0..2 {
            propose();
        }
        propose()
    };
    assert!(crdt.acquire_snapshot(&root).is_none(), "harness: published");
    let lines = told();
    assert_eq!(lines.len(), 1, "BUSY-UNTOLD: {lines:?}");
    let filter = format!("filter={}", hex::encode(&rig.filter));
    for field in ["skipped=1", filter.as_str(), "sync client"] {
        assert!(
            lines[0].contains(field),
            "BUSY-FIELDS: {field} in {lines:?}"
        );
    }
    let later = std::time::Instant::now() + crate::bounded_warn::WARN_REPEAT;
    assert_eq!(
        crate::bounded_warn::due_at(crate::app_engine::SNAPSHOT_BUSY, &rig.filter, &[], later),
        Some(3),
        "BUSY-UNCOUNTED: a later skip tells of the two in between too"
    );

    propose();
    assert!(crdt.acquire_snapshot(&root).is_some(), "the lock is free");
    assert_eq!(told().len(), 1, "a published snapshot is no skip");
    drop(installed);
}

/// The hash storage proofs and the named storage beacon rule on this thread,
/// off again once dropped.
struct BeaconEpoch;

impl BeaconEpoch {
    fn from(epoch: u64) -> Self {
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        quil_types::consensus::set_named_storage_beacon_epoch_for_thread(Some(epoch));
        Self
    }
}

impl Drop for BeaconEpoch {
    fn drop(&mut self) {
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        quil_types::consensus::set_named_storage_beacon_epoch_for_thread(None);
    }
}

/// `frame` executed by this member, with nothing in it: the canonical tip,
/// and the records its child's header repeats.
fn execute_empty(rig: &Rig, frame: &AppShardFrame) {
    let number = frame.header.as_ref().unwrap().frame_number;
    let (outflows, clock) = (rig.outflows.as_ref(), rig.clock.as_ref());
    record_fee_total(outflows, clock, &rig.filter, number, 0);
    record_frame_settlements(outflows, clock, &rig.filter, number, &[]);
    record_frame_accumulator(outflows, clock, &rig.filter, number, &[]);
    record_frame_spends(outflows, clock, &rig.filter, number, &[]);
    materialize(rig, frame);
}

/// From the named storage beacon epoch a voter refuses a frame whose storage
/// root names another beacon than its parent's anchor fixes, over a private
/// parent and on the canonical state alike. It votes for the named one and
/// for a frame without a root, and before the epoch, or without the parent's
/// header or anchor, for what it voted for before.
#[test]
fn a_storage_root_for_another_beacon_than_the_parent_fixes_is_refused() {
    const OTHER: &str = "storage root names another beacon than the parent fixes";
    const ANCHOR: u64 = 6;
    let rig = rig();
    hold_global_frames(&rig, 12);
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let reason = |verdict: std::result::Result<(), crate::cw_app_seams::CheckRefusal>| {
        verdict.map_err(|(reason, _)| reason)
    };
    let committing = |child: &AppShardFrame, beacon: Option<u64>| {
        let mut child = child.clone();
        child.header.as_mut().unwrap().storage_attestation_root = beacon
            .map(|beacon| storage_seat::encode_commitment(&[0x11; 32], beacon))
            .unwrap_or_default();
        child
    };
    let judge = |check: &AppRequestsRootCheck, child: &AppShardFrame, path: &str| {
        {
            let _active = BeaconEpoch::from(0);
            for beacon in [6, 8, 10, 11] {
                assert_eq!(
                    reason(check(&committing(child, Some(beacon)))),
                    Err(OTHER),
                    "other_beacon_voted: {path}, beacon {beacon}, the parent's anchor is 4"
                );
            }
            for beacon in [Some(9), None] {
                assert_eq!(
                    reason(check(&committing(child, beacon))),
                    Ok(()),
                    "honest_root_refused: {path}, beacon {beacon:?}"
                );
            }
        }
        // Unset, and in the epoch before it.
        for epoch in [u64::MAX, 1] {
            let _inactive = BeaconEpoch::from(epoch);
            for beacon in [Some(6), Some(9), Some(10), None] {
                assert_eq!(
                    reason(check(&committing(child, beacon))),
                    Ok(()),
                    "rule_before_epoch: {path}, epoch {epoch}, beacon {beacon:?}"
                );
            }
        }
    };

    let (frame, digest) = parent(&rig, 4);
    offer(&rig, &frame);
    let prepared = executor.prepare(digest, RANK).unwrap();
    let child = child_with(&rig, &prepared, digest, RANK + 1, ANCHOR, &[]);
    judge(&prepared.check, &child, "private parent");
    drop(prepared);

    // At the parent frame without its header: no rule, as for the floor.
    rig.materialized.store(1, Ordering::SeqCst);
    let canonical = canonical_check(&rig);
    let active = BeaconEpoch::from(0);
    assert_ne!(
        reason(canonical(&committing(&child, Some(10)))),
        Err(OTHER),
        "HALT: a voter without the parent's header refused its child by the rule"
    );
    drop(active);
    execute_empty(&rig, &frame);
    judge(&canonical, &child, "canonical state");

    // A parent without an anchor fixes no beacon.
    let (mut unanchored, _) = parent(&rig, 0);
    unanchored.header.as_mut().unwrap().output = vec![8; 32];
    commit_canonical_parent(&rig, &unanchored);
    let _active = BeaconEpoch::from(0);
    for beacon in [6, 10] {
        assert_eq!(
            reason(canonical(&committing(&child, Some(beacon)))),
            Ok(()),
            "a parent without an anchor fixed a beacon"
        );
    }
}

/// A leader with a sealed seat and its voter agree on every frame of a run
/// at an uneven GLOBAL pace, so no view is lost to the beacon rule: the root
/// names the beacon the parent fixes, or, where a pause left the anchor past
/// it, the frame commits none and is voted all the same.
#[test]
fn a_leader_past_the_named_beacon_commits_no_root_and_gets_the_votes() {
    use quil_consensus::leader_provider::LeaderProvider as _;
    use quil_crypto::storage_proof::{MerkleTree, Tree, CAP_HEIGHT, NODE_BYTES};
    use quil_types::consensus::{ProverAllocationInfo, ProverInfo, ProverStatus};
    let _active = BeaconEpoch::from(0);
    let rig = rig();
    let registry = Arc::new(crate::test_support::TestProverRegistry::with_prover(
        ProverInfo {
            public_key: Vec::new(),
            address: vec![1; 32],
            status: ProverStatus::Active,
            kick_frame_number: 0,
            allocations: vec![ProverAllocationInfo {
                status: ProverStatus::Active,
                confirmation_filter: rig.filter.clone(),
                rejection_filter: Vec::new(),
                join_frame_number: 0,
                leave_frame_number: 0,
                pause_frame_number: 0,
                resume_frame_number: 0,
                kick_frame_number: 0,
                join_confirm_frame_number: 0,
                join_reject_frame_number: 0,
                leave_confirm_frame_number: 0,
                leave_reject_frame_number: 0,
                last_active_frame_number: 0,
                last_signed_frame_number: 0,
                epoch: 0,
                ring: 0,
                vertex_address: Vec::new(),
            }],
            available_storage: 0,
            seniority: 0,
            delegate_address: Vec::new(),
        },
    ));
    let prefix = vec![0u32];
    registry.set_storage_seat_slot(
        &[1; 32],
        &rig.filter,
        quil_types::consensus::StorageSeatSlot {
            epoch: 0,
            leaves: vec![prefix.clone()],
            registered_at: 1,
            sealed_at: Some(1),
            frames: 0,
            accumulator: [0; 32],
            chained: vec![],
            open: true,
        },
    );
    // One replica, of canonical nodes (every element below 2^30).
    let nodes: Vec<u8> = (0..(64 * NODE_BYTES / 4) as u32)
        .flat_map(|word| word.wrapping_mul(7).to_le_bytes())
        .collect();
    let tree = MerkleTree::from_nodes(&nodes).unwrap();
    let mut registered = vec![0; 2 * NODE_BYTES];
    registered.extend_from_slice(&tree.commitment(Tree::Replica));
    quil_store::replica_store::ReplicaStore::new(rig.db.clone())
        .put_hash(
            0,
            &quil_execution::global_intrinsic::leaf_id_bytes(&rig.filter, &prefix),
            &nodes,
            &tree.cap(CAP_HEIGHT).to_bytes(),
            &registered,
        )
        .unwrap();

    let (mut tip, _) = parent(&rig, 4);
    execute_empty(&rig, &tip);
    let voter = canonical_check(&rig);
    let mut roots = Vec::new();
    // The leader's GLOBAL head at each frame; it anchors 4 below. The fourth
    // comes after a pause, and the frames after it name beacons again.
    for (view, head) in [9u64, 11, 15, 22, 23, 26].into_iter().enumerate() {
        hold_global_frames(&rig, head);
        let above = tip.header.as_ref().unwrap();
        let parent_id: quil_consensus::models::Identity =
            quil_crypto::poseidon::hash_bytes_to_32(&above.output)
                .unwrap()
                .to_vec();
        let (number, parent_anchor) = (above.frame_number, above.global_frame_number);
        let mut led = leader_with(&rig, rig.clock.clone(), registry.clone());
        Arc::get_mut(&mut led).unwrap().kv_db = Some(rig.db.clone());
        let state = led
            .prove_next_state(RANK + 1 + view as u64, &rig.filter, number, &parent_id)
            .unwrap();
        let frame = crate::cw_app_seams::app_frame_from_state(&state, vec![], vec![]);
        let header = frame.header.as_ref().unwrap();
        let anchor = header.global_frame_number;
        assert_eq!(
            (header.frame_number, anchor),
            (number + 1, head - 4),
            "harness: the leader extends the tip at its head's anchor"
        );
        let beacon = storage_seat::decode_commitment(&header.storage_attestation_root)
            .map(|(_, beacon)| beacon);
        assert_eq!(
            voter(&frame).map_err(|(reason, _)| reason),
            Ok(()),
            "view_lost: GLOBAL head {head}, parent anchor {parent_anchor}, beacon {beacon:?}"
        );
        let named = storage_seat::named_beacon(parent_anchor);
        assert_eq!(
            beacon,
            (named >= anchor).then_some(named),
            "GLOBAL head {head}, parent anchor {parent_anchor}"
        );
        assert_eq!(
            header.storage_attestation_root.is_empty(),
            beacon.is_none(),
            "a frame without a usable beacon commits nothing"
        );
        roots.push(beacon);
        execute_empty(&rig, &frame);
        tip = frame;
    }
    assert_eq!(
        roots,
        [Some(9), Some(10), Some(12), None, Some(23), Some(24)],
        "harness: one frame of the run is past its named beacon"
    );
}

#[test]
fn a_thread_worker_parent_reads_global_frames_through_a_bounded_anchor() {
    let mut rig = rig();
    // The master's clock holds GLOBAL frames; the worker's engines read it.
    let master_db = quil_store::RocksDb::open_in_memory().unwrap();
    let master = Arc::new(quil_store::RocksClockStore::new(master_db.inner()));
    for number in 0..=5u64 {
        let txn = master.new_transaction(false).unwrap();
        master
            .put_global_clock_frame(
                &GlobalFrame {
                    header: Some(GlobalFrameHeader {
                        frame_number: number,
                        world_state_size: 1000 + number,
                        output: vec![number as u8; 516],
                        ..Default::default()
                    }),
                    requests: vec![],
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
    }
    let manager = Arc::try_unwrap(rig.manager).ok().unwrap();
    rig.manager = Arc::new(manager.with_global_clock_store(master.clone()).unwrap());
    let executor = executor(
        &rig,
        master.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&rig, 3);
    offer(&rig, &frame);
    let master_sequence = master_db.inner().latest_sequence_number();
    let prepared = executor.prepare(digest, RANK).unwrap();
    assert_eq!(cursor(&prepared.crdt, &rig.filter), Some(1));
    assert_eq!(master_db.inner().latest_sequence_number(), master_sequence);
    assert_eq!(cursor(&rig.manager.crdt(), &rig.filter), None);
}

#[test]
fn a_private_session_parent_reads_as_the_committed_checkpoint_it_will_become() {
    use quil_cw_consensus::adapters::ProposalContext;
    use quil_cw_consensus::handoff::Session;
    use quil_execution::global_intrinsic::handoff;
    use quil_types::crypto::Signer as _;
    let rig = rig();
    // A committee session over this shard, authorized in GLOBAL state.
    let global_db = quil_store::RocksDb::open_in_memory().unwrap();
    let global = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        Arc::new(quil_store::RocksHypergraphStore::new(global_db.inner())),
        Arc::new(quil_hypergraph::testing::StubProver),
    ));
    global.set_forest(quil_forest::Forest::with_namespace(
        global_db.inner(),
        quil_store::FOREST_NAMESPACE,
    ));
    let state = quil_execution::hypergraph_state::HypergraphState::new(global.clone());
    let commit = |frame: u64| {
        state.commit().unwrap();
        state.abort();
        global
            .commit_with_global_cursor(
                frame,
                &quil_store::encoding::global_materialized_cursor_key(),
            )
            .unwrap();
    };
    let mut members: Vec<Vec<u8>> = (0..3)
        .map(|_| quil_crypto::FalconSigner::generate().public_key().to_vec())
        .collect();
    members.sort();
    let session = Session {
        chain_id: [7; 32],
        filter: rig.filter.clone(),
        generation: 1,
        genesis: genesis(),
        base_frame: 0,
        authorization: [0; 32],
        members,
    };
    commit(1);
    handoff::initialize(&state, 2, &session).unwrap();
    commit(2);
    let source = crate::app_handoff::ParentSource::new(
        session.clone(),
        global,
        rig.manager.crdt(),
        rig.clock.clone(),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(true)),
    )
    .unwrap();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let context = ProposalContext {
        epoch: 1,
        view: RANK + 1,
        parent_view: RANK,
        parent: digest,
        leader: None,
    };
    let committed = source.reader();
    assert!(
        committed(context).is_err(),
        "the parent is not materialized yet"
    );
    let prepared = executor.prepare(digest, RANK).unwrap();
    let private = source.read_private(context, &prepared).unwrap();
    assert_eq!(
        (private.checkpoint.frame, private.checkpoint.view),
        (1, RANK)
    );
    assert_eq!(private.checkpoint.digest, digest.0);
    // A different selection is refused.
    let other = ProposalContext {
        parent_view: RANK - 1,
        ..context
    };
    assert!(source.read_private(other, &prepared).is_err());
    // Finalize and materialize the same parent canonically: the committed
    // reader then returns exactly the privately derived checkpoint.
    let selector = quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output)
        .unwrap()
        .to_vec();
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .stage_shard_clock_frame(&selector, &frame, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .commit_shard_clock_frame(&rig.filter, 1, &selector, txn.as_ref(), false)
        .unwrap();
    txn.commit().unwrap();
    materialize_app_shard_requests(
        rig.manager.as_ref(),
        &frame.requests,
        1,
        0,
        0,
        0,
        &rig.filter,
        0,
    )
    .unwrap();
    let canonical = committed(context).unwrap();
    assert_eq!(canonical.checkpoint, private.checkpoint);
    assert_eq!(canonical.closing_request, private.closing_request);
}

/// While a regular node's verified GLOBAL sync installs its chunks, a
/// member still reads its committee's parent, as it does to vote: the
/// session authorization comes from the committed GLOBAL view from before
/// the sync, not a refusal that leaves the parent unavailable.
#[test]
fn a_member_reads_its_parent_while_a_global_sync_installs() {
    use crate::app_handoff::successor_tests::{
        commit, global_archive, global_state, global_sync_plan,
    };
    use quil_cw_consensus::adapters::ProposalContext;
    use quil_cw_consensus::handoff::Session;
    use quil_execution::global_intrinsic::handoff;
    use quil_types::crypto::Signer as _;
    let rig = rig();
    let (global, state) = global_state();
    let mut members: Vec<Vec<u8>> = (0..3)
        .map(|_| quil_crypto::FalconSigner::generate().public_key().to_vec())
        .collect();
    members.sort();
    let session = Session {
        chain_id: [7; 32],
        filter: rig.filter.clone(),
        generation: 1,
        genesis: genesis(),
        base_frame: 0,
        authorization: [0; 32],
        members,
    };
    commit(&global, &state, 1);
    handoff::initialize(&state, 2, &session).unwrap();
    commit(&global, &state, 2);
    let source = crate::app_handoff::ParentSource::new(
        session,
        global.clone(),
        rig.manager.crdt(),
        rig.clock.clone(),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(true)),
    )
    .unwrap();
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let selector = quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output)
        .unwrap()
        .to_vec();
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .stage_shard_clock_frame(&selector, &frame, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .commit_shard_clock_frame(&rig.filter, 1, &selector, txn.as_ref(), false)
        .unwrap();
    txn.commit().unwrap();
    materialize_app_shard_requests(
        rig.manager.as_ref(),
        &frame.requests,
        1,
        0,
        0,
        0,
        &rig.filter,
        0,
    )
    .unwrap();
    let context = ProposalContext {
        epoch: 1,
        view: RANK + 1,
        parent_view: RANK,
        parent: digest,
        leader: None,
    };
    let committed = source.reader();
    let before = committed(context).unwrap();
    assert_eq!((before.checkpoint.frame, before.checkpoint.view), (1, RANK));

    let archive = global_archive(1..=3);
    let (mut plan, blobs, _) = global_sync_plan(&archive, &global);
    plan.hold_view();
    global.apply_sync_chunk(&mut plan, &blobs[..1]).unwrap();
    assert!(!plan.remaining().is_empty());
    let during = committed(context)
        .unwrap_or_else(|error| panic!("the parent is unavailable mid-sync: {error}"));
    assert_eq!(during.checkpoint, before.checkpoint);
    assert_eq!(during.closing_request, before.closing_request);
}

#[test]
fn seal_checkpoint_executes_its_data_view_privately_and_keeps_canonical_state() {
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let checkpoint = quil_cw_consensus::handoff::Checkpoint {
        frame: 1,
        view: RANK + 20,
        digest: digest.0,
        state_roots: [[0; 32]; 4],
        history_root: [0; 32],
    };
    let sequence = rig.db.inner().latest_sequence_number();
    let prepared = executor.prepare_checkpoint(&checkpoint).unwrap();
    assert_eq!(
        prepared.view, RANK,
        "a re-seal's view is not the underlying data view"
    );
    assert_eq!(prepared.frame_number, 1);
    assert_eq!(prepared.digest, digest);
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    assert!(cursor(&rig.manager.crdt(), &rig.filter).is_none());
    assert_eq!(cursor(&prepared.crdt, &rig.filter), Some(1));
    let wrong_height = quil_cw_consensus::handoff::Checkpoint {
        frame: 2,
        ..checkpoint.clone()
    };
    assert!(executor.prepare_checkpoint(&wrong_height).is_err());
    let absent = quil_cw_consensus::handoff::Checkpoint {
        digest: [42; 32],
        ..checkpoint
    };
    assert!(executor.prepare_checkpoint(&absent).is_err());
}

/// A repeated seal waits for a checkpoint this member has not materialized
/// too: its frames and their anchor come from the private execution.
#[test]
fn a_repeated_seal_waits_for_a_privately_executed_checkpoint() {
    use crate::app_handoff::successor_tests::{commit, global_state};
    use quil_cw_consensus::handoff::{reseal_wait::Uncarried, Checkpoint, Session};
    use quil_execution::global_intrinsic::handoff::{self, DesiredCommittee};
    use quil_types::crypto::Signer as _;
    let rig = rig();
    let (global, state) = global_state();
    let mut members: Vec<Vec<u8>> = (0..3)
        .map(|_| quil_crypto::FalconSigner::generate().public_key().to_vec())
        .collect();
    members.sort();
    let session = Session {
        chain_id: [7; 32],
        filter: rig.filter.clone(),
        generation: 1,
        genesis: genesis(),
        base_frame: 0,
        authorization: [0; 32],
        members: members.clone(),
    };
    commit(&global, &state, 1);
    handoff::initialize(&state, 2, &session).unwrap();
    commit(&global, &state, 2);
    let halves = [false, true].map(|bit| DesiredCommittee {
        filter: quil_forest::encode_shard_bit_path(&quil_execution::domains::QUIL_TOKEN, &[bit]),
        members: members.clone(),
    });
    handoff::schedule(&state, 3, vec![rig.filter.clone()], halves.to_vec()).unwrap();
    commit(&global, &state, 3);
    let source = crate::app_handoff::ParentSource::new(
        session,
        global,
        rig.manager.crdt(),
        rig.clock.clone(),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(true)),
    )
    .unwrap();
    hold_global_frames(&rig, 4);
    let executor = Arc::new(executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    ));
    let (mut frame, _) = parent(&rig, 3);
    frame.requests = vec![Default::default()];
    let digest = offer(&rig, &frame);
    let checkpoint = Checkpoint {
        frame: 1,
        view: RANK + 20,
        digest: digest.0,
        state_roots: [[0; 32]; 4],
        history_root: [0; 32],
    };
    let context = quil_cw_consensus::adapters::ProposalContext {
        epoch: 1,
        view: RANK + 21,
        parent_view: RANK + 20,
        parent: digest,
        leader: None,
    };
    let unread = source.reseal_wait(rig.clock.clone(), None);
    assert_eq!((unread.uncarried)(context, &checkpoint), None);
    let prepared = executor.clone();
    let wait = source.reseal_wait(
        rig.clock.clone(),
        Some(Arc::new(move |checkpoint: &Checkpoint| {
            prepared.prepare_checkpoint(checkpoint)
        })),
    );
    assert_eq!(
        (wait.uncarried)(context, &checkpoint),
        Some(Uncarried {
            requested: 1,
            executed: 0,
            global: 4,
            expires: 3 + 14,
        }),
        "a privately executed checkpoint is waited for"
    );
}

#[test]
fn seal_checkpoint_rejects_terminal_and_malformed_bodies_without_execution() {
    use quil_cw_consensus::handoff::{Checkpoint, Seal};
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let checkpoint = Checkpoint {
        frame: 1,
        view: 5,
        digest: [42; 32],
        state_roots: [[0; 32]; 4],
        history_root: [0; 32],
    };
    let seal = Seal {
        request: [1; 32],
        session: [2; 32],
        view: 6,
        checkpoint: checkpoint.clone(),
    };
    let sequence = rig.db.inner().latest_sequence_number();
    for bytes in [
        seal.encode(),
        b"QHSL\x02".to_vec(),
        vec![0xff],
        prost::Message::encode_to_vec(&AppShardFrame::default()),
    ] {
        rig.blocks
            .put(digest_from_identity(checkpoint.digest), bytes);
        assert!(executor.prepare_checkpoint(&checkpoint).is_err());
        assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
        assert!(executor.prepared.lock().unwrap().is_none());
        assert!(cursor(&rig.manager.crdt(), &rig.filter).is_none());
    }
}

/// A seal's checkpoint is prepared from the body that is its data frame,
/// though another body came first under the checkpoint's digest: the digest
/// does not cover the body, so a peer can deliver another one first.
#[test]
fn seal_checkpoint_uses_its_data_frame_though_another_body_came_first() {
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&rig, 0);
    let mut bad = frame.clone();
    bad.header.as_mut().unwrap().frame_number = 2;
    rig.blocks.put(digest, prost::Message::encode_to_vec(&bad));
    let checkpoint = quil_cw_consensus::handoff::Checkpoint {
        frame: 1,
        view: RANK + 20,
        digest: digest.0,
        state_roots: [[0; 32]; 4],
        history_root: [0; 32],
    };
    assert!(executor.prepare_checkpoint(&checkpoint).is_err());
    offer(&rig, &frame);
    assert_eq!(rig.blocks.candidates(&digest).len(), 2);
    let prepared = executor
        .prepare_checkpoint(&checkpoint)
        .expect("the checkpoint's data frame is held after another body");
    assert_eq!(prepared.view, RANK);
    assert_eq!(prepared.digest, digest);
}

/// `count` linked unfinalized frames above the genesis tip, one height and one
/// view apart, stored but never executed; their digests, lowest first.
fn linked_frames(rig: &Rig, count: u64) -> Vec<Digest> {
    let mut below = digest_from_identity(genesis());
    (1..=count)
        .map(|number| {
            let frame = AppShardFrame {
                header: Some(FrameHeader {
                    address: rig.filter.clone(),
                    frame_number: number,
                    rank: RANK + number - 1,
                    output: vec![number as u8; 32],
                    parent_selector: below.as_ref().to_vec(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            below = offer(rig, &frame);
            below
        })
        .collect()
}

/// Commit `frame` as the materialized tip at its height.
fn materialize(rig: &Rig, frame: &AppShardFrame) {
    store_canonical(rig, frame);
    commit_cursor(rig, frame);
}

/// Store `frame` as this shard's canonical frame at its height.
fn store_canonical(rig: &Rig, frame: &AppShardFrame) {
    let header = frame.header.as_ref().unwrap();
    let selector = quil_crypto::poseidon::hash_bytes_to_32(&header.output)
        .unwrap()
        .to_vec();
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .stage_shard_clock_frame(&selector, frame, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .commit_shard_clock_frame(
            &rig.filter,
            header.frame_number,
            &selector,
            txn.as_ref(),
            false,
        )
        .unwrap();
    txn.commit().unwrap();
}

/// Name `frame`'s height as the materialized tip. The tip cannot be read
/// until [`store_canonical`] stored the frame there.
fn commit_cursor(rig: &Rig, frame: &AppShardFrame) {
    let number = frame.header.as_ref().unwrap().frame_number;
    rig.manager
        .commit_frame_with_app_cursor(number, &rig.filter)
        .unwrap();
    rig.materialized.store(number, Ordering::SeqCst);
}

/// The turn at `view` over `parent`, certified at `parent_view`.
fn turn(
    parent: Digest,
    parent_view: u64,
    view: u64,
) -> quil_cw_consensus::adapters::ProposalContext {
    quil_cw_consensus::adapters::ProposalContext {
        epoch: 0,
        view,
        parent_view,
        parent,
        leader: None,
    }
}

/// `proposal`'s height and parent selector.
fn built(proposal: Option<(Digest, Vec<u8>)>) -> Option<(u64, Vec<u8>)> {
    let (_, bytes) = proposal?;
    let frame: AppShardFrame = prost::Message::decode(bytes.as_slice()).unwrap();
    let header = frame.header.unwrap();
    Some((header.frame_number, header.parent_selector))
}

/// A proposing leader over `rig`, and its executor.
fn proposing(rig: &Rig) -> (crate::cw_app_seams::AppSeamProposer, Arc<AppParentExecutor>) {
    proposing_as(rig, active_registry())
}

/// [`proposing`] with the provers of `registry`.
fn proposing_as(
    rig: &Rig,
    registry: Arc<dyn ProverRegistry>,
) -> (crate::cw_app_seams::AppSeamProposer, Arc<AppParentExecutor>) {
    let led = leader_with(rig, rig.clock.clone(), registry);
    let parents = Arc::new(executor_led(
        rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
        led.clone(),
    ));
    let proposer = seam(rig, led, parents.clone(), Arc::new(Sent::default()));
    (proposer, parents)
}

/// A member materializes a finalized frame it never verified as a proposal:
/// it was behind, or the vote was not asked of it. Its next leader turn
/// builds on that frame.
#[test]
fn a_leader_builds_on_a_materialized_parent_it_never_verified() {
    use quil_cw_consensus::adapters::GlobalProposer as _;
    let rig = rig();
    let (proposer, parents) = proposing(&rig);
    let (frame, digest) = parent(&rig, 0);
    materialize(&rig, &frame);
    assert!(
        parents.is_canonical_parent(digest).unwrap(),
        "harness: the parent must be the materialized tip"
    );
    let proposal = proposer.propose_with_context(turn(digest, RANK, RANK + 1));
    assert_eq!(
        built(proposal),
        Some((2, digest.as_ref().to_vec())),
        "TURN LOST: the leader holds and materialized the parent"
    );
}

/// The same over a parent not finalized yet, whose body the leader holds and
/// executed privately without ever voting on it.
#[test]
fn a_leader_builds_on_a_privately_executed_parent_it_never_verified() {
    use quil_cw_consensus::adapters::GlobalProposer as _;
    let rig = rig();
    let (proposer, parents) = proposing(&rig);
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let proposal = proposer.propose_with_context(turn(digest, RANK, RANK + 1));
    assert!(
        parents.prepared.lock().unwrap().is_some(),
        "harness: the parent must execute privately"
    );
    assert_eq!(
        built(proposal),
        Some((2, digest.as_ref().to_vec())),
        "TURN LOST: the leader executed the parent privately"
    );
}

/// A canonical leader that builds nothing and records the parent height it
/// was asked to build on.
#[derive(Default)]
struct Asked(std::sync::Mutex<Vec<u64>>);

impl quil_consensus::leader_provider::LeaderProvider<crate::app_types::AppShardState> for Asked {
    fn get_next_leaders(
        &self,
        _: Option<&quil_consensus::models::State<crate::app_types::AppShardState>>,
    ) -> Result<Vec<quil_consensus::models::Identity>> {
        Ok(Vec::new())
    }

    fn prove_next_state(
        &self,
        _: u64,
        _: &[u8],
        prior_frame_number: u64,
        _: &quil_consensus::models::Identity,
    ) -> Result<quil_consensus::models::State<crate::app_types::AppShardState>> {
        self.0.lock().unwrap().push(prior_frame_number);
        Err(QuilError::NoVote("recorded".into()))
    }
}

/// One leader turn over `digest` at `RANK`: the heights it was asked to build
/// on, and the turn's declined reason and detail.
fn heights_asked(rig: &Rig, digest: Digest) -> (Vec<u64>, &'static str, String) {
    use quil_cw_consensus::adapters::{GlobalProposer as _, Liveness, Step};
    let parents = Arc::new(executor(
        rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    ));
    let asked = Arc::new(Asked::default());
    let liveness = Arc::new(Liveness::default());
    let proposer = crate::cw_app_seams::AppSeamProposer::new(
        asked.clone(),
        validator(),
        Arc::new(|_| None),
        rig.filter.clone(),
        Some(canonical_check(rig)),
        Arc::new(AtomicBool::new(true)),
    )
    .with_liveness(Some(liveness.clone()))
    .with_private_parents(parents, false);
    let view = RANK + 1;
    assert!(proposer
        .propose_with_context(turn(digest, RANK, view))
        .is_none());
    liveness.settle(Step::Propose, view, false);
    let last = liveness.decisions().last_declined.unwrap();
    let heights = asked.0.lock().unwrap().clone();
    (heights, last.reason, last.detail)
}

const UNCHECKED: &str = "UNVERIFIED HEIGHT: a leader built on the number a received body claims";

/// A received body is no source of the parent's height unless this shard's
/// chain links it to the materialized tip: one of another shard is refused.
#[test]
fn a_leader_builds_on_no_held_body_of_another_shard() {
    let rig = rig();
    let (mut frame, _) = parent(&rig, 0);
    frame.header.as_mut().unwrap().address = vec![0x33; 32];
    let digest = offer(&rig, &frame);
    let (heights, reason, _) = heights_asked(&rig, digest);
    assert!(heights.is_empty(), "{UNCHECKED}: {heights:?}");
    assert_eq!(reason, "parent body held but not usable");
}

/// ... and one held under a digest that is not its own.
#[test]
fn a_leader_builds_on_no_held_body_of_another_digest() {
    let rig = rig();
    let (frame, _) = parent(&rig, 0);
    let digest = digest_from_identity([0x44; 32]);
    rig.blocks
        .put(digest, prost::Message::encode_to_vec(&frame));
    let (heights, reason, _) = heights_asked(&rig, digest);
    assert!(heights.is_empty(), "{UNCHECKED}: {heights:?}");
    assert_eq!(reason, "parent body held but not usable");
}

/// ... and one claiming another height, which its digest does not cover. Once
/// the parent is materialized, the leader builds on the height it was
/// materialized at, whatever the received body claims.
#[test]
fn a_leader_takes_no_height_a_received_body_claims() {
    let rig = rig();
    let (frame, digest) = parent(&rig, 0);
    let mut claimed = frame.clone();
    claimed.header.as_mut().unwrap().frame_number = 7;
    assert_eq!(
        offer(&rig, &claimed),
        digest,
        "harness: the digest must not cover the height"
    );
    let (heights, reason, _) = heights_asked(&rig, digest);
    assert!(heights.is_empty(), "{UNCHECKED}: {heights:?}");
    assert_eq!(reason, "parent body held but not usable");
    materialize(&rig, &frame);
    let (heights, _, _) = heights_asked(&rig, digest);
    assert_eq!(heights, [1], "{UNCHECKED}");
}

/// A declined turn says whether the parent's body is here: a missing one asks
/// for delivery, one held but not usable says what stops it.
#[test]
fn a_declined_turn_tells_an_unheld_parent_from_an_unusable_one() {
    let rig = rig();
    let (first, first_digest) = parent(&rig, 0);
    let mut second = first.clone();
    let header = second.header.as_mut().unwrap();
    header.frame_number = 2;
    header.rank = RANK;
    header.output = vec![8; 32];
    header.parent_selector = first_digest.as_ref().to_vec();
    let digest = app_frame_digest(&second).unwrap();
    let (_, reason, detail) = heights_asked(&rig, digest);
    assert_eq!(reason, "parent body not held", "{detail}");
    offer(&rig, &second);
    let (_, reason, detail) = heights_asked(&rig, digest);
    assert_eq!(reason, "parent body held but not usable", "{detail}");
    assert!(detail.contains("body is not available"), "{detail}");
}

/// A turn whose parent height is not known here is asked again for a bounded
/// number of retries, 250 ms apart, then given up: the parent may become
/// readable meanwhile, and the committee does not wait the whole leader
/// timeout for it. Each view has its own count.
#[test]
fn a_turn_over_an_unknown_parent_is_held_for_seconds_then_given_up() {
    use quil_cw_consensus::adapters::GlobalProposer as _;
    let rig = rig();
    let proposer = crate::cw_app_seams::AppSeamProposer::new(
        leader_with(&rig, rig.clock.clone(), active_registry()),
        validator(),
        Arc::new(|_| None),
        rig.filter.clone(),
        Some(canonical_check(&rig)),
        Arc::new(AtomicBool::new(true)),
    );
    let (_, digest) = parent(&rig, 0);
    for view in [RANK + 1, RANK + 2] {
        let mut held = std::time::Duration::ZERO;
        loop {
            assert!(proposer
                .propose_with_context(turn(digest, RANK, view))
                .is_none());
            let Some(wait) = proposer.propose_retry() else {
                break;
            };
            held += wait;
            assert!(
                held <= std::time::Duration::from_secs(3),
                "HELD TOO LONG: view {view}"
            );
        }
        assert_eq!(
            held,
            std::time::Duration::from_secs(3),
            "TURN LOST: view {view} was not held for its parent"
        );
    }
}

/// The bound of a turn whose parent cannot be read.
const PARENT_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// How long `proposer`'s turn is held before it is given up, asked as the
/// consensus adapter asks: again after each delay, for 20 s at most.
fn held_for(
    proposer: &dyn quil_cw_consensus::adapters::GlobalProposer,
    context: quil_cw_consensus::adapters::ProposalContext,
) -> std::time::Duration {
    let mut held = std::time::Duration::ZERO;
    while held < std::time::Duration::from_secs(20) {
        match proposer.propose_or_defer(context) {
            Ok(built) => assert!(built.is_none(), "harness: the tip must not be readable"),
            Err(deferral) => panic!("harness: nothing executes: {:?}", deferral.why),
        }
        let Some(wait) = proposer.propose_retry() else {
            break;
        };
        held += wait;
    }
    held
}

/// A failing read of the materialized tip, on a host without a committee
/// session: the turn is held for the parent's bound, then given up, and one
/// asked again once the tip is readable builds on it.
#[test]
fn a_plain_turn_over_an_unreadable_tip_is_held_for_seconds_then_given_up() {
    use quil_cw_consensus::adapters::GlobalProposer as _;
    let rig = rig();
    let (proposer, parents) = proposing(&rig);
    let proposer = proposer.with_private_parents(parents.clone(), true);
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    commit_cursor(&rig, &frame);
    assert!(
        parents.is_canonical_parent(digest).is_err(),
        "harness: the tip must not be readable"
    );
    let held = held_for(&proposer, turn(digest, RANK, RANK + 1));
    assert!(held >= PARENT_WAIT, "TURN LOST: held {held:?}");
    assert!(held <= PARENT_WAIT, "HELD TOO LONG: {held:?}");

    let next = turn(digest, RANK, RANK + 2);
    assert!(proposer.propose_with_context(next).is_none());
    assert!(proposer.propose_retry().is_some());
    store_canonical(&rig, &frame);
    assert_eq!(
        built(proposer.propose_with_context(next)),
        Some((2, digest.as_ref().to_vec())),
        "TURN LOST: the tip became readable while the turn was held"
    );
}

/// The same in a committee session, whose handoff proposer waits for the
/// parent first: both waits share the one bound, whether the session read
/// the parent at once or only its private execution, after its own waits.
#[test]
fn a_session_turn_over_an_unreadable_tip_is_held_for_seconds_then_given_up() {
    use quil_cw_consensus::adapters::{GlobalProposer as _, ProposalContext};
    use quil_cw_consensus::handoff::automaton::{AuthorizedParent, HandoffProposer, ParentReader};
    use quil_cw_consensus::handoff::{Checkpoint, Session};
    use quil_types::crypto::Signer as _;
    let mut members: Vec<Vec<u8>> = (0..3)
        .map(|_| quil_crypto::FalconSigner::generate().public_key().to_vec())
        .collect();
    members.sort();
    for committed in [true, false] {
        let rig = rig();
        let (inner, _) = proposing(&rig);
        let (frame, digest) = parent(&rig, 0);
        offer(&rig, &frame);
        commit_cursor(&rig, &frame);
        let session = Session {
            chain_id: [7; 32],
            filter: rig.filter.clone(),
            generation: 1,
            genesis: genesis(),
            base_frame: 0,
            authorization: [0; 32],
            members: members.clone(),
        };
        let reads: ParentReader = Arc::new(move |_| {
            Ok(AuthorizedParent {
                checkpoint: Checkpoint {
                    frame: 1,
                    view: RANK,
                    digest: digest.0,
                    state_roots: [[5; 32]; 4],
                    history_root: [6; 32],
                },
                closing_request: None,
            })
        });
        let fails: ParentReader = Arc::new(|_| Err(QuilError::NotFound("parent".into())));
        let proposer = HandoffProposer::new(
            Arc::new(inner),
            session,
            if committed { reads.clone() } else { fails },
        )
        .unwrap()
        .with_private_reader(Some(reads));
        let at = |view: u64| ProposalContext {
            epoch: 1,
            ..turn(digest, RANK, view)
        };
        let held = held_for(&proposer, at(RANK + 1));
        assert!(
            held >= PARENT_WAIT,
            "TURN LOST: held {held:?}, committed parent read: {committed}"
        );
        assert!(
            held <= PARENT_WAIT,
            "HELD TOO LONG: {held:?}, committed parent read: {committed}"
        );
        store_canonical(&rig, &frame);
        let next = at(RANK + 2);
        let mut proposal = proposer.propose_with_context(next);
        while proposal.is_none() && proposer.propose_retry().is_some() {
            proposal = proposer.propose_with_context(next);
        }
        assert_eq!(
            built(proposal),
            Some((2, digest.as_ref().to_vec())),
            "TURN LOST: the tip is readable, committed parent read: {committed}"
        );
    }
}

/// A leader over `rig`: of a host without a committee session, or of one whose
/// parents are read as the engine's session host reads them.
fn turn_host(rig: &Rig, session: bool) -> Box<dyn quil_cw_consensus::adapters::GlobalProposer> {
    let (inner, parents) = proposing_as(rig, one_active_prover(rig));
    if session {
        Box::new(session_voter(rig, parents, inner))
    } else {
        Box::new(inner.with_private_parents(parents, true))
    }
}

/// How `proposer`'s turn at `view` over `parent` ends, asked as the consensus
/// adapter asks: after how long, and with a proposal or given up. `change`
/// happens once the turn was held for its time.
fn turn_end(
    proposer: &dyn quil_cw_consensus::adapters::GlobalProposer,
    parent: Digest,
    session: bool,
    view: u64,
    change: Option<(std::time::Duration, &dyn Fn())>,
) -> (std::time::Duration, bool) {
    let context = quil_cw_consensus::adapters::ProposalContext {
        epoch: u64::from(session),
        ..turn(parent, RANK, view)
    };
    let mut held = std::time::Duration::ZERO;
    loop {
        if let Some((_, happens)) = change.filter(|(at, _)| *at == held) {
            happens();
        }
        let proposal = proposer.propose_with_context(context);
        if proposal.is_some() {
            assert_eq!(built(proposal), Some((2, parent.as_ref().to_vec())));
            return (held, true);
        }
        match proposer.propose_retry() {
            Some(wait) if held < std::time::Duration::from_secs(20) => held += wait,
            _ => return (held, false),
        }
    }
}

/// A parent this leader executes privately, under the cadence gate until the
/// next GLOBAL frame lands: a session's turn is held for the adapter's 20 s
/// and builds at the first ask after that frame, as a turn without one.
#[test]
fn a_paced_session_turn_over_a_private_parent_builds_no_later_than_a_plain_one() {
    use std::time::Duration;
    const ANCHOR: u64 = 4;
    let lands = Duration::from_secs(5);
    let late = |session: bool| {
        let rig = rig();
        put_global(&rig.clock, ANCHOR);
        let (frame, digest) = parent(&rig, ANCHOR);
        offer(&rig, &frame);
        let host = turn_host(&rig, session);
        assert_eq!(
            turn_end(host.as_ref(), digest, session, RANK + 1, None),
            (Duration::from_secs(20), false),
            "GIVEN UP: session {session}"
        );
        let next = || put_global(&rig.clock, ANCHOR + 1);
        let (held, built) = turn_end(
            host.as_ref(),
            digest,
            session,
            RANK + 2,
            Some((lands, &next)),
        );
        assert!(built, "TURN LOST: session {session}, held {held:?}");
        held - lands
    };
    let (plain, session) = (late(false), late(true));
    assert_eq!(plain, Duration::ZERO);
    assert!(
        session <= plain,
        "BUILT LATE: {session:?} after the GLOBAL frame, plain {plain:?}"
    );
}

/// A parent whose body this leader lacks. One that arrives within the wait for
/// a committed parent is built on when that ends, with a session or without.
/// After it a session gives the turn up, for the reason at `PARENT_WAITS` in
/// the handoff automaton, where a host without one holds it for 20 s; its next
/// turn builds on the body.
#[test]
fn a_session_turn_ends_with_the_parent_wait_when_the_parent_body_is_missing() {
    use std::time::Duration;
    for session in [false, true] {
        for (arrives, ends) in [
            (Some(2), (PARENT_WAIT, true)),
            (Some(5), (Duration::from_secs(5), true)),
            (None, (Duration::from_secs(20), false)),
        ] {
            let rig = rig();
            let (frame, digest) = parent(&rig, 0);
            let host = turn_host(&rig, session);
            let body = || {
                offer(&rig, &frame);
            };
            let change = arrives.map(|at| (Duration::from_secs(at), &body as &dyn Fn()));
            let early = session && arrives != Some(2);
            assert_eq!(
                turn_end(host.as_ref(), digest, session, RANK + 1, change),
                if early { (PARENT_WAIT, false) } else { ends },
                "TURN END: session {session}, body after {arrives:?} s"
            );
            if early {
                body();
                assert_eq!(
                    turn_end(host.as_ref(), digest, session, RANK + 2, None),
                    (PARENT_WAIT, true),
                    "TURN LOST: the body is here, first awaited for {arrives:?} s"
                );
            }
        }
    }
}

#[test]
fn a_nullified_parent_needs_room_for_a_child_and_is_judged_without_execution() {
    let rig = rig();
    let validated = Arc::new(AtomicU32::new(0));
    let counted = validated.clone();
    let executor = executor_with(
        &rig,
        rig.clock.clone(),
        Arc::new(move |_: &AppShardFrame| {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }),
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let frames = linked_frames(&rig, MAX_PRIVATE_CHAIN as u64 + 1);
    let sequence = rig.db.inner().latest_sequence_number();
    let tip = executor.tip().unwrap();
    // Eight frames above the tip are within one private execution's reach...
    assert_eq!(
        executor
            .unfinalized_chain(&tip, frames[7], RANK + 7, &|_, _| Ok(()))
            .unwrap()
            .0
            .len(),
        MAX_PRIVATE_CHAIN
    );
    // ...but a child of the eighth would be the last frame anyone can extend,
    // so a leader falls back past it, to the seventh.
    assert!(executor.extendable(frames[6], RANK + 6));
    assert_eq!(
        executor.refusal(frames[7], RANK + 7),
        Some(Refused { depth: 8 })
    );
    // The ninth is refused by the chain walk, and so by the leader's check.
    let error = executor
        .unfinalized_chain(&tip, frames[8], RANK + 8, &|_, _| Ok(()))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("does not extend the materialized tip"),
        "{error}"
    );
    assert_eq!(
        executor.refusal(frames[8], RANK + 8),
        Some(Refused { depth: 9 })
    );
    // A parent of another view than the one it was certified at is refused.
    assert!(!executor.extendable(frames[0], RANK + 1));
    // Judged from the bodies alone: nothing validated, executed or written.
    assert_eq!(validated.load(Ordering::SeqCst), 0);
    assert!(executor.prepared.lock().unwrap().is_none());
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    assert_eq!(executor.verdicts.lock().unwrap().len(), 4);
}

#[test]
fn a_verdict_follows_the_materialized_tip() {
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let frames = linked_frames(&rig, MAX_PRIVATE_CHAIN as u64 + 1);
    executor.tip().unwrap();
    assert_eq!(
        executor.refusal(frames[7], RANK + 7),
        Some(Refused { depth: 8 })
    );
    // The first frame materializes.
    let first = decode_app_frame(&rig.blocks.get(&frames[0]).unwrap()).unwrap();
    materialize(&rig, &first);
    // Until a proposal or vote reads the new tip, the cached verdict is not
    // used and none is given.
    assert!(executor.extendable(frames[7], RANK + 7));
    assert!(executor.extendable(frames[8], RANK + 8));
    assert_eq!(executor.verdicts.lock().unwrap().len(), 1);
    assert!(executor.is_canonical_parent(frames[0]).unwrap());
    // One frame lower: the eighth now leaves room, the ninth does not.
    assert_eq!(executor.refusal(frames[7], RANK + 7), None);
    assert_eq!(
        executor.refusal(frames[8], RANK + 8),
        Some(Refused { depth: 8 })
    );
}

#[test]
fn a_parent_this_member_cannot_judge_stays_extendable() {
    use quil_cw_consensus::handoff::{Checkpoint, Seal};
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let frames = linked_frames(&rig, MAX_PRIVATE_CHAIN as u64 + 1);
    // No proposal or vote has read the tip yet.
    assert!(executor.extendable(frames[8], RANK + 8));
    assert!(executor.verdicts.lock().unwrap().is_empty());
    executor.tip().unwrap();
    // The materialized tip itself.
    assert!(executor.extendable(digest_from_identity(genesis()), 0));
    // A body this member does not hold, one it cannot decode, and a seal.
    let unknown = digest_from_identity([77; 32]);
    assert!(executor.extendable(unknown, RANK));
    let garbage = digest_from_identity([3; 32]);
    rig.blocks.put(garbage, vec![0xff; 7]);
    assert!(executor.extendable(garbage, RANK));
    let checkpoint = Checkpoint {
        frame: 1,
        view: 5,
        digest: [42; 32],
        state_roots: [[0; 32]; 4],
        history_root: [0; 32],
    };
    let seal = Seal {
        request: [1; 32],
        session: [2; 32],
        view: 6,
        checkpoint,
    };
    let sealed = digest_from_identity(seal.digest());
    rig.blocks.put(sealed, seal.encode());
    assert!(executor.extendable(sealed, 6));
    // None of these is cached: the body may still arrive.
    assert_eq!(executor.verdicts.lock().unwrap().len(), 1);
    // A tip read at another height than the engine's is not used.
    rig.materialized.store(1, Ordering::SeqCst);
    assert!(executor.extendable(frames[8], RANK + 8));
    rig.materialized.store(0, Ordering::SeqCst);
    assert!(!executor.extendable(frames[8], RANK + 8));
    // An executor without a body store yet.
    let unbound = AppParentExecutor::new(
        rig.filter.clone(),
        rig.filter.clone(),
        rig.manager.clone(),
        rig.manager.crdt(),
        rig.clock.clone(),
        rig.clock.clone(),
        rig.outflows.clone(),
        Arc::new(quil_tries::ShaInclusionProver),
        Arc::new(|_: &AppShardFrame| Ok(true)),
        Arc::new(|_: &AppShardFrame| Ok(())),
        rig.materialized.clone(),
        leader(&rig, rig.clock.clone()),
        None,
    );
    unbound.tip().unwrap();
    assert!(unbound.extendable(frames[8], RANK + 8));
}

#[test]
fn a_parent_that_cannot_be_executed_keeps_the_prepared_one() {
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let prepared = executor.prepare(digest, RANK).unwrap();
    // Another leader's proposal on a parent this member cannot execute.
    let frames = linked_frames(&rig, MAX_PRIVATE_CHAIN as u64 + 1);
    assert!(executor.prepare(frames[8], RANK + 8).is_err());
    assert!(Arc::ptr_eq(
        &executor.prepared.lock().unwrap().clone().unwrap(),
        &prepared
    ));
    assert!(Arc::ptr_eq(
        &executor.prepare(digest, RANK).unwrap(),
        &prepared
    ));
}

/// A notarized parent whose reward citation names a GLOBAL frame this
/// member lacks is not executed privately without it. The member fetches the
/// frame from its own master in the background and refuses the parent until
/// the frame is here, then executes it as a holder does: a parent that can
/// only finalize through a child does not stall the shard.
#[test]
fn a_private_parent_citing_an_unheld_frame_fetches_it_before_executing() {
    use super::super::cited_frame_fetch_tests as cf;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let dir = cf::scratch_dir();
    let mut rig = rig();
    let anchors_db = quil_store::RocksDb::open_in_memory().unwrap();
    let anchors = Arc::new(quil_store::RocksClockStore::new(anchors_db.inner()));
    let txn = anchors.new_transaction(false).unwrap();
    anchors
        .put_global_clock_frame(&cf::global_frame(cf::ANCHOR), txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    let manager = Arc::try_unwrap(rig.manager).ok().unwrap();
    rig.manager = Arc::new(cf::with_token_suite(manager, anchors.clone(), &dir));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let master = cf::holding(&[cf::CITED]);
    let executor = executor(
        &rig,
        anchors.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    )
    .with_cited_frame_source(
        Some(cf::master_source(&master, &calls)),
        Some(runtime.handle().clone()),
    );
    let (mut frame, _) = parent(&rig, cf::ANCHOR);
    frame.requests = vec![cf::mint_claim_bundle(cf::CITED)];
    // Priced as the canonical reproducer's frame is.
    let header = frame.header.as_mut().unwrap();
    header.difficulty = 50_000;
    header.fee_multiplier_vote = 7;
    let digest = offer(&rig, &frame);

    let refused = executor
        .prepare(digest, RANK)
        .err()
        .expect("a parent citing an unheld GLOBAL frame must not execute without it");
    assert!(
        refused.to_string().contains(CITED_FRAMES_UNFETCHED),
        "the parent must wait for its cited frame: {refused}"
    );
    assert!(executor.cited_fetch.lock().unwrap().running);
    assert!(
        executor.prepare(digest, RANK).is_err(),
        "the parent waits while the fetch runs"
    );
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(60), async {
            while executor.cited_fetch.lock().unwrap().running {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the background fetch must end");
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(anchors.get_global_clock_frame(cf::CITED).is_ok());

    let prepared = executor
        .prepare(digest, RANK)
        .expect("once its cited frame is held the parent executes privately");
    assert_eq!(cursor(&prepared.crdt, &rig.filter), Some(1));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(cursor(&rig.manager.crdt(), &rig.filter), None);
    drop(prepared);
    let _ = std::fs::remove_dir_all(dir);
}

/// A member's body delivered first under a parent's digest, which does not
/// cover the body, neither takes the parent's wait for the GLOBAL frame its
/// reward citation names nor keeps it from executing: the walk passes over
/// the member's body, the leader's waits for its cited frame and, once the
/// frame is fetched, executes.
#[test]
fn a_members_body_first_under_a_citing_parent_does_not_take_its_wait() {
    use super::super::cited_frame_fetch_tests as cf;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let dir = cf::scratch_dir();
    let mut rig = rig();
    let anchors_db = quil_store::RocksDb::open_in_memory().unwrap();
    let anchors = Arc::new(quil_store::RocksClockStore::new(anchors_db.inner()));
    let txn = anchors.new_transaction(false).unwrap();
    anchors
        .put_global_clock_frame(&cf::global_frame(cf::ANCHOR), txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    let manager = Arc::try_unwrap(rig.manager).ok().unwrap();
    rig.manager = Arc::new(cf::with_token_suite(manager, anchors.clone(), &dir));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let master = cf::holding(&[cf::CITED]);
    let executor = executor(
        &rig,
        anchors.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    )
    .with_cited_frame_source(
        Some(cf::master_source(&master, &calls)),
        Some(runtime.handle().clone()),
    );
    let (mut frame, digest) = parent(&rig, cf::ANCHOR);
    frame.requests = vec![cf::mint_claim_bundle(cf::CITED)];
    let header = frame.header.as_mut().unwrap();
    header.difficulty = 50_000;
    header.fee_multiplier_vote = 7;
    let mut forged = frame.clone();
    forged.header.as_mut().unwrap().frame_number = 2;
    rig.blocks
        .put_from(digest, prost::Message::encode_to_vec(&forged), b"member");
    rig.blocks
        .put_from(digest, prost::Message::encode_to_vec(&frame), b"leader");

    let refused = executor
        .prepare(digest, RANK)
        .err()
        .expect("VULNERABLE: a parent citing an unheld GLOBAL frame must not execute without it");
    assert!(
        refused.to_string().contains(CITED_FRAMES_UNFETCHED),
        "VULNERABLE: the leader's body behind a member's must wait for its cited frame: {refused}"
    );
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(60), async {
            while executor.cited_fetch.lock().unwrap().running {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the background fetch must end");
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let prepared = executor
        .prepare(digest, RANK)
        .expect("once its cited frame is held the leader's body executes");
    assert_eq!(cursor(&prepared.crdt, &rig.filter), Some(1));
    drop(prepared);
    let _ = std::fs::remove_dir_all(dir);
}

/// A member's body delivered first under a deeper unfinalized frame's
/// digest, with that frame's header and other requests, passes every check
/// the walk runs on a frame above the tip's child (the header is the
/// leader's) and fails only its requests root, at execution. The leader's
/// body held beside it must then be the one executed, as it is at the tip's
/// child, where the walk checks the root.
#[test]
fn a_members_body_under_a_deeper_frame_does_not_keep_the_leaders_from_executing() {
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (first, first_digest) = parent(&rig, 0);
    offer(&rig, &first);
    let second = child_of(
        &rig,
        &executor.prepare(first_digest, RANK).unwrap(),
        first_digest,
    );
    let second_digest = app_frame_digest(&second).unwrap();
    let mut forged = second.clone();
    forged.requests = vec![super::super::cited_frame_fetch_tests::mint_claim_bundle(5)];
    assert_eq!(app_frame_digest(&forged), Some(second_digest));
    rig.blocks.put_from(
        second_digest,
        prost::Message::encode_to_vec(&forged),
        b"member",
    );
    rig.blocks.put_from(
        second_digest,
        prost::Message::encode_to_vec(&second),
        b"leader",
    );
    match executor.prepare(second_digest, RANK + 1) {
        Ok(prepared) => assert_eq!(cursor(&prepared.crdt, &rig.filter), Some(2)),
        Err(error) => panic!(
            "VULNERABLE: the selected parent was refused: the walk took a member's body under \
             its digest and never the leader's held beside it ({error})"
        ),
    }
}

/// A body taken beside a deeper frame's body whose requests root fails
/// ([`AppParentExecutor::alternate_body`]) waits, as the walked chain does,
/// for the GLOBAL frame its reward citation names: fetched from the master,
/// then executed.
#[test]
fn a_body_taken_beside_a_refused_one_waits_for_its_cited_frame() {
    use super::super::cited_frame_fetch_tests as cf;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let dir = cf::scratch_dir();
    let mut rig = rig();
    let anchors_db = quil_store::RocksDb::open_in_memory().unwrap();
    let anchors = Arc::new(quil_store::RocksClockStore::new(anchors_db.inner()));
    let txn = anchors.new_transaction(false).unwrap();
    for number in [cf::ANCHOR - 1, cf::ANCHOR] {
        anchors
            .put_global_clock_frame(&cf::global_frame(number), txn.as_ref())
            .unwrap();
    }
    txn.commit().unwrap();
    let manager = Arc::try_unwrap(rig.manager).ok().unwrap();
    rig.manager = Arc::new(cf::with_token_suite(manager, anchors.clone(), &dir));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let master = cf::holding(&[cf::CITED]);
    let executor = executor(
        &rig,
        anchors.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    )
    .with_cited_frame_source(
        Some(cf::master_source(&master, &calls)),
        Some(runtime.handle().clone()),
    );
    // The child anchors above its parent, as an honest leader does.
    let (first, first_digest) = parent(&rig, cf::ANCHOR - 1);
    offer(&rig, &first);
    let below = executor.prepare(first_digest, RANK).unwrap();
    let mut second = child_of(&rig, &below, first_digest);
    let bundle = cf::mint_claim_bundle(cf::CITED);
    let canonical = crate::consensus_wire::app_bundle_to_canonical_bytes(&bundle).unwrap();
    let header = second.header.as_mut().unwrap();
    header.global_frame_number = cf::ANCHOR;
    header.difficulty = 50_000;
    header.fee_multiplier_vote = 7;
    header.requests_root = compute_requests_root(
        &[canonical],
        &rig.filter,
        2,
        Some(below.manager.as_ref()),
        Some(&quil_tries::ShaInclusionProver),
        below.crdt.has_forest(),
    )
    .unwrap();
    second.requests = vec![bundle];
    drop(below);
    let digest = app_frame_digest(&second).unwrap();
    let mut forged = second.clone();
    forged.requests.clear();
    rig.blocks
        .put_from(digest, prost::Message::encode_to_vec(&forged), b"member");
    rig.blocks
        .put_from(digest, prost::Message::encode_to_vec(&second), b"leader");

    let refused = executor
        .prepare(digest, RANK + 1)
        .err()
        .expect("VULNERABLE: a body citing an unheld GLOBAL frame must not execute without it");
    assert!(
        refused.to_string().contains(CITED_FRAMES_UNFETCHED),
        "VULNERABLE: the body taken beside the refused one must wait for its cited frame: \
         {refused}"
    );
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(60), async {
            while executor.cited_fetch.lock().unwrap().running {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the background fetch must end");
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let prepared = executor
        .prepare(digest, RANK + 1)
        .expect("once its cited frame is held the leader's body executes");
    assert_eq!(cursor(&prepared.crdt, &rig.filter), Some(2));
    drop(prepared);
    let _ = std::fs::remove_dir_all(dir);
}

/// A member's body under a deeper frame's digest, with the leader's header
/// and other requests that cite a GLOBAL frame this node lacks, has its
/// requests root checked before its citations are held: the leader's body
/// held beside it executes, and the member's body forces no fetch and no
/// wait for the frame it cites.
#[test]
fn a_members_body_under_a_deeper_frame_forces_no_cited_frame_fetch() {
    use super::super::cited_frame_fetch_tests as cf;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let dir = cf::scratch_dir();
    let mut rig = rig();
    let anchors_db = quil_store::RocksDb::open_in_memory().unwrap();
    let anchors = Arc::new(quil_store::RocksClockStore::new(anchors_db.inner()));
    let txn = anchors.new_transaction(false).unwrap();
    for number in [cf::ANCHOR - 1, cf::ANCHOR] {
        anchors
            .put_global_clock_frame(&cf::global_frame(number), txn.as_ref())
            .unwrap();
    }
    txn.commit().unwrap();
    let manager = Arc::try_unwrap(rig.manager).ok().unwrap();
    rig.manager = Arc::new(cf::with_token_suite(manager, anchors.clone(), &dir));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let master = cf::holding(&[cf::CITED]);
    let executor = executor(
        &rig,
        anchors.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    )
    .with_cited_frame_source(
        Some(cf::master_source(&master, &calls)),
        Some(runtime.handle().clone()),
    );
    // The child anchors above its parent, as an honest leader does.
    let (first, first_digest) = parent(&rig, cf::ANCHOR - 1);
    offer(&rig, &first);
    let below = executor.prepare(first_digest, RANK).unwrap();
    let mut second = child_of(&rig, &below, first_digest);
    second.header.as_mut().unwrap().global_frame_number = cf::ANCHOR;
    drop(below);
    let digest = app_frame_digest(&second).unwrap();
    let mut forged = second.clone();
    forged.requests = vec![cf::mint_claim_bundle(cf::CITED)];
    rig.blocks
        .put_from(digest, prost::Message::encode_to_vec(&forged), b"member");
    rig.blocks
        .put_from(digest, prost::Message::encode_to_vec(&second), b"leader");

    let prepared = match executor.prepare(digest, RANK + 1) {
        Ok(prepared) => prepared,
        Err(error) => panic!(
            "VULNERABLE: the selected parent was refused on a member's body whose requests \
             root fails: its citations were held before its root was checked ({error})"
        ),
    };
    assert_eq!(cursor(&prepared.crdt, &rig.filter), Some(2));
    assert_eq!(
        prepared.chain_bodies[1].2,
        prost::Message::encode_to_vec(&second)
    );
    // A fetch spawned on the runtime runs only while it is driven; the
    // timer is made inside it (made outside, it panics: no reactor).
    runtime.block_on(async { tokio::time::sleep(Duration::from_millis(50)).await });
    assert!(
        !executor.cited_fetch.lock().unwrap().running,
        "VULNERABLE: a member's refused body started a fetch of the frame it cites"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "VULNERABLE: a member's refused body made this node fetch the frame it cites"
    );
    drop(prepared);
    let _ = std::fs::remove_dir_all(dir);
}

/// The body taken beside a deeper frame's body whose requests root fails is
/// the one a resent chain ships ([`PrivateAppParent::chain_bodies`]), not the
/// refused one.
#[test]
fn the_body_taken_beside_a_refused_one_is_the_one_resent() {
    let rig = rig();
    let executor = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (first, first_digest) = parent(&rig, 0);
    offer(&rig, &first);
    let second = child_of(
        &rig,
        &executor.prepare(first_digest, RANK).unwrap(),
        first_digest,
    );
    let second_digest = app_frame_digest(&second).unwrap();
    let mut forged = second.clone();
    forged.requests = vec![super::super::cited_frame_fetch_tests::mint_claim_bundle(5)];
    let (forged, second) = (
        prost::Message::encode_to_vec(&forged),
        prost::Message::encode_to_vec(&second),
    );
    rig.blocks
        .put_from(second_digest, forged.clone(), b"member");
    rig.blocks
        .put_from(second_digest, second.clone(), b"leader");
    let prepared = executor.prepare(second_digest, RANK + 1).unwrap();
    let resent: Vec<&Vec<u8>> = prepared.chain_bodies.iter().map(|(_, _, b)| b).collect();
    assert_eq!(
        resent,
        vec![&prost::Message::encode_to_vec(&first), &second],
        "VULNERABLE: a resend would ship the refused body ({} bytes) instead of the one \
         executed",
        forged.len()
    );
}

/// A body under a seal checkpoint's digest with the data frame's number and
/// another view, held first, does not keep the checkpoint from its data
/// frame: the digest covers only the output, and only a body passing
/// proposal validation names the data frame's view.
#[test]
fn seal_checkpoint_takes_its_validated_data_frame_though_another_view_came_first() {
    let rig = rig();
    let executor = executor_with(
        &rig,
        rig.clock.clone(),
        Arc::new(|frame: &AppShardFrame| Ok(frame.header.as_ref().is_some_and(|h| h.rank == RANK))),
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (frame, digest) = parent(&rig, 0);
    let mut forged = frame.clone();
    forged.header.as_mut().unwrap().rank = RANK + 3;
    rig.blocks
        .put_from(digest, prost::Message::encode_to_vec(&forged), b"member");
    rig.blocks
        .put_from(digest, prost::Message::encode_to_vec(&frame), b"leader");
    let checkpoint = quil_cw_consensus::handoff::Checkpoint {
        frame: 1,
        view: RANK + 20,
        digest: digest.0,
        state_roots: [[0; 32]; 4],
        history_root: [0; 32],
    };
    let prepared = match executor.prepare_checkpoint(&checkpoint) {
        Ok(prepared) => prepared,
        Err(error) => panic!(
            "VULNERABLE: the checkpoint was prepared from a member's body naming another view, \
             not its data frame held beside it ({error})"
        ),
    };
    assert_eq!(prepared.view, RANK);
    assert_eq!(prepared.digest, digest);
}

/// From the seal gate recovery epoch (mainnet 1484) sealing gates rewards
/// only. A shard whose snapshot GLOBAL recorded after its members' renewal
/// grace has every member renewed unsealed and still seated; its leaders
/// counted no member without a sealed seat and declined every turn ("0
/// active prover(s)"), so the shard produced nothing in the epoch (devnet,
/// 2026-11-11). Before the recovery epoch an unsealed leader still
/// declines.
#[test]
fn an_unsealed_seated_committee_proposes_from_the_recovery_epoch() {
    use quil_consensus::leader_provider::LeaderProvider as _;
    use quil_types::consensus::{
        epoch_start_frame, ProverAllocationInfo, ProverInfo, ProverStatus, StorageSeatSlot,
        StorageSnapshotRoots,
    };
    quil_types::consensus::set_sealed_storage_epoch_for_thread(Some(1467));
    let rig = rig();
    let (before, epoch) = (1470, 2000);
    let start = epoch_start_frame(epoch);
    let registry = Arc::new(quil_execution::prover_registry::SharedProverRegistry::new());
    registry.write_for_tests(|cache| {
        for id in 1..=3u8 {
            let allocation = ProverAllocationInfo {
                status: ProverStatus::Active,
                confirmation_filter: rig.filter.clone(),
                rejection_filter: Vec::new(),
                join_frame_number: 0,
                leave_frame_number: 0,
                pause_frame_number: 0,
                resume_frame_number: 0,
                kick_frame_number: 0,
                join_confirm_frame_number: 0,
                join_reject_frame_number: 0,
                leave_confirm_frame_number: 0,
                leave_reject_frame_number: 0,
                last_active_frame_number: 0,
                last_signed_frame_number: 0,
                epoch,
                ring: 0,
                vertex_address: Vec::new(),
            };
            cache.insert_prover_for_tests(ProverInfo {
                public_key: vec![id; 897],
                address: vec![id; 32],
                status: ProverStatus::Active,
                kick_frame_number: 0,
                allocations: vec![allocation],
                available_storage: 0,
                seniority: 0,
                delegate_address: Vec::new(),
            });
        }
        // This member registered and never sealed; the others renewed
        // without a registration.
        cache.insert_storage_seat_slot_for_tests(
            &[1; 32],
            &rig.filter,
            StorageSeatSlot {
                epoch,
                leaves: vec![vec![0]],
                registered_at: start - 100,
                sealed_at: None,
                frames: 0,
                accumulator: [0; 32],
                chained: Vec::new(),
                open: true,
            },
        );
        cache.insert_storage_snapshot_for_tests(
            &rig.filter,
            StorageSnapshotRoots {
                epoch,
                frame: 90,
                anchor: start - 300,
                roots: [[4; 32]; 4],
            },
        );
    });
    let propose_at = |anchor: u64| {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let store = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: anchor,
                output: vec![7; 516],
                ..Default::default()
            }),
            requests: vec![],
        };
        let txn = store.new_transaction(false).unwrap();
        store.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
        txn.commit().unwrap();
        let resolved = crate::app_engine::resolve_global_anchor(&*store).unwrap().0;
        assert_eq!(resolved, anchor, "the proposal anchors where the test says");
        let led = leader_with(&rig, store, registry.clone());
        let parent: quil_consensus::models::Identity = genesis().to_vec();
        led.prove_next_state(RANK, &rig.filter, 0, &parent)
    };
    let declined = match propose_at(epoch_start_frame(before) + 20) {
        Ok(_) => panic!("before the recovery epoch an unsealed leader proposed"),
        Err(error) => error.to_string(),
    };
    let proposed = propose_at(start + 20);
    quil_types::consensus::set_sealed_storage_epoch_for_thread(None);
    assert!(
        declined.contains("local storage is not sealed"),
        "before the recovery epoch an unsealed leader declines: {declined}"
    );
    assert!(
        proposed.is_ok(),
        "an unsealed seated committee builds no proposal from the recovery epoch, so its \
         shard produces nothing in the epoch: {:?}",
        proposed.err()
    );
}

/// Holds the proposal checks that enter until opened, which holds the private
/// execution running them.
#[derive(Default)]
struct Gate {
    /// The checks that entered, and whether the gate is open.
    state: std::sync::Mutex<(usize, bool)>,
    changed: std::sync::Condvar,
}

impl Gate {
    fn pass(&self) {
        let mut state = self.state.lock().unwrap();
        state.0 += 1;
        self.changed.notify_all();
        while !state.1 {
            state = self.changed.wait(state).unwrap();
        }
    }

    fn open(&self) {
        self.state.lock().unwrap().1 = true;
        self.changed.notify_all();
    }

    fn entered(&self) -> usize {
        self.state.lock().unwrap().0
    }

    fn wait_entered(&self) {
        let state = self.state.lock().unwrap();
        let (state, _) = self
            .changed
            .wait_timeout_while(state, quil_cw_consensus::engine_host::TEST_HANG, |state| {
                state.0 == 0
            })
            .unwrap();
        assert!(state.0 > 0, "the fixture never held a private execution");
    }

    /// Proposal validation that passes through this gate.
    fn validation(self: &Arc<Self>) -> ProposalValidation {
        let gate = self.clone();
        Arc::new(move |_: &AppShardFrame| {
            gate.pass();
            Ok(true)
        })
    }
}

/// Opens the gate however the test ends, so no thread stays held.
struct OpenOnDrop(Arc<Gate>);

impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// `frame` with another output, so another identity.
fn sibling(frame: &AppShardFrame, output: u8) -> AppShardFrame {
    let mut sibling = frame.clone();
    sibling.header.as_mut().unwrap().output = vec![output; 32];
    sibling
}

/// The consensus question about a proposal of `view` over `parent`.
fn asked(
    view: u64,
    parent_view: u64,
    parent: Digest,
) -> quil_cw_consensus::_consensus::simplex::types::Context<
    Digest,
    quil_cw_consensus::falcon_base::FalconPublicKey,
> {
    use quil_cw_consensus::_consensus::types::{Epoch, Round, View};
    quil_cw_consensus::_consensus::simplex::types::Context {
        round: Round::new(Epoch::new(0), View::new(view)),
        leader: quil_cw_consensus::falcon_base::FalconPublicKey::from_bytes(&[0; 897]).unwrap(),
        parent: (View::new(parent_view), parent),
    }
}

/// Two calls want one parent. The second finds it not prepared, and the first
/// executes it and ends before the second begins: the second takes that
/// result and executes nothing.
#[test]
fn a_parent_executed_meanwhile_is_not_executed_again() {
    let rig = rig();
    let gate = Arc::new(Gate::default());
    gate.open();
    let parents = Arc::new(executor_with(
        &rig,
        rig.clock.clone(),
        gate.validation(),
        Arc::new(|_: &AppShardFrame| Ok(())),
    ));
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let first: Arc<std::sync::Mutex<Option<Arc<PrivateAppParent>>>> = Arc::default();
    *parents.before_execution.lock().unwrap() = Some({
        let (parents, first) = (Arc::downgrade(&parents), first.clone());
        let interposed = AtomicBool::new(false);
        Arc::new(move || {
            // The first call runs this hook too.
            if !interposed.swap(true, Ordering::SeqCst) {
                let executed = parents.upgrade().unwrap().prepare(digest, RANK).unwrap();
                *first.lock().unwrap() = Some(executed);
            }
        })
    });
    let second = parents.prepare(digest, RANK).unwrap();
    assert_eq!(gate.entered(), 1, "executions of one parent");
    assert!(Arc::ptr_eq(
        &second,
        first.lock().unwrap().as_ref().unwrap()
    ));
}

/// How long the held private execution lasts below, past the 20 s that a vote
/// or a leader waits for anything else.
const EXECUTION: Duration = Duration::from_secs(25);

/// A vote whose parent another call is executing waits past its patience for
/// that execution, and then uses its result.
#[test]
fn a_vote_waits_for_the_running_execution_of_its_parent() {
    use quil_cw_consensus::_consensus::Automaton as _;
    use quil_cw_consensus::_runtime::{deterministic, Clock as _, Runner as _, Supervisor as _};
    let rig = rig();
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let child = {
        let ahead = executor(
            &rig,
            rig.clock.clone(),
            true,
            Arc::new(|_: &AppShardFrame| Ok(())),
        );
        child_of(&rig, &ahead.prepare(digest, RANK).unwrap(), digest)
    };
    let child_digest = offer(&rig, &child);
    let gate = Arc::new(Gate::default());
    let _open = OpenOnDrop(gate.clone());
    let led = leader(&rig, rig.clock.clone());
    let parents = Arc::new(executor_full(
        &rig,
        rig.clock.clone(),
        gate.validation(),
        Arc::new(|_: &AppShardFrame| Ok(())),
        led.clone(),
    ));
    let running = std::thread::spawn({
        let parents = parents.clone();
        move || parents.prepare(digest, RANK).map(|_| ())
    });
    gate.wait_entered();
    let proposer = Arc::new(seam(&rig, led, parents, Arc::new(Sent::default())));
    let vote = deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            proposer,
            rig.blocks.clone(),
        );
        let vote = automaton
            .verify(asked(RANK + 1, RANK, digest), child_digest)
            .await;
        context.sleep(EXECUTION).await;
        gate.open();
        running.join().unwrap().unwrap();
        let vote = vote.await.ok();
        assert_eq!(gate.entered(), 1, "the vote used the running execution");
        vote
    });
    assert_eq!(
        vote,
        Some(true),
        "a vote behind the running execution of its parent was refused"
    );
}

/// A vote whose own private execution a stopping host ends is not decided: a
/// refusal would be journaled as this member's nullify. It then waits, and
/// ends with the engine that asked for it.
#[test]
fn a_vote_whose_execution_was_stopped_is_deferred_until_its_engine_ends() {
    use quil_cw_consensus::_consensus::Automaton as _;
    use quil_cw_consensus::_runtime::{deterministic, Clock as _, Runner as _, Supervisor as _};
    use quil_cw_consensus::adapters::{Deferral, GlobalProposer as _, ProposalContext};
    const FRAMES: u64 = 3;
    let rig = rig();
    let selected = *linked_frames(&rig, FRAMES).last().unwrap();
    let voted = offer(&rig, &sibling(&parent(&rig, 0).0, 8));
    let view = RANK + FRAMES;
    let gate = Arc::new(Gate::default());
    let _open = OpenOnDrop(gate.clone());
    let led = leader(&rig, rig.clock.clone());
    let parents = Arc::new(executor_full(
        &rig,
        rig.clock.clone(),
        gate.validation(),
        Arc::new(|_: &AppShardFrame| Ok(())),
        led.clone(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    parents.bind_stop(stop.clone());
    let proposer = Arc::new(seam(&rig, led, parents, Arc::new(Sent::default())));
    let vote = std::thread::spawn({
        let proposer = proposer.clone();
        let context = ProposalContext {
            epoch: 0,
            view,
            parent_view: view - 1,
            parent: selected,
            leader: None,
        };
        move || proposer.verify_or_defer(context, voted, None)
    });
    gate.wait_entered();
    stop.store(true, Ordering::Release);
    gate.open();
    let answer = vote.join().unwrap();
    assert!(
        matches!(
            answer,
            Err(Deferral {
                until_view_end: true,
                ..
            })
        ),
        "a vote whose execution was stopped is decided: {answer:?}"
    );

    // Virtual time: each look below takes a real millisecond at least.
    deterministic::Runner::timed(Duration::from_secs(86_400)).start(|context| async move {
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            proposer.clone(),
            rig.blocks.clone(),
        );
        let idle = Arc::strong_count(&proposer);
        let vote = automaton
            .verify(asked(view, view - 1, selected), voted)
            .await;
        context.sleep(EXECUTION).await;
        assert!(
            Arc::strong_count(&proposer) > idle,
            "the vote was given up while its engine waits for it"
        );
        // The engine is aborted, and what it waited for dropped.
        drop(vote);
        let patience = std::time::Instant::now() + quil_cw_consensus::engine_host::TEST_HANG;
        while Arc::strong_count(&proposer) > idle {
            assert!(
                std::time::Instant::now() < patience,
                "the vote's wait outlives its engine"
            );
            std::thread::sleep(Duration::from_millis(1));
            context.sleep(Duration::from_millis(250)).await;
        }
    });
}

/// A plain leader whose parent waits for another parent's execution keeps its
/// turn past its patience, and proposes once its own parent executed.
#[test]
fn a_plain_leader_waits_for_another_private_execution_and_then_proposes() {
    use quil_cw_consensus::_consensus::Automaton as _;
    use quil_cw_consensus::_runtime::{deterministic, Clock as _, Runner as _, Supervisor as _};
    let rig = rig();
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let other = offer(&rig, &sibling(&frame, 8));
    let gate = Arc::new(Gate::default());
    let _open = OpenOnDrop(gate.clone());
    let led = leader_with(&rig, rig.clock.clone(), active_registry());
    let parents = Arc::new(executor_full(
        &rig,
        rig.clock.clone(),
        gate.validation(),
        Arc::new(|_: &AppShardFrame| Ok(())),
        led.clone(),
    ));
    let running = std::thread::spawn({
        let parents = parents.clone();
        move || parents.prepare(other, RANK).map(|_| ())
    });
    gate.wait_entered();
    let proposer = seam(&rig, led, parents.clone(), Arc::new(Sent::default()))
        .with_private_parents(parents, true);
    proposer.note_frame(digest, 1);
    let proposed =
        deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
            let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
                context.child("automaton"),
                Arc::new(proposer),
                rig.blocks.clone(),
            );
            let proposal = automaton.propose(asked(RANK + 1, RANK, digest)).await;
            context.sleep(EXECUTION).await;
            gate.open();
            running.join().unwrap().unwrap();
            proposal.await.is_ok()
        });
    assert!(
        proposed,
        "a plain leader behind another private execution lost its turn"
    );
}

/// A leader's build comes to every timed step, so none of them hides in the
/// rest. Control: `QUIL_MUTATION_OUTLOOK_UNMARKED`.
#[test]
fn a_build_times_each_of_its_steps() {
    use quil_cw_consensus::_consensus::Automaton as _;
    use quil_cw_consensus::_runtime::{
        tokio as cw_tokio, Clock as _, Runner as _, Supervisor as _,
    };
    use quil_cw_consensus::adapters::{BuildStep, Liveness};
    let rig = rig();
    let (proposer, _parents) = proposing(&rig);
    let (frame, digest) = parent(&rig, 0);
    materialize(&rig, &frame);
    let liveness = Arc::new(Liveness::default());
    let held = cw_tokio::Runner::default().start(|context| async move {
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            Arc::new(proposer),
            rig.blocks.clone(),
        )
        .with_liveness(Some(liveness.clone()));
        let proposal = automaton.propose(asked(RANK + 1, RANK, digest)).await;
        assert!(proposal.await.is_ok(), "harness: the leader must build");
        liveness.take_held_calls(context.current())
    });
    let build = held.longest_build.expect("the build is timed");
    let missed: Vec<_> = BuildStep::ALL
        .into_iter()
        .filter(|step| build.step(*step).is_none())
        .map(BuildStep::name)
        .collect();
    assert!(missed.is_empty(), "build_step_untimed: {missed:?}");
}

/// While one vote's private execution blocks, later votes that need another
/// one leave their call slots, so a vote over the materialized tip is given.
#[test]
fn a_vote_over_the_tip_is_given_while_a_private_execution_blocks() {
    use quil_cw_consensus::_consensus::Automaton as _;
    use quil_cw_consensus::_runtime::{tokio as cw_tokio, Runner as _, Supervisor as _};
    let rig = rig();
    let (tip, tip_digest) = parent(&rig, 0);
    offer(&rig, &tip);
    let child = {
        let ahead = executor(
            &rig,
            rig.clock.clone(),
            true,
            Arc::new(|_: &AppShardFrame| Ok(())),
        );
        let prepared = ahead.prepare(tip_digest, RANK).unwrap();
        *rig.outflows.lock().unwrap() = prepared.outflows.lock().unwrap().clone();
        child_of(&rig, &prepared, tip_digest)
    };
    materialize(&rig, &tip);
    let child_digest = offer(&rig, &child);
    let blocked = offer(&rig, &sibling(&child, 21));
    let refused = offer(&rig, &sibling(&child, 22));
    let gate = Arc::new(Gate::default());
    let _open = OpenOnDrop(gate.clone());
    let led = leader(&rig, rig.clock.clone());
    let parents = Arc::new(executor_full(
        &rig,
        rig.clock.clone(),
        gate.validation(),
        Arc::new(|_: &AppShardFrame| Ok(())),
        led.clone(),
    ));
    let proposer = Arc::new(seam(&rig, led, parents, Arc::new(Sent::default())));
    let vote = cw_tokio::Runner::new(cw_tokio::Config::new()).start(|context| {
        let gate = gate.clone();
        async move {
            let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
                context.child("automaton"),
                proposer,
                rig.blocks.clone(),
            );
            let mut pending = Vec::new();
            for view in RANK + 2..RANK + 8 {
                // The first executes its parent and is held; the others want
                // another parent.
                let parent = if pending.is_empty() { blocked } else { refused };
                let proposal = digest_from_identity([view as u8; 32]);
                rig.blocks.put(proposal, b"a proposal".to_vec());
                pending.push(
                    automaton
                        .verify(asked(view, RANK + 1, parent), proposal)
                        .await,
                );
                // This future runs on the runner's own thread, not a worker.
                gate.wait_entered();
            }
            let vote = automaton
                .verify(asked(RANK + 1, RANK, tip_digest), child_digest)
                .await;
            let vote = tokio::time::timeout(Duration::from_secs(30), vote).await;
            gate.open();
            vote.ok().and_then(std::result::Result::ok)
        }
    });
    assert_eq!(
        vote,
        Some(true),
        "a vote over the tip got no answer behind a private execution"
    );
}

/// A host stopped while its leader executes a chain of unfinalized parents
/// ends that execution at its next step, and its thread ends without a panic.
#[test]
fn a_stopping_host_ends_a_running_private_execution() {
    use quil_cw_consensus::adapters::{FrameFinalizer, GlobalProposer};
    use quil_cw_consensus::engine_host::{spawn_global_host, GlobalEngineParams, TEST_HANG};
    use quil_types::crypto::Signer as _;

    struct Finalizer;
    impl FrameFinalizer for Finalizer {
        fn on_notarized(&self, _: u64, _: Digest, _: Option<Vec<u8>>) {}
        fn on_finalized(&self, _: u64, _: Digest, _: Option<Vec<u8>>, _: Option<Vec<u8>>, _: bool) {
        }
    }
    /// Executes one selected parent each turn, and proposes nothing.
    struct Executes {
        parents: Arc<AppParentExecutor>,
        parent: Digest,
        view: u64,
        /// How the first execution ended.
        ended: std::sync::Mutex<Option<Result<()>>>,
    }
    impl GlobalProposer for Executes {
        fn propose(&self, _: u64, _: Digest) -> Option<(Digest, Vec<u8>)> {
            let outcome = self.parents.prepare(self.parent, self.view).map(|_| ());
            if !matches!(outcome, Err(QuilError::PrivateExecutionBusy(_))) {
                self.ended.lock().unwrap().get_or_insert(outcome);
            }
            None
        }
        fn verify(&self, _: u64, _: Digest, _: Digest, _: Option<Vec<u8>>) -> bool {
            false
        }
    }

    const FRAMES: u64 = 3;
    let rig = rig();
    let selected = *linked_frames(&rig, FRAMES).last().unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(Gate::default());
    let _open = OpenOnDrop(gate.clone());
    let parents = Arc::new(executor_with(
        &rig,
        rig.clock.clone(),
        gate.validation(),
        Arc::new(|_: &AppShardFrame| Ok(())),
    ));
    parents.bind_stop(shutdown.clone());
    let key = quil_crypto::FalconSigner::generate();
    let committee = quil_cw_consensus::committee::build_global_committee(
        &[key.public_key().to_vec()],
        key.private_key(),
        key.public_key(),
        b"stopping-host-test",
    )
    .unwrap();
    let proposer = Arc::new(Executes {
        parents,
        parent: selected,
        view: RANK + FRAMES - 1,
        ended: std::sync::Mutex::new(None),
    });
    let directory = tempfile::tempdir().unwrap();
    let host = spawn_global_host(
        committee.scheme.clone(),
        committee.peers.clone(),
        proposer.clone(),
        Arc::new(Sent::default()),
        Arc::new(Finalizer),
        BlockStore::new(),
        GlobalEngineParams::new("journal", 17, digest_from_identity([0; 32])).without_vote_ledger(),
        Some(directory.path().to_path_buf()),
        Some(shutdown.clone()),
    );
    gate.wait_entered();
    shutdown.store(true, Ordering::SeqCst);
    gate.open();
    let deadline = std::time::Instant::now() + TEST_HANG;
    while !host.thread.is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "the host did not stop"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    host.thread.join().unwrap();
    assert_eq!(
        gate.entered(),
        1,
        "frames a stopping host's execution still checked"
    );
    let ended = proposer.ended.lock().unwrap();
    assert!(
        matches!(&*ended, Some(Err(QuilError::StorageWorkStopped(_)))),
        "the execution ended as stopped: {ended:?}"
    );
}

// A frame whose number does not follow the parent it names. The parent's
// digest does not bind the number, so a voter takes the parent's own number
// from its materialized tip or from the private execution of the parent, and
// votes for no frame while it has neither.

/// Shard frame 1 (executed), frame 2 (the selected parent) and proposals
/// naming frame 2 as their parent in the next view.
struct CommittedNumber {
    tip: AppShardFrame,
    parent: AppShardFrame,
    parent_digest: Digest,
    /// Numbered 2 as its parent is, over the same pre-state (frame 1's).
    alternate: AppShardFrame,
    /// `alternate` declaring another pre-state root.
    wrong_root: AppShardFrame,
    /// The honest child, frame 3.
    child: AppShardFrame,
    /// Numbered 4, over the honest child's state.
    skipped: AppShardFrame,
    /// Numbered 0, over the parent's state.
    zero: AppShardFrame,
    /// Numbered 2 as the parent is, over the parent's state.
    repeated: AppShardFrame,
}

/// Finalize `frame` and execute it canonically as the engine does.
fn execute(rig: &Rig, frame: &AppShardFrame) {
    commit_canonical_parent(rig, frame);
    let number = frame.header.as_ref().unwrap().frame_number;
    let done = materialize_app_shard_requests(
        rig.manager.as_ref(),
        &frame.requests,
        number,
        0,
        0,
        0,
        &rig.filter,
        0,
    )
    .unwrap();
    let digest = quil_execution::token_intrinsic::accumulator_header::report_digest(
        &done.accumulator_report,
    );
    update_outflow(&rig.outflows, number, |outflow| {
        outflow.fee_total = Some(done.fee_total);
        outflow.settlements = Some(done.settlements);
        outflow.spends = Some(done.spends);
        outflow.accumulator = Some(digest);
    });
    rig.materialized.store(number, Ordering::SeqCst);
}

fn committed_number() -> CommittedNumber {
    let rig = rig();
    let (tip, tip_digest) = parent(&rig, 0);
    offer(&rig, &tip);
    // Frame 1 carries no roots, so it is taken unchecked; every frame above it
    // is checked in full.
    let over_tip = executor(
        &rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    )
    .prepare(tip_digest, RANK)
    .unwrap();
    let parent = child_of(&rig, &over_tip, tip_digest);
    let parent_digest = offer(&rig, &parent);
    let alternate = child_at(&rig, &over_tip, parent_digest, RANK + 2);
    let mut wrong_root = alternate.clone();
    let header = wrong_root.header.as_mut().unwrap();
    header.state_roots[0] = vec![1; header.state_roots[0].len()];
    header.output = proposal_output(header);
    execute(&rig, &tip);
    let parents = executor(&rig, rig.clock.clone(), true, canonical_check(&rig));
    let over_parent = parents.prepare(parent_digest, RANK + 1).unwrap();
    let child = child_at(&rig, &over_parent, parent_digest, RANK + 2);
    let renumbered = |number: u64| {
        let mut frame = child.clone();
        let header = frame.header.as_mut().unwrap();
        header.frame_number = number;
        header.requests_root = compute_requests_root(
            &[],
            &rig.filter,
            number,
            Some(over_parent.manager.as_ref()),
            Some(&quil_tries::ShaInclusionProver),
            over_parent.crdt.has_forest(),
        )
        .unwrap();
        header.output = proposal_output(header);
        frame
    };
    let (zero, repeated) = (renumbered(0), renumbered(2));
    let over_child = parents.prepare(offer(&rig, &child), RANK + 2).unwrap();
    let skipped = child_at(&rig, &over_child, parent_digest, RANK + 2);
    let number = |frame: &AppShardFrame| frame.header.as_ref().unwrap().frame_number;
    assert_eq!(
        [
            number(&tip),
            number(&parent),
            number(&alternate),
            number(&child),
            number(&skipped),
        ],
        [1, 2, 2, 3, 4],
        "the alternate repeats its parent's number and the skipped one passes the child's"
    );
    assert_ne!(app_frame_digest(&alternate).unwrap(), parent_digest);
    CommittedNumber {
        tip,
        parent,
        parent_digest,
        alternate,
        wrong_root,
        child,
        skipped,
        zero,
        repeated,
    }
}

impl CommittedNumber {
    /// A member whose executed tip is frame 1.
    fn member(&self) -> Arc<Rig> {
        let member = Arc::new(rig());
        execute(&member, &self.tip);
        member
    }

    fn context(&self, epoch: u64) -> quil_cw_consensus::adapters::ProposalContext {
        quil_cw_consensus::adapters::ProposalContext {
            epoch,
            view: RANK + 2,
            parent_view: RANK + 1,
            parent: self.parent_digest,
            leader: None,
        }
    }

    fn votes(
        &self,
        voter: &dyn quil_cw_consensus::adapters::GlobalProposer,
        epoch: u64,
        frame: &AppShardFrame,
    ) -> bool {
        voter.verify_with_context(
            self.context(epoch),
            app_frame_digest(frame).unwrap(),
            Some(prost::Message::encode_to_vec(frame)),
        )
    }

    /// One ask of the adapter's verify loop: the vote, or `None` when the
    /// voter waits and is asked again.
    fn ask(
        &self,
        voter: &dyn quil_cw_consensus::adapters::GlobalProposer,
        epoch: u64,
        frame: &AppShardFrame,
    ) -> Option<bool> {
        voter
            .verify_or_defer(
                self.context(epoch),
                app_frame_digest(frame).unwrap(),
                Some(prost::Message::encode_to_vec(frame)),
            )
            .ok()
    }

    /// Why `parents` cannot execute the selected parent privately.
    fn refusal(&self, parents: &AppParentExecutor) -> String {
        parents
            .prepare(self.parent_digest, RANK + 1)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default()
    }
}

/// A member's private executor and its voter, both with the production
/// requests-root check.
fn voter_over(
    rig: &Rig,
    validate: ProposalValidation,
) -> (Arc<AppParentExecutor>, crate::cw_app_seams::AppSeamProposer) {
    voter_by(validator(), rig, validate)
}

/// [`voter_over`], judging proposals by `validator`.
fn voter_by(
    validator: Arc<BlsAppFrameValidator>,
    rig: &Rig,
    validate: ProposalValidation,
) -> (Arc<AppParentExecutor>, crate::cw_app_seams::AppSeamProposer) {
    let led = leader(rig, rig.clock.clone());
    let parents = Arc::new(executor_full(
        rig,
        rig.clock.clone(),
        validate,
        canonical_check(rig),
        led.clone(),
    ));
    let voter = seam_with(
        validator,
        rig,
        led,
        parents.clone(),
        Arc::new(Sent::default()),
    );
    (parents, voter)
}

fn valid() -> ProposalValidation {
    Arc::new(|_: &AppShardFrame| Ok(true))
}

const EXECUTING: &str = "canonical execution of the next frame is in progress";

/// The parent is finalized and still executing: the voter votes for no second
/// frame at the parent's own number, though the canonical state is that
/// frame's pre-state too, and the honest child waits for the execution.
#[test]
fn a_second_frame_at_an_executing_parents_number_gets_no_vote() {
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    commit_canonical_parent(&member, &frames.parent);
    let (parents, voter) = voter_over(&member, valid());
    let refusal = frames.refusal(&parents);
    assert!(refusal.contains(EXECUTING), "{refusal}");
    assert!(!parents.is_canonical_parent(frames.parent_digest).unwrap());
    assert!(
        !frames.votes(&voter, 0, &frames.alternate),
        "voted for a second frame 2 while frame 2 executes"
    );
    assert!(!frames.votes(&voter, 0, &frames.wrong_root));
    assert_ne!(
        frames.ask(&voter, 0, &frames.alternate),
        Some(true),
        "voted for a second frame 2 while frame 2 executes"
    );
    assert_eq!(
        frames.ask(&voter, 0, &frames.child),
        None,
        "the honest child waits for its executing parent"
    );
    execute(&member, &frames.parent);
    assert_eq!(frames.ask(&voter, 0, &frames.child), Some(true));
    assert_eq!(frames.ask(&voter, 0, &frames.alternate), Some(false));
}

/// A failed read of the shard's latest frame does not show that no execution
/// is in progress: the parent executes on nothing privately and its child gets
/// no vote. Once the store answers, the child waits for the execution.
/// Control: `QUIL_MUTATION_LATEST_FRAME_READ_ERROR_IS_IDLE`.
#[test]
fn an_unreadable_latest_frame_is_no_idle_shard() {
    use quil_cw_consensus::handoff::automaton::PARENT_STORE_FAULT;
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    commit_canonical_parent(&member, &frames.parent);
    let (parents, voter) = voter_over(&member, valid());
    let unreadable = quil_store::testing::UnreadableValue::new(
        &member.db.inner(),
        &quil_store::encoding::clock_shard_latest_index(&member.filter),
    );
    let error = parents.prepare(frames.parent_digest, RANK + 1).err();
    assert_eq!(
        error.as_ref().map(parent_fault),
        Some(Some(PARENT_STORE_FAULT)),
        "WAIT-SKIPPED: {error:?}"
    );
    assert_eq!(frames.ask(&voter, 0, &frames.child), Some(false));
    unreadable.repair();
    let refusal = frames.refusal(&parents);
    assert!(refusal.contains(EXECUTING), "{refusal}");
    assert_eq!(frames.ask(&voter, 0, &frames.child), None);
    execute(&member, &frames.parent);
    assert_eq!(frames.ask(&voter, 0, &frames.child), Some(true));
}

/// A member that executed the parent privately before it finalized votes for
/// the child, and refuses the second frame, while the canonical execution
/// runs; one that did not takes the child once it ends.
#[test]
fn an_executing_parents_honest_child_is_voted_for_over_either_execution() {
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    let (ahead, early) = voter_over(&member, valid());
    ahead.prepare(frames.parent_digest, RANK + 1).unwrap();
    commit_canonical_parent(&member, &frames.parent);
    let (parents, voter) = voter_over(&member, valid());
    let refusal = frames.refusal(&parents);
    assert!(refusal.contains(EXECUTING), "{refusal}");
    assert!(!frames.votes(&voter, 0, &frames.child));
    assert!(frames.votes(&early, 0, &frames.child));
    assert!(!frames.votes(&early, 0, &frames.alternate));
    // Once executed, the parent is the tip and the same voter takes the child.
    execute(&member, &frames.parent);
    assert!(frames.votes(&voter, 0, &frames.child));
    assert!(!frames.votes(&voter, 0, &frames.alternate));
}

/// The parent executes canonically while the voter prepares it, so the
/// private execution fails. Asked again, the voter takes the honest child
/// against the new tip; and while the engine's height still trails that tip
/// the second frame is refused and the child waits.
#[test]
fn an_honest_child_keeps_its_vote_when_its_parent_executes_during_the_check() {
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    let ran = Arc::new(AtomicBool::new(false));
    let hook: ProposalValidation = {
        let (member, parent, ran) = (member.clone(), frames.parent.clone(), ran.clone());
        Arc::new(move |_: &AppShardFrame| {
            if !ran.swap(true, Ordering::SeqCst) {
                execute(&member, &parent);
            }
            Ok(true)
        })
    };
    let (parents, voter) = voter_over(&member, hook);
    assert!(!parents.is_canonical_parent(frames.parent_digest).unwrap());
    let first = frames.ask(&voter, 0, &frames.child);
    assert!(ran.load(Ordering::SeqCst));
    assert!(
        parents.prepared.lock().unwrap().is_none(),
        "the private execution failed"
    );
    assert!(parents.is_canonical_parent(frames.parent_digest).unwrap());
    assert_ne!(
        first,
        Some(false),
        "refused the honest child of a parent that executed during the check"
    );
    member.materialized.store(1, Ordering::SeqCst);
    assert_eq!(
        frames.ask(&voter, 0, &frames.alternate),
        Some(false),
        "voted for a second frame 2 after frame 2 executed during the check"
    );
    assert_eq!(
        frames.ask(&voter, 0, &frames.child),
        None,
        "the honest child waits for the engine's height"
    );
    member.materialized.store(2, Ordering::SeqCst);
    assert_eq!(frames.ask(&voter, 0, &frames.child), Some(true));
    assert_eq!(frames.ask(&voter, 0, &frames.alternate), Some(false));
}

/// Without the parent's body, the clock store gives the parent's number only
/// once the parent is in it. Before that the store ends at frame 1 and the
/// proposal names the parent by digest alone; the voter votes for the second
/// frame in neither state.
#[test]
fn a_second_frame_under_a_missing_parent_gets_no_vote() {
    let frames = committed_number();
    let latest = |rig: &Rig| {
        let frame = rig.clock.get_latest_shard_clock_frame(&rig.filter).unwrap();
        let number = frame.header.as_ref().unwrap().frame_number;
        (number, app_frame_digest(&frame).unwrap())
    };
    let member = frames.member();
    let (parents, voter) = voter_over(&member, valid());
    let refusal = frames.refusal(&parents);
    assert!(
        refusal.contains("selected parent body is not available"),
        "{refusal}"
    );
    assert!(member.blocks.candidates(&frames.parent_digest).is_empty());
    let (number, digest) = latest(&member);
    assert_eq!(number, 1);
    assert_ne!(digest, frames.parent_digest);
    assert_eq!(
        frames.ask(&voter, 0, &frames.alternate),
        Some(false),
        "voted for a second frame 2 under a missing parent"
    );
    assert_eq!(frames.ask(&voter, 0, &frames.child), Some(false));
    commit_canonical_parent(&member, &frames.parent);
    assert_eq!(latest(&member), (2, frames.parent_digest));
    assert_ne!(
        frames.ask(&voter, 0, &frames.alternate),
        Some(true),
        "voted for a second frame 2 under a finalized missing parent"
    );
    assert!(!frames.votes(&voter, 0, &frames.alternate));
}

/// A voter that cannot read its materialized tip knows neither its own height
/// nor the parent's: it votes for neither frame, says so once however many
/// proposals it refuses, and says when it reads the tip again.
#[test]
fn a_voter_with_an_unreadable_tip_votes_for_no_frame_and_says_so() {
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    let (parents, voter) = voter_over(&member, valid());
    member
        .clock
        .delete_shard_clock_frame_range(&member.filter, 1, 2)
        .unwrap();
    assert!(
        parents.is_canonical_parent(frames.parent_digest).is_err(),
        "harness: the tip must be unreadable"
    );
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let installed = logs.install();
    for _ in 0..3 {
        assert_eq!(
            frames.ask(&voter, 0, &frames.alternate),
            Some(false),
            "voted for a second frame 2 with an unreadable tip"
        );
        assert_eq!(frames.ask(&voter, 0, &frames.child), Some(false));
    }
    let warned = logs.lines_with("materialized tip is unreadable");
    assert_eq!(warned.len(), 1, "{warned:?}");
    commit_canonical_parent(&member, &frames.tip);
    assert_eq!(frames.ask(&voter, 0, &frames.child), Some(true));
    assert_eq!(frames.ask(&voter, 0, &frames.alternate), Some(false));
    let ended = logs.lines_with("materialized tip is readable again");
    assert_eq!(ended.len(), 1, "{ended:?}");
    drop(installed);
}

/// Execution of the next frame may end between the read that finds the parent
/// to be the tip and the checks. The parent's number is the one that read
/// found: a frame numbered for the newer tip, over its state, is refused.
#[test]
fn a_frame_numbered_for_a_tip_that_moved_during_the_check_gets_no_vote() {
    let frames = committed_number();
    let member = frames.member();
    execute(&member, &frames.parent);
    let (parents, voter) = voter_over(&member, valid());
    let ran = Arc::new(AtomicBool::new(false));
    *parents.after_tip_read.lock().unwrap() = Some(Box::new({
        let (member, child, ran) = (member.clone(), frames.child.clone(), ran.clone());
        move || {
            execute(&member, &child);
            ran.store(true, Ordering::SeqCst);
        }
    }));
    let vote = frames.ask(&voter, 0, &frames.skipped);
    assert!(ran.load(Ordering::SeqCst));
    assert_eq!(member.materialized.load(Ordering::SeqCst), 3);
    assert_eq!(
        vote,
        Some(false),
        "voted for frame 4 naming frame 2 as its parent"
    );
}

/// A committee session starts at a base frame under its own genesis digest.
/// With the tip at the base, the session's first frame, base + 1, is voted
/// for, and a frame at the base's own number is not.
#[test]
fn the_first_frame_above_a_session_base_is_voted_for() {
    let base_digest = digest_from_identity([6; 32]);
    let source = rig();
    let (tip, tip_digest) = parent(&source, 0);
    offer(&source, &tip);
    let over_tip = executor(
        &source,
        source.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    )
    .prepare(tip_digest, RANK)
    .unwrap();
    let first = child_at(&source, &over_tip, base_digest, RANK + 2);
    let mut repeated = first.clone();
    let header = repeated.header.as_mut().unwrap();
    assert_eq!(header.frame_number, 2);
    header.frame_number = 1;
    header.output = proposal_output(header);

    let member = rig();
    execute(&member, &tip);
    let led = leader(&member, member.clock.clone());
    let parents = Arc::new(executor_at_base(
        &member,
        member.clock.clone(),
        valid(),
        canonical_check(&member),
        led.clone(),
        Some((1, [6; 32])),
    ));
    let voter = seam(&member, led, parents, Arc::new(Sent::default()));
    let votes = |frame: &AppShardFrame| {
        use quil_cw_consensus::adapters::{GlobalProposer as _, ProposalContext};
        voter.verify_with_context(
            ProposalContext {
                epoch: 1,
                view: RANK + 2,
                parent_view: 0,
                parent: base_digest,
                leader: None,
            },
            app_frame_digest(frame).unwrap(),
            Some(prost::Message::encode_to_vec(frame)),
        )
    };
    assert!(
        votes(&first),
        "refused the first frame above the session base"
    );
    assert!(!votes(&repeated));
}

/// A member on a new shard, with no frame and no cursor in its store, votes
/// for the shard's first frame and not for one that skips it.
#[test]
fn a_member_on_a_new_shard_votes_for_its_first_proposal() {
    use quil_cw_consensus::adapters::{GlobalProposer as _, ProposalContext};
    let member = rig();
    let origin = digest_from_identity(genesis());
    let first = child_on(
        &member,
        &member.manager.crdt(),
        &member.manager,
        &member.outflows,
        member.clock.as_ref(),
        (0, origin),
        (RANK, 0, &[]),
    );
    let mut skipped = first.clone();
    let header = skipped.header.as_mut().unwrap();
    assert_eq!(header.frame_number, 1);
    header.frame_number = 2;
    header.output = proposal_output(header);
    assert_eq!(cursor(&member.manager.crdt(), &member.filter), None);
    let (_, voter) = voter_over(&member, valid());
    let votes = |frame: &AppShardFrame| {
        voter.verify_with_context(
            ProposalContext {
                epoch: 0,
                view: RANK,
                parent_view: 0,
                parent: origin,
                leader: None,
            },
            app_frame_digest(frame).unwrap(),
            Some(prost::Message::encode_to_vec(frame)),
        )
    };
    assert!(votes(&first), "refused the first frame of a new shard");
    assert!(!votes(&skipped), "voted for frame 2 of a new shard");
}

/// A restarted member, its height read from the store as the engine reads it,
/// votes for the honest child of its executed tip at once.
#[test]
fn a_restarted_voter_votes_for_the_child_of_its_executed_tip() {
    let frames = committed_number();
    let mut member = rig();
    execute(&member, &frames.tip);
    execute(&member, &frames.parent);
    let height = member
        .manager
        .read_app_materialized_cursor(&member.filter)
        .unwrap();
    member.materialized = Arc::new(AtomicU64::new(height));
    member.blocks = BlockStore::new();
    let (_, voter) = voter_over(&member, valid());
    assert_eq!(
        frames.ask(&voter, 0, &frames.child),
        Some(true),
        "a restarted voter refused the honest child of its tip"
    );
    assert_eq!(frames.ask(&voter, 0, &frames.alternate), Some(false));
}

/// Frame number 0 follows no parent: it is refused over the materialized tip.
#[test]
fn frame_zero_over_the_executed_parent_gets_no_vote() {
    let frames = committed_number();
    let member = frames.member();
    execute(&member, &frames.parent);
    let (_, voter) = voter_over(&member, valid());
    assert!(frames.votes(&voter, 0, &frames.child));
    assert!(
        !frames.votes(&voter, 0, &frames.zero),
        "voted for frame 0 over the materialized tip"
    );
}

/// Frame number 0 is refused over a private execution of the parent too.
#[test]
fn frame_zero_over_a_privately_executed_parent_gets_no_vote() {
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    let (parents, voter) = voter_over(&member, valid());
    assert!(frames.votes(&voter, 0, &frames.child));
    assert!(parents.prepared.lock().unwrap().is_some());
    assert!(
        !frames.votes(&voter, 0, &frames.zero),
        "voted for frame 0 over a private execution"
    );
}

/// `voter` under a committee session of `rig`'s shard, reading its parents as
/// the engine's session host does.
fn session_voter(
    rig: &Rig,
    parents: Arc<AppParentExecutor>,
    voter: crate::cw_app_seams::AppSeamProposer,
) -> quil_cw_consensus::handoff::automaton::HandoffProposer {
    session_voter_after(rig, parents, voter, || {})
}

/// [`session_voter`] that runs `before_private` between the session's read of
/// the committed tip and its private execution of the parent.
fn session_voter_after(
    rig: &Rig,
    parents: Arc<AppParentExecutor>,
    voter: crate::cw_app_seams::AppSeamProposer,
    before_private: impl Fn() + Send + Sync + 'static,
) -> quil_cw_consensus::handoff::automaton::HandoffProposer {
    use crate::app_handoff::successor_tests::{commit, global_state};
    use quil_types::crypto::Signer as _;
    let (global, state) = global_state();
    let mut members: Vec<Vec<u8>> = (0..3)
        .map(|_| quil_crypto::FalconSigner::generate().public_key().to_vec())
        .collect();
    members.sort();
    let session = quil_cw_consensus::handoff::Session {
        chain_id: [7; 32],
        filter: rig.filter.clone(),
        generation: 1,
        genesis: genesis(),
        base_frame: 0,
        authorization: [0; 32],
        members,
    };
    commit(&global, &state, 1);
    quil_execution::global_intrinsic::handoff::initialize(&state, 2, &session).unwrap();
    commit(&global, &state, 2);
    let source = crate::app_handoff::ParentSource::new(
        session.clone(),
        global,
        rig.manager.crdt(),
        rig.clock.clone(),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(true)),
    )
    .unwrap();
    let committed = source.reader();
    quil_cw_consensus::handoff::automaton::HandoffProposer::new(Arc::new(voter), session, committed)
        .unwrap()
        .with_private_reader(Some(Arc::new(
            move |context: quil_cw_consensus::adapters::ProposalContext| {
                before_private();
                source.execute_private(&parents, context)
            },
        )))
}

/// Under a committee session the parent is read before the voter's check, by
/// the same private execution: the second frame gets no vote while the parent
/// executes or is missing.
#[test]
fn a_session_voter_refuses_without_the_parents_state() {
    let frames = committed_number();
    let host = |held: bool, committed: bool| {
        let member = frames.member();
        if held {
            offer(&member, &frames.parent);
        }
        if committed {
            commit_canonical_parent(&member, &frames.parent);
        }
        let (parents, voter) = voter_over(&member, valid());
        session_voter(&member, parents, voter)
    };
    // The session votes when the parent executes privately.
    let able = host(true, false);
    assert!(frames.votes(&able, 1, &frames.child));
    assert!(!frames.votes(&able, 1, &frames.alternate));
    for (held, committed) in [(true, true), (false, true), (false, false)] {
        let unable = host(held, committed);
        assert!(
            !frames.votes(&unable, 1, &frames.alternate),
            "held {held}, committed {committed}"
        );
        assert!(!frames.votes(&unable, 1, &frames.child));
    }
    // Neither held nor finalized: nothing here will bring it.
    assert_eq!(
        frames.ask(&host(false, false), 1, &frames.child),
        Some(false)
    );
}

/// Under a committee session an honest child waits for its parent's canonical
/// execution, and then for the engine's height, rather than losing the vote.
#[test]
fn a_session_vote_waits_while_its_parent_executes() {
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    commit_canonical_parent(&member, &frames.parent);
    let (parents, inner) = voter_over(&member, valid());
    let session = session_voter(&member, parents, inner);
    assert_eq!(
        frames.ask(&session, 1, &frames.child),
        None,
        "a session refused the honest child of an executing parent"
    );
    execute(&member, &frames.parent);
    member.materialized.store(1, Ordering::SeqCst);
    assert_eq!(
        frames.ask(&session, 1, &frames.child),
        None,
        "a session refused the honest child while the engine's height trails"
    );
    assert_eq!(frames.ask(&session, 1, &frames.alternate), Some(false));
    member.materialized.store(2, Ordering::SeqCst);
    assert_eq!(frames.ask(&session, 1, &frames.child), Some(true));
    assert_eq!(frames.ask(&session, 1, &frames.alternate), Some(false));
}

/// The parent may finish executing between a session's read of the committed
/// tip and its private execution of the parent, which then finds the parent
/// to be the tip. The honest child keeps its vote: the next ask finds the
/// parent committed.
#[test]
fn a_session_vote_survives_a_parent_that_commits_after_the_tip_read() {
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    let (parents, inner) = voter_over(&member, valid());
    let ran = Arc::new(AtomicBool::new(false));
    let session = session_voter_after(&member, parents, inner, {
        let (member, parent, ran) = (member.clone(), frames.parent.clone(), ran.clone());
        move || {
            if !ran.swap(true, Ordering::SeqCst) {
                execute(&member, &parent);
            }
        }
    });
    let first = frames.ask(&session, 1, &frames.child);
    assert!(ran.load(Ordering::SeqCst));
    assert_eq!(
        first, None,
        "a session refused the honest child of a parent that just committed"
    );
    assert_eq!(frames.ask(&session, 1, &frames.child), Some(true));
    assert_eq!(frames.ask(&session, 1, &frames.alternate), Some(false));
}

/// Execution commits the cursor before the engine advances its in-memory
/// height. Between the two the parent reads as the canonical tip while the
/// canonical check still counts from the frame below it: neither frame gets a
/// vote, on a plain host or under a committee session, until the height
/// reaches the cursor.
#[test]
fn no_frame_is_voted_for_while_the_engines_height_trails_the_cursor() {
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    execute(&member, &frames.parent);
    let (parents, plain) = voter_over(&member, valid());
    assert!(parents.is_canonical_parent(frames.parent_digest).unwrap());
    let (session_parents, inner) = voter_over(&member, valid());
    let session = session_voter(&member, session_parents, inner);
    let answers = |height: u64| {
        member.materialized.store(height, Ordering::SeqCst);
        [
            frames.votes(&plain, 0, &frames.alternate),
            frames.votes(&plain, 0, &frames.child),
            frames.votes(&session, 1, &frames.alternate),
            frames.votes(&session, 1, &frames.child),
        ]
    };
    // Plain host: alternate, child; session host: alternate, child.
    assert_eq!(answers(1), [false; 4], "height behind");
    assert_eq!(
        answers(2),
        [false, true, false, true],
        "height at the cursor"
    );
}

/// A vote whose parent is executing canonically waits past its patience for
/// that execution and is given as soon as it ends.
#[test]
fn a_vote_waits_for_the_canonical_execution_of_its_parent() {
    assert_eq!(
        vote_behind_the_canonical_execution(false),
        Some(true),
        "a vote behind the canonical execution of its parent was refused"
    );
}

/// It is given then though another private execution, which it does not need,
/// still runs.
#[test]
fn a_vote_over_the_new_tip_needs_no_end_of_another_execution() {
    assert_eq!(
        vote_behind_the_canonical_execution(true),
        Some(true),
        "a vote over the new tip waited for another private execution"
    );
}

/// The vote for an honest child asked while its parent executes canonically
/// and, with `another`, while the private execution of another frame runs,
/// which outlasts the vote. `None`: not given in the time a test may take.
fn vote_behind_the_canonical_execution(another: bool) -> Option<bool> {
    use quil_cw_consensus::_consensus::Automaton as _;
    use quil_cw_consensus::_runtime::{deterministic, Clock as _, Runner as _, Supervisor as _};
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    let child = offer(&member, &frames.child);
    let other = offer(&member, &sibling(&frames.parent, 8));
    let gate = Arc::new(Gate::default());
    let _open = OpenOnDrop(gate.clone());
    let (parents, voter) = voter_over(&member, gate.validation());
    let running = another.then(|| {
        let running = std::thread::spawn(move || parents.prepare(other, RANK + 1).map(|_| ()));
        gate.wait_entered();
        running
    });
    commit_canonical_parent(&member, &frames.parent);
    deterministic::Runner::timed(Duration::from_secs(86_400)).start(|context| async move {
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            Arc::new(voter),
            member.blocks.clone(),
        );
        let mut vote = automaton
            .verify(asked(RANK + 2, RANK + 1, frames.parent_digest), child)
            .await;
        context.sleep(EXECUTION).await;
        assert!(
            vote.try_recv().is_err(),
            "a vote was decided while its parent executes"
        );
        execute(&member, &frames.parent);
        let patience = std::time::Instant::now() + quil_cw_consensus::engine_host::TEST_HANG;
        let vote = loop {
            match vote.try_recv() {
                Ok(vote) => break Some(vote),
                Err(_) if std::time::Instant::now() > patience => break None,
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(1));
                    context.sleep(Duration::from_millis(250)).await;
                }
            }
        };
        if let Some(running) = running {
            assert!(!running.is_finished(), "premise: the other still runs");
            gate.open();
            let _ = running.join().unwrap();
        }
        vote
    })
}

/// A vote that waited for a private execution of its parent is decided by the
/// parent's own number, whether that execution succeeds or fails: neither a
/// second frame over the executed tip nor one over the parent's state, both
/// at the parent's number, is voted for or waited for.
#[test]
fn a_vote_deferred_behind_a_private_execution_takes_no_wrong_number() {
    use quil_cw_consensus::_consensus::Automaton as _;
    use quil_cw_consensus::_runtime::{deterministic, Clock as _, Runner as _, Supervisor as _};
    let frames = committed_number();
    for succeeds in [true, false] {
        for (case, frame, honest) in [
            ("over the parent's state", &frames.repeated, false),
            ("over the executed tip", &frames.alternate, false),
            ("the honest child", &frames.child, true),
        ] {
            let member = frames.member();
            offer(&member, &frames.parent);
            let proposal = offer(&member, frame);
            let gate = Arc::new(Gate::default());
            let _open = OpenOnDrop(gate.clone());
            let validate: ProposalValidation = {
                let gate = gate.clone();
                Arc::new(move |_: &AppShardFrame| {
                    gate.pass();
                    Ok(succeeds)
                })
            };
            let (parents, voter) = voter_over(&member, validate);
            let digest = frames.parent_digest;
            let running =
                std::thread::spawn(move || parents.prepare(digest, RANK + 1).map(|_| ()).is_ok());
            gate.wait_entered();
            let vote = deterministic::Runner::timed(Duration::from_secs(120)).start(
                |context| async move {
                    let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
                        context.child("automaton"),
                        Arc::new(voter),
                        member.blocks.clone(),
                    );
                    let mut vote = automaton
                        .verify(asked(RANK + 2, RANK + 1, digest), proposal)
                        .await;
                    context.sleep(EXECUTION).await;
                    gate.open();
                    assert_eq!(running.join().unwrap(), succeeds, "premise");
                    // Virtual time: a wrong number is refused, not waited for.
                    context.sleep(EXECUTION).await;
                    vote.try_recv().ok()
                },
            );
            assert_eq!(
                vote,
                Some(honest && succeeds),
                "{case}, the parent's execution succeeds: {succeeds}"
            );
        }
    }
}

/// A member that holds the selected parent, and its voter: under a committee
/// session (epoch 1) or without one (epoch 0). The private execution of the
/// parent fails with `error` until `free`.
struct Unproven {
    frames: CommittedNumber,
    free: Arc<AtomicBool>,
    epoch: u64,
    voter: Box<dyn quil_cw_consensus::adapters::GlobalProposer>,
}

impl Unproven {
    fn new(session: bool, error: fn() -> QuilError) -> Self {
        Self::noting(session, error, None)
    }

    /// [`Self::new`], whose voter notes its refusals in `liveness`.
    fn noting(
        session: bool,
        error: fn() -> QuilError,
        liveness: Option<Arc<quil_cw_consensus::adapters::Liveness>>,
    ) -> Self {
        let frames = committed_number();
        let member = frames.member();
        offer(&member, &frames.parent);
        let free = Arc::new(AtomicBool::new(false));
        let validate: ProposalValidation = {
            let free = free.clone();
            Arc::new(move |_: &AppShardFrame| {
                if free.load(Ordering::SeqCst) {
                    Ok(true)
                } else {
                    Err(error())
                }
            })
        };
        let (parents, plain) = voter_over(&member, validate);
        Self {
            voter: if session {
                Box::new(session_voter(&member, parents, plain).with_liveness(liveness))
            } else {
                Box::new(plain.with_liveness(liveness))
            },
            epoch: session.into(),
            frames,
            free,
        }
    }

    fn ask(&self, frame: &AppShardFrame) -> Option<bool> {
        self.frames.ask(self.voter.as_ref(), self.epoch, frame)
    }
}

fn proof_worker(outcome: &str) -> QuilError {
    QuilError::ExecutionUnavailable(outcome.into())
}

/// A vote whose parent's execution got no answer on a proof is asked again,
/// naming the proof worker, and given in the same view once there is one.
fn a_vote_outlasts(session: bool, error: fn() -> QuilError) {
    let member = Unproven::new(session, error);
    let child = &member.frames.child;
    for _ in 0..3 {
        let asked = member.voter.verify_or_defer(
            member.frames.context(member.epoch),
            app_frame_digest(child).unwrap(),
            Some(prost::Message::encode_to_vec(child)),
        );
        let deferral = asked.expect_err("a proof without an answer refused the vote");
        assert!(deferral.until_view_end, "{deferral:?}");
        let why = deferral.why.unwrap_or_default();
        assert!(why.contains("token proof worker"), "{why}");
    }
    member.free.store(true, Ordering::SeqCst);
    assert_eq!(member.ask(child), Some(true), "the proof has its answer");
    assert_eq!(member.ask(&member.frames.alternate), Some(false));
}

#[test]
fn a_session_vote_outlasts_a_busy_proof_worker() {
    a_vote_outlasts(true, || {
        proof_worker(quil_execution::token_intrinsic::PROOF_WORKER_BUSY)
    });
}

#[test]
fn a_session_vote_outlasts_a_timed_out_proof_worker() {
    a_vote_outlasts(true, || {
        proof_worker(quil_execution::token_intrinsic::PROOF_WORKER_TIMEOUT)
    });
}

#[test]
fn a_vote_without_a_session_outlasts_a_busy_proof_worker() {
    a_vote_outlasts(false, || {
        proof_worker(quil_execution::token_intrinsic::PROOF_WORKER_BUSY)
    });
}

#[test]
fn a_vote_without_a_session_outlasts_a_timed_out_proof_worker() {
    a_vote_outlasts(false, || {
        proof_worker(quil_execution::token_intrinsic::PROOF_WORKER_TIMEOUT)
    });
}

/// Any other failed execution of the parent refuses the vote at once.
fn a_vote_is_refused_after_another_failure(session: bool) {
    let errors: [fn() -> QuilError; 3] = [
        || proof_worker("token proof worker: Process(UnexpectedExit(Some(1)))"),
        || unavailable("the frame does not execute"),
        || QuilError::Store("injected read failure".into()),
    ];
    for error in errors {
        let member = Unproven::new(session, error);
        assert_eq!(
            member.ask(&member.frames.child),
            Some(false),
            "a vote waits for {}",
            error()
        );
    }
}

/// A vote refused for a lasting fault names it, and its stall is no wait; one
/// refused for want of something that may still arrive keeps the wait's text.
fn a_refused_vote_names_a_lasting_fault(session: bool) {
    use quil_cw_consensus::handoff::automaton::{
        PARENT_FAILS_CHECKS, PARENT_PROOF_WORKER_FAILED, PARENT_STORE_FAULT,
    };
    type Fault = (fn() -> QuilError, &'static str, &'static str);
    let faults: [Fault; 4] = [
        (
            || proof_worker("token proof worker: Process(UnexpectedExit(None))"),
            PARENT_PROOF_WORKER_FAILED,
            "this node's proof worker crashed",
        ),
        (
            || QuilError::Store("injected read failure".into()),
            PARENT_STORE_FAULT,
            "check the disk",
        ),
        (
            || QuilError::SelectedParentInvalid("injected refusal".into()),
            PARENT_FAILS_CHECKS,
            "fails this node's own checks",
        ),
        (
            || QuilError::Crypto("injected refusal".into()),
            PARENT_FAILS_CHECKS,
            "fails this node's own checks",
        ),
    ];
    for (error, reason, says) in faults {
        let (refused, action) = refusal_of(session, error);
        assert_eq!(refused, reason, "for {}", error());
        assert!(action.contains(says), "{action}");
        assert!(!action.contains("ends by itself"), "{action}");
    }
    if session {
        let (_, action) = refusal_of(session, || unavailable("a frame is missing here"));
        assert!(action.contains("ends by itself"), "{action}");
    }
}

/// Without a session too, a vote over a parent that waits names the wait and
/// not the proposal ([`refusal_of`] asserts the refusal). Control:
/// `QUIL_MUTATION_PLAIN_WAIT_BLAMES_PROPOSAL`.
#[test]
fn a_vote_without_a_session_names_the_wait_of_its_parent() {
    let (reason, action) = refusal_of(false, || unavailable("a frame is missing here"));
    assert_eq!(reason, "parent unavailable", "the wait is named");
    assert!(action.contains("ends by itself"), "{action}");
}

/// Why a vote over a parent whose execution fails with `error` counts as
/// refused, and the action of the stall it causes.
fn refusal_of(session: bool, error: fn() -> QuilError) -> (&'static str, &'static str) {
    use quil_cw_consensus::adapters::{Liveness, Step};
    let liveness = Arc::new(Liveness::default());
    let member = Unproven::noting(session, error, Some(liveness.clone()));
    assert_eq!(member.ask(&member.frames.child), Some(false), "{}", error());
    let view = member.frames.context(member.epoch).view;
    liveness.settle(Step::Verify, view, false);
    wide::only_refusal(&liveness.decisions())
}

/// The stall of a session member whose proof worker crashed says so, and never
/// that a wait ends it. Control: `QUIL_MUTATION_CRASH_READS_AS_WAIT`.
#[test]
fn a_session_vote_refused_by_a_crashed_proof_worker_is_no_wait() {
    let crash = || proof_worker("token proof worker: Process(UnexpectedExit(None))");
    let (_, action) = refusal_of(true, crash);
    assert!(!action.contains("ends by itself"), "a wait: {action}");
    assert!(action.contains("proof worker crashed"), "{action}");
}

/// Control: `QUIL_MUTATION_STORE_FAULT_READS_AS_WAIT`.
#[test]
fn a_session_vote_names_the_lasting_fault_it_is_refused_for() {
    a_refused_vote_names_a_lasting_fault(true);
}

/// Control: `QUIL_MUTATION_PLAIN_VOTE_NAMES_NO_FAULT`.
#[test]
fn a_vote_without_a_session_names_the_lasting_fault_it_is_refused_for() {
    a_refused_vote_names_a_lasting_fault(false);
}

/// A parent that this node's own checks refuse is a lasting fault, by the
/// validation as by the check of its contents; one checked before this node
/// is there waits. Control: `QUIL_MUTATION_FAILED_CHECK_READS_AS_WAIT`.
#[test]
fn a_parent_failing_the_checks_is_told_from_one_not_checkable_yet() {
    use quil_cw_consensus::handoff::automaton::PARENT_FAILS_CHECKS;
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    let (parents, _) = voter_over(&member, Arc::new(|_: &AppShardFrame| Ok(false)));
    let refused = parents
        .prepare(frames.parent_digest, RANK + 1)
        .err()
        .expect("the validation refuses it");
    assert_eq!(parent_fault(&refused), Some(PARENT_FAILS_CHECKS));
    for reason in [
        "pre-state root differs",
        "requests root differs from the body",
    ] {
        let error = parent_check_failed(reason, "");
        assert_eq!(parent_fault(&error), Some(PARENT_FAILS_CHECKS), "{reason}");
    }
    for reason in CHECK_WAITS {
        let error = parent_check_failed(reason, "");
        assert_eq!(parent_fault(&error), None, "{reason}");
    }
}

/// A damaged record of the materialized tip is a fault of the store, which no
/// wait repairs. Control: `QUIL_MUTATION_DAMAGED_RECORD_WAITS`.
#[test]
fn a_damaged_record_of_the_tip_is_a_store_fault() {
    use quil_cw_consensus::handoff::automaton::PARENT_STORE_FAULT;
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    let (parents, _) = voter_over(&member, valid());
    // Frame 2 lies where frame 1, the tip, is stored.
    member
        .db
        .inner()
        .put(
            quil_store::encoding::clock_shard_frame_key(&member.filter, 1),
            prost::Message::encode_to_vec(&frames.parent),
        )
        .unwrap();
    let refused = parents
        .prepare(frames.parent_digest, RANK + 1)
        .err()
        .expect("the tip's record is another frame");
    assert!(refused.to_string().contains("inconsistent"), "{refused}");
    assert_eq!(
        parent_fault(&refused),
        Some(PARENT_STORE_FAULT),
        "{refused}"
    );
}

/// The plain voter, which reads the tip itself, names that fault too. Control:
/// `QUIL_MUTATION_TIP_FAULT_UNNAMED`.
#[test]
fn a_vote_without_a_session_names_the_damaged_record_of_the_tip() {
    use quil_cw_consensus::adapters::{Liveness, Step};
    let frames = committed_number();
    let member = frames.member();
    offer(&member, &frames.parent);
    member
        .db
        .inner()
        .put(
            quil_store::encoding::clock_shard_frame_key(&member.filter, 1),
            prost::Message::encode_to_vec(&frames.parent),
        )
        .unwrap();
    let liveness = Arc::new(Liveness::default());
    let voter = voter_over(&member, valid())
        .1
        .with_liveness(Some(liveness.clone()));
    assert_eq!(frames.ask(&voter, 0, &frames.child), Some(false));
    liveness.settle(Step::Verify, frames.context(0).view, false);
    let (reason, action) = wide::only_refusal(&liveness.decisions());
    assert_eq!(
        reason,
        quil_cw_consensus::handoff::automaton::PARENT_STORE_FAULT,
        "the damaged tip"
    );
    assert!(action.contains("check the disk"), "{action}");
    assert!(!action.contains("ends by itself"), "{action}");
}

/// By the real proposal validation, a parent anchored at a GLOBAL frame this
/// node does not hold waits for the frame, and one stamped ahead of this node's
/// clock for the time; one whose output is wrong is a lasting fault. Control:
/// `QUIL_MUTATION_ANCHOR_IS_A_FAULT`.
#[test]
fn a_parent_anchored_at_an_unheld_global_frame_is_a_wait() {
    use quil_cw_consensus::handoff::automaton::PARENT_FAILS_CHECKS;
    const ANCHOR: u64 = 3;
    let frames = committed_number();
    let member = frames.member();
    let validator = BlsAppFrameValidator::new(
        Arc::new(crate::test_support::TestProverRegistry::default()),
        Arc::new(quil_crypto::FalconKeyConstructor),
        Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
    )
    .with_clock_store(member.clock.clone());
    let (parents, _) = voter_over(
        &member,
        Arc::new(move |frame: &AppShardFrame| validator.validate_notarized_parent(frame)),
    );
    let refused = |timestamp: i64, beacon: u8| {
        let mut frame = frames.parent.clone();
        let header = frame.header.as_mut().unwrap();
        header.global_frame_number = ANCHOR;
        header.timestamp = timestamp;
        header.output = quil_crypto::porep::deterministic_app_frame_output(
            &header.parent_selector,
            &header.requests_root,
            &header.state_roots,
            &quil_crypto::porep::derive_storage_beacon(ANCHOR, &[beacon; 516]),
            header.frame_number,
            header.rank,
            &header.prover,
            header.difficulty,
            header.fee_multiplier_vote,
            header.timestamp,
            &header.storage_attestation_root,
            0,
            &header.settlements,
            &header.accumulator,
            &header.spends,
        );
        let error = parents
            .prepare(offer(&member, &frame), RANK + 1)
            .err()
            .expect("the validation refuses it");
        (parent_fault(&error), error.to_string())
    };
    let (fault, text) = refused(1, ANCHOR as u8);
    assert!(
        text.contains("anchored global frame 3 unavailable"),
        "{text}"
    );
    assert_eq!(fault, None, "an unheld anchor: {text}");
    hold_global_frames(&member, ANCHOR);
    let (fault, text) = refused(i64::MAX, ANCHOR as u8);
    assert!(text.contains("too far in the future"), "{text}");
    assert_eq!(fault, None, "{text}");
    let (fault, text) = refused(1, ANCHOR as u8 + 1);
    assert!(text.contains("does not match header"), "{text}");
    assert_eq!(fault, Some(PARENT_FAILS_CHECKS), "{text}");
    // The storage attestation reads the frame again.
    let error = parent_validation_failed(QuilError::Crypto(
        "storage attestation: global frame 3 unavailable: not found".into(),
    ));
    assert_eq!(parent_fault(&error), None, "{error}");
}

/// By the real validation, a proposal whose anchored GLOBAL frame the store
/// fails to read, or a parent, is refused as before and names the store, not a
/// frame that may still arrive. Control:
/// `QUIL_MUTATION_ANCHOR_READ_ERROR_DROPPED`.
#[test]
fn an_unreadable_anchor_is_a_store_fault() {
    use quil_cw_consensus::handoff::automaton::PARENT_STORE_FAULT;
    const ANCHOR: u64 = 3;
    let frames = committed_number();
    let member = frames.member();
    // The latest GLOBAL frame, read first, is another.
    hold_global_frames(&member, ANCHOR + 1);
    let validator = Arc::new(
        BlsAppFrameValidator::new(
            Arc::new(crate::test_support::TestProverRegistry::default()),
            Arc::new(quil_crypto::FalconKeyConstructor),
            Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        )
        .with_clock_store(member.clock.clone()),
    );
    let parent_validator = validator.clone();
    let validate: ProposalValidation =
        Arc::new(move |frame: &AppShardFrame| parent_validator.validate_notarized_parent(frame));
    let mut frame = frames.parent.clone();
    let header = frame.header.as_mut().unwrap();
    header.global_frame_number = ANCHOR;
    let _unreadable = quil_store::testing::UnreadableValue::new(
        &member.db.inner(),
        &quil_store::encoding::clock_global_frame_key(ANCHOR),
    );
    let voter = voter_by(validator, &member, validate);
    let (vote, reason, fault) = judged_by(voter, &frames, &member, &frame);
    assert_eq!(vote, Some(false));
    assert_eq!(
        reason,
        Some("anchored GLOBAL frame not readable from the store")
    );
    assert_eq!(fault, Some(Some(PARENT_STORE_FAULT)));
}

/// A member's vote on a frame, why it is refused, and how the frame's child
/// names that.
type Judged = (
    Option<bool>,
    Option<&'static str>,
    Option<Option<&'static str>>,
);

/// This member's judgment of `frame` over the tip, `validate` judging parents.
fn judged(
    frames: &CommittedNumber,
    member: &Rig,
    validate: ProposalValidation,
    frame: &AppShardFrame,
) -> Judged {
    judged_by(voter_over(member, validate), frames, member, frame)
}

/// The judgment of `frame` over the tip by the executor and voter of `member`.
fn judged_by(
    (parents, voter): (Arc<AppParentExecutor>, crate::cw_app_seams::AppSeamProposer),
    frames: &CommittedNumber,
    member: &Rig,
    frame: &AppShardFrame,
) -> Judged {
    use quil_cw_consensus::adapters::{GlobalProposer as _, Liveness, ProposalContext, Step};
    let context = ProposalContext {
        epoch: 0,
        view: RANK + 1,
        parent_view: RANK,
        parent: app_frame_digest(&frames.tip).unwrap(),
        leader: None,
    };
    let digest = offer(member, frame);
    let liveness = Arc::new(Liveness::default());
    let vote = voter
        .with_liveness(Some(liveness.clone()))
        .verify_or_defer(context, digest, Some(prost::Message::encode_to_vec(frame)))
        .ok();
    let reason = (vote != Some(true)).then(|| {
        liveness.settle(Step::Verify, context.view, false);
        wide::only_refusal(&liveness.decisions()).0
    });
    let fault = parents
        .prepare(digest, RANK + 1)
        .err()
        .map(|error| parent_fault(&error));
    (vote, reason, fault)
}

/// A frame checked against this member's record under `key`, which the store
/// fails to read, is refused as one it does not hold is, but names the store.
fn a_record_that_cannot_be_read_is_a_store_fault(key: fn(&[u8], u64) -> Vec<u8>) {
    use quil_cw_consensus::handoff::automaton::PARENT_STORE_FAULT;
    let frames = committed_number();
    let member = frames.member();
    member.outflows.lock().unwrap().remove(&1);
    let unreadable =
        quil_store::testing::UnreadableValue::new(&member.db.inner(), &key(&member.filter, 1));
    let (vote, reason, fault) = judged(&frames, &member, valid(), &frames.parent);
    assert_eq!(vote, Some(false));
    assert_eq!(reason, Some("own records not readable from the store"));
    assert_eq!(fault, Some(Some(PARENT_STORE_FAULT)));
    unreadable.repair();
    assert_eq!(
        judged(&frames, &member, valid(), &frames.parent),
        (Some(true), None, None),
        "the record reads again"
    );
}

/// Control: `QUIL_MUTATION_FEE_TOTAL_READ_ERROR_DROPPED`.
#[test]
fn an_unreadable_fee_total_is_a_store_fault() {
    a_record_that_cannot_be_read_is_a_store_fault(
        quil_store::encoding::clock_shard_frame_fee_total_key,
    );
}

/// Control: `QUIL_MUTATION_SETTLEMENTS_READ_ERROR_DROPPED`.
#[test]
fn an_unreadable_settlement_relay_is_a_store_fault() {
    a_record_that_cannot_be_read_is_a_store_fault(
        quil_store::encoding::clock_shard_frame_settlements_key,
    );
}

/// Control: `QUIL_MUTATION_ACCUMULATOR_READ_ERROR_DROPPED`.
#[test]
fn an_unreadable_accumulator_report_is_a_store_fault() {
    a_record_that_cannot_be_read_is_a_store_fault(
        quil_store::encoding::clock_shard_frame_accumulator_key,
    );
}

/// Control: `QUIL_MUTATION_SPENDS_READ_ERROR_DROPPED`.
#[test]
fn an_unreadable_spend_relay_is_a_store_fault() {
    a_record_that_cannot_be_read_is_a_store_fault(
        quil_store::encoding::clock_shard_frame_spends_key,
    );
}

/// A frame whose header declares of the frame below it what this node holds no
/// record of (`key`) is refused as `not_held`, a wait for its child; one
/// that declares another value (`declare`) is refused as `differs`, a lasting
/// fault.
fn a_record_not_held_is_told_from_one_that_differs(
    (not_held, differs): (&'static str, &'static str),
    key: fn(&[u8], u64) -> Vec<u8>,
    declare: fn(&mut FrameHeader),
) {
    use quil_cw_consensus::handoff::automaton::PARENT_FAILS_CHECKS;
    let frames = committed_number();
    let member = frames.member();
    let judged = |frame: &AppShardFrame| judged(&frames, &member, valid(), frame);
    assert_eq!(judged(&frames.parent), (Some(true), None, None));
    let mut other = frames.parent.clone();
    let header = other.header.as_mut().unwrap();
    declare(header);
    header.timestamp = 1;
    header.output = proposal_output(header);
    assert_eq!(
        judged(&other),
        (Some(false), Some(differs), Some(Some(PARENT_FAILS_CHECKS)))
    );
    // The other records are read from the store again.
    member.outflows.lock().unwrap().remove(&1);
    let key = key(&member.filter, 1);
    assert!(member.db.inner().get(&key).unwrap().is_some(), "setup");
    member.db.inner().delete(&key).unwrap();
    assert_eq!(
        judged(&frames.parent),
        (Some(false), Some(not_held), Some(None)),
        "a record this node does not hold"
    );
}

/// Control: `QUIL_MUTATION_FEE_TOTAL_READS_AS_DIFFERS`.
#[test]
fn a_fee_total_not_held_is_a_wait() {
    a_record_not_held_is_told_from_one_that_differs(
        (crate::cw_app_seams::FEE_TOTAL_NOT_HELD, "fee total differs"),
        quil_store::encoding::clock_shard_frame_fee_total_key,
        |header| header.fee_total = 7u128.to_be_bytes().to_vec(),
    );
}

/// Control: `QUIL_MUTATION_SETTLEMENTS_READ_AS_DIFFER`.
#[test]
fn a_settlement_relay_not_held_is_a_wait() {
    a_record_not_held_is_told_from_one_that_differs(
        (
            crate::cw_app_seams::SETTLEMENTS_NOT_HELD,
            "settlement relay differs",
        ),
        quil_store::encoding::clock_shard_frame_settlements_key,
        |header| header.settlements = vec![1],
    );
}

/// Control: `QUIL_MUTATION_ACCUMULATOR_READS_AS_DIFFERS`.
#[test]
fn an_accumulator_report_not_held_is_a_wait() {
    a_record_not_held_is_told_from_one_that_differs(
        (
            crate::cw_app_seams::ACCUMULATOR_NOT_HELD,
            "accumulator report differs",
        ),
        quil_store::encoding::clock_shard_frame_accumulator_key,
        |header| header.accumulator = vec![1],
    );
}

/// Control: `QUIL_MUTATION_SPENDS_READ_AS_DIFFER`.
#[test]
fn a_spend_relay_not_held_is_a_wait() {
    a_record_not_held_is_told_from_one_that_differs(
        (crate::cw_app_seams::SPENDS_NOT_HELD, "spend relay differs"),
        quil_store::encoding::clock_shard_frame_spends_key,
        |header| header.spends = vec![1],
    );
}

/// The error of a parent under whose digest two bodies are held, in the order
/// of `waits`: one that waits for a frame, and one that fails the validation.
fn error_of_two_bodies(waits: [bool; 2]) -> QuilError {
    let frames = committed_number();
    let member = frames.member();
    let (parents, _) = voter_over(
        &member,
        Arc::new(
            |frame: &AppShardFrame| match frame.header.as_ref().unwrap().difficulty {
                1 => Err(unavailable("a frame is missing here")),
                _ => Err(QuilError::Crypto("a forged body".into())),
            },
        ),
    );
    for wait in waits {
        // The digest covers the output alone.
        let mut body = frames.parent.clone();
        body.header.as_mut().unwrap().difficulty = if wait { 1 } else { 2 };
        assert_eq!(app_frame_digest(&body), Some(frames.parent_digest));
        member.blocks.put_from(
            frames.parent_digest,
            prost::Message::encode_to_vec(&body),
            &[wait.into()],
        );
    }
    let held = member.blocks.candidates(&frames.parent_digest);
    assert_eq!(held.len(), 2, "setup: both bodies are held");
    parents
        .prepare(frames.parent_digest, RANK + 1)
        .err()
        .expect("neither body executes")
}

/// Control: `QUIL_MUTATION_FIRST_ERROR_WINS`.
#[test]
fn a_body_that_waits_goes_before_a_refused_one_that_came_first() {
    let error = error_of_two_bodies([false, true]);
    assert_eq!(parent_fault(&error), None, "the refused body won: {error}");
}

/// Control: `QUIL_MUTATION_LAST_ERROR_WINS`.
#[test]
fn a_body_that_waits_goes_before_a_refused_one_that_came_last() {
    let error = error_of_two_bodies([true, false]);
    assert_eq!(parent_fault(&error), None, "the refused body won: {error}");
}

/// Nor does a member's body refused at execution, under a deeper frame's
/// digest, hide that the leader's body beside it waits. Control:
/// `QUIL_MUTATION_ALTERNATE_WAIT_DROPPED`.
#[test]
fn a_wait_of_the_body_beside_a_refused_one_is_kept() {
    let rig = rig();
    let missing = Arc::new(AtomicBool::new(false));
    let validate: ProposalValidation = {
        let missing = missing.clone();
        Arc::new(move |frame: &AppShardFrame| {
            if missing.load(Ordering::SeqCst)
                && frame.header.as_ref().unwrap().frame_number == 2
                && frame.requests.is_empty()
            {
                return Err(unavailable("a frame is missing here"));
            }
            Ok(true)
        })
    };
    let executor = executor_with(
        &rig,
        rig.clock.clone(),
        validate,
        Arc::new(|_: &AppShardFrame| Ok(())),
    );
    let (first, first_digest) = parent(&rig, 0);
    offer(&rig, &first);
    let leaders = child_of(
        &rig,
        &executor.prepare(first_digest, RANK).unwrap(),
        first_digest,
    );
    let digest = app_frame_digest(&leaders).unwrap();
    let mut forged = leaders.clone();
    forged.requests = vec![super::super::cited_frame_fetch_tests::mint_claim_bundle(5)];
    for (body, member) in [(&forged, b"member"), (&leaders, b"leader")] {
        rig.blocks
            .put_from(digest, prost::Message::encode_to_vec(body), member);
    }
    missing.store(true, Ordering::SeqCst);
    let error = executor
        .prepare(digest, RANK + 1)
        .err()
        .expect("no body executes");
    assert_eq!(parent_fault(&error), None, "the wait was dropped: {error}");
    assert!(
        error.to_string().contains("a frame is missing here"),
        "{error}"
    );
    missing.store(false, Ordering::SeqCst);
    assert!(
        executor.prepare(digest, RANK + 1).is_ok(),
        "the leader's body executes once the frame is there"
    );
}

#[test]
fn a_session_vote_is_refused_when_its_parent_cannot_be_executed() {
    a_vote_is_refused_after_another_failure(true);
}

#[test]
fn a_vote_without_a_session_is_refused_when_its_parent_cannot_be_executed() {
    a_vote_is_refused_after_another_failure(false);
}

/// A leader's turn waits for the answer a counted number of times.
#[test]
fn a_session_turn_counts_its_waits_for_a_proof_worker() {
    let member = Unproven::new(true, || {
        proof_worker(quil_execution::token_intrinsic::PROOF_WORKER_BUSY)
    });
    let context = member.frames.context(member.epoch);
    let asks = (1..100).find(|_| {
        assert_eq!(member.voter.propose_or_defer(context), Ok(None));
        member.voter.propose_retry().is_none()
    });
    assert!(
        asks.is_some_and(|asks| asks > 1),
        "asks of a turn: {asks:?}"
    );
}

/// The vertex-removes phase, as a header orders its state roots.
const REMOVES: usize = 1;

/// The first eighth of the application.
fn first_eighth() -> Vec<u8> {
    quil_forest::encode_shard_bit_path(&quil_execution::domains::QUIL_TOKEN, &[false; 3])
}

/// A member of `filter` at its frame 1, and that frame. The application's
/// first eighth holds a vertex and removed none; two vertices outside it are
/// removed. A `confined` member dropped every other shard's leaves, as a worker
/// does once it left them.
fn member_beside_removed(filter: Vec<u8>, confined: bool) -> (Rig, AppShardFrame) {
    let mut rig = rig();
    // A data worker's own store, as every store a worker evicts from is.
    let role = quil_forest::StoreRole::Worker(9_601);
    assert!(rig.db.inner().register_store(role));
    rig.filter = filter;
    hold_global_frames(&rig, 9);
    let crdt = rig.manager.crdt();
    let at = |first: u8| quil_hypergraph::Location {
        app_address: quil_execution::domains::QUIL_TOKEN,
        data_address: [first; 32],
    };
    for first in [0x01, 0x41, 0x81] {
        crdt.add_vertex(&at(first), &[first; 48]).unwrap();
    }
    crdt.commit(0).unwrap();
    for first in [0x41, 0x81] {
        crdt.remove_vertex(&at(first)).unwrap();
    }
    let (tip, _) = parent(&rig, 4);
    execute_empty(&rig, &tip);
    if confined {
        let keep = [first_eighth()];
        crate::worker_payload_eviction::evict_outside(&crdt, &keep).unwrap();
        crate::test_support::confine_to_shards(&crdt, &keep).unwrap();
    }
    (rig, tip)
}

/// [`member_beside_removed`] of the first eighth.
fn member_beside_removed_siblings(confined: bool) -> (Rig, AppShardFrame) {
    member_beside_removed(first_eighth(), confined)
}

/// The proposal of `rig`'s leader over `tip`, as its voters receive it.
fn proposal_over(rig: &Rig, tip: &AppShardFrame) -> AppShardFrame {
    use quil_consensus::leader_provider::LeaderProvider as _;
    let above = tip.header.as_ref().unwrap();
    let parent_id: quil_consensus::models::Identity =
        quil_crypto::poseidon::hash_bytes_to_32(&above.output)
            .unwrap()
            .to_vec();
    let state = leader_with(rig, rig.clock.clone(), one_active_prover(rig))
        .prove_next_state(RANK + 1, &rig.filter, above.frame_number, &parent_id)
        .unwrap();
    crate::cw_app_seams::app_frame_from_state(&state, vec![], vec![])
}

/// Two members at the same frame with the same leaves of their shard, one of
/// them `confined`: the leader's proposal gets the other's vote.
fn a_vote_crosses_the_empty_forms(leader_confined: bool) {
    let zeros = vec![0; 32];
    let placeholder = quil_forest::subtree_proof::EMPTY_ROOT.to_vec();
    let (leader, tip) = member_beside_removed_siblings(leader_confined);
    let (voter, _) = member_beside_removed_siblings(!leader_confined);
    let frame = proposal_over(&leader, &tip);
    assert_eq!(
        canonical_check(&leader)(&frame),
        Ok(()),
        "harness: a member with the leader's own siblings votes for it"
    );

    let declared = &frame.header.as_ref().unwrap().state_roots;
    let held = voter
        .manager
        .crdt()
        .proposal_state_roots(&voter.filter)
        .unwrap();
    let forms = if leader_confined {
        (zeros, placeholder)
    } else {
        (placeholder, zeros)
    };
    assert_eq!(
        (&declared[REMOVES], &held[REMOVES]),
        (&forms.0, &forms.1),
        "harness: the members read the empty phase in the two forms"
    );
    for phase in [0, 2, 3] {
        assert_eq!(declared[phase], held[phase], "harness: phase {phase}");
    }
    assert_ne!(declared[0], forms.0, "harness: the shard holds a vertex");
    assert!(
        holds_phase_root(&voter.filter, &held[REMOVES], &declared[REMOVES]),
        "harness: the replay takes the declared root for the held one"
    );
    assert_eq!(
        canonical_check(&voter)(&frame),
        Ok(()),
        "VALID-PROPOSAL-REFUSED: leader confined {leader_confined}"
    );
}

#[test]
fn a_member_with_siblings_votes_for_a_confined_leaders_empty_phase() {
    a_vote_crosses_the_empty_forms(true);
}

#[test]
fn a_confined_member_votes_for_the_empty_phase_of_a_leader_with_siblings() {
    a_vote_crosses_the_empty_forms(false);
}

/// `frame` with `root` declared for `phase`, as `rig`'s voter judges it.
fn vote_declaring(rig: &Rig, frame: &AppShardFrame, phase: usize, root: &[u8]) -> Verdict {
    let mut frame = frame.clone();
    frame.header.as_mut().unwrap().state_roots[phase] = root.to_vec();
    canonical_check(rig)(&frame).map_err(|(reason, _)| reason)
}

type Verdict = std::result::Result<(), &'static str>;

const PRE_STATE_DIFFERS: Verdict = Err("pre-state root differs");

/// The other form of an empty phase is all a voter takes for its own root: a
/// phase that holds leaves passes for an empty one in neither direction.
#[test]
fn a_vote_never_takes_a_phase_with_leaves_for_an_empty_one() {
    let placeholder = quil_forest::subtree_proof::EMPTY_ROOT;
    for confined in [false, true] {
        let (rig, tip) = member_beside_removed_siblings(confined);
        let frame = proposal_over(&rig, &tip);
        let leaves = frame.header.as_ref().unwrap().state_roots[0].clone();
        for empty in [[0; 32], placeholder] {
            assert_ne!(leaves, empty, "harness: the shard holds a vertex");
            assert_eq!(
                vote_declaring(&rig, &frame, 0, &empty),
                PRE_STATE_DIFFERS,
                "LEAVES-TAKEN-FOR-EMPTY: confined {confined}, declared {empty:?}"
            );
            assert_eq!(
                vote_declaring(&rig, &frame, REMOVES, &empty),
                Ok(()),
                "VALID-PROPOSAL-REFUSED: confined {confined}, declared {empty:?}"
            );
        }
        assert_eq!(
            vote_declaring(&rig, &frame, REMOVES, &leaves),
            PRE_STATE_DIFFERS,
            "EMPTY-TAKEN-FOR-LEAVES: confined {confined}"
        );
    }
}

/// A whole application has no siblings, so zeros there mean never committed:
/// a voter holding an emptied phase refuses them, as the replay does. One
/// that never committed a phase takes an emptied one's root.
#[test]
fn a_vote_keeps_an_emptied_application_apart_from_one_never_committed() {
    let placeholder = quil_forest::subtree_proof::EMPTY_ROOT;
    let app = quil_execution::domains::QUIL_TOKEN.to_vec();
    // Its removes phase held leaves and holds none now.
    let (rig, tip) = member_beside_removed(app, true);
    let frame = proposal_over(&rig, &tip);
    let declared = &frame.header.as_ref().unwrap().state_roots;
    assert_eq!(declared[REMOVES], placeholder, "harness: an emptied phase");
    assert_eq!(declared[2], [0; 32], "harness: a phase never committed");
    assert_eq!(canonical_check(&rig)(&frame), Ok(()), "harness: own roots");
    assert_eq!(
        vote_declaring(&rig, &frame, REMOVES, &[0; 32]),
        PRE_STATE_DIFFERS,
        "WHOLE-FORM-TAKEN: zeros for an application's emptied phase"
    );
    assert_eq!(
        vote_declaring(&rig, &frame, 2, &placeholder),
        Ok(()),
        "VALID-PROPOSAL-REFUSED: a phase this member never committed"
    );
}

#[path = "app_parent_wide_tests.rs"]
mod wide;
