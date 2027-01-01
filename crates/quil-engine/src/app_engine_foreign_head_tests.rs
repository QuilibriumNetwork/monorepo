//! The start of a member whose head is not the frame the network's frames
//! extend: refused until the shard is re-anchored, which only the replays of
//! a shard sync bring about.
use super::anchor_wait_tests::install_policy;
use super::tests::shared_db_manager;
use super::*;
use crate::app_handoff::successor_tests::{commit, global_state, outflow_records, outgoing};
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

/// This node holds the GLOBAL frame `number`.
fn anchor_at(clock: &quil_store::RocksClockStore, number: u64) {
    let txn = clock.new_transaction(false).unwrap();
    let anchor = quil_types::proto::global::GlobalFrame {
        header: Some(quil_types::proto::global::GlobalFrameHeader {
            frame_number: number,
            output: vec![9; 516],
            ..Default::default()
        }),
        ..Default::default()
    };
    clock.put_global_clock_frame(&anchor, txn.as_ref()).unwrap();
    txn.commit().unwrap();
}

/// `frame` with the certificate `signers`, the members of `session`, make of
/// it over the view `parent`.
fn certified(
    session: &Session,
    signers: &[quil_crypto::FalconSigner],
    mut frame: AppShardFrame,
    parent: u64,
) -> AppShardFrame {
    let digest = identity(&frame);
    let header = frame.header.as_mut().unwrap();
    let certificate =
        crate::test_support::certify_proposal(session, signers, header.rank, parent, digest);
    header.public_key_signature_bls48581 =
        Some(quil_types::proto::keys::Bls48581AggregateSignature {
            signature: quil_cw_consensus::app_cert::wrap_cert_for_header(&certificate),
            ..Default::default()
        });
    frame
}

fn sync_requests(events: &mut mpsc::UnboundedReceiver<AppEngineEvent>) -> usize {
    std::iter::from_fn(|| events.try_recv().ok())
        .filter(|event| matches!(event, AppEngineEvent::ShardDataBootstrapRequested { .. }))
        .count()
}

/// A copy of `signer` for an engine to own.
fn copy_of(signer: &quil_crypto::FalconSigner) -> Box<quil_crypto::FalconSigner> {
    Box::new(quil_crypto::FalconSigner::from_bytes(
        signer.private_key(),
        signer.public_key(),
    ))
}

/// The engine of the member `signer` of shard `filter`, over its stores and
/// the archive `source`.
fn member_over(
    signer: &quil_crypto::FalconSigner,
    filter: &[u8],
    global: Arc<quil_hypergraph::HypergraphCrdt>,
    clock: &Arc<quil_store::RocksClockStore>,
    manager: &Arc<quil_execution::ExecutionEngineManager>,
    source: DeliveryFrameSource,
) -> (AppConsensusEngine, mpsc::UnboundedReceiver<AppEngineEvent>) {
    let public = signer.public_key().to_vec();
    let address = quil_crypto::poseidon::hash_bytes_to_32(&public)
        .unwrap()
        .to_vec();
    let seat = super::started_leader_tests::seated(public.clone(), address.clone(), filter.into());
    let (event_tx, events) = mpsc::unbounded_channel();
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
        bls_signer: copy_of(signer),
        reward_greedy: false,
        min_active_provers_for_propose: 1,
        coverage_publish: None,
        hypergraph: Some(manager.crdt()),
        storage_source_hypergraph: None,
        topology: None,
        execution_engine: Some(manager.clone()),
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
    let (engine, _handle) = AppConsensusEngine::new(1, filter.into(), deps, event_tx);
    (engine, events)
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
    let falcon = || copy_of(&signer);
    let session = Session {
        chain_id: [7; 32],
        filter: filter.clone(),
        generation: 1,
        genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
        base_frame: 0,
        authorization: [0; 32],
        members: vec![public],
    };
    let mut parent = session.genesis;
    let network: Vec<AppShardFrame> = (1..=HEAD + 1)
        .map(|number| {
            let frame = certified(
                &session,
                std::slice::from_ref(&signer),
                frame(&filter, number, number, parent),
                number - 1,
            );
            parent = identity(&frame);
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
    anchor_at(&clock, 9);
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
    let (mut engine, mut events) = member_over(&signer, &filter, global, &clock, &manager, source);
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

/// The frame GLOBAL last executed for the session of [`Committee`].
const TIP: u64 = 6;

/// How the session of a [`Committee`] began.
#[derive(Clone, Copy)]
enum Began {
    /// The shard's first session.
    Genesis,
    /// At frame 3, where its predecessor sealed.
    Seal,
    /// At frame 3, where GLOBAL fenced its predecessor.
    Fence,
}

/// A session of four, executed by GLOBAL through [`TIP`], whose archives
/// serve its frames up to there and hold none above.
struct Committee {
    filter: Vec<u8>,
    signers: Vec<quil_crypto::FalconSigner>,
    session: Session,
    global: Arc<quil_hypergraph::HypergraphCrdt>,
    state: quil_execution::hypergraph_state::HypergraphState,
    /// GLOBAL's committed frame.
    frame: u64,
    /// Frames 1 to [`TIP`], each certified.
    network: Vec<AppShardFrame>,
}

/// What GLOBAL records of an executed `frame`, `history` its outgoing
/// history's root.
fn checkpoint_of(frame: &AppShardFrame, history: [u8; 32]) -> Checkpoint {
    let header = frame.header.as_ref().unwrap();
    Checkpoint {
        frame: header.frame_number,
        view: header.rank,
        digest: identity(frame),
        state_roots: [[0; 32]; 4],
        history_root: history,
    }
}

impl Committee {
    fn new(began: Began) -> Self {
        use quil_execution::global_intrinsic::handoff::schedule;
        let filter = quil_forest::encode_shard_bit_path(
            &quil_execution::domains::QUIL_TOKEN,
            &[false, true],
        );
        let signers: Vec<_> = (0..4)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let mut members: Vec<Vec<u8>> = signers.iter().map(|s| s.public_key().to_vec()).collect();
        members.sort();
        let (global, state) = global_state();
        commit(&global, &state, 1);
        let mut committee = Self {
            session: Session {
                chain_id: [7; 32],
                filter: filter.clone(),
                generation: 1,
                genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
                base_frame: 0,
                authorization: [0; 32],
                members: members.clone(),
            },
            filter: filter.clone(),
            signers,
            global,
            state,
            frame: 2,
            network: Vec::new(),
        };
        handoff::initialize(&committee.state, 2, &committee.session).unwrap();
        commit(&committee.global, &committee.state, 2);
        if !matches!(began, Began::Genesis) {
            committee.extend(3);
            let source = committee.session.clone();
            let request = handoff::schedule(
                &committee.state,
                3,
                vec![filter.clone()],
                vec![handoff::DesiredCommittee {
                    filter: filter.clone(),
                    members,
                }],
            )
            .unwrap();
            commit(&committee.global, &committee.state, 3);
            let mut history = handoff::history::start(&source).unwrap();
            for frame in 1..=3 {
                history = handoff::history::link(history, &outgoing(&filter, frame)).unwrap();
            }
            let base = checkpoint_of(&committee.network[2], history);
            handoff::record_session_tip(&committee.state, 4, &source.id().unwrap(), &base).unwrap();
            if matches!(began, Began::Seal) {
                let seal = quil_cw_consensus::handoff::Seal {
                    request: request.id().unwrap(),
                    session: source.id().unwrap(),
                    view: 9,
                    checkpoint: base,
                };
                let certificate =
                    crate::test_support::certify_seal(&source, &committee.signers, &seal);
                let submission = handoff::CertificateSubmission { seal, certificate };
                assert!(handoff::apply_submission(&committee.state, 4, &submission).unwrap());
                committee.frame = 4;
            } else {
                committee.frame = schedule::fence_due_frame(request.frame);
                assert_eq!(committee.fenced_now(), 1);
            }
            commit(&committee.global, &committee.state, committee.frame);
            committee.session = handoff::head(&committee.state, &filter).unwrap().unwrap();
            assert_eq!(
                (committee.session.generation, committee.session.base_frame),
                (2, 3)
            );
        }
        committee.extend(TIP);
        committee.frame += 1;
        handoff::record_session_tip(
            &committee.state,
            committee.frame,
            &committee.session.id().unwrap(),
            &checkpoint_of(committee.network.last().unwrap(), [0; 32]),
        )
        .unwrap();
        commit(&committee.global, &committee.state, committee.frame);
        committee
    }

    /// The session's certified frames through `through`.
    fn extend(&mut self, through: u64) {
        let first = self.network.len() as u64 + 1;
        for number in first..=through {
            let (parent, view) = if number == self.session.base_frame + 1 {
                (self.session.genesis, 0)
            } else {
                (identity(self.at(number - 1)), number - 1)
            };
            let frame = certified(
                &self.session,
                &self.signers,
                frame(&self.filter, number, number, parent),
                view,
            );
            self.network.push(frame);
        }
    }

    fn at(&self, number: u64) -> &AppShardFrame {
        &self.network[number as usize - 1]
    }

    /// How many closing sessions of the shard GLOBAL fences at its frame.
    fn fenced_now(&self) -> usize {
        quil_execution::global_intrinsic::handoff::schedule::fence_stalled_sources(
            &self.state,
            self.frame,
            std::slice::from_ref(&self.filter),
            None,
        )
        .unwrap()
    }

    /// A member that holds `own` past the network's frames below them, its
    /// state at the last.
    fn member(&self, signer: &quil_crypto::FalconSigner, own: &[AppShardFrame]) -> Member {
        let (db, clock, manager) = shared_db_manager();
        clock.discard_app_frame_history(0).unwrap();
        anchor_at(&clock, self.frame + 6);
        let first = own[0].header.as_ref().unwrap().frame_number;
        let held: Vec<_> = self.network[..first as usize - 1]
            .iter()
            .chain(own)
            .collect();
        for (number, frame) in (1..).zip(&held) {
            crate::app_handoff::commit_clock_head(clock.as_ref(), &self.filter, frame, number)
                .unwrap();
            manager
                .crdt()
                .commit_with_frame_cursor_and_records(
                    number,
                    &quil_store::encoding::consensus_materialized_cursor_key(&self.filter),
                    &outflow_records(&self.filter, number),
                )
                .unwrap();
        }
        let network = self.network.clone();
        let source: DeliveryFrameSource = Arc::new(move |_, number| {
            let served = network.get(number as usize - 1).cloned();
            Box::pin(async move { served })
        });
        let (mut engine, events) = member_over(
            signer,
            &self.filter,
            self.global.clone(),
            &clock,
            &manager,
            source,
        );
        engine
            .data_ready
            .store(true, std::sync::atomic::Ordering::Release);
        engine.set_materialized_frame(held.len() as u64);
        engine.shard_frame_number = held.len() as u64;
        Member {
            engine,
            clock,
            signer: copy_of(signer),
            _events: events,
            _db: db,
        }
    }

    /// Frame `number` over `parent` of a later view than the network's, that
    /// no certificate names.
    fn other(&self, number: u64, parent: &AppShardFrame) -> AppShardFrame {
        frame(&self.filter, number, number + 10, identity(parent))
    }
}

struct Member {
    engine: AppConsensusEngine,
    clock: Arc<quil_store::RocksClockStore>,
    signer: Box<quil_crypto::FalconSigner>,
    _events: mpsc::UnboundedReceiver<AppEngineEvent>,
    _db: Arc<quil_store::RocksDb>,
}

impl Member {
    /// One start attempt: why it is refused, if it is.
    async fn start(&mut self) -> Option<String> {
        match self.engine.start_consensus_cw(copy_of(&self.signer)).await {
            Ok(host) => {
                host.shutdown_and_join().await.unwrap();
                None
            }
            Err(error) => Some(error.to_string()),
        }
    }

    fn owes_a_reanchor(&self) -> bool {
        crate::app_handoff::read_reanchor_marker(self.clock.as_ref(), &self.engine.filter)
            .unwrap()
            .is_some()
    }
}

/// Two of the four members hold `own` past the frames all share. Each tries
/// to start, with the archives' frames replayed between, more often and for
/// longer than replays that do not link must fail to owe a re-anchor; then
/// GLOBAL commits past the age at which it fences a closing session. Every
/// start is refused with `refusal`, neither member owes a re-anchor, and the
/// session stays GLOBAL's head, unfenced: no quorum of it ever starts.
async fn stays_refused(began: Began, own: fn(&Committee) -> Vec<AppShardFrame>, refusal: &str) {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Discard);
    let mut committee = Committee::new(began);
    let own = own(&committee);
    let mut members: Vec<Member> = committee.signers[..2]
        .iter()
        .map(|signer| committee.member(signer, &own))
        .collect();
    for member in &mut members {
        for attempt in 0..=REPLAY_MISMATCH_FAILURES {
            let refused = member.start().await;
            assert!(
                refused.as_ref().is_some_and(|text| text.contains(refusal)),
                "attempt {attempt}: {refused:?}"
            );
            member
                .engine
                .replay_archive_frame_with(committee.at(TIP).clone(), None, |_| Ok(true))
                .await
                .unwrap();
            if let Some(since) = member.engine.replay_mismatch.since.as_mut() {
                *since -= REPLAY_MISMATCH_PERSISTS;
            }
        }
        assert!(!member.owes_a_reanchor(), "REANCHOR-OWED");
    }
    committee.frame +=
        (handoff::schedule::FENCE_AFTER_EPOCHS + 1) * quil_types::consensus::epoch_length_frames();
    assert_eq!(committee.fenced_now(), 0, "SESSION-FENCED");
    commit(&committee.global, &committee.state, committee.frame);
    assert_eq!(
        handoff::head(&committee.state, &committee.filter)
            .unwrap()
            .unwrap()
            .generation,
        committee.session.generation
    );
    for member in &mut members {
        anchor_at(&member.clock, committee.frame + 6);
        let refused = member.start().await;
        assert!(
            refused.as_ref().is_some_and(|text| text.contains(refusal)),
            "after the GLOBAL epochs: {refused:?}"
        );
        assert!(!member.owes_a_reanchor(), "REANCHOR-OWED");
    }
}

/// The refusal of a head without a certificate: a start asks the archives for
/// the frames over it until one is certified, and none serves a frame above
/// the tip.
const NO_FRAME_7: &str = "its descendant frame 7 is unavailable";
const NO_FRAME_8: &str = "its descendant frame 8 is unavailable";

/// Another frame at GLOBAL's executed tip than the one it executed, and one
/// more over it.
fn foreign_from_the_tip(committee: &Committee) -> Vec<AppShardFrame> {
    let at_tip = committee.other(TIP, committee.at(TIP - 1));
    let above = committee.other(TIP + 1, &at_tip);
    vec![at_tip, above]
}

/// The head above a foreign frame at the tip, in the shard's first session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn members_foreign_from_the_tip_of_a_first_session_stay_refused() {
    stays_refused(Began::Genesis, foreign_from_the_tip, NO_FRAME_8).await;
}

/// The head itself the foreign frame at the tip.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn members_whose_head_at_the_tip_is_foreign_stay_refused() {
    let own = |committee: &Committee| vec![committee.other(TIP, committee.at(TIP - 1))];
    stays_refused(Began::Genesis, own, NO_FRAME_7).await;
}

/// As the first, in a session that began at a seal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn members_foreign_from_the_tip_past_a_seal_stay_refused() {
    stays_refused(Began::Seal, foreign_from_the_tip, NO_FRAME_8).await;
}

/// As the first, in a session that began at a fence, the members' frames
/// past it linked from the session's genesis.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn members_foreign_from_the_tip_past_a_fence_stay_refused() {
    stays_refused(
        Began::Fence,
        foreign_from_the_tip,
        "this session's local frame at its executed tip is not the one GLOBAL executed",
    )
    .await;
}

/// A frame without a certificate over the frame GLOBAL executed: the
/// session's own, not yet executed, looks the same as another's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn members_one_uncertified_frame_above_the_tip_stay_refused() {
    let own = |committee: &Committee| vec![committee.other(TIP + 1, committee.at(TIP))];
    stays_refused(Began::Genesis, own, NO_FRAME_8).await;
}

const NOT_VOUCHED: &str = "do not vouch for this worker's shard head";
/// What the line says only of a frame that differs from GLOBAL's.
const NOT_GLOBALS: &str = "is not the one GLOBAL executed";

/// A first session whose frames' anchors GLOBAL has long passed.
fn committee_of_old_anchors() -> Committee {
    let mut committee = Committee::new(Began::Genesis);
    committee.frame += 100;
    commit(&committee.global, &committee.state, committee.frame);
    committee
}

/// What a start of the member holding `own` past the network's frames logs of
/// its head, then a start once it has been refused for long.
async fn head_lines(committee: &Committee, own: &[AppShardFrame]) -> (Vec<String>, Vec<String>) {
    let mut member = committee.member(&committee.signers[0], own);
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _guard = logs.install();
    assert!(member.start().await.is_some(), "HEAD-STARTED");
    let first = logs.lines_with(NOT_VOUCHED);
    member.engine.refused_at.as_mut().expect("refused").1 -= UNPROVEN_HEAD_WARN_AFTER;
    for _ in 0..2 {
        assert!(member.start().await.is_some(), "HEAD-STARTED");
    }
    let later = logs.lines_with(NOT_VOUCHED).split_off(first.len());
    (first, later)
}

/// Another frame at the executed tip than GLOBAL's is named at the first
/// start, and not again at the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_from_another_frame_at_the_tip_is_named_at_once() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Discard);
    let committee = committee_of_old_anchors();
    let (first, later) = head_lines(&committee, &foreign_from_the_tip(&committee)).await;
    assert_eq!(first.len(), 1, "{first:?}");
    for field in [
        format!("filter={}", hex::encode(&committee.filter)),
        "generation=1 local_head=7 session_tip=6 row_at_tip=\"differs\" no_progress_secs=0".into(),
        NOT_GLOBALS.into(),
        "it ends once GLOBAL executes the shard past local_head".into(),
    ] {
        assert!(first[0].contains(&field), "{field}: {first:?}");
    }
    assert_eq!(later, Vec::<String>::new(), "a repeat");
}

/// The frame after the executed tip, not executed yet, is named only once
/// starts have been refused on it for long, and never as another's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_one_frame_ahead_of_the_tip_is_not_called_another_shards() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Discard);
    let committee = committee_of_old_anchors();
    let ahead = [committee.other(TIP + 1, committee.at(TIP))];
    let (first, later) = head_lines(&committee, &ahead).await;
    assert_eq!(first, Vec::<String>::new(), "named at once");
    assert_eq!(later.len(), 1, "{later:?}");
    assert!(
        later[0].contains("row_at_tip=\"matches\" no_progress_secs=600")
            && later[0].contains("not known to be wrong")
            && later[0].contains("start_refused_with=")
            && later[0].contains(NO_FRAME_8)
            && !later[0].contains(NOT_GLOBALS),
        "{later:?}"
    );
}

/// A later session numbers its frames from its base. To a GLOBAL view that
/// does not show that session yet, its frame differs from the one GLOBAL
/// executed at the same number, and is not called another's: its anchor is
/// too new for the view, or its certificate names the later session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_newer_than_the_global_view_is_not_called_another_shards() {
    use quil_execution::token_intrinsic::constants::GLOBAL_ANCHOR_SAFETY_MARGIN;
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Discard);
    let committee = committee_of_old_anchors();
    let anchored = |global: u64| {
        let mut own = foreign_from_the_tip(&committee);
        own[0].header.as_mut().unwrap().global_frame_number = global;
        own
    };
    let later_session = Session {
        generation: committee.session.generation + 1,
        ..committee.session.clone()
    };
    let certified_at = |at: usize| {
        let mut own = foreign_from_the_tip(&committee);
        own[at] = certified(&later_session, &committee.signers, own[at].clone(), 9);
        own
    };
    let margin = committee.frame - GLOBAL_ANCHOR_SAFETY_MARGIN;
    for (case, own) in [
        ("anchor", anchored(margin + 1)),
        ("row's certificate", certified_at(0)),
        ("head's certificate", certified_at(1)),
    ] {
        let mut member = committee.member(&committee.signers[0], &own);
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _guard = logs.install();
        let _ = member.start().await;
        let lines = logs.lines_with(NOT_VOUCHED);
        assert_eq!(lines, Vec::<String>::new(), "{case}");
    }
    let (first, _) = head_lines(&committee, &anchored(margin)).await;
    assert!(
        first.len() == 1 && first[0].contains(NOT_GLOBALS),
        "{first:?}"
    );
}

/// Another frame at the executed tip than GLOBAL's, under frames that link to
/// it, is the member's own only where no certificate says otherwise: not when
/// it carries an older session's, nor when this session certified the head.
/// Nor is it said to be under more frames than are read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_at_the_tip_not_shown_to_be_under_the_state_is_undecided() {
    use crate::app_handoff::RowAtTip;
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Discard);
    let committee = committee_of_old_anchors();
    let older = Session {
        generation: committee.session.generation - 1,
        ..committee.session.clone()
    };
    let row_of = |own: &[AppShardFrame]| {
        let member = committee.member(&committee.signers[0], own);
        crate::app_handoff::head_at_tip(
            &committee.global,
            member.clock.as_ref(),
            &committee.filter,
            TIP - 1 + own.len() as u64,
        )
        .unwrap()
        .expect("a frame at the tip")
        .row
    };
    let own = foreign_from_the_tip(&committee);
    assert_eq!(row_of(&own), RowAtTip::Differs, "no certificate");
    for (case, session, at) in [
        ("an older session's row", &older, 0),
        ("this session's head", &committee.session, 1),
    ] {
        let mut own = own.clone();
        own[at] = certified(session, &committee.signers, own[at].clone(), 9);
        assert_ne!(row_of(&own), RowAtTip::Differs, "{case}");
    }

    // The frames over it are read to a bound, past which it is undecided.
    let mut own = own;
    while own.len() < 1 + 64 {
        let above = committee.other(TIP + own.len() as u64, own.last().unwrap());
        own.push(above);
    }
    assert_eq!(row_of(&own), RowAtTip::Differs, "at the walk's bound");
    let above = committee.other(TIP + own.len() as u64, own.last().unwrap());
    own.push(above);
    assert_ne!(row_of(&own), RowAtTip::Differs, "past the walk's bound");
}

/// A member whose start passed is not warned about, whatever it holds at the
/// executed tip and however long its starts were refused before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_is_not_named_after_a_start_that_passed() {
    let _policy = install_policy(quil_types::consensus::LegacyHistory::Discard);
    let committee = committee_of_old_anchors();
    let own = foreign_from_the_tip(&committee);
    let mut member = committee.member(&committee.signers[0], &own);
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _guard = logs.install();
    let now = std::time::Instant::now();
    member.engine.refused_at = Some((TIP + 1, now - UNPROVEN_HEAD_WARN_AFTER));
    member.engine.watch_head_at_tip(None, now);
    let lines = logs.lines_with(NOT_VOUCHED);
    assert_eq!(lines, Vec::<String>::new(), "after a passed start");
    assert_eq!(member.engine.refused_at, None);
}
