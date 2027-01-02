use super::*;
use crate::cw_global_seams::GlobalSeamProposer;
use crate::frame_validator::GlobalFrameVerifier;
use crate::leader_provider::GlobalLeaderProvider;
use crate::message_collector::MessageCollector;
use quil_cw_consensus::adapters::{
    digest_from_identity, BlockStore, Digest, GlobalProposer, ProposalContext,
};
use quil_types::crypto::{FrameProver, Signer};
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};

#[path = "frame_materializer_fh_anchor_repro_tests.rs"]
mod fh_anchor_repro_tests;
#[path = "frame_materializer_finalization_tests.rs"]
mod finalization_tests;
#[path = "frame_materializer_global_quil_delivery_tests.rs"]
mod global_quil_delivery_tests;
#[path = "frame_materializer_held_state_tests.rs"]
mod held_state_tests;
#[path = "frame_materializer_lease_verify_tests.rs"]
mod lease_verify_tests;
#[path = "frame_materializer_pipeline_tests.rs"]
mod pipeline_tests;
#[path = "frame_materializer_size_tests.rs"]
mod size_tests;
#[path = "frame_materializer_trial_stop_tests.rs"]
mod trial_stop_tests;

// Structure-only VDF service: these tests exercise actual state execution and
// the consensus adapter, not the cryptographic VDF implementation.
struct TestFrameProver;
impl FrameProver for TestFrameProver {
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
        _: &dyn Signer,
        timestamp: i64,
        difficulty: u32,
        _: u8,
    ) -> Result<GlobalFrameHeader> {
        Ok(GlobalFrameHeader {
            frame_number: parent.frame_number + 1,
            output: vec![(parent.frame_number + 33) as u8; 516],
            parent_selector: id_header(parent).as_ref().to_vec(),
            timestamp,
            difficulty,
            prover_tree_commitment: root.to_vec(),
            prover_tree_aux_roots: auxiliary.to_vec(),
            global_commitments: commitments.to_vec(),
            requests_root: requests.to_vec(),
            world_state_size: size,
            ..Default::default()
        })
    }
    fn verify_global_frame_header(&self, h: &GlobalFrameHeader) -> Result<Vec<u8>> {
        if h.output.len() != 516 || h.output[0] == 0xfe {
            return Err(QuilError::InvalidArgument("test VDF rejected".into()));
        }
        Ok(h.output.clone())
    }
    fn calculate_multi_proof(&self, _: &[u8; 32], _: u32, _: &[&[u8]], _: u32) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }
    fn verify_multi_proof(&self, _: &[u8; 32], _: u32, _: &[&[u8]], _: &[&[u8]]) -> Result<bool> {
        Ok(true)
    }
}

fn id_header(header: &GlobalFrameHeader) -> Digest {
    digest_from_identity(quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap())
}
fn id(frame: &GlobalFrame) -> Digest {
    id_header(frame.header.as_ref().unwrap())
}
fn body_root(frame: &mut GlobalFrame) {
    let bytes: Vec<_> = frame
        .requests
        .iter()
        .map(|b| crate::consensus_wire::proto_message_bundle_to_canonical_bytes(b).unwrap())
        .collect();
    frame.header.as_mut().unwrap().requests_root =
        crate::leader_provider::compute_global_requests_root(
            &bytes,
            &quil_tries::ShaInclusionProver,
        );
}
fn state_frame(source: &FrameMaterializer, number: u64, rank: u64, parent: Digest) -> GlobalFrame {
    let crdt = &source.hypergraph;
    let mut result = frame(
        number,
        crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap(),
    );
    let h = result.header.as_mut().unwrap();
    h.rank = rank;
    h.parent_selector = parent.as_ref().to_vec();
    h.prover_tree_aux_roots = vec![
        crdt.current_forest_phase_root(&[0xff; 32], 1)
            .unwrap()
            .to_vec(),
        Vec::new(),
        crdt.current_forest_phase_root(&[0xff; 32], 3)
            .unwrap()
            .to_vec(),
    ];
    h.global_commitments = crdt.global_commitments_checked().unwrap();
    h.world_state_size = crdt.total_size().to_u64().unwrap();
    result.requests.clear();
    body_root(&mut result);
    result
}
fn save(clock: &dyn ClockStore, frame: &GlobalFrame) {
    let txn = clock.new_transaction(false).unwrap();
    clock.put_global_clock_frame(frame, txn.as_ref()).unwrap();
    txn.commit().unwrap();
}

struct Rig {
    db: Arc<quil_store::RocksDb>,
    source: Arc<FrameMaterializer>,
    clock: Arc<quil_store::RocksClockStore>,
    collector: Arc<MessageCollector>,
    signer: Arc<quil_crypto::FalconSigner>,
    leader: Arc<GlobalLeaderProvider>,
    verifier: Arc<GlobalFrameVerifier>,
    executor: Arc<GlobalParentExecutor>,
    blocks: BlockStore,
    genesis: Digest,
}
impl Rig {
    fn new() -> Self {
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let fixture = Fixture::new(Some(signer.public_key()));
        Self::over(signer, fixture)
    }
    /// A rig whose genesis prover tree holds the settlement record that
    /// [`Self::paid_deploy`] claims.
    fn paying() -> Self {
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let paid = PaidDeploy::new(&Self::token_deploy());
        let fixture = Fixture::seeded(Some(signer.public_key()), |crdt| paid.seed(crdt));
        Self::over(signer, fixture)
    }
    /// An independent durable executor in a paying rig's genesis state.
    fn expected(&self) -> Fixture {
        let paid = PaidDeploy::new(&Self::token_deploy());
        let fixture = Fixture::seeded(Some(self.signer.public_key()), |crdt| paid.seed(crdt));
        save(
            fixture.clock.as_ref(),
            &state_frame(&fixture.source, 0, 0, digest_from_identity([0; 32])),
        );
        fixture
    }
    fn over(signer: Arc<quil_crypto::FalconSigner>, fixture: Fixture) -> Self {
        Self::over_with(signer, fixture, None)
    }
    /// A rig whose GLOBAL prover reports the application frame bodies it
    /// holds through `bodies`, as an archive's does.
    fn over_with(
        signer: Arc<quil_crypto::FalconSigner>,
        fixture: Fixture,
        bodies: Option<crate::leader_provider::ShardBodyAvailability>,
    ) -> Self {
        Self::over_with_fetch(signer, fixture, bodies, None)
    }
    /// [`Self::over_with`], asking for the bodies a voter lacks through
    /// `fetch`, as an archive does.
    fn over_with_fetch(
        signer: Arc<quil_crypto::FalconSigner>,
        fixture: Fixture,
        bodies: Option<crate::leader_provider::ShardBodyAvailability>,
        fetch: Option<crate::leader_provider::ShardBodyFetch>,
    ) -> Self {
        Self::over_with_prover(signer, fixture, bodies, fetch, Arc::new(TestFrameProver))
    }
    /// [`Self::over_with_fetch`], proving and verifying frames with `prover`.
    fn over_with_prover(
        signer: Arc<quil_crypto::FalconSigner>,
        fixture: Fixture,
        bodies: Option<crate::leader_provider::ShardBodyAvailability>,
        fetch: Option<crate::leader_provider::ShardBodyFetch>,
        prover: Arc<dyn FrameProver>,
    ) -> Self {
        let source = Arc::new(fixture.source);
        let genesis_frame = state_frame(&source, 0, 0, digest_from_identity([0; 32]));
        let genesis = id(&genesis_frame);
        save(fixture.clock.as_ref(), &genesis_frame);
        let collector = Arc::new(MessageCollector::new());
        let leader = Arc::new(
            GlobalLeaderProvider::new(
                source.prover_registry.clone(),
                prover.clone(),
                Arc::new(crate::difficulty::AsertDifficultyAdjuster::new(0, 0, 100)),
                fixture.clock.clone(),
                collector.clone(),
                quil_crypto::poseidon::hash_bytes_to_32(signer.public_key())
                    .unwrap()
                    .to_vec(),
                signer.public_key().to_vec(),
                signer.clone(),
                Arc::new(quil_tries::ShaInclusionProver),
                Some(source.execution_manager.clone()),
                Some(source.hypergraph.clone()),
            )
            .with_body_availability(bodies)
            .with_body_fetch(fetch),
        );
        // The token deploys and shard headers these tests carry on a parent
        // not published here stand for any message. The rule that leaves them
        // out there has its own tests (`reader_rule_tests`).
        leader.keep_readers(true);
        let verifier = Arc::new(
            GlobalFrameVerifier::new(prover)
                .with_global_committee(vec![signer.public_key().to_vec()]),
        );
        let executor = Arc::new(
            GlobalParentExecutor::new(
                source.clone(),
                leader.clone(),
                0,
                0,
                genesis,
                GlobalParentLimits {
                    branch: limits(),
                    ..GlobalParentLimits::default()
                },
            )
            .with_trial_clock(Arc::new(|| std::time::Duration::ZERO)),
        );
        Self {
            db: fixture.db,
            source,
            clock: fixture.clock,
            collector,
            signer,
            leader,
            verifier,
            executor,
            blocks: BlockStore::new(),
            genesis,
        }
    }
    fn context(&self, parent: &GlobalFrame) -> ProposalContext {
        ProposalContext {
            epoch: 0,
            view: 73,
            parent_view: parent.header.as_ref().unwrap().rank,
            parent: id(parent),
            leader: None,
        }
    }
    fn put(&self, frame: &GlobalFrame) {
        self.blocks.put(
            id(frame),
            crate::consensus_wire::encode_global_frame(frame).unwrap(),
        );
    }
    fn seam(&self, parent: &GlobalFrame) -> GlobalSeamProposer {
        let seam = GlobalSeamProposer::new(
            self.leader.clone(),
            self.verifier.clone(),
            vec![],
            self.clock.clone(),
            None,
        )
        .with_block_store(self.blocks.clone())
        .with_selected_execution(self.executor.clone());
        seam.note_frame(id(parent), parent.header.as_ref().unwrap().frame_number);
        seam
    }
    fn token_deploy() -> quil_execution::token_intrinsic::TokenDeploy {
        let config = quil_execution::token_intrinsic::config::TokenConfiguration {
            behavior: quil_execution::token_intrinsic::constants::DIVISIBLE as u32,
            name: b"selected-parent token".to_vec(),
            owner_public_key: vec![1; 32],
            ..Default::default()
        };
        quil_execution::token_intrinsic::TokenDeploy {
            config: config.to_canonical_bytes().unwrap(),
            rdf_schema: Vec::new(),
        }
    }
    /// Frame 1 carrying an unpaid deploy, which every node refuses at a
    /// nonzero price: a frame body that changes no application state.
    fn deploy(&self) -> GlobalFrame {
        let deploy = Self::token_deploy();
        let mut frame = state_frame(&self.source, 1, 41, self.genesis);
        frame
            .requests
            .push(quil_types::proto::global::MessageBundle {
                requests: vec![quil_types::proto::global::MessageRequest {
                    request: Some(
                        quil_types::proto::global::message_request::Request::TokenDeploy(
                            quil_execution::token_intrinsic::conversions::token_deploy_to_proto(
                                &deploy,
                            )
                            .unwrap(),
                        ),
                    ),
                    ..Default::default()
                }],
                ..Default::default()
            });
        body_root(&mut frame);
        frame
    }
    /// Frame 1 carrying the deploy paid by a settlement claim (a paying
    /// rig only): the deploy executes and changes application state.
    fn paid_deploy(&self) -> GlobalFrame {
        let genesis = self.clock.get_global_clock_frame(0).unwrap();
        let root: [u8; 32] = genesis
            .header
            .unwrap()
            .prover_tree_commitment
            .try_into()
            .unwrap();
        let mut frame = state_frame(&self.source, 1, 41, self.genesis);
        frame
            .requests
            .push(PaidDeploy::new(&Self::token_deploy()).bundle(&self.source.hypergraph, root));
        body_root(&mut frame);
        frame
    }
}

#[test]
fn selected_parent_proposal_and_vote_use_executed_state_without_publishing_it() {
    let _tracing = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .finish(),
    );
    let rig = Rig::paying();
    let parent = rig.paid_deploy();
    rig.put(&parent);
    let expected = rig.expected();
    let outcome = expected.source.materialize(&parent).unwrap();
    assert_eq!(outcome.processed, 1);
    let context = rig.context(&parent);
    let expected_child = state_frame(&expected.source, 2, context.view, context.parent);
    assert_ne!(
        expected_child.header.as_ref().unwrap().global_commitments,
        parent.header.as_ref().unwrap().global_commitments
    );
    let raw = crate::consensus_wire::proto_message_bundle_to_canonical_bytes(&parent.requests[0])
        .unwrap();
    assert!(rig.collector.add_message(1, raw.clone()));
    assert!(rig.collector.add_message(1, vec![1, 2, 3]));
    let sequence = rig.db.inner().latest_sequence_number();
    {
        let lease = rig
            .executor
            .prepare(context, 1, &rig.blocks, &rig.verifier, true)
            .unwrap();
        assert!(lease.matches_child(expected_child.header.as_ref().unwrap()));
        assert!(rig
            .executor
            .prepare(context, 1, &rig.blocks, &rig.verifier, false)
            .is_err());
        let state = lease.prove(&[]).unwrap();
        assert_eq!(
            state.state.prover_tree_aux_roots,
            expected_child
                .header
                .as_ref()
                .unwrap()
                .prover_tree_aux_roots
        );
        assert_eq!(
            state.state.prover_tree_commitment,
            expected_child
                .header
                .as_ref()
                .unwrap()
                .prover_tree_commitment
        );
        assert_eq!(
            state.state.world_state_size,
            expected_child.header.as_ref().unwrap().world_state_size
        );
        assert!(
            state.state.messages.is_empty(),
            "ancestor input and invalid bytes only leave the private pool"
        );
        assert_eq!(
            state.state.global_commitments,
            expected_child.header.as_ref().unwrap().global_commitments
        );
        assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    }
    let seam = rig.seam(&parent);
    assert!(
        seam.propose(context.view, context.parent).is_none(),
        "full Simplex context is mandatory"
    );
    let (digest, bytes) = seam
        .propose_with_context(context)
        .expect("build on executed unfinalized parent");
    let proposed = crate::consensus_wire::decode_global_frame(&bytes).unwrap();
    assert_eq!(
        proposed.header.as_ref().unwrap().global_commitments,
        expected_child.header.as_ref().unwrap().global_commitments
    );
    // The counts the gossip limits on a header's roots stand above.
    let header = proposed.header.as_ref().unwrap();
    assert_eq!(
        (
            header.global_commitments.len(),
            header.prover_tree_aux_roots.len()
        ),
        (256, 3),
        "GENUINE-HEADER-ROOTS: a leader writes other counts than the gossip limits assume"
    );
    assert!(crate::frame_bound::check_global_frame(&bytes).is_ok());
    assert!(seam.verify_with_context(context, digest, Some(bytes)));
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
    assert_eq!(
        rig.collector.collect_for_rank(1),
        vec![raw],
        "a private proposal keeps its ancestor's input public and drops the bytes it refused"
    );
    assert_eq!(
        rig.source.hypergraph.global_commitments_checked().unwrap(),
        parent.header.unwrap().global_commitments
    );
}

// After the split at 837360 each proposal for 837364 validated the same 36
// refused messages again: proposals validate a private copy of the mempool.
// What one refuses leaves the public pool; a copy sent again is not
// validated again on the same parent.
#[test]
fn a_refusal_in_one_proposal_spares_the_next_on_the_same_parent() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let context = rig.context(&parent);
    let raw = out_of_epoch_confirm();
    for proposal in 0..2 {
        assert!(
            rig.collector.add_message(1, raw.clone()),
            "the public pool takes it again once refused"
        );
        let lease = rig
            .executor
            .prepare(context, 1, &rig.blocks, &rig.verifier, true)
            .unwrap();
        let state = lease.prove(&[]).unwrap();
        assert!(state.state.messages.is_empty());
        let reason = rig
            .leader
            .refused_message(&raw)
            .expect("the branch's refusal is the node's");
        assert!(reason.contains("inclusion epoch"), "{reason}");
        assert_eq!(
            rig.leader.refusals_reused(),
            proposal,
            "validated only by the first proposal"
        );
    }
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "refused, it leaves the public pool"
    );
}

/// A storage epoch proof settling one seat, `tag` telling the proofs apart.
fn seat_settlement(tag: u8) -> Vec<u8> {
    use quil_execution::global_intrinsic::storage_epoch_proof::{
        SeatProof, StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
    };
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
    let proof = StorageEpochProof {
        member: [7; 32],
        seats: vec![SeatProof {
            shard_filter: vec![9; 32],
            epoch: 1500,
            seals: false,
            settles: true,
            ..Default::default()
        }],
        proof: vec![tag; 1_000],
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

/// Delivers `raw` to the rig's public mempool from one sender.
fn send_seat_proof(rig: &Rig, raw: Vec<u8>) -> crate::message_collector::SubmitOutcome {
    use crate::message_collector::Provenance;
    rig.collector
        .add_message_outcome_by(1, raw, Provenance::Prover, b"sender")
}

/// The GLOBAL engine dependencies an archive, the only GLOBAL proposer,
/// installs; without them a storage epoch proof is not verifiable, and
/// a proposal holds it rather than refusing it.
fn install_archive_deps(rig: &Rig) {
    rig.source
        .execution_manager
        .install_global_frame_header_deps(
            rig.source.prover_registry.clone(),
            Arc::new(crate::rewards::OptRewardIssuance),
            Arc::new(quil_crypto::FalconKeyConstructor),
            Arc::new(quil_tries::ShaInclusionProver),
            Arc::new(TestFrameProver),
        )
        .unwrap();
}

/// A storage epoch proof a private proposal refuses leaves the public
/// mempool with its sender's seat, so the sender's next proof of the seat
/// is held. Refused from the proposal's copy alone, the refused proof held
/// the seat to its window's end and every later proof of it was refused.
#[test]
fn a_seat_proof_a_proposal_refuses_frees_its_senders_seat() {
    use crate::message_collector::{Refusal, Share, SubmitOutcome};
    let rig = Rig::new();
    install_archive_deps(&rig);
    rig.collector.set_class_shares();
    let parent = rig.deploy();
    rig.put(&parent);
    let context = rig.context(&parent);
    let send = |raw: Vec<u8>| send_seat_proof(&rig, raw);
    let refused = seat_settlement(1);
    assert_eq!(send(refused.clone()), SubmitOutcome::Accepted);
    assert_eq!(
        send(seat_settlement(2)),
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
        "the sender's seat is held before the proposal"
    );
    let lease = rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, true)
        .unwrap();
    let state = lease.prove(&[]).unwrap();
    assert!(state.state.messages.is_empty());
    assert!(
        rig.leader.refused_message(&refused).is_some(),
        "the proposal validated and refused the proof"
    );
    assert_eq!(
        send(seat_settlement(3)),
        SubmitOutcome::Accepted,
        "SEAT-FREED: a proof the proposal refused still holds its sender's seat"
    );
}

/// A bundle whose operation does not decode, which a private proposal
/// discards, leaves the public mempool too: discarded from the proposal's
/// copy alone, every later proposal copied and discarded it again.
#[test]
fn a_malformed_input_a_proposal_discards_leaves_the_public_pool() {
    use crate::message_collector::SubmitOutcome;
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let context = rig.context(&parent);
    // The bundle is canonical, its operation has a byte too many.
    let mut malformed =
        quil_execution::message_envelope::CanonicalMessageBundle::from_canonical_bytes(
            &seat_settlement(1),
        )
        .unwrap();
    malformed.requests[0].as_mut().unwrap().inner_bytes.push(0);
    assert_eq!(
        send_seat_proof(&rig, malformed.to_canonical_bytes().unwrap()),
        SubmitOutcome::Accepted,
        "the mempool holds a message it cannot decode"
    );
    let lease = rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, true)
        .unwrap();
    assert!(lease.prove(&[]).unwrap().state.messages.is_empty());
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "MALFORMED-KEPT: a malformed input the proposal discarded stayed public"
    );
}

/// A bundle carrying a prover confirm signed far outside its inclusion
/// epoch, which validation refuses at every frame.
fn out_of_epoch_confirm() -> Vec<u8> {
    let confirm = quil_execution::global_intrinsic::ProverConfirm {
        filter: Vec::new(),
        frame_number: 10_000_000,
        public_key_signature_bls48581: Some(quil_execution::global_intrinsic::AddressedSignature {
            signature: vec![
                0;
                quil_execution::global_intrinsic::AddressedSignature::SIG_LEN_SINGLE
            ],
            address: vec![9; 32],
        }),
        filters: vec![vec![1; 32]],
        leaf_roots: Vec::new(),
        release: None,
    };
    canonical_bundle(&quil_types::proto::global::MessageBundle {
        requests: vec![quil_types::proto::global::MessageRequest {
            request: Some(
                quil_types::proto::global::message_request::Request::Confirm(
                    quil_execution::global_intrinsic::conversions::prover_confirm_to_proto(
                        &confirm,
                    ),
                ),
            ),
            ..Default::default()
        }],
        ..Default::default()
    })
}

/// `bundle`'s canonical bytes, which reach validation unchanged.
fn canonical_bundle(bundle: &quil_types::proto::global::MessageBundle) -> Vec<u8> {
    let raw = crate::consensus_wire::proto_message_bundle_to_canonical_bytes(bundle).unwrap();
    assert_eq!(
        canonical_bytes(&raw),
        raw,
        "a canonical bundle reaches validation"
    );
    raw
}

/// `raw` decoded and encoded again, as a leader checks its inputs.
fn canonical_bytes(raw: &[u8]) -> Vec<u8> {
    let decoded = crate::consensus_wire::decode_message_bundle(raw).unwrap();
    crate::consensus_wire::proto_message_bundle_to_canonical_bytes(&decoded).unwrap()
}

/// A paying rig's deploy, paid by its seeded settlement record.
fn paid_request(rig: &Rig) -> Vec<u8> {
    let genesis = rig.clock.get_global_clock_frame(0).unwrap();
    let root: [u8; 32] = genesis
        .header
        .unwrap()
        .prover_tree_commitment
        .try_into()
        .unwrap();
    canonical_bundle(&PaidDeploy::new(&Rig::token_deploy()).bundle(&rig.source.hypergraph, root))
}

/// The bundles a proposal carries, as bytes.
fn carried(messages: &[quil_types::proto::global::MessageBundle]) -> Vec<Vec<u8>> {
    messages
        .iter()
        .map(|bundle| {
            crate::consensus_wire::proto_message_bundle_to_canonical_bytes(bundle).unwrap()
        })
        .collect()
}

/// What a private proposal on `parent` carries.
fn propose_privately(rig: &Rig, parent: &GlobalFrame) -> Vec<Vec<u8>> {
    let lease = rig
        .executor
        .prepare(rig.context(parent), 1, &rig.blocks, &rig.verifier, true)
        .unwrap();
    carried(&lease.prove(&[]).unwrap().state.messages)
}

/// What the rig's node leader proposes on its genesis, over the public
/// mempool itself.
fn propose_on_genesis(rig: &Rig) -> Vec<Vec<u8>> {
    use quil_consensus::leader_provider::LeaderProvider as _;
    let state = rig
        .leader
        .prove_next_state(1, &[], 0, &rig.genesis.as_ref().to_vec())
        .unwrap();
    carried(&state.state.messages)
}

/// A message a private proposal cannot judge (a header or store read
/// this node lacks) stays in the public mempool, not remembered as
/// refused, until a proposal can: refused then, it leaves. Refused at
/// once, it left the public mempool for good.
#[test]
fn a_message_a_private_proposal_cannot_judge_stays_public_until_refused() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let raw = out_of_epoch_confirm();
    assert!(rig.collector.add_message(1, raw.clone()));
    rig.leader.hold_unverifiable(&raw, true);
    assert!(propose_privately(&rig, &parent).is_empty());
    assert_eq!(
        rig.collector.collect_for_rank(1),
        vec![raw.clone()],
        "BRANCH-HELD-LEFT: a message the proposal could not judge left the public mempool"
    );
    assert_eq!(
        rig.leader.refused_message(&raw),
        None,
        "BRANCH-HELD-LEFT: a message the proposal could not judge was remembered as refused"
    );
    rig.leader.hold_unverifiable(&raw, false);
    assert!(propose_privately(&rig, &parent).is_empty());
    let reason = rig
        .leader
        .refused_message(&raw)
        .expect("judged, it is refused");
    assert!(reason.contains("inclusion epoch"), "{reason}");
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "refused, it leaves the public mempool"
    );
}

/// A message a private proposal cannot judge rides the next proposal
/// that validates it.
#[test]
fn a_message_a_private_proposal_cannot_judge_rides_once_it_validates() {
    let rig = Rig::paying();
    let parent = rig.deploy();
    rig.put(&parent);
    let raw = paid_request(&rig);
    assert!(rig.collector.add_message(1, raw.clone()));
    rig.leader.hold_unverifiable(&raw, true);
    assert!(propose_privately(&rig, &parent).is_empty());
    rig.leader.hold_unverifiable(&raw, false);
    assert_eq!(
        propose_privately(&rig, &parent),
        vec![raw],
        "BRANCH-HELD-NEVER-RODE: a message the proposal could not judge never rode once valid"
    );
}

/// [`a_message_a_private_proposal_cannot_judge_stays_public_until_refused`]
/// for a leader over the public mempool itself.
#[test]
fn a_message_a_leader_cannot_judge_stays_public_until_refused() {
    let rig = Rig::new();
    let raw = out_of_epoch_confirm();
    assert!(rig.collector.add_message(1, raw.clone()));
    rig.leader.hold_unverifiable(&raw, true);
    assert!(propose_on_genesis(&rig).is_empty());
    assert_eq!(
        rig.collector.collect_for_rank(1),
        vec![raw.clone()],
        "LEADER-HELD-LEFT: a message the leader could not judge left the mempool"
    );
    assert_eq!(
        rig.leader.refused_message(&raw),
        None,
        "LEADER-HELD-LEFT: a message the leader could not judge was remembered as refused"
    );
    rig.leader.hold_unverifiable(&raw, false);
    assert!(propose_on_genesis(&rig).is_empty());
    let reason = rig
        .leader
        .refused_message(&raw)
        .expect("judged, it is refused");
    assert!(reason.contains("inclusion epoch"), "{reason}");
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "refused, it leaves the mempool"
    );
}

/// [`a_message_a_private_proposal_cannot_judge_rides_once_it_validates`]
/// for a leader over the public mempool itself.
#[test]
fn a_message_a_leader_cannot_judge_rides_once_it_validates() {
    let rig = Rig::paying();
    let raw = paid_request(&rig);
    assert!(rig.collector.add_message(1, raw.clone()));
    rig.leader.hold_unverifiable(&raw, true);
    assert!(propose_on_genesis(&rig).is_empty());
    rig.leader.hold_unverifiable(&raw, false);
    assert_eq!(
        propose_on_genesis(&rig),
        vec![raw],
        "LEADER-HELD-NEVER-RODE: a message the leader could not judge never rode once valid"
    );
}

/// A shard proof anchored ahead of the proposed frame, up to the window's
/// newest anchor plus `RETENTION_WINDOW`, stays in the mempool and rides
/// the frame whose window reaches it. One no frame can carry before its
/// rank ages out leaves it: naming no anchor once anchors are required,
/// or anchored past that bound (`u64::MAX` included).
#[test]
fn a_shard_proof_anchored_ahead_of_the_frame_stays_and_one_behind_leaves() {
    use crate::message_collector::bundle_shard_frames_in_lockstep as in_lockstep;
    use crate::message_collector::RETENTION_WINDOW;
    use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
    let shard_proof = |address: u8, anchor: u64| {
        let header = FrameHeader {
            address: vec![address; 32],
            frame_number: 3,
            global_frame_number: anchor,
            ..Default::default()
        };
        let raw = CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_FRAME_HEADER,
                inner_bytes: header.to_canonical_bytes().unwrap(),
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap();
        assert_eq!(
            canonical_bytes(&raw),
            raw,
            "a canonical bundle reaches validation"
        );
        raw
    };
    let rig = Rig::new();
    // Frame 1 carries anchors in 0..=0; frame 2 in 0..=1.
    let ahead = shard_proof(0x11, 1);
    let behind = shard_proof(0x22, 0);
    let edge = shard_proof(0x33, RETENTION_WINDOW);
    let past = shard_proof(0x44, RETENTION_WINDOW + 1);
    let farthest = shard_proof(0x55, u64::MAX);
    // Verified on admission, as an archive does: it rides unchecked.
    assert!(rig.collector.add_verified_message(1, ahead.clone()));
    for raw in [&behind, &edge, &past, &farthest] {
        assert!(rig.collector.add_message(1, raw.clone()));
    }
    quil_types::consensus::set_required_anchor_epoch_for_thread(Some(0));
    for raw in [&ahead, &behind, &edge, &past, &farthest] {
        assert!(!in_lockstep(raw, 1));
    }
    let messages = propose_on_genesis(&rig);
    quil_types::consensus::set_required_anchor_epoch_for_thread(None);
    assert!(messages.is_empty());
    let pending = rig.collector.collect_for_rank(1);
    assert!(
        pending.contains(&ahead) && !pending.contains(&behind),
        "AHEAD-LEFT: a shard proof anchored ahead of the frame left the mempool, or one behind stayed"
    );
    assert!(
        pending.contains(&edge),
        "AHEAD-EDGE: a shard proof anchored at the newest anchor plus the retention window left the mempool"
    );
    assert!(
        !pending.contains(&past) && !pending.contains(&farthest),
        "AHEAD-UNBOUNDED: a shard proof anchored past the newest anchor plus the retention window stayed"
    );
    assert_eq!(
        pending.len(),
        2,
        "only the proofs a later frame can carry stay"
    );
    let parent = rig.deploy();
    rig.put(&parent);
    assert!(in_lockstep(&ahead, 2));
    assert_eq!(
        propose_privately(&rig, &parent),
        vec![ahead],
        "AHEAD-NEVER-RODE: a shard proof held ahead of its window never rode the frame whose window reached it"
    );
}

/// A rig whose GLOBAL state settled a committee-handoff seal: its source
/// was fenced after its closing timeout. Returns the rig and a bundle
/// carrying a copy of that seal.
fn settled_seal_rig() -> (Rig, Vec<u8>) {
    use quil_cw_consensus::handoff::{Checkpoint, Seal, Session};
    use quil_execution::global_intrinsic::handoff::{
        self, CertificateSubmission, DesiredCommittee, SealSubmission, TYPE_COMMITTEE_HANDOFF,
    };
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
    let mut members: Vec<_> = (0..2)
        .map(|_| quil_crypto::FalconSigner::generate().public_key().to_vec())
        .collect();
    members.sort();
    let filter = vec![0x61; 32];
    let session = Session {
        chain_id: [7; 32],
        filter: filter.clone(),
        generation: 1,
        genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
        base_frame: 0,
        authorization: [0; 32],
        members: members.clone(),
    };
    let mut seal = None;
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture = Fixture::seeded(Some(signer.public_key()), |crdt| {
        let state = quil_execution::hypergraph_state::HypergraphState::new(crdt.clone());
        let commit = || {
            state.commit().unwrap();
            state.abort();
            crdt.commit(0).unwrap();
        };
        handoff::initialize(&state, 1, &session).unwrap();
        commit();
        let request = handoff::schedule(
            &state,
            2,
            vec![filter.clone()],
            vec![DesiredCommittee {
                filter: filter.clone(),
                members,
            }],
        )
        .unwrap();
        commit();
        let due = handoff::schedule::fence_due_frame(request.frame);
        assert_eq!(
            handoff::schedule::fence_stalled_sources(
                &state,
                due,
                std::slice::from_ref(&filter),
                None,
            )
            .unwrap(),
            1,
            "the closing source is fenced"
        );
        commit();
        seal = Some(Seal {
            request: request.id().unwrap(),
            session: session.id().unwrap(),
            view: 1,
            checkpoint: Checkpoint {
                frame: 0,
                view: 0,
                digest: [0; 32],
                state_roots: [[0; 32]; 4],
                history_root: [0; 32],
            },
        });
    });
    let submission = CertificateSubmission {
        seal: seal.unwrap(),
        certificate: vec![1; 40],
    };
    let raw = CanonicalMessageBundle {
        requests: vec![Some(CanonicalMessageRequest {
            inner_type_prefix: TYPE_COMMITTEE_HANDOFF,
            inner_bytes: SealSubmission {
                submission,
                drain: Vec::new(),
            }
            .to_canonical_bytes()
            .unwrap(),
        })],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap();
    (Rig::over(signer, fixture), raw)
}

/// A copy of a committee-handoff seal GLOBAL already settled, which a
/// private proposal drops, leaves the public mempool too: dropped from the
/// proposal's copy alone, every later proposal copied and dropped it again.
#[test]
fn a_settled_seal_copy_a_proposal_drops_leaves_the_public_pool() {
    let (rig, raw) = settled_seal_rig();
    let parent = rig.deploy();
    rig.put(&parent);
    let context = rig.context(&parent);
    let view =
        quil_execution::global_intrinsic::handoff::CommittedView::capture(&rig.source.hypergraph)
            .unwrap();
    let copies = crate::leader_provider::order_handoff_copies(vec![raw.clone()], Some(&view));
    assert_eq!(
        copies.settled,
        vec![raw.clone()],
        "GLOBAL's committed view shows the seal settled: the test proves nothing"
    );
    assert!(
        rig.collector.add_message(1, raw),
        "the mempool holds the settled seal's copy"
    );
    let lease = rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, true)
        .unwrap();
    assert!(lease.prove(&[]).unwrap().state.messages.is_empty());
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "SETTLED-KEPT: a settled seal copy the proposal dropped stayed public"
    );
}

/// A refused seat proof delivered again under its sender's identity (a
/// resend by its sender, or its signed gossip copy relayed intact once the
/// receiver's duplicate cache forgets it) is held again only until the next
/// proposal. On the same parent, as here, that proposal drops it on the
/// refusal it remembers without validating it again; on another it validates
/// it again and drops it as refused. Refused for want of a seat, which a
/// later frame may record, it keeps its place; refused for good, it yields
/// to its sender's next proof of the seat.
#[test]
fn a_replayed_refused_seat_proof_yields_its_seat_to_the_next_proof() {
    use crate::message_collector::{Refusal, Share, SubmitOutcome};
    let rig = Rig::new();
    install_archive_deps(&rig);
    rig.collector.set_class_shares();
    let parent = rig.deploy();
    rig.put(&parent);
    let context = rig.context(&parent);
    let send = |raw: Vec<u8>| send_seat_proof(&rig, raw);
    let refused = seat_settlement(1);
    let propose = || {
        let lease = rig
            .executor
            .prepare(context, 1, &rig.blocks, &rig.verifier, true)
            .unwrap();
        assert!(lease.prove(&[]).unwrap().state.messages.is_empty());
    };
    assert_eq!(send(refused.clone()), SubmitOutcome::Accepted);
    propose();
    assert!(rig.leader.refused_message(&refused).is_some());
    assert_eq!(
        send(refused.clone()),
        SubmitOutcome::Accepted,
        "a replayed copy of the refused proof is held again"
    );
    propose();
    assert_eq!(
        rig.leader.refusals_reused(),
        1,
        "the next proposal drops the replayed copy on its remembered refusal"
    );
    assert_eq!(
        send(refused.clone()),
        SubmitOutcome::Accepted,
        "REPLAY-HELD: a replayed refused proof stayed held past the next proposal"
    );
    assert_eq!(
        send(seat_settlement(2)),
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
        "REPLAY-TEMPORARY: a refusal a later frame may mend cost a proof its seat"
    );
    assert_eq!(
        rig.collector
            .remove_refused(std::slice::from_ref(&refused), u64::MAX),
        1
    );
    assert_eq!(send(refused), SubmitOutcome::Accepted);
    assert_eq!(
        send(seat_settlement(2)),
        SubmitOutcome::Accepted,
        "REPLAY-SEAT: a replayed refused proof kept its sender's next proof of the seat out"
    );
    assert_eq!(rig.collector.total_pending(), 1, "the replayed copy stayed");
}

/// A proposal records a refusal as for good only if it is, and only once
/// the last frame it was judged over is final: one judged over a frame of
/// the branch proposed on, which another may replace, is for now.
#[test]
fn a_proposal_records_only_final_refusals_as_for_good() {
    use crate::message_collector::{Refusal, Share, SubmitOutcome};
    use quil_execution::global_intrinsic::storage_epoch_proof::REFUSED_INVALID;
    let kept_out = SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender));
    let wrong = format!("{REFUSED_INVALID}: wrong openings");
    for (reason, expected) in [
        (
            format!("{wrong}; for good once frame 0 is final"),
            SubmitOutcome::Accepted,
        ),
        (
            format!("{wrong}; for good once frame 1000000 is final"),
            kept_out,
        ),
        (wrong.clone(), kept_out),
    ] {
        let rig = Rig::new();
        install_archive_deps(&rig);
        rig.collector.set_class_shares();
        let parent = rig.deploy();
        rig.put(&parent);
        let refused = seat_settlement(1);
        assert_eq!(
            send_seat_proof(&rig, refused.clone()),
            SubmitOutcome::Accepted
        );
        rig.leader.refuse_for(&refused, &reason);
        assert!(propose_privately(&rig, &parent).is_empty());
        assert!(rig.leader.refused_message(&refused).is_some());
        assert_eq!(rig.collector.total_pending(), 0, "refused, it leaves");
        assert_eq!(send_seat_proof(&rig, refused), SubmitOutcome::Accepted);
        assert_eq!(
            send_seat_proof(&rig, seat_settlement(2)),
            expected,
            "RECORDED-FINAL: {reason}"
        );
    }
}

/// A token deployment named `name`, canonical: valid on any parent.
fn token_deploy_bundle(name: &[u8]) -> Vec<u8> {
    let config = quil_execution::token_intrinsic::config::TokenConfiguration {
        behavior: quil_execution::token_intrinsic::constants::DIVISIBLE as u32,
        name: name.to_vec(),
        owner_public_key: vec![2; 32],
        ..Default::default()
    };
    let deploy = quil_execution::token_intrinsic::TokenDeploy {
        config: config.to_canonical_bytes().unwrap(),
        rdf_schema: Vec::new(),
    };
    let bundle = quil_types::proto::global::MessageBundle {
        requests: vec![quil_types::proto::global::MessageRequest {
            request: Some(
                quil_types::proto::global::message_request::Request::TokenDeploy(
                    quil_execution::token_intrinsic::conversions::token_deploy_to_proto(&deploy)
                        .unwrap(),
                ),
            ),
            ..Default::default()
        }],
        timestamp: 7,
    };
    crate::consensus_wire::proto_message_bundle_to_canonical_bytes(&bundle).unwrap()
}

/// What each of `n` proposals on `parent` carries, canonical.
fn proposals_on(rig: &Rig, parent: &GlobalFrame, n: usize) -> Vec<Vec<Vec<u8>>> {
    let context = rig.context(parent);
    (0..n)
        .map(|_| {
            let lease = rig
                .executor
                .prepare(context, 1, &rig.blocks, &rig.verifier, true)
                .unwrap();
            let state = lease.prove(&[]).unwrap();
            state
                .state
                .messages
                .iter()
                .map(|bundle| {
                    crate::consensus_wire::proto_message_bundle_to_canonical_bytes(bundle).unwrap()
                })
                .collect()
        })
        .collect()
}

#[test]
fn a_deployment_rides_every_selected_parent_proposal() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let genuine = token_deploy_bundle(b"ride token");
    let decoded = crate::consensus_wire::decode_message_bundle(&genuine).unwrap();
    assert_eq!(
        crate::consensus_wire::proto_message_bundle_to_canonical_bytes(&decoded).unwrap(),
        genuine,
        "RIDE SETUP: the deployment must be canonical"
    );
    assert!(rig.collector.add_message(1, genuine.clone()));
    let proposals = proposals_on(&rig, &parent, 2);
    for (i, carried) in proposals.iter().enumerate() {
        assert!(
            carried.contains(&genuine),
            "RIDE SETUP: proposal {i} must carry a valid deployment held alone; it carries {} \
             message(s)",
            carried.len()
        );
    }
}

#[test]
fn a_deployment_rides_though_a_noncanonical_copy_came_first() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let genuine = token_deploy_bundle(b"ride token");
    let mut tail = genuine.clone();
    tail.push(0);
    let first = rig.collector.add_message_outcome(1, tail);
    let second = rig.collector.add_message_outcome(1, genuine.clone());
    let proposals = proposals_on(&rig, &parent, 2);
    let carrying = proposals.iter().filter(|p| p.contains(&genuine)).count();
    // A member resending the deployment after those proposals.
    let resent = rig.collector.add_message_outcome(1, genuine.clone());
    assert_eq!(
        carrying,
        proposals.len(),
        "GENUINE BUNDLE LEFT OUT: a copy with a byte appended came first ({first:?}), the genuine \
         deployment second ({second:?}); {carrying} of {} proposals carry it; resent after \
         them: {resent:?}; the public pool holds {} message(s)",
        proposals.len(),
        rig.collector.total_pending()
    );
}

#[test]
fn selected_parent_rejects_context_ancestry_body_and_state_substitution() {
    let rig = Rig::new();
    let parent = rig.deploy();
    let context = rig.context(&parent);
    let sequence = rig.db.inner().latest_sequence_number();
    rig.put(&parent);
    for field in 0..3 {
        let mut bad = context;
        match field {
            0 => bad.epoch += 1,
            1 => bad.parent_view += 1,
            _ => bad.parent_view = bad.view,
        }
        assert!(rig
            .executor
            .prepare(bad, 1, &rig.blocks, &rig.verifier, false)
            .is_err());
    }
    for field in 0..8 {
        let mut bad = parent.clone();
        let h = bad.header.as_mut().unwrap();
        match field {
            0 => h.frame_number += 1,
            1 => h.parent_selector[0] ^= 1,
            2 => h.rank = context.view,
            3 => h.prover_tree_commitment[7] ^= 1,
            4 => h.prover_tree_aux_roots[0][0] ^= 1,
            5 => h.prover_tree_aux_roots[2][0] ^= 1,
            6 => bad.requests.clear(),
            _ => h.output = vec![0xfe; 516],
        }
        let blocks = BlockStore::new();
        blocks.put(
            context.parent,
            crate::consensus_wire::encode_global_frame(&bad).unwrap(),
        );
        assert!(
            rig.executor
                .prepare(context, 1, &blocks, &rig.verifier, false)
                .is_err(),
            "substitution {field}"
        );
        // A rejected attempt must release both storage and admission.
        assert!(rig
            .executor
            .prepare(context, 1, &rig.blocks, &rig.verifier, false)
            .is_ok());
        // That attempt authenticated the real parent; the next substitution
        // must be read to be rejected.
        rig.executor.forget_authenticated_ancestors();
    }
    // Once authenticated, the parent is used as it is: a substituted body
    // at its identity is never read.
    assert!(rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .is_ok());
    let mut bad = parent.clone();
    bad.requests.clear();
    let blocks = BlockStore::new();
    blocks.put(
        context.parent,
        crate::consensus_wire::encode_global_frame(&bad).unwrap(),
    );
    assert!(rig
        .executor
        .prepare(context, 1, &blocks, &rig.verifier, false)
        .is_ok());
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
}

/// The selected parent is read from the body that authenticates, though a
/// substituted body came first under its identity: peer ingress keeps a
/// later body beside the first, as the identity does not cover the body.
#[test]
fn selected_parent_reads_the_authenticated_body_though_another_came_first() {
    let rig = Rig::new();
    let parent = rig.deploy();
    let context = rig.context(&parent);
    let mut bad = parent.clone();
    bad.requests.clear();
    rig.blocks.put(
        context.parent,
        crate::consensus_wire::encode_global_frame(&bad).unwrap(),
    );
    assert!(rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .is_err());
    rig.put(&parent);
    assert_eq!(rig.blocks.candidates(&context.parent).len(), 2);
    assert!(rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .is_ok());
}

/// A leader waits out its interval pacing before preparing a proposal, so it
/// does not hold the execution lease through it: the wait runs until the
/// selected parent's timestamp, at most one interval.
#[test]
fn proposal_pacing_runs_until_the_parent_timestamp_and_no_longer_than_an_interval() {
    use quil_cw_consensus::adapters::GlobalProposer as _;
    let rig = Rig::new();
    let parent = rig.deploy();
    let seam = rig.seam(&parent);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let pacing = |timestamp: i64| {
        let mut paced = parent.clone();
        let header = paced.header.as_mut().unwrap();
        header.timestamp = timestamp;
        // An identity of its own: a block store keeps the first body that
        // arrives under one.
        header.output = timestamp.to_be_bytes().repeat(8);
        let number = header.frame_number;
        seam.note_frame(id(&paced), number);
        rig.put(&paced);
        seam.proposal_pacing(rig.context(&paced))
    };
    let wait = pacing(now_ms + 5_000).expect("a parent five seconds ahead");
    assert!(
        wait > std::time::Duration::from_millis(4_000)
            && wait <= std::time::Duration::from_millis(5_000),
        "{wait:?}"
    );
    assert_eq!(
        pacing(now_ms + 60_000),
        Some(std::time::Duration::from_millis(10_000)),
        "one interval at most"
    );
    assert_eq!(
        pacing(now_ms - 1_000),
        None,
        "a parent in the past needs none"
    );
    assert_eq!(
        crate::leader_provider::proposal_pacing_wait(1, 0, 5),
        std::time::Duration::ZERO
    );
}

/// A voter whose own execution is busy (a proposal, verification or
/// publication holds the lease, or the materializer holds the frame lock)
/// defers instead of rejecting, then votes on the same proposal once free.
/// A proposal that fails its checks is still rejected at once.
#[test]
fn a_busy_voter_defers_and_then_votes_on_the_same_proposal() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    let seam = rig.seam(&parent);

    let lease = rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .unwrap();
    assert!(rig.executor.busy());
    assert!(seam
        .verify_or_defer(context, id(&child), Some(encoded.clone()))
        .is_err());
    assert!(
        !seam.verify_with_context(context, id(&child), Some(encoded.clone())),
        "no deferral: no vote"
    );
    drop(lease);

    let frame_lock = rig.source.frame_execution.lock().unwrap();
    assert!(rig.executor.busy());
    assert!(seam
        .verify_or_defer(context, id(&child), Some(encoded.clone()))
        .is_err());
    drop(frame_lock);

    assert!(!rig.executor.busy());
    let mut bad = child.clone();
    bad.header.as_mut().unwrap().frame_number += 1;
    let bad_bytes = crate::consensus_wire::encode_global_frame(&bad).unwrap();
    assert_eq!(
        seam.verify_or_defer(context, id(&bad), Some(bad_bytes)),
        Ok(false)
    );
    assert_eq!(
        seam.verify_or_defer(context, id(&child), Some(encoded)),
        Ok(true)
    );
    assert!(!rig.executor.busy(), "a vote releases the lease");
}

/// A vote declined behind this node's own GLOBAL execution names what held
/// it, at which frame and for how long: the lease's proposal, verification
/// or publication, or the frame lock's holder. Archives declined 55 votes
/// with "lease or frame lock" and nothing to check it against (2026-12-19).
#[test]
fn a_vote_declined_behind_own_execution_names_the_holder_and_its_age() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    let seam = rig.seam(&parent);

    let lease = rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .unwrap();
    assert!(seam
        .verify_or_defer(context, id(&child), Some(encoded.clone()))
        .is_err());
    seam.verify_patience_ran_out(context, quil_cw_consensus::adapters::VERIFY_PATIENCE);
    drop(lease);

    let frame_lock = rig.source.frame_execution.lock().unwrap();
    let named = rig.source.name_frame_lock("execution in place", 7);
    assert!(seam
        .verify_or_defer(context, id(&child), Some(encoded))
        .is_err());
    seam.verify_patience_ran_out(context, quil_cw_consensus::adapters::VERIFY_PATIENCE);
    drop((named, frame_lock));

    let declined = logs.lines_with("GLOBAL vote declined");
    assert_eq!(declined.len(), 2, "{declined:?}");
    assert!(
        declined[0].contains("WARN")
            && declined[0].contains(
                "this node's own GLOBAL execution: lease held by verification at GLOBAL frame 1 for "
            ),
        "the decline names the lease's holder, frame and age: {}",
        declined[0]
    );
    assert!(
        declined[1].contains(
            "this node's own GLOBAL execution: frame lock held by execution in place at GLOBAL frame 7 for "
        ),
        "the decline names the frame lock's holder, frame and age: {}",
        declined[1]
    );
}

/// A lease executes its unpublished ancestry in a private branch while the
/// canonical frame lock stays free, so only the lease is named. The
/// branch's materializer named itself the frame lock's holder, "execution
/// in place", and a decline then named a frame lock nothing held.
#[test]
fn a_lease_executing_its_ancestry_names_the_lease_and_no_frame_lock() {
    use crate::frame_materializer::tests::frame_lock_sites;
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let (lease, seen) = frame_lock_sites(|| {
        rig.executor
            .prepare(rig.context(&parent), 1, &rig.blocks, &rig.verifier, false)
    });
    drop(lease.unwrap());
    let executed: Vec<_> = seen
        .iter()
        .filter(|site| site.at == "tentative execution in place")
        .collect();
    assert_eq!(executed.len(), 1, "the lease executes its parent: {seen:?}");
    assert!(
        !executed[0].named
            && executed[0]
                .held
                .contains("lease held by verification at GLOBAL frame 1 for "),
        "the ancestry's execution names only the lease: {:?}",
        executed[0]
    );
}

/// A reader of the engines (a gossip validation or an RPC cost query) can
/// overlap a vote's capture with no lease or frame lock held, so `busy()`
/// reads false. The voter defers instead of refusing, then votes on the same
/// proposal once the reader lets go.
#[test]
fn a_voter_whose_engines_are_in_use_defers_instead_of_refusing() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    let seam = rig.seam(&parent);

    let reader = rig.source.execution_manager.hold_engines_for_test();
    assert!(!rig.executor.busy(), "neither the lease nor the frame lock");
    let error = rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .err()
        .expect("the capture cannot take the engines");
    assert!(quil_execution::source_busy(&error), "{error}");
    assert!(seam
        .verify_or_defer(context, id(&child), Some(encoded.clone()))
        .is_err());
    assert!(!rig.executor.busy(), "deferring holds nothing");
    drop(reader);

    assert_eq!(
        seam.verify_or_defer(context, id(&child), Some(encoded)),
        Ok(true)
    );
}

/// An archive votes for a GLOBAL proposal only once it holds the
/// application frame bodies of every shard header the proposal carries, as
/// its leader proposes only those. Archives execute a finalized frame only
/// with those bodies and wait for them without a bound, so a frame finalized
/// with a header whose body no archive holds can never publish, and every
/// later proposal and vote waits for it: GLOBAL halts. The leader's own check
/// binds only a leader running it. Lacking a body, the voter defers (and its
/// body check asks for the frame); holding it, it votes as before.
#[test]
fn a_voter_withholds_its_vote_from_a_shard_header_whose_body_it_lacks() {
    use quil_types::proto::global::message_request::Request;
    let shard = vec![0x22u8; 32];
    let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let asked = Arc::new(std::sync::Mutex::new(Vec::<(Vec<u8>, u64)>::new()));
    let bodies: crate::leader_provider::ShardBodyAvailability = {
        let (held, asked) = (held.clone(), asked.clone());
        Arc::new(move |needs: &[crate::leader_provider::ShardBodyNeed]| {
            asked.lock().unwrap().extend(
                needs
                    .iter()
                    .map(|need| (need.address.clone(), need.frame_number)),
            );
            let held = held.load(std::sync::atomic::Ordering::SeqCst);
            needs.iter().map(|_| held.then_some(1)).collect()
        })
    };
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture = Fixture::new(Some(signer.public_key()));
    let rig = Rig::over_with(signer, fixture, Some(bodies));
    let parent = rig.deploy();
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let mut child = state_frame(&expected.source, 2, context.view, context.parent);
    let header = quil_execution::global_intrinsic::frame_header::FrameHeader {
        address: shard.clone(),
        frame_number: 9,
        rank: 9,
        output: vec![0x5a; 32],
        parent_selector: vec![0x11; 32],
        requests_root: vec![0x01; 32],
        state_roots: vec![vec![0; 32]; 4],
        ..Default::default()
    };
    child
        .requests
        .push(quil_types::proto::global::MessageBundle {
            requests: vec![quil_types::proto::global::MessageRequest {
                request: Some(Request::Shard(
                    quil_execution::global_intrinsic::conversions::frame_header_to_proto(&header),
                )),
                ..Default::default()
            }],
            ..Default::default()
        });
    body_root(&mut child);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    let seam = rig.seam(&parent);

    let vote = seam.verify_or_defer(context, id(&child), Some(encoded.clone()));
    eprintln!("BODY-GATE reach: vote on a proposal carrying an unheld shard body: {vote:?}");
    assert!(
        vote.is_err(),
        "VULNERABLE: unheld_body_voted: this archive voted {vote:?} for GLOBAL frame 2 carrying \
         shard {} frame 9, whose body it does not hold; finalized, no archive can publish it",
        hex::encode(&shard)
    );
    assert!(
        !seam.verify_with_context(context, id(&child), Some(encoded.clone())),
        "unheld_body_voted: no deferral, no vote"
    );
    assert!(
        asked.lock().unwrap().contains(&(shard.clone(), 9)),
        "unheld_body_unasked: the voter's body check names the header's frame"
    );

    held.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        seam.verify_or_defer(context, id(&child), Some(encoded)),
        Ok(true),
        "held_body_refused: with the body held the voter votes as before"
    );
}

/// A voter whose fetch answers `ask` for the body of shard 0x23 frame 9,
/// which a proposal carries and the voter lacks, checks its vote through
/// `vote`. Returns what `vote` returned, the headers its fetch was asked
/// about, and whether every body need was asked as a voter's.
fn shard_body_vote<R>(
    ask: crate::leader_provider::ShardBodyAsk,
    vote: impl FnOnce(&GlobalSeamProposer, ProposalContext, Digest, Vec<u8>) -> R,
) -> (R, Vec<(Vec<u8>, u64)>, bool) {
    use quil_types::proto::global::message_request::Request;
    let shard = vec![0x23u8; 32];
    let needs = Arc::new(std::sync::Mutex::new(Vec::new()));
    let fetched = Arc::new(std::sync::Mutex::new(Vec::<(Vec<u8>, u64)>::new()));
    let bodies: crate::leader_provider::ShardBodyAvailability = {
        let needs = needs.clone();
        Arc::new(move |asked: &[crate::leader_provider::ShardBodyNeed]| {
            needs.lock().unwrap().extend(asked.iter().cloned());
            vec![None; asked.len()]
        })
    };
    let fetch: crate::leader_provider::ShardBodyFetch = {
        let fetched = fetched.clone();
        Arc::new(move |header: &quil_types::proto::global::FrameHeader, _| {
            fetched
                .lock()
                .unwrap()
                .push((header.address.clone(), header.frame_number));
            ask
        })
    };
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture = Fixture::new(Some(signer.public_key()));
    let rig = Rig::over_with_fetch(signer, fixture, Some(bodies), Some(fetch));
    let parent = rig.deploy();
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let mut child = state_frame(&expected.source, 2, context.view, context.parent);
    let header = quil_execution::global_intrinsic::frame_header::FrameHeader {
        address: shard,
        frame_number: 9,
        rank: 9,
        output: vec![0x5a; 32],
        parent_selector: vec![0x11; 32],
        requests_root: vec![0x01; 32],
        state_roots: vec![vec![0; 32]; 4],
        ..Default::default()
    };
    child
        .requests
        .push(quil_types::proto::global::MessageBundle {
            requests: vec![quil_types::proto::global::MessageRequest {
                request: Some(Request::Shard(
                    quil_execution::global_intrinsic::conversions::frame_header_to_proto(&header),
                )),
                ..Default::default()
            }],
            ..Default::default()
        });
    body_root(&mut child);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    let seam = rig.seam(&parent);
    let voted = vote(&seam, context, id(&child), encoded);
    let all_vote = needs.lock().unwrap().iter().all(|need| need.vote);
    let fetched = fetched.lock().unwrap().clone();
    (voted, fetched, all_vote)
}

/// [`shard_body_vote`], declining at the patience: returns the decline line,
/// the headers its fetch was asked about, and whether every body need was
/// asked as a voter's.
fn declined_shard_body_vote(
    ask: crate::leader_provider::ShardBodyAsk,
) -> (String, Vec<(Vec<u8>, u64)>, bool) {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let ((), fetched, all_vote) = shard_body_vote(ask, |seam, context, child, encoded| {
        assert!(seam.verify_or_defer(context, child, Some(encoded)).is_err());
        seam.verify_patience_ran_out(context, quil_cw_consensus::adapters::VERIFY_PATIENCE);
    });
    let declined = logs.lines_with("GLOBAL vote declined");
    assert_eq!(declined.len(), 1, "{declined:?}");
    (declined[0].clone(), fetched, all_vote)
}

/// A voter lacking the body a proposal's shard header needs asks for it
/// through its fetch, which checks the header as execution would and asks
/// the network at once, and records nothing through its body check, which runs before
/// anyone verified the header. Declined at the patience, its line names the
/// shard and frame it waited for, so the operator knows what to check.
#[test]
fn a_voter_lacking_a_body_asks_for_it_and_names_it_when_it_declines() {
    let (declined, fetched, all_vote) =
        declined_shard_body_vote(crate::leader_provider::ShardBodyAsk::Asked);
    assert_eq!(
        fetched,
        vec![(vec![0x23u8; 32], 9)],
        "vote_no_fetch: the voter asks for the body it lacks"
    );
    assert!(
        all_vote,
        "a voter's check is asked as a voter's, so it records nothing"
    );
    assert!(
        declined.contains("WARN")
            && declined.contains(&hex::encode([0x23u8; 32]))
            && declined.contains("frame 9")
            && declined.contains("asked for it at once")
            && declined.contains("gap fetch lines for that shard"),
        "vote_body_cause: the decline names the shard body it waited for: {declined}"
    );
}

/// A voter that did not ask for a header's body says why when it declines:
/// the header's anchor or certificate cannot be judged yet, or the ingest
/// could not take the ask. A line blaming a late body sent operators to the
/// gap fetch lines for a body no one had asked for.
#[test]
fn a_voter_declining_names_why_it_did_not_ask_for_a_body() {
    use crate::leader_provider::ShardBodyAsk;
    for (ask, cause, check) in [
        (
            ShardBodyAsk::UnheldAnchor { anchor: 7 },
            "anchors to GLOBAL frame 7",
            "GLOBAL frame sync",
        ),
        (
            ShardBodyAsk::Unavailable,
            "certificate cannot be checked",
            "prover registry and state sync",
        ),
        (
            ShardBodyAsk::IngestUnavailable,
            "ingest could not take the ask",
            "sequenced ingest",
        ),
    ] {
        let (declined, fetched, _) = declined_shard_body_vote(ask);
        assert_eq!(fetched.len(), 1, "{ask:?}: the voter consulted its fetch");
        assert!(
            declined.contains(&hex::encode([0x23u8; 32]))
                && declined.contains(cause)
                && declined.contains(check)
                && !declined.contains("asked for it at once")
                && !declined.contains("gap fetch lines"),
            "vote_ask_cause: {ask:?}: the decline names why the body was not asked for: {declined}"
        );
    }
}

/// A leader carrying a shard header GLOBAL execution refuses (a leader on
/// another build, or a forged copy) still gets this archive's vote, though
/// the archive lacks the header's bodies: execution skips the header and
/// sequenced ingest never waits for its bodies, so it cannot halt GLOBAL,
/// and declining it cost the leader every view it carried one. The fetch
/// was consulted, so the header was judged and its refusal warned.
#[test]
fn a_voter_votes_for_a_leader_carrying_a_header_execution_refuses() {
    let (vote, fetched, all_vote) = shard_body_vote(
        crate::leader_provider::ShardBodyAsk::Refused,
        |seam, context, child, encoded| seam.verify_or_defer(context, child, Some(encoded)),
    );
    assert_eq!(
        fetched,
        vec![(vec![0x23u8; 32], 9)],
        "setup: the voter judged the header it lacks the bodies of"
    );
    assert!(all_vote, "the body check was asked as a voter's");
    assert_eq!(
        vote,
        Ok(true),
        "vote_refused_counts: a header execution refuses must not hold the vote"
    );
}

/// An archive's body check answered from its application frame ingest's
/// record of the bodies it holds ([`crate::archive_ingest::HeldBodies`]).
fn ingest_answers(
    held: crate::archive_ingest::HeldBodies,
) -> crate::leader_provider::ShardBodyAvailability {
    Arc::new(move |needs: &[crate::leader_provider::ShardBodyNeed]| {
        needs.iter().map(|need| held.held_for_vote(need)).collect()
    })
}

/// An archive votes for a GLOBAL proposal's shard header only while the
/// body it holds at the header's number is the frame the header names.
/// Sequenced ingest materializes at each number only the frame the carried
/// header names, and drops another copy there to wait for the named one.
/// Holding another frame at that number, the voter withholds its vote;
/// holding the named one, it votes as before.
#[test]
fn a_voter_holding_another_frame_than_the_header_names_withholds_its_vote() {
    use quil_types::proto::global::message_request::Request;
    let shard = vec![0x22u8; 32];
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut ingest, named) = runtime
        .block_on(async { crate::archive_ingest::tests::ingest_holding_another_frame(&shard) });
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture = Fixture::new(Some(signer.public_key()));
    let rig = Rig::over_with(signer, fixture, Some(ingest_answers(ingest.held_bodies())));
    let parent = rig.deploy();
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let mut child = state_frame(&expected.source, 2, context.view, context.parent);
    child
        .requests
        .push(quil_types::proto::global::MessageBundle {
            requests: vec![quil_types::proto::global::MessageRequest {
                request: Some(Request::Shard(named.header.clone().unwrap())),
                ..Default::default()
            }],
            ..Default::default()
        });
    body_root(&mut child);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    let seam = rig.seam(&parent);

    let vote = seam.verify_or_defer(context, id(&child), Some(encoded.clone()));
    eprintln!(
        "SIBLING-GATE reach: vote on a proposal naming another frame than the one held: {vote:?}"
    );
    assert!(
        vote.is_err(),
        "VULNERABLE: sibling_body_voted: this archive voted {vote:?} for GLOBAL frame 2 carrying \
         shard {} frame 3 while it holds another frame 3; sequenced ingest drops that one and \
         waits for the frame the header names",
        hex::encode(&shard)
    );

    runtime.block_on(async {
        crate::archive_ingest::tests::admit_certified(&mut ingest, &shard, named.clone())
    });
    assert_eq!(
        seam.verify_or_defer(context, id(&child), Some(encoded)),
        Ok(true),
        "named_body_refused: holding the frame the header names, the voter votes as before"
    );
}

/// The busy defer is bounded: a reader that keeps the engines past the
/// adapter's patience (20 s) costs this voter its vote on that view and no
/// more. Every check returns at once, since a capture never waits for the
/// engines, and the adapter declines when its patience runs out. A reader
/// that lets go within it gets the vote.
#[test]
fn a_voter_whose_engines_stay_in_use_declines_once_its_patience_runs_out() {
    use crate::outage::test_logs::CapturedLogs;
    use quil_cw_consensus::_consensus::simplex::types::Context;
    use quil_cw_consensus::_consensus::types::{Epoch, Round, View};
    use quil_cw_consensus::_consensus::Automaton as _;
    use quil_cw_consensus::_runtime::{deterministic, Clock as _, Runner as _, Supervisor as _};
    use std::time::Duration;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    let digest = id(&child);
    let store = BlockStore::new();
    store.put(
        digest,
        crate::consensus_wire::encode_global_frame(&child).unwrap(),
    );
    let seam = Arc::new(rig.seam(&parent));
    let leader =
        quil_cw_consensus::falcon_base::FalconPublicKey::from_bytes(rig.signer.public_key())
            .unwrap();
    // The reader holds the engines until `released_after`, or until the
    // adapter answers. Returns the answer and when it came.
    let verify = |released_after: Option<Duration>| {
        let (rig, seam, store, leader) = (&rig, &seam, &store, &leader);
        deterministic::Runner::timed(Duration::from_secs(120)).start(|runtime| async move {
            let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
                runtime.child("automaton"),
                seam.clone(),
                store.clone(),
            );
            let reader = rig.source.execution_manager.hold_engines_for_test();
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
            if let Some(after) = released_after {
                runtime.sleep(after).await;
                drop(reader);
                let verdict = pending.await.ok();
                (verdict, runtime.current().duration_since(started).unwrap())
            } else {
                let verdict = pending.await.ok();
                let answered = runtime.current().duration_since(started).unwrap();
                drop(reader);
                (verdict, answered)
            }
        })
    };

    let (verdict, answered) = verify(None);
    assert_eq!(verdict, Some(false), "a reader past its patience: no vote");
    assert!(
        answered >= Duration::from_secs(20) && answered < Duration::from_secs(21),
        "declined when its patience ran out, not later: {answered:?}"
    );
    assert!(!rig.executor.busy(), "the refusal leaves nothing held");

    let (verdict, answered) = verify(Some(Duration::from_secs(2)));
    assert_eq!(verdict, Some(true), "a reader within its patience: a vote");
    assert!(answered < Duration::from_secs(3), "{answered:?}");

    // About 110 deferrals over two checks of one view: one line says the
    // vote waits and for what, and one says it was declined.
    let deferred = logs.lines_with("GLOBAL vote deferred");
    assert_eq!(deferred.len(), 1, "one line per view: {deferred:?}");
    assert!(
        deferred[0].contains("execution branch engines: busy elsewhere")
            && deferred[0].contains("view=73")
            && deferred[0].contains("waits_up_to_s=20"),
        "{}",
        deferred[0]
    );
    let declined = logs.lines_with("GLOBAL vote declined");
    assert_eq!(
        declined.len(),
        1,
        "one line per declined vote: {declined:?}"
    );
    assert!(
        declined[0].contains("WARN")
            && declined[0].contains("view=73")
            && declined[0].contains("waited_s=20")
            && declined[0].contains("execution branch engines: busy elsewhere")
            && declined[0].contains("check this node's RPC and gossip load"),
        "{}",
        declined[0]
    );
}

/// A leader whose proposal finds the engines in use retries each second
/// while the view lasts. The retries log as one outage, not a warn each.
#[test]
fn a_proposal_that_finds_the_engines_in_use_logs_one_outage_not_a_warn_per_retry() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let context = rig.context(&parent);
    let seam = rig.seam(&parent);

    let reader = rig.source.execution_manager.hold_engines_for_test();
    for _ in 0..3 {
        assert!(seam.propose_with_context(context).is_none());
    }
    drop(reader);
    assert!(seam.propose_with_context(context).is_some());

    assert!(logs
        .lines_with("selected GLOBAL parent execution unavailable")
        .is_empty());
    let began = logs.lines_with("GLOBAL proposal waits for an execution source");
    assert_eq!(began.len(), 1, "{began:?}");
    assert!(
        began[0].contains("execution branch engines: busy elsewhere"),
        "{}",
        began[0]
    );
    let ended = logs.lines_with("GLOBAL proposal no longer waits");
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert!(ended[0].contains("retries=3"), "{}", ended[0]);
}

/// Propose on `rig`'s deployed parent stamped `ahead_ms` from now, and return
/// the proposal lines and the early-copy warnings it logged.
fn proposal_lines(ahead_ms: i64) -> (Vec<String>, Vec<String>, std::time::Duration) {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let mut parent = rig.deploy();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    // The identity hashes the output only, so the stamp keeps the parent.
    parent.header.as_mut().unwrap().timestamp = now_ms + ahead_ms;
    rig.put(&parent);
    let context = rig.context(&parent);
    let seam = rig.seam(&parent);
    let started = std::time::Instant::now();
    assert!(seam.propose_with_context(context).is_some());
    (
        logs.lines_with("proving next global state"),
        logs.lines_with("GLOBAL proposal copied its messages before waiting out"),
        started.elapsed(),
    )
}

/// An own proposal's pool reaches the dip watch: one far under the recent
/// median starts the line.
#[test]
fn a_proposal_far_under_the_recent_median_starts_the_dip_line() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    crate::inclusion_summary::seed_pool_samples(&[97; 16]);
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let context = rig.context(&parent);
    let seam = rig.seam(&parent);
    assert!(seam.propose_with_context(context).is_some());
    let lines = logs.lines_with("GLOBAL proposal pool dip");
    assert_eq!(lines.len(), 1, "{lines:?}");
    for field in ["phase=\"start\"", "pool_shards=0", "median_shards=97"] {
        assert!(lines[0].contains(field), "{field}: {}", lines[0]);
    }
}

/// Each own proposal logs what the mempool held when it was copied and what
/// arrived since; a proposal built before its frame was due also says it
/// copied early (2026-11-04: such proposals carried about 10 shard headers
/// against about 95, and no line showed it).
#[test]
fn a_proposal_logs_its_pool_and_warns_when_it_copied_before_its_frame_was_due() {
    let (lines, warned, took) = proposal_lines(1_500);
    assert_eq!(lines.len(), 1, "{lines:?}");
    for field in [
        "pool_shards=",
        "pool_anchored_parent=",
        "pool_unverified=",
        "held_unverifiable=",
        "refused_rank_full=",
        "verify_tasks_dropped=",
        "since_published_ms=",
        "since_accepted_ms=",
    ] {
        assert!(lines[0].contains(field), "{field} in {}", lines[0]);
    }
    let paced = |line: &str| -> u64 {
        let value = line.split("paced_after_copy_ms=").nth(1).expect(line);
        let digits: String = value.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().expect(line)
    };
    assert!(took >= std::time::Duration::from_millis(1_000), "{took:?}");
    assert!(paced(&lines[0]) >= 1_000, "{}", lines[0]);
    assert_eq!(warned.len(), 1, "{warned:?}");

    let (lines, warned, _) = proposal_lines(-1_000);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(paced(&lines[0]), 0, "{}", lines[0]);
    assert!(warned.is_empty(), "a proposal copied when due: {warned:?}");
}

/// A busy proposal outage repeats at most every 10 s with its duration and
/// retry count, and a new view ends the last view's at its last busy retry.
#[test]
fn a_busy_proposal_outage_repeats_boundedly_and_ends_with_its_view() {
    use crate::outage::test_logs::CapturedLogs;
    use std::time::{Duration, Instant};
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let parent = rig.deploy();
    let seam = rig.seam(&parent);
    let busy = quil_execution::busy_unavailable("execution branch engines");
    let start = Instant::now();
    let at = |secs: u64| start + Duration::from_secs(secs);

    // View 73's proposal retries each second for 20 s, all busy.
    for secs in 0..20 {
        seam.note_proposal_prepare(73, 1, Some(&busy), at(secs));
    }
    // View 74's first retry is busy, its second is not.
    seam.note_proposal_prepare(74, 1, Some(&busy), at(30));
    seam.note_proposal_prepare(74, 1, None, at(32));
    // Nothing was busy for view 75.
    seam.note_proposal_prepare(75, 1, None, at(40));

    let began = logs.lines_with("GLOBAL proposal waits for an execution source");
    assert_eq!(began.len(), 2, "one per view: {began:?}");
    let repeated = logs.lines_with("GLOBAL proposal still waits");
    assert_eq!(repeated.len(), 1, "every 10 s at most: {repeated:?}");
    assert!(
        repeated[0].contains("WARN")
            && repeated[0].contains("view=73")
            && repeated[0].contains("busy_s=10")
            && repeated[0].contains("retries=11"),
        "{}",
        repeated[0]
    );
    let view_ended = logs.lines_with("its view ended");
    assert_eq!(view_ended.len(), 1, "{view_ended:?}");
    assert!(
        view_ended[0].contains("view=73")
            && view_ended[0].contains("busy_s=19")
            && view_ended[0].contains("retries=20"),
        "{}",
        view_ended[0]
    );
    let cleared = logs.lines_with("GLOBAL proposal no longer waits");
    assert_eq!(cleared.len(), 1, "{cleared:?}");
    assert!(
        cleared[0].contains("view=74")
            && cleared[0].contains("busy_s=2")
            && cleared[0].contains("retries=1"),
        "{}",
        cleared[0]
    );
}

/// A source poisoned by an earlier panic does not clear by waiting: the
/// voter refuses at once and its warn says to restart the node.
#[test]
fn a_voter_whose_engines_are_poisoned_refuses_at_once() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    let seam = rig.seam(&parent);

    rig.source.execution_manager.poison_engines_for_test();
    let error = rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .err()
        .expect("the capture cannot take the engines");
    assert!(error.to_string().contains("poisoned"), "{error}");
    assert!(error.to_string().contains("restart the node"), "{error}");
    assert!(!quil_execution::source_busy(&error), "{error}");
    assert!(!rig.executor.busy());
    assert_eq!(
        seam.verify_or_defer(context, id(&child), Some(encoded)),
        Ok(false)
    );
}

/// A finalized parent this node has not published yet is published first:
/// executing it privately for the proposal executes it twice, one after the
/// other on the single execution lease. The wait is bounded per view: past it
/// the voter executes the parent privately and votes, so a finalizer that
/// cannot publish never costs the vote.
#[test]
fn a_voter_lets_its_finalized_parent_publish_before_executing_it_privately() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();

    assert!(
        !rig.executor.publication_pending(1),
        "nothing finalized yet"
    );
    rig.executor.note_finalized(1);
    assert!(rig.executor.publication_pending(1));
    let seam = rig.seam(&parent);
    assert!(
        seam.verify_or_defer(context, id(&child), Some(encoded.clone()))
            .is_err(),
        "defers to publication"
    );
    assert!(
        seam.verify_or_defer(context, id(&child), Some(encoded.clone()))
            .is_err(),
        "within the view's wait"
    );
    assert!(!rig.executor.busy(), "deferring takes no lease");

    let impatient = rig
        .seam(&parent)
        .with_publication_priority(std::time::Duration::ZERO);
    assert!(
        impatient
            .verify_or_defer(context, id(&child), Some(encoded.clone()))
            .is_err(),
        "the wait starts"
    );
    assert_eq!(
        impatient.verify_or_defer(context, id(&child), Some(encoded)),
        Ok(true),
        "then it votes"
    );
}

#[test]
fn selected_parent_bounds_ancestry_and_releases_admission_on_unwind() {
    let rig = Rig::new();
    let parent = rig.deploy();
    let context = rig.context(&parent);
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let second = state_frame(&expected.source, 2, 42, id(&parent));
    rig.put(&second);
    assert!(rig
        .executor
        .prepare(rig.context(&second), 2, &rig.blocks, &rig.verifier, false)
        .is_ok());
    for policy in 0..2 {
        let mut bounded = GlobalParentLimits {
            branch: limits(),
            ..GlobalParentLimits::default()
        };
        match policy {
            0 => bounded.max_ancestors = 1,
            _ => bounded.branch.max_frame_bytes = 1,
        }
        let executor = GlobalParentExecutor::new(
            rig.source.clone(),
            rig.leader.clone(),
            0,
            0,
            rig.genesis,
            bounded,
        );
        assert!(executor
            .prepare(rig.context(&second), 2, &rig.blocks, &rig.verifier, false)
            .is_err());
    }
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _lease = rig
            .executor
            .prepare(context, 1, &rig.blocks, &rig.verifier, false)
            .unwrap();
        panic!("injected proposal unwind");
    }))
    .is_err());
    assert!(rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .is_ok());
}

/// A node far below a proposal's parent learns it cannot execute it before
/// capturing any state: one catching up 5,300 frames behind spent ~5 s
/// capturing for every proposal, holding the frame lock its catch-up needed
/// (2026-10-12).
#[test]
fn a_parent_outside_the_window_is_refused_without_a_capture() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let executor = GlobalParentExecutor::new(
        rig.source.clone(),
        rig.leader.clone(),
        0,
        0,
        rig.genesis,
        GlobalParentLimits {
            branch: limits(),
            max_ancestors: 1,
            ..GlobalParentLimits::default()
        },
    );
    let refusal = |number| {
        executor
            .prepare(
                rig.context(&parent),
                number,
                &rig.blocks,
                &rig.verifier,
                false,
            )
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default()
    };
    // A capture reports the held frame lock.
    let held = rig.source.frame_execution.lock().unwrap();
    assert!(
        refusal(2).contains("outside the execution window"),
        "{}",
        refusal(2)
    );
    assert!(
        refusal(1).contains("busy"),
        "inside the window it captures: {}",
        refusal(1)
    );
    drop(held);
    assert!(executor
        .prepare(rig.context(&parent), 1, &rig.blocks, &rig.verifier, false)
        .is_ok());
}

/// While a notarized chain stays unfinalized, each proposal and vote builds
/// on it. It is executed once and kept: a slower archive that executed two
/// such frames for every view took 30 s of a 35 s view and never voted, and
/// GLOBAL halted at 874,880 (2026-10-11).
#[test]
fn an_unfinalized_ancestry_is_executed_once_and_extended_in_children() {
    let rig = Rig::new();
    let sequence = rig.db.inner().latest_sequence_number();
    let first = rig.deploy();
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&first).unwrap();
    let second = state_frame(&expected.source, 2, 42, id(&first));
    expected.source.materialize(&second).unwrap();
    let child_of_second = state_frame(&expected.source, 3, 73, id(&second));
    let third = state_frame(&expected.source, 3, 43, id(&second));
    expected.source.materialize(&third).unwrap();
    let child_of_third = state_frame(&expected.source, 4, 73, id(&third));
    for frame in [&first, &second, &third] {
        rig.put(frame);
    }
    let prepare = |executor: &GlobalParentExecutor, parent: &GlobalFrame, for_proposal: bool| {
        let number = parent.header.as_ref().unwrap().frame_number;
        executor
            .prepare(
                rig.context(parent),
                number,
                &rig.blocks,
                &rig.verifier,
                for_proposal,
            )
            .unwrap()
    };
    let kept = |parent: &GlobalFrame, child: &GlobalFrame| {
        let lease = prepare(&rig.executor, parent, false);
        assert!(lease.matches_child(child.header.as_ref().unwrap()));
        lease.kept_ancestors()
    };

    assert_eq!(
        kept(&second, &child_of_second),
        0,
        "executed the first time"
    );
    assert_eq!(kept(&second, &child_of_second), 2, "then kept");
    let proposal = prepare(&rig.executor, &second, true);
    assert_eq!(proposal.kept_ancestors(), 2);
    let proved = proposal.prove(&[]).unwrap();
    assert_eq!(
        proved.state.prover_tree_commitment,
        child_of_second
            .header
            .as_ref()
            .unwrap()
            .prover_tree_commitment
    );
    assert_eq!(
        proved.state.prover_tree_aux_roots,
        child_of_second
            .header
            .as_ref()
            .unwrap()
            .prover_tree_aux_roots
    );
    drop(proposal);
    assert_eq!(
        kept(&second, &child_of_second),
        2,
        "proving leaves the kept execution unchanged"
    );

    assert_eq!(
        kept(&third, &child_of_third),
        2,
        "a longer chain executes only its new frame"
    );
    assert_eq!(kept(&third, &child_of_third), 3);
    assert_eq!(
        kept(&second, &child_of_second),
        0,
        "a chain the kept one runs past is executed again"
    );

    // The kept execution is used only for exactly the frames it executed: a
    // substituted body at the same identity is executed, and refused.
    rig.executor.forget_authenticated_ancestors();
    let mut forged = second.clone();
    forged.header.as_mut().unwrap().prover_tree_commitment[7] ^= 1;
    let blocks = BlockStore::new();
    blocks.put(
        id(&first),
        crate::consensus_wire::encode_global_frame(&first).unwrap(),
    );
    blocks.put(
        id(&second),
        crate::consensus_wire::encode_global_frame(&forged).unwrap(),
    );
    assert!(rig
        .executor
        .prepare(rig.context(&second), 2, &blocks, &rig.verifier, false)
        .is_err());
    assert_eq!(
        kept(&second, &child_of_second),
        2,
        "a refused preparation leaves it"
    );

    let unkept = GlobalParentExecutor::new(
        rig.source.clone(),
        rig.leader.clone(),
        0,
        0,
        rig.genesis,
        GlobalParentLimits {
            branch: limits(),
            max_kept_age: std::time::Duration::ZERO,
            ..GlobalParentLimits::default()
        },
    );
    for _ in 0..2 {
        assert_eq!(
            prepare(&unkept, &second, false).kept_ancestors(),
            0,
            "past its age it is executed again"
        );
    }
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
}

/// The delta bytes of one branch over the rig's published state after each
/// of `frames`, executed in turn and recorded as a selected parent's
/// execution records each ancestor.
fn delta_bytes_after(rig: &Rig, frames: &[&GlobalFrame]) -> Vec<usize> {
    let mut wide = limits();
    wide.execution.state.overlay.max_delta_bytes = 1 << 30;
    wide.execution.state.overlay.max_delta_entries = 10_000_000;
    let mut branch = rig.source.capture_execution_branch(wide).unwrap();
    frames
        .iter()
        .map(|frame| {
            let clock = branch.execution().clock_store().clone();
            let txn = clock.new_transaction(false).unwrap();
            clock.put_global_clock_frame(frame, txn.as_ref()).unwrap();
            txn.commit().unwrap();
            branch.materialize(frame).unwrap();
            branch.storage_usage().delta_bytes
        })
        .collect()
}

/// Whether `frames`, executed in turn in one branch over the rig's
/// published state, keep its delta within `cap` bytes at every write.
fn executes_within(rig: &Rig, frames: &[&GlobalFrame], cap: usize) -> bool {
    let mut capped = limits();
    capped.execution.state.overlay.max_delta_bytes = cap;
    let mut branch = rig.source.capture_execution_branch(capped).unwrap();
    for frame in frames {
        let clock = branch.execution().clock_store().clone();
        let outcome = (|| -> std::result::Result<(), String> {
            let txn = clock.new_transaction(false).map_err(|e| format!("{e:?}"))?;
            clock
                .put_global_clock_frame(frame, txn.as_ref())
                .map_err(|e| format!("{e:?}"))?;
            txn.commit().map_err(|e| format!("{e:?}"))?;
            branch.materialize(frame).map_err(|e| format!("{e:?}"))?;
            Ok(())
        })();
        // The delta cap bounds the overlay's delta and each transaction
        // staged into it, which counts a key it rewrites again.
        match outcome {
            Ok(()) => {}
            Err(error)
                if error.contains("overlay delta byte limit")
                    || error.contains("transaction byte limit") =>
            {
                return false
            }
            Err(error) => panic!("a frame executes in a capped branch: {error}"),
        }
    }
    true
}

/// The least delta byte cap `frames` execute within in one branch. The
/// overlay refuses a write or a staged transaction past its cap, so this
/// counts the branch at its peak, which can exceed the delta a frame
/// leaves.
fn least_delta_cap(rig: &Rig, frames: &[&GlobalFrame]) -> usize {
    let (mut refused, mut fits) = (0, 1 << 30);
    assert!(executes_within(rig, frames, fits));
    while fits - refused > 1 {
        let cap = refused + (fits - refused) / 2;
        if executes_within(rig, frames, cap) {
            fits = cap;
        } else {
            refused = cap;
        }
    }
    fits
}

/// An executor over the rig whose per-frame delta byte cap is `cap`.
fn capped_executor(rig: &Rig, cap: usize) -> GlobalParentExecutor {
    executor_within(rig, |overlay| overlay.max_delta_bytes = cap)
}

/// An executor over the rig whose per-frame overlay caps `lower` lowers.
/// Its leader's trials take no time.
fn executor_within(
    rig: &Rig,
    lower: impl FnOnce(&mut quil_forest::OverlayLimits),
) -> GlobalParentExecutor {
    let mut branch = limits();
    // The node's metadata caps: only the overlay's are under test.
    let node = GlobalParentLimits::default().branch.execution.state;
    branch.execution.state.max_metadata_entries = node.max_metadata_entries;
    branch.execution.state.max_metadata_bytes = node.max_metadata_bytes;
    lower(&mut branch.execution.state.overlay);
    GlobalParentExecutor::new(
        rig.source.clone(),
        rig.leader.clone(),
        0,
        0,
        rig.genesis,
        GlobalParentLimits {
            branch,
            ..GlobalParentLimits::default()
        },
    )
    .with_trial_clock(Arc::new(|| std::time::Duration::ZERO))
}

/// An executor over the rig whose leader's trial of a proposal takes, during
/// its first message, all the time one may, and none before or after: that one
/// is stopped and those behind it get their turn.
fn executor_stopping_the_first(rig: &Rig) -> Arc<GlobalParentExecutor> {
    use crate::frame_materializer::selected_parent::{TRIAL_MESSAGE_SHARE, TRIAL_SHARE};
    let spent = GlobalParentLimits::default()
        .leader_timeout
        .mul_f64((TRIAL_MESSAGE_SHARE + TRIAL_SHARE) / 2.0);
    let readings = std::sync::atomic::AtomicUsize::new(0);
    // Read as the turn starts and as the first message does.
    let clock = move || match readings.fetch_add(1, Ordering::Relaxed) {
        0 | 1 => std::time::Duration::ZERO,
        _ => spent,
    };
    Arc::new(executor_within(rig, |_| {}).with_trial_clock(Arc::new(clock)))
}

/// GLOBAL halted at a certified frame no member could execute as a parent:
/// its leader proved it with its parent still unpublished, and parent
/// execution held the delta of both frames to one frame's cap. Each frame
/// fits that cap; the ancestry executes under the cap scaled by the
/// ancestors it may hold.
#[test]
fn a_leader_proved_parent_over_an_unpublished_one_executes_past_one_frames_cap() {
    let rig = Rig::new();
    let first = rig.deploy();
    rig.put(&first);
    let (_, bytes) = rig
        .seam(&first)
        .propose_with_context(rig.context(&first))
        .expect("the leader proves on its unpublished parent");
    let second = crate::consensus_wire::decode_global_frame(&bytes).unwrap();
    rig.put(&second);
    // Sized where the overlay refuses, through a branch path the fix does
    // not change: the second frame needs what both need above the delta
    // the first leaves.
    let after = delta_bytes_after(&rig, &[&first, &second]);
    let first_needs = least_delta_cap(&rig, &[&first]);
    let both_need = least_delta_cap(&rig, &[&first, &second]);
    let cap = first_needs.max(both_need.saturating_sub(after[0]));
    eprintln!(
        "capped parent: delta after each frame {after:?}, first needs {first_needs}, \
         both need {both_need}, cap {cap}"
    );
    assert!(
        after[0] > 0 && both_need > cap,
        "each frame fits the cap and both do not: {after:?} {first_needs} {both_need}"
    );
    let capped = capped_executor(&rig, cap);
    capped
        .prepare(rig.context(&first), 1, &rig.blocks, &rig.verifier, false)
        .expect("one frame executes within one frame's cap");

    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&first).unwrap();
    expected.source.materialize(&second).unwrap();
    let context = ProposalContext {
        epoch: 0,
        view: 74,
        parent_view: second.header.as_ref().unwrap().rank,
        parent: id(&second),
        leader: None,
    };
    let child = state_frame(&expected.source, 3, context.view, context.parent);
    let lease = capped.prepare(context, 2, &rig.blocks, &rig.verifier, false);
    eprintln!("REACH capped parent prepared, ok {}", lease.is_ok());
    let lease = lease
        .unwrap_or_else(|error| panic!("a certified leader-proved parent must execute: {error}"));
    assert!(
        lease.matches_child(child.header.as_ref().unwrap()),
        "the parent executes to the state an uncapped execution reaches"
    );
}

/// The frame the rig's leader proposes on `parent` through a seam over
/// `executor`.
fn proposed_frame(
    rig: &Rig,
    executor: &Arc<GlobalParentExecutor>,
    parent: &GlobalFrame,
) -> GlobalFrame {
    let seam = GlobalSeamProposer::new(
        rig.leader.clone(),
        rig.verifier.clone(),
        vec![],
        rig.clock.clone(),
        None,
    )
    .with_block_store(rig.blocks.clone())
    .with_selected_execution(executor.clone());
    seam.note_frame(id(parent), parent.header.as_ref().unwrap().frame_number);
    let (_, bytes) = seam
        .propose_with_context(rig.context(parent))
        .expect("the leader proposes");
    crate::consensus_wire::decode_global_frame(&bytes).unwrap()
}

/// A leader whose proposal would write past one frame's budget, which
/// members execute it under only as a parent, proves it again with fewer
/// messages. What it leaves out stays pending and rides a later proposal
/// that fits.
#[test]
fn a_proposal_past_one_frames_write_budget_is_trimmed_and_defers_the_rest() {
    let rig = Rig::paying();
    let parent = rig.deploy();
    rig.put(&parent);
    let empty = proposed_frame(&rig, &rig.executor, &parent);
    assert!(empty.requests.is_empty());
    let raw = paid_request(&rig);
    assert!(rig.collector.add_message(1, raw.clone()));
    let full = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(carried(&full.requests), vec![raw.clone()]);
    let with_full = delta_bytes_after(&rig, &[&parent, &full]);
    let with_empty = delta_bytes_after(&rig, &[&parent, &empty]);
    let full_writes = with_full[1] - with_full[0];
    let fitting = least_delta_cap(&rig, &[&parent]).max(with_empty[1] - with_empty[0]);
    assert!(
        full_writes > fitting,
        "the deploy writes more than the parent or an empty frame: {with_full:?} {with_empty:?}"
    );
    let cap = (fitting + full_writes) / 2;

    let logs = crate::outage::test_logs::CapturedLogs::default();
    let trimmed = {
        let _logs = logs.install();
        proposed_frame(&rig, &Arc::new(capped_executor(&rig, cap)), &parent)
    };
    let trials = logs.lines_with(TRIAL_TIMED);
    assert!(
        trials
            .first()
            .is_some_and(|line| line.contains("proof=1")
                && line.contains("proved again with fewer messages")),
        "TRIAL-OVER: a frame past the budget logs that verdict: {trials:?}"
    );
    eprintln!(
        "REACH capped proposal proved, carrying {}",
        trimmed.requests.len()
    );
    assert!(
        trimmed.requests.is_empty(),
        "PROPOSAL-WRITE-TRIM: a proposal past one frame's write budget was proved as collected"
    );
    let with_trimmed = delta_bytes_after(&rig, &[&parent, &trimmed]);
    assert!(with_trimmed[1] - with_trimmed[0] <= cap);
    assert_eq!(
        rig.collector.collect_for_rank(1),
        vec![raw.clone()],
        "a message a trimmed proposal leaves out stays pending"
    );
    assert_eq!(
        carried(&proposed_frame(&rig, &rig.executor, &parent).requests),
        vec![raw],
        "and rides a proposal it fits"
    );
}

/// The most deploys a bundle carries, beside the claim that pays them, and
/// still rides a proposal in its turn; one of more goes last.
const IN_TURN: usize = 15;

/// The numeric fields of a captured log line, by name.
fn numeric_fields(line: &str) -> std::collections::HashMap<String, u128> {
    line.split_whitespace()
        .filter_map(|word| word.split_once('='))
        .filter_map(|(k, v)| Some((k.to_owned(), v.parse().ok()?)))
        .collect()
}

/// The line each of a leader's write trials logs.
const TRIAL_TIMED: &str = "GLOBAL proposal write trial timed";

/// A leader logs each write trial its proposal waits for in one line: its
/// stages, its delta against the budget and its verdict beside the time of
/// the proof it follows. The proposed bytes are the same where nothing logs.
#[test]
fn a_proposal_write_trial_logs_its_stages_and_leaves_the_frame_alone() {
    let rig = Rig::paying();
    let parent = rig.deploy();
    rig.put(&parent);
    let raw = paid_request(&rig);
    assert!(rig.collector.add_message(1, raw.clone()));
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let logged = {
        let _logs = logs.install();
        proposed_frame(&rig, &rig.executor, &parent)
    };
    let mut quiet =
        tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
            proposed_frame(&rig, &rig.executor, &parent)
        });
    // The two were proved at two moments: the only fields read from a clock.
    let (at, header) = (
        logged.header.as_ref().unwrap(),
        quiet.header.as_mut().unwrap(),
    );
    (header.timestamp, header.difficulty) = (at.timestamp, at.difficulty);
    let bytes = |frame| crate::consensus_wire::encode_global_frame(frame).unwrap();
    assert!(
        bytes(&logged) == bytes(&quiet),
        "TRIAL-FRAME: the logged write trial changed the proposed frame"
    );
    assert_eq!(carried(&logged.requests), vec![raw], "premise: it rides");
    let lines = logs.lines_with(TRIAL_TIMED);
    assert_eq!(
        lines.len(),
        1,
        "TRIAL-LINE: one carried proof logs one trial line: {lines:?}"
    );
    let line = &lines[0];
    assert!(
        line.contains("verdict=\"fits: proposed as proved\""),
        "TRIAL-VERDICT: a frame that fits logs its verdict: {line}"
    );
    let fields = numeric_fields(line);
    let field = |name: &str| {
        *fields
            .get(name)
            .unwrap_or_else(|| panic!("TRIAL-FIELD: no {name} in {line}"))
    };
    assert_eq!(field("frame"), 2, "{line}");
    assert_eq!(field("proof"), 1, "{line}");
    assert_eq!(field("carried"), 1, "{line}");
    assert!(field("delta_bytes") > 0, "{line}");
    assert!(field("delta_bytes") <= field("max_delta_bytes"), "{line}");
    assert!(
        field("delta_entries") <= field("max_delta_entries"),
        "{line}"
    );
    let _ = field("prove_ms");
    let stages: u128 = [
        "capture_ms",
        "store_ms",
        "execution_ms",
        "usage_ms",
        "release_ms",
    ]
    .iter()
    .map(|name| field(name))
    .sum();
    assert!(
        stages <= field("trial_ms"),
        "the stages fall within the trial: {line}"
    );
    assert_eq!(
        line.contains("over a fifth of the frame target"),
        field("trial_ms") * 5 > field("frame_target_ms"),
        "TRIAL-CHECK: the line misjudges its trial's time: {line}"
    );
}

/// A trial's line tells its operator to look once it took over a fifth of the
/// frame target, and not before.
#[test]
fn a_write_trial_over_a_fifth_of_the_frame_target_says_so() {
    use crate::frame_materializer::selected_parent::trial_check;
    assert!(trial_check(2_000, 10_000).starts_with("no action"));
    assert!(
        trial_check(2_001, 10_000).contains("over a fifth of the frame target"),
        "TRIAL-FIFTH: a slow trial's line asks for no check"
    );
}

/// A trial that fails for no limit measured nothing, and its line does not
/// claim that the frame fits.
#[test]
fn a_failed_write_trial_is_logged_as_not_measured() {
    use crate::frame_materializer::selected_parent::trial_fault;
    let rig = Rig::paying();
    let parent = rig.deploy();
    rig.put(&parent);
    assert!(rig.collector.add_message(1, paid_request(&rig)));
    let logs = crate::outage::test_logs::CapturedLogs::default();
    trial_fault::set(Some("planted trial fault"));
    {
        let _logs = logs.install();
        proposed_frame(&rig, &rig.executor, &parent);
    }
    trial_fault::set(None);
    let lines = logs.lines_with(TRIAL_TIMED);
    assert!(
        lines.len() == 1 && lines[0].contains("verdict=\"not measured: proposed as proved\""),
        "TRIAL-UNMEASURED: a failed trial's line claims a measurement: {lines:?}"
    );
}

/// A rig whose genesis pays for each of `bundles`, and those bundles as
/// its mempool takes them. A bundle is the lengths of its deploys' names.
fn rig_with_paid_bundles(bundles: &[&[usize]]) -> (Rig, Vec<Vec<u8>>) {
    let own: Vec<_> = (0..bundles.len()).collect();
    rig_with_bundles_paid_by(bundles, &own)
}

/// [`rig_with_paid_bundles`], bundle `at` paid by the settlement record
/// `receipts[at]`, pre-funded where bundles share it.
fn rig_with_bundles_paid_by(bundles: &[&[usize]], receipts: &[usize]) -> (Rig, Vec<Vec<u8>>) {
    let claimant = quil_crypto::FalconSigner::generate();
    let paid: Vec<PaidDeploy> = bundles
        .iter()
        .enumerate()
        .map(|(at, names)| {
            let deploys: Vec<_> = names
                .iter()
                .enumerate()
                .map(|(nth, length)| {
                    let mut name = format!("bundle {at} deploy {nth} ").into_bytes();
                    name.resize(name.len().max(*length), b'n');
                    let config = quil_execution::token_intrinsic::config::TokenConfiguration {
                        behavior: quil_execution::token_intrinsic::constants::DIVISIBLE as u32,
                        name,
                        owner_public_key: vec![1; 32],
                        ..Default::default()
                    };
                    quil_execution::token_intrinsic::TokenDeploy {
                        config: config.to_canonical_bytes().unwrap(),
                        rdf_schema: Vec::new(),
                    }
                })
                .collect();
            let paid = PaidDeploy::paying(&deploys, [0x60 + receipts[at] as u8; 32]);
            let citing = receipts.iter().filter(|r| **r == receipts[at]).count();
            if citing > 1 {
                paid.prefunded_by(&claimant)
            } else {
                paid
            }
        })
        .collect();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture = Fixture::seeded(Some(signer.public_key()), |crdt| {
        paid.iter().for_each(|paid| paid.seed(crdt))
    });
    let rig = Rig::over(signer, fixture);
    let root: [u8; 32] = rig
        .clock
        .get_global_clock_frame(0)
        .unwrap()
        .header
        .unwrap()
        .prover_tree_commitment
        .try_into()
        .unwrap();
    let raw = paid
        .iter()
        .map(|paid| canonical_bundle(&paid.bundle(&rig.source.hypergraph, root)))
        .collect();
    (rig, raw)
}

/// What executing `frame` on `parent` adds to a branch: delta bytes and
/// entries. Every message it carries must change state.
#[track_caller]
fn writes_of(rig: &Rig, parent: &GlobalFrame, frame: &GlobalFrame) -> (usize, usize) {
    let mut wide = limits();
    wide.execution.state.overlay.max_delta_bytes = 1 << 30;
    wide.execution.state.overlay.max_delta_entries = 10_000_000;
    let mut branch = rig.source.capture_execution_branch(wide).unwrap();
    let mut execute = |frame: &GlobalFrame| {
        let clock = branch.execution().clock_store().clone();
        let txn = clock.new_transaction(false).unwrap();
        clock.put_global_clock_frame(frame, txn.as_ref()).unwrap();
        txn.commit().unwrap();
        let result = branch.materialize(frame).unwrap();
        (branch.storage_usage(), result.processed)
    };
    let (before, _) = execute(parent);
    let (after, processed) = execute(frame);
    let outcomes = branch
        .execution()
        .clock_store()
        .get_global_clock_frame_outcomes(frame.header.as_ref().unwrap().frame_number)
        .unwrap();
    let refused: Vec<_> = outcomes
        .iter()
        .enumerate()
        .filter(|(_, outcome)| !outcome.error.is_empty())
        .map(|(at, outcome)| format!("message {at}: {}", outcome.error))
        .collect();
    assert_eq!(
        processed,
        frame.requests.len(),
        "every message executes; refused: {refused:?}"
    );
    (
        after.delta_bytes - before.delta_bytes,
        after.delta_entries - before.delta_entries,
    )
}

/// Whether a member under `executor`'s caps can execute `frame` as a
/// parent, once it is a candidate.
fn executes_as_parent(
    rig: &Rig,
    executor: &GlobalParentExecutor,
    frame: &GlobalFrame,
) -> std::result::Result<(), String> {
    rig.put(frame);
    let header = frame.header.as_ref().unwrap();
    let context = ProposalContext {
        epoch: 0,
        view: header.rank + 1,
        parent_view: header.rank,
        parent: id(frame),
        leader: None,
    };
    executor
        .prepare(
            context,
            header.frame_number,
            &rig.blocks,
            &rig.verifier,
            false,
        )
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// A message whose writes alone pass one frame's budget, collected ahead
/// of light ones: every proposal carries the light ones, and the heavy one
/// stays pending. Cut by their count, the messages left after the trim
/// were the heavy one again or none, at every proposal.
#[test]
fn a_message_past_the_write_budget_does_not_keep_the_light_ones_out() {
    let (rig, raw) = rig_with_paid_bundles(&[&[400_000], &[0], &[0], &[0], &[0], &[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for light in &raw[1..] {
        assert!(rig.collector.add_message(1, light.clone()));
    }
    let light = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(carried(&light.requests), raw[1..].to_vec());
    let (light_bytes, _) = writes_of(&rig, &parent, &light);
    let cap = light_bytes.max(least_delta_cap(&rig, &[&parent])) * 3 / 2;

    let (rig, raw) = rig_with_paid_bundles(&[&[400_000], &[0], &[0], &[0], &[0], &[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let full = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(carried(&full.requests), raw, "the heavy message is first");
    let (full_bytes, _) = writes_of(&rig, &parent, &full);
    eprintln!("REACH light {light_bytes}, with the heavy one {full_bytes}, cap {cap}");
    assert!(full_bytes - light_bytes > cap, "it passes the cap alone");
    let capped = Arc::new(capped_executor(&rig, cap));
    for proposal in 0..3 {
        let trimmed = proposed_frame(&rig, &capped, &parent);
        eprintln!(
            "REACH proposal {proposal} carries {}",
            trimmed.requests.len()
        );
        assert_eq!(
            carried(&trimmed.requests),
            raw[1..].to_vec(),
            "HEAVY-FIRST: a message past the budget kept the light ones out"
        );
        assert!(writes_of(&rig, &parent, &trimmed).0 <= cap);
        executes_as_parent(&rig, &capped, &trimmed).unwrap();
    }
    assert_eq!(
        rig.collector.collect_for_rank(1),
        raw,
        "the heavy message stays pending"
    );
}

/// Two heavy messages paid by one settlement record: the trial refuses the
/// second, which then writes nothing. Weighed by that, it took the place of
/// the first in the proof that followed, ran, and emptied the proposal.
#[test]
fn a_message_refused_in_the_trial_is_not_weighed_as_light() {
    let many = [0usize; 64];
    let (rig, raw) = rig_with_bundles_paid_by(&[&[0], &[0], &[0], &many, &many], &[0, 1, 2, 3, 3]);
    let parent = rig.deploy();
    rig.put(&parent);
    let collect = |messages: &[Vec<u8>]| {
        for message in messages {
            assert!(rig.collector.add_message(1, message.clone()));
        }
        proposed_frame(&rig, &rig.executor, &parent)
    };
    let light = collect(&raw[..3]);
    let one_heavy = collect(&raw[3..4]);
    let full = collect(&raw[4..]);
    assert_eq!(carried(&full.requests), raw);
    let (light_bytes, _) = writes_of(&rig, &parent, &light);
    let (heavy_bytes, _) = writes_of(&rig, &parent, &one_heavy);
    let mut second = light.clone();
    second.requests.push(full.requests[4].clone());
    let (second_bytes, _) = writes_of(&rig, &parent, &second);
    let cap = heavy_bytes / 2;
    eprintln!("REACH light {light_bytes}, with either heavy one {heavy_bytes} and {second_bytes}, cap {cap}");
    assert!(light_bytes * 2 < cap && second_bytes > cap);

    let mut branch = rig.source.capture_execution_branch(limits()).unwrap();
    for frame in [&parent, &full] {
        let clock = branch.execution().clock_store().clone();
        let txn = clock.new_transaction(false).unwrap();
        clock.put_global_clock_frame(frame, txn.as_ref()).unwrap();
        txn.commit().unwrap();
        branch.materialize(frame).unwrap();
    }
    let refused: Vec<_> = branch.bundle_writes().iter().map(Option::is_none).collect();
    assert_eq!(refused, [false, false, false, false, true]);

    let capped = Arc::new(capped_executor(&rig, cap));
    for _ in 0..3 {
        let trimmed = proposed_frame(&rig, &capped, &parent);
        assert_eq!(
            carried(&trimmed.requests),
            raw[..3].to_vec(),
            "REFUSED-WEIGHT: a message the trial refused was weighed as light"
        );
    }
    assert_eq!(rig.collector.collect_for_rank(1), raw, "both stay pending");
}

/// The same where the entry cap is the one passed, by a message of many
/// small writes behind one of few large writes: the first is left out.
#[test]
fn a_message_past_the_entry_budget_is_left_out_before_one_of_more_bytes() {
    let many = [0usize; IN_TURN];
    let bundles: [&[usize]; 4] = [&[200_000], &many, &[0], &[0]];
    let (rig, raw) = rig_with_paid_bundles(&bundles);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let full = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(carried(&full.requests), raw);
    let (_, entries) = writes_of(&rig, &parent, &full);
    let cap = entries * 2 / 3;
    let capped = Arc::new(executor_within(&rig, |overlay| {
        overlay.max_delta_entries = cap
    }));
    let trimmed = proposed_frame(&rig, &capped, &parent);
    let (_, kept) = writes_of(&rig, &parent, &trimmed);
    eprintln!("REACH entries {entries}, cap {cap}, kept {kept}");
    assert_eq!(
        carried(&trimmed.requests),
        vec![raw[0].clone(), raw[2].clone(), raw[3].clone()],
        "ENTRY-WEIGHT: the messages were not weighed by the budget passed"
    );
    assert!(kept <= cap);
}

/// A message far past the budget, then one past it, then a light one. The
/// trial ended at the first, so the second was weighed by its size alone,
/// taken for one that fits, and the proposal went out empty.
#[test]
fn messages_behind_a_stopped_one_are_weighed_by_what_they_write() {
    let (huge, heavy) = ([0usize; 400], [0usize; 12]);
    let (rig, raw) = rig_with_paid_bundles(&[&huge, &heavy, &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    assert!(rig.collector.add_message(1, raw[2].clone()));
    let light = proposed_frame(&rig, &rig.executor, &parent);
    let (_, light_entries) = writes_of(&rig, &parent, &light);
    for message in &raw[..2] {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let full = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(full.requests.len(), 3);
    let (_, entries) = writes_of(&rig, &parent, &full);
    let mut two = full.clone();
    two.requests
        .retain(|request| carried(std::slice::from_ref(request))[0] != raw[0]);
    let (_, two_entries) = writes_of(&rig, &parent, &two);
    let cap = (light_entries + two_entries) / 2;
    eprintln!(
        "REACH entries: light {light_entries}, with the heavy {two_entries}, all {entries}, cap {cap}"
    );
    assert!(entries > cap * 32, "the huge one passes the trial's caps");
    let capped = Arc::new(executor_within(&rig, |overlay| {
        overlay.max_delta_entries = cap
    }));
    executes_as_parent(&rig, &capped, &parent).expect("the parent fits the cap");
    let trimmed = proposed_frame(&rig, &capped, &parent);
    assert_eq!(
        carried(&trimmed.requests),
        raw[2..].to_vec(),
        "BEHIND-STOPPED: the light message was not proposed"
    );
}

/// A frame whose execution a cap other than the delta's refuses (here one
/// record's, for a whole ancestry) is no more a parent members can execute
/// than one past the delta cap: the leader proves it again without the
/// message that did it.
#[test]
fn a_proposal_past_the_record_cap_is_trimmed_to_one_members_execute() {
    let (rig, raw) = rig_with_paid_bundles(&[&[400_000], &[0], &[0], &[0]]);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let capped = Arc::new(executor_within(&rig, |overlay| {
        overlay.max_record_bytes = 200_000 / GlobalParentLimits::default().max_ancestors
    }));
    executes_as_parent(&rig, &capped, &parent).expect("the parent fits the record cap");
    let proposed = proposed_frame(&rig, &capped, &parent);
    let executed = executes_as_parent(&rig, &capped, &proposed);
    eprintln!(
        "REACH record cap: proposal carries {}, as a parent {executed:?}",
        proposed.requests.len()
    );
    assert_eq!(
        executed,
        Ok(()),
        "RECORD-CAP: a frame no member can execute as a parent was proposed"
    );
    assert!(!proposed.requests.is_empty());
    assert!(!carried(&proposed.requests).contains(&raw[0]));
    assert_eq!(rig.collector.collect_for_rank(1), raw);
}

fn certify(frame: &mut GlobalFrame, signer: &quil_crypto::FalconSigner, epoch: u64) {
    certify_parent(frame, signer, epoch, 0);
}

fn certify_parent(
    frame: &mut GlobalFrame,
    signer: &quil_crypto::FalconSigner,
    epoch: u64,
    parent_view: u64,
) {
    let h = frame.header.as_mut().unwrap();
    let certificate =
        finalization_certificate(b"global", signer, epoch, h.rank, parent_view, &h.output);
    h.public_key_signature_bls48581 = Some(quil_types::proto::keys::Bls48581AggregateSignature {
        signature: certificate,
        ..Default::default()
    });
}

/// `signer`'s one-member finalization of the frame with VDF `output` at view
/// `view`, wrapped as a header carries it.
fn finalization_certificate(
    namespace: &[u8],
    signer: &quil_crypto::FalconSigner,
    epoch: u64,
    view: u64,
    parent_view: u64,
    output: &[u8],
) -> Vec<u8> {
    use quil_cw_consensus::{
        _consensus::{
            simplex::{
                scheme::Namespace,
                types::{Finalization, Proposal, Subject},
            },
            types::{Epoch, Round, View},
        },
        _crypto::{sha256::Digest as CwDigest, Signer as _},
        _utils::{ordered::Set, N3f1},
        app_cert::{encode_finalization, wrap_cert_for_header},
        falcon_base::FalconPrivateKey,
        falcon_scheme::Generic,
        falcon_simplex::SimplexFalconScheme,
    };
    let key = FalconPrivateKey::from_bytes(signer.private_key(), signer.public_key()).unwrap();
    let participants: Set<_> = vec![key.public_key()].try_into().unwrap();
    let scheme = Generic::<Namespace>::signer(namespace, participants, key).unwrap();
    let proposal = Proposal::new(
        Round::new(Epoch::new(epoch), View::new(view)),
        View::new(parent_view),
        CwDigest(quil_crypto::poseidon::hash_bytes_to_32(output).unwrap()),
    );
    let vote = scheme
        .sign::<SimplexFalconScheme, CwDigest>(Subject::Finalize {
            proposal: &proposal,
        })
        .unwrap();
    let certificate = scheme
        .assemble::<SimplexFalconScheme, _, N3f1>(vec![vote])
        .unwrap();
    wrap_cert_for_header(&encode_finalization(&Finalization {
        proposal,
        certificate,
    }))
}

#[test]
fn canonical_execution_base_requires_a_certificate_in_the_current_epoch_and_a_matching_or_absent_receipt(
) {
    let rig = Rig::new();
    let mut parent = rig.deploy();
    save(rig.clock.as_ref(), &parent);
    let context = rig.context(&parent);
    assert!(
        rig.executor
            .prepare(context, 1, &rig.blocks, &rig.verifier, false)
            .is_err(),
        "clock ahead of state"
    );
    rig.source.materialize(&parent).unwrap();
    assert!(
        rig.executor
            .prepare(context, 1, &rig.blocks, &rig.verifier, false)
            .is_err(),
        "receipt alone is not finality"
    );
    certify(&mut parent, &rig.signer, 1);
    save(rig.clock.as_ref(), &parent);
    assert!(
        rig.executor
            .prepare(context, 1, &rig.blocks, &rig.verifier, false)
            .is_err(),
        "wrong certificate epoch"
    );
    certify(&mut parent, &rig.signer, 0);
    save(rig.clock.as_ref(), &parent);
    assert!(rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .is_ok());
    // An older store without a receipt uses its certified head; no receipt is
    // written until a certified child authenticates the state.
    let txn = rig.source.hypergraph_store.new_transaction(false).unwrap();
    txn.delete(&quil_store::encoding::global_execution_checkpoint_key())
        .unwrap();
    txn.commit().unwrap();
    let sequence = rig.db.inner().latest_sequence_number();
    assert!(rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .is_ok());
    assert!(rig
        .db
        .inner()
        .get(quil_store::encoding::global_execution_checkpoint_key())
        .unwrap()
        .is_none());
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    // Without its certificate the receipt-less head is not a base.
    let mut uncertified = parent.clone();
    uncertified
        .header
        .as_mut()
        .unwrap()
        .public_key_signature_bls48581 = None;
    save(rig.clock.as_ref(), &uncertified);
    assert!(
        rig.executor
            .prepare(context, 1, &rig.blocks, &rig.verifier, false)
            .is_err(),
        "receipt-less head needs its certificate"
    );
    save(rig.clock.as_ref(), &parent);
    // An unfinished attempt, or a receipt for another input, still refuses.
    let txn = rig.source.hypergraph_store.new_transaction(false).unwrap();
    txn.set(
        &quil_store::encoding::global_execution_pending_key(),
        b"attempt",
    )
    .unwrap();
    txn.commit().unwrap();
    assert!(
        rig.executor
            .prepare(context, 1, &rig.blocks, &rig.verifier, false)
            .is_err(),
        "unfinished execution"
    );
}

/// The GLOBAL committee succession frame every test in this crate uses: far
/// above any other test's frames, and never unset (see `current_frame` tests).
const TEST_SUCCESSION: u64 = 1_000_000_000_000;

/// Each GLOBAL frame has one committee and one epoch: the genesis committee
/// in epoch 0 below the succession frame, the successor in epoch 1 from it.
#[test]
fn a_global_frame_verifies_only_against_the_committee_of_its_frame() {
    quil_types::consensus::set_global_committee_succession_frame(TEST_SUCCESSION);
    let genesis = quil_crypto::FalconSigner::generate();
    let successor = quil_crypto::FalconSigner::generate();
    let verifier = GlobalFrameVerifier::new(Arc::new(TestFrameProver))
        .with_global_committee(vec![genesis.public_key().to_vec()])
        .with_global_committee_successor(vec![successor.public_key().to_vec()]);
    let signed = |number: u64, signer: &quil_crypto::FalconSigner, epoch: u64| {
        let mut frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: number,
                rank: 9,
                output: vec![3; 32],
                ..Default::default()
            }),
            requests: Vec::new(),
        };
        certify_parent(&mut frame, signer, epoch, 8);
        frame.header.unwrap()
    };
    let last = TEST_SUCCESSION - 1;
    assert!(verifier.verify_global_finalization_cert(&signed(last, &genesis, 0)));
    assert_eq!(
        verifier.global_finalization_parent(&signed(last, &genesis, 0)),
        Some(8)
    );
    assert!(verifier.verify_global_finalization_cert(&signed(TEST_SUCCESSION, &successor, 1)));
    assert_eq!(
        verifier.global_finalization_parent(&signed(TEST_SUCCESSION, &successor, 1)),
        Some(8)
    );
    for (number, signer, epoch) in [
        (last, &genesis, 1),
        (last, &successor, 0),
        (last, &successor, 1),
        (TEST_SUCCESSION, &genesis, 0),
        (TEST_SUCCESSION, &genesis, 1),
        (TEST_SUCCESSION, &successor, 0),
    ] {
        assert!(
            !verifier.verify_global_finalization_cert(&signed(number, signer, epoch)),
            "frame {number} epoch {epoch}"
        );
    }
    let no_successor = GlobalFrameVerifier::new(Arc::new(TestFrameProver))
        .with_global_committee(vec![genesis.public_key().to_vec()]);
    assert!(!no_successor.verify_global_finalization_cert(&signed(TEST_SUCCESSION, &successor, 1)));
    assert!(no_successor.verify_global_finalization_cert(&signed(last, &genesis, 0)));
}

/// A stored GLOBAL block is held against a copy under another certificate
/// only while its own certificate passes the execution base's check: by
/// its frame's committee, in its epoch, at the header's view. A record
/// finalized at another view passes the gossip certificate check, yet
/// execution refuses it, so a later copy must still replace it.
#[test]
fn a_stored_block_is_held_only_while_it_can_be_an_execution_base() {
    quil_types::consensus::set_global_committee_succession_frame(TEST_SUCCESSION);
    let member = quil_crypto::FalconSigner::generate();
    let outsider = quil_crypto::FalconSigner::generate();
    let verifier = GlobalFrameVerifier::new(Arc::new(TestFrameProver))
        .with_global_committee(vec![member.public_key().to_vec()]);
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let clock = quil_store::RocksClockStore::new(db.inner());
    let block = |signer: &quil_crypto::FalconSigner, view: u64| {
        let output = vec![3; 32];
        GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 9,
                rank: 9,
                public_key_signature_bls48581: Some(
                    quil_types::proto::keys::Bls48581AggregateSignature {
                        signature: finalization_certificate(b"global", signer, 0, view, 8, &output),
                        ..Default::default()
                    },
                ),
                output,
                ..Default::default()
            }),
            requests: Vec::new(),
        }
    };
    let held = |stored: &GlobalFrame, copy: &GlobalFrame| {
        clock.put_global_frame(stored, None).unwrap();
        verifier.holds_global_block(&clock, copy)
    };
    let copy = block(&outsider, 9);
    let finalized = block(&member, 9);
    eprintln!("REACH global-block checked");
    assert!(held(&finalized, &finalized), "the same frame");
    assert!(held(&finalized, &copy), "same block, another certificate");
    let other_view = block(&member, 10);
    assert!(
        verifier.verify_global_finalization_cert(other_view.header.as_ref().unwrap()),
        "premise: the gossip check passes another view"
    );
    assert!(!held(&other_view, &copy), "held at another view");
    assert!(
        !held(&copy, &finalized),
        "held under an outsider's certificate"
    );
}

/// A consensus instance builds and votes only on its own committee's frames,
/// and the frame it starts from is its view 0, whatever that frame's rank.
#[test]
fn a_consensus_instance_starts_at_view_zero_on_its_first_frame_and_keeps_to_its_committee() {
    quil_types::consensus::set_global_committee_succession_frame(TEST_SUCCESSION);
    let rig = Rig::new();
    let mut parent = rig.deploy();
    save(rig.clock.as_ref(), &parent);
    rig.source.materialize(&parent).unwrap();
    certify(&mut parent, &rig.signer, 0);
    save(rig.clock.as_ref(), &parent);
    let number = parent.header.as_ref().unwrap().frame_number;
    let instance = |epoch: u64| {
        GlobalParentExecutor::new(
            rig.source.clone(),
            rig.leader.clone(),
            epoch,
            number,
            id(&parent),
            GlobalParentLimits {
                branch: limits(),
                ..GlobalParentLimits::default()
            },
        )
    };
    let at_rank = rig.context(&parent);
    let at_view_zero = ProposalContext {
        parent_view: 0,
        ..at_rank
    };
    let seeded = instance(0);
    assert!(seeded
        .prepare(at_rank, number, &rig.blocks, &rig.verifier, false)
        .is_err());
    assert!(seeded
        .prepare(at_view_zero, number, &rig.blocks, &rig.verifier, false)
        .is_ok());
    assert!(
        rig.executor
            .prepare(at_rank, number, &rig.blocks, &rig.verifier, false)
            .is_ok(),
        "an instance started elsewhere sees the frame at its rank"
    );

    fn refused<T>(result: Result<T>) -> bool {
        result
            .err()
            .is_some_and(|error: QuilError| error.to_string().contains("another committee"))
    }
    assert!(
        refused(rig.executor.prepare(
            at_rank,
            TEST_SUCCESSION - 1,
            &rig.blocks,
            &rig.verifier,
            false
        )),
        "epoch 0 builds nothing from the succession frame on"
    );
    assert!(
        refused(instance(1).prepare(
            ProposalContext {
                epoch: 1,
                ..at_view_zero
            },
            number,
            &rig.blocks,
            &rig.verifier,
            false
        )),
        "epoch 1 builds nothing below it"
    );
}

#[test]
fn selected_vote_binds_child_height_roots_body_and_full_consensus_context() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let child = state_frame(&expected.source, 2, context.view, context.parent);
    let seam = rig.seam(&parent);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    assert!(!seam.verify(
        context.view,
        context.parent,
        id(&child),
        Some(encoded.clone())
    ));
    for field in 0..3 {
        let mut bad = context;
        match field {
            0 => bad.epoch += 1,
            1 => bad.parent_view += 1,
            _ => bad.parent = rig.genesis,
        }
        assert!(!seam.verify_with_context(bad, id(&child), Some(encoded.clone())));
    }
    for field in 0..7 {
        let mut bad = child.clone();
        let h = bad.header.as_mut().unwrap();
        match field {
            0 => h.frame_number += 1,
            1 => h.rank += 1,
            2 => h.parent_selector[0] ^= 1,
            3 => h.prover_tree_commitment[3] ^= 1,
            4 => h.prover_tree_aux_roots[0][0] ^= 1,
            5 => h.prover_tree_aux_roots[2][0] ^= 1,
            _ => bad.requests.push(Default::default()),
        }
        assert!(
            !seam.verify_with_context(
                context,
                id(&bad),
                Some(crate::consensus_wire::encode_global_frame(&bad).unwrap())
            ),
            "child substitution {field}"
        );
    }
    assert!(seam.verify_with_context(context, id(&child), Some(encoded)));
    assert_eq!(rig.source.last_materialized_frame(), 0);
    assert!(
        !rig.source.prover_root_mismatch_detected(),
        "tentative inputs cannot retarget canonical sync"
    );
}

#[test]
fn proposal_message_limits_preserve_the_public_pool_and_do_not_prevent_parent_verification() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let context = rig.context(&parent);
    assert!(rig.collector.add_message(1, vec![1, 2, 3]));
    let bounded = GlobalParentExecutor::new(
        rig.source.clone(),
        rig.leader.clone(),
        0,
        0,
        rig.genesis,
        GlobalParentLimits {
            branch: limits(),
            max_proposal_message_bytes: 1,
            ..GlobalParentLimits::default()
        },
    );
    let sequence = rig.db.inner().latest_sequence_number();
    // A backlog over the budget no longer fails the proposal: it carries what
    // fits (here nothing) and the rest waits in the untouched public pool.
    assert!(bounded
        .prepare(context, 1, &rig.blocks, &rig.verifier, true)
        .is_ok());
    assert_eq!(rig.collector.total_pending(), 1);
    assert!(bounded
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .is_ok());
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
}

#[test]
fn selected_execution_rejects_foreign_leaders_and_candidate_stores() {
    let rig = Rig::new();
    let foreign = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let context = rig.context(&parent);
    let executor = GlobalParentExecutor::new(
        rig.source.clone(),
        foreign.leader.clone(),
        0,
        0,
        rig.genesis,
        GlobalParentLimits {
            branch: limits(),
            ..GlobalParentLimits::default()
        },
    );
    let sequence = rig.db.inner().latest_sequence_number();
    let foreign_sequence = foreign.db.inner().latest_sequence_number();
    assert!(executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .is_err());
    let seam = GlobalSeamProposer::new(
        rig.leader.clone(),
        rig.verifier.clone(),
        vec![],
        foreign.clock.clone(),
        None,
    )
    .with_block_store(rig.blocks.clone())
    .with_selected_execution(rig.executor.clone());
    seam.note_frame(context.parent, 1);
    assert!(seam.propose_with_context(context).is_none());
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    assert_eq!(
        foreign.db.inner().latest_sequence_number(),
        foreign_sequence
    );
}

#[test]
fn authenticated_peer_body_can_replace_a_stale_selected_candidate_without_promoting_it() {
    let rig = Rig::new();
    let parent = rig.deploy();
    let context = rig.context(&parent);
    rig.put(&parent);
    let mut stale = parent.clone();
    stale.requests.clear(); // Same output identity, body no longer matches.
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .put_global_clock_frame_candidate(&stale, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    let sequence = rig.db.inner().latest_sequence_number();
    assert!(rig
        .executor
        .prepare(context, 1, &rig.blocks, &rig.verifier, false)
        .is_ok());
    assert_eq!(rig.db.inner().latest_sequence_number(), sequence);
    let seam = rig.seam(&parent);
    assert!(seam.propose_with_context(context).is_some());
    assert_eq!(
        rig.clock
            .get_global_clock_frame_candidate(1, context.parent.as_ref())
            .unwrap(),
        parent
    );
    assert_eq!(
        rig.clock
            .get_latest_global_clock_frame()
            .unwrap()
            .header
            .unwrap()
            .frame_number,
        0
    );
    assert_eq!(rig.source.last_materialized_frame(), 0);
}

#[test]
fn private_snapshot_and_failed_budget_checks_preserve_public_retention_until_finalization() {
    let collector = MessageCollector::new();
    assert!(collector.add_message(1, b"old".to_vec()));
    assert!(collector.add_message(41, b"boundary".to_vec()));
    assert!(collector.add_message(60, b"future".to_vec()));
    assert_eq!(
        collector.snapshot_for_execution(51, 4096, 100).unwrap(),
        vec![b"old".to_vec(), b"boundary".to_vec()]
    );
    // Over the budget the copy keeps the newest messages that fit, in
    // collection order, and still leaves the public buffers untouched.
    assert_eq!(
        collector.snapshot_for_execution(51, 1, 100).unwrap(),
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(
        collector.snapshot_for_execution(51, 8, 100).unwrap(),
        vec![b"boundary".to_vec()]
    );
    assert_eq!(
        collector.snapshot_for_execution(51, 4096, 1).unwrap(),
        vec![b"boundary".to_vec()]
    );
    assert_eq!(collector.total_pending(), 3);
    // Retention counts finalized frames: ten after rank 41 keep it.
    for rank in 41..51 {
        collector.prune_after_finalization(rank);
    }
    assert_eq!(collector.pending_count(1), 1);
    collector.prune_after_finalization(51);
    assert_eq!(collector.pending_count(1), 0);
    assert_eq!(collector.pending_count(41), 1);
    assert_eq!(collector.pending_count(60), 1);
}

#[test]
fn only_an_unreceipted_voter_reconciles_toward_the_proposers_parent_root() {
    let rig = Rig::new();
    let mut parent = rig.deploy();
    certify(&mut parent, &rig.signer, 0);
    rig.source.materialize(&parent).unwrap();
    save(rig.clock.as_ref(), &parent);
    let context = ProposalContext {
        leader: Some([5; 32]),
        ..rig.context(&parent)
    };
    let mut child = state_frame(&rig.source, 2, context.view, context.parent);
    let agreeing = child.clone();
    child.header.as_mut().unwrap().prover_tree_commitment[0] ^= 1;
    // Frame 2 declares the state after frame 1.
    let declared = ForkTarget {
        root: child
            .header
            .as_ref()
            .unwrap()
            .prover_tree_commitment
            .clone(),
        frame: 1,
    };
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    let flagged = Arc::new(std::sync::Mutex::new(Vec::<DeclaredState>::new()));
    let seam = GlobalSeamProposer::new(
        rig.leader.clone(),
        rig.verifier.clone(),
        vec![],
        rig.clock.clone(),
        Some({
            let flagged = flagged.clone();
            Arc::new(move |declared: DeclaredState| flagged.lock().unwrap().push(declared))
        }),
    )
    .with_block_store(rig.blocks.clone())
    .with_selected_execution(rig.executor.clone());
    seam.note_frame(id(&parent), 1);
    // This member executed the parent itself: it keeps its state.
    assert!(!seam.verify_with_context(context, id(&child), Some(encoded.clone())));
    assert!(flagged.lock().unwrap().is_empty());
    // After a re-sync its receipt no longer describes the tree: it reconciles
    // toward the root the proposers declare.
    rig.db
        .inner()
        .delete(quil_store::encoding::global_execution_checkpoint_key())
        .unwrap();
    assert!(!seam.verify_with_context(context, id(&child), Some(encoded)));
    assert_eq!(
        *flagged.lock().unwrap(),
        vec![DeclaredState::refused(declared, context.leader).vouched_by(2)],
        "WRONG_TARGET: the flagged state is not the one the proposal declares, by its leader"
    );
    // A leader that declares the state here is told of too.
    let state = ForkTarget::declared_by(agreeing.header.as_ref().unwrap());
    let encoded = crate::consensus_wire::encode_global_frame(&agreeing).unwrap();
    seam.verify_with_context(context, id(&agreeing), Some(encoded));
    assert_eq!(
        flagged.lock().unwrap().last(),
        Some(&DeclaredState::agreed(state, context.leader)),
        "UNHEARD: a leader that contradicts the refused one"
    );
}

/// A voter that executed the parent itself keeps its state, so it refuses
/// a proposal declaring another parent state and nothing reconciles it: at
/// an early fence, an archive on a build without the fence frame halted
/// GLOBAL with no line saying why. It warns once with both roots, the
/// proposer and both causes' checks, not per proposal nor again after an
/// agreeing proposal at the same frame (another proposer on its side), and
/// says when one agrees at a later frame.
#[test]
fn a_voter_whose_own_parent_state_differs_warns_once_with_both_roots() {
    use crate::outage::test_logs::CapturedLogs;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let rig = Rig::new();
    let mut parent = rig.deploy();
    certify(&mut parent, &rig.signer, 0);
    rig.source.materialize(&parent).unwrap();
    save(rig.clock.as_ref(), &parent);
    let mut context = rig.context(&parent);
    let mut leader = [0x11; 32];
    leader[26..].copy_from_slice(&[0xab, 0xcd, 0xef, 0x01, 0x23, 0x45]);
    context.leader = Some(leader);
    let child = state_frame(&rig.source, 2, context.view, context.parent);
    let mut other = child.clone();
    other.header.as_mut().unwrap().prover_tree_commitment[0] ^= 1;
    let root =
        |frame: &GlobalFrame| hex::encode(&frame.header.as_ref().unwrap().prover_tree_commitment);
    let encode = |frame: &GlobalFrame| crate::consensus_wire::encode_global_frame(frame).unwrap();
    let seam = rig.seam(&parent);

    for _ in 0..3 {
        assert!(!seam.verify_with_context(context, id(&other), Some(encode(&other))));
    }
    let warned = logs.lines_with("own execution of its parent frame; refusing it");
    assert_eq!(warned.len(), 1, "once, not per proposal: {warned:?}");
    for field in [
        "WARN".to_string(),
        "frame=2".to_string(),
        format!("own_prover_root={}", root(&child)),
        format!("proposed_prover_root={}", root(&other)),
        "MAINNET_EARLY_FENCE_FRAME".to_string(),
        "proposer=…012345".to_string(),
        "action=\"check\"".to_string(),
        "executed its parent before that parent published".to_string(),
        "nothing is needed".to_string(),
    ] {
        assert!(warned[0].contains(&field), "{field}: {}", warned[0]);
    }
    assert!(logs
        .lines_with("agree with this node's own execution")
        .is_empty());

    // A proposer on this node's side: it votes, but the split goes on.
    assert!(seam.verify_with_context(context, id(&child), Some(encode(&child))));
    assert!(!seam.verify_with_context(context, id(&other), Some(encode(&other))));
    assert_eq!(
        logs.lines_with("own execution of its parent frame").len(),
        1
    );
    assert!(logs
        .lines_with("agree with this node's own execution")
        .is_empty());

    seam.note_own_parent_state(context.view + 1, 3, None, true, None);
    let agreed = logs.lines_with("agree with this node's own execution of their parent again");
    assert_eq!(agreed.len(), 1, "{agreed:?}");
    assert!(
        agreed[0].contains("frame=3") && agreed[0].contains("refusals=4"),
        "{}",
        agreed[0]
    );
}

/// A storage epoch proof of `member` sealing its seat on `shard`: epoch
/// 1500's seat, so the seal of 1502.
fn seal_proof(member: u8, shard: u8) -> Vec<u8> {
    use quil_execution::global_intrinsic::storage_epoch_proof::{
        SeatProof, StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
    };
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
    let proof = StorageEpochProof {
        member: [member; 32],
        seats: vec![SeatProof {
            shard_filter: vec![shard; 32],
            epoch: 1500,
            seals: true,
            ..Default::default()
        }],
        proof: vec![1; 1_000],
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

/// A proposal on ancestors this node executed, or kept from an earlier
/// execution, leaves out of its copy of the mempool the proofs of seat
/// parts they applied, and its leader names the frame they were executed
/// over; the public pool keeps the proofs.
#[test]
fn a_proposal_copy_leaves_out_what_its_executed_or_kept_ancestors_applied() {
    use quil_types::execution::{SeatPartChange, SeatPartKind};
    let rig = Rig::new();
    let first = rig.deploy();
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&first).unwrap();
    let second = state_frame(&expected.source, 2, 42, id(&first));
    for frame in [&first, &second] {
        rig.put(frame);
    }
    assert!(rig.collector.add_message(1, seal_proof(7, 9)));
    let copied = |executor: &GlobalParentExecutor| {
        let lease = executor
            .prepare(rig.context(&second), 2, &rig.blocks, &rig.verifier, true)
            .unwrap();
        let (copy, base) = lease.proposal_leader().unwrap().proposal_messages();
        (lease.kept_ancestors(), copy.total_pending(), base)
    };
    let unplanted = GlobalParentExecutor::new(
        rig.source.clone(),
        rig.leader.clone(),
        0,
        0,
        rig.genesis,
        GlobalParentLimits {
            branch: limits(),
            ..GlobalParentLimits::default()
        },
    );
    let (kept, held, _) = copied(&unplanted);
    assert_eq!((kept, held), (0, 1), "premise: the copy holds the proof");
    rig.executor.plant_seat_parts(vec![SeatPartChange {
        member: [7; 32],
        shard: vec![9; 32],
        kind: SeatPartKind::Sealed,
        epoch: 1502,
        frame: 2,
    }]);
    assert_eq!(
        copied(&rig.executor),
        (0, 0, Some(0)),
        "ANCESTORS-EXECUTED: a copy held a proof its executed ancestors applied, or named another base"
    );
    assert_eq!(
        copied(&rig.executor),
        (2, 0, Some(0)),
        "ANCESTORS-KEPT: a copy held a proof its kept ancestors applied, or named another base"
    );
    assert_eq!(rig.collector.total_pending(), 1, "the public pool keeps it");
}

/// A branch leader's validation refuses a proof of a seal its executed
/// base applied: the proof leaves the public mempool, not just the copy.
#[test]
fn a_branch_leader_takes_a_proof_its_base_applied_from_the_mempool() {
    use quil_execution::global_intrinsic::storage_seat;
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture = Fixture::seeded(Some(signer.public_key()), |crdt| {
        let state = quil_execution::hypergraph_state::HypergraphState::new(crdt.clone());
        let mut seat = storage_seat::Seat::new([7; 32], vec![9; 32]);
        seat.register(1502, &[vec![0]], 0);
        assert!(seat.seal(1502, 0));
        storage_seat::write(&state, 0, &seat).unwrap();
        state.commit().unwrap();
        crdt.commit(0).unwrap();
    });
    let rig = Rig::over(signer, fixture);
    install_archive_deps(&rig);
    let parent = rig.deploy();
    rig.put(&parent);
    rig.collector.note_finalized_frame(1);
    let proof = seal_proof(7, 9);
    assert!(rig.collector.add_message(1, proof.clone()));
    let lease = rig
        .executor
        .prepare(rig.context(&parent), 1, &rig.blocks, &rig.verifier, true)
        .unwrap();
    assert_eq!(
        lease.proposal_leader().unwrap().proposal_messages().1,
        Some(0)
    );
    let state = lease.prove(&[]).unwrap();
    assert!(state.state.messages.is_empty());
    assert!(
        rig.leader.refused_message(&proof).is_some(),
        "premise: the branch refused the proof"
    );
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "BRANCH-RELEASE: a proof of a seal the executed base applied stayed in the mempool"
    );
}

/// A cap met while a message executes names that message, whose writes the
/// trial could not measure; a frame that ends names none.
#[test]
fn a_stopped_execution_names_the_message_that_met_the_cap() {
    let many = [0usize; IN_TURN];
    let bundles: [&[usize]; 3] = [&[200_000], &many, &[0]];
    let (rig, raw) = rig_with_paid_bundles(&bundles);
    let parent = rig.deploy();
    rig.put(&parent);
    for message in &raw {
        assert!(rig.collector.add_message(1, message.clone()));
    }
    let full = proposed_frame(&rig, &rig.executor, &parent);
    assert_eq!(carried(&full.requests), raw);
    let on_parent = |max_read_operations| {
        let mut capped = limits();
        capped.execution.state.overlay.max_read_operations = max_read_operations;
        let mut branch = rig.source.capture_execution_branch(capped).unwrap();
        let clock = branch.execution().clock_store().clone();
        let txn = clock.new_transaction(false).unwrap();
        clock.put_global_clock_frame(&parent, txn.as_ref()).unwrap();
        clock.put_global_clock_frame(&full, txn.as_ref()).unwrap();
        txn.commit().unwrap();
        branch.materialize(&parent).unwrap();
        branch
    };
    let mut whole = on_parent(10_000_000);
    let before = whole.storage_usage().read_operations;
    whole.materialize(&full).unwrap();
    assert_eq!(whole.stopped_at(full.requests.len()), None);
    assert_eq!(whole.bundle_writes().len(), full.requests.len());
    let reads = whole.storage_usage().read_operations - before;
    // Execution reads as each message runs, the second one most; the flush
    // at the frame's end reads too, and stops inside none.
    let stops: Vec<_> = (1..16)
        .map(|part| {
            let mut branch = on_parent(before + reads * part / 16);
            let error = branch.materialize(&full).unwrap_err().to_string();
            assert!(error.contains(" limit"), "{error}");
            let stopped = branch.stopped_at(full.requests.len());
            if let Some(at) = stopped {
                assert_eq!(branch.bundle_writes().len(), at);
            }
            stopped
        })
        .collect();
    assert!(
        stops.contains(&Some(1)),
        "STOPPED-AT: no cap named the message that met it: {reads} reads, {stops:?}"
    );
}

/// A GLOBAL bundle of `requests` empty requests, four bytes each: GLOBAL
/// validation skips them, and each is an item of the block carrying it.
fn empty_requests(requests: usize) -> Vec<u8> {
    quil_execution::message_envelope::CanonicalMessageBundle {
        requests: vec![None; requests],
        timestamp: 1,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// What a member makes of the block `state` encodes, as its leader sends
/// it, before decoding it.
fn members_check(
    state: &quil_consensus::models::State<crate::consensus_types::GlobalState>,
) -> std::result::Result<crate::frame_bound::FrameItems, crate::frame_bound::FrameRefusal> {
    let frame = crate::cw_global_seams::global_frame_from_state(state);
    crate::frame_bound::check_global_block(
        &crate::consensus_wire::encode_global_frame(&frame).unwrap(),
    )
}

/// One bundle of more empty requests than a GLOBAL block carries, about
/// 400 KB, passed the leader's message and byte limits: the private
/// proposal carrying it was refused by every member before decoding, and
/// the bundle stayed for every later leader to copy again.
#[test]
fn a_private_proposal_carries_only_what_members_admit() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let raw = empty_requests(crate::frame_bound::MAX_GLOBAL_FRAME_ITEMS);
    assert!(rig.collector.add_message(1, raw));
    let lease = rig
        .executor
        .prepare(rig.context(&parent), 1, &rig.blocks, &rig.verifier, true)
        .unwrap();
    let checked = members_check(&lease.prove(&[]).unwrap());
    assert!(
        checked.is_ok(),
        "PRIVATE-BLOCK-REFUSED: the leader proposed a block every member refuses: {checked:?}"
    );
}

/// A leader that cannot read a global bucket's root declines its proposal, over
/// the executed base and over a parent it executes itself, however often, and
/// its next turn proposes with every root once the bucket reads.
#[test]
fn a_leader_declines_a_bucket_it_cannot_read_and_proposes_again() {
    for executes in [false, true] {
        let rig = Rig::paying();
        let expected = rig.expected();
        let parent = if executes {
            let child = rig.paid_deploy();
            rig.put(&child);
            expected.source.materialize(&child).unwrap();
            child
        } else {
            rig.clock.get_latest_global_clock_frame().unwrap()
        };
        let whole = expected.source.hypergraph.global_commitments_checked();
        let propose = || {
            let (_, bytes) = rig
                .seam(&parent)
                .propose_with_context(rig.context(&parent))?;
            let frame = crate::consensus_wire::decode_global_frame(&bytes).unwrap();
            Some(frame.header.unwrap().global_commitments)
        };
        // Damaged before the first proposal: the execution kept from one
        // reads the store as it was then.
        let forest =
            quil_forest::Forest::with_namespace(rig.db.inner(), quil_store::FOREST_NAMESPACE);
        let (head, _) = forest.global_head_version_put(17, 900).unwrap();
        rig.db.inner().put(&head, b"bad").unwrap();
        for turn in 1..=4 {
            let proposed = propose();
            assert!(
                proposed.is_none(),
                "BUCKET-EMPTY: turn {turn} proposed over an unread bucket, parent executed by \
                 the leader {executes}: {proposed:?}"
            );
        }
        rig.db.inner().delete(&head).unwrap();
        assert_eq!(
            propose(),
            Some(whole.unwrap()),
            "BUCKET-HALT: the next turn, over a bucket that reads, {executes}"
        );
    }
}

/// A leader over the public mempool, which copies nothing, keeps its block
/// within what members admit too, and a message no block can carry leaves
/// the mempool for good: kept, every proposal met it again.
#[test]
fn a_leader_drops_a_message_no_block_carries() {
    use quil_consensus::leader_provider::LeaderProvider as _;
    let rig = Rig::new();
    let raw = empty_requests(crate::frame_bound::MAX_GLOBAL_FRAME_ITEMS);
    assert!(rig.collector.add_message(1, raw));
    let state = rig
        .leader
        .prove_next_state(1, &[], 0, &rig.genesis.as_ref().to_vec())
        .unwrap();
    let checked = members_check(&state);
    assert!(
        checked.is_ok(),
        "LEADER-BLOCK-REFUSED: the leader proposed a block every member refuses: {checked:?}"
    );
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "LEADER-KEPT-UNCARRIABLE: a message no block carries stayed in the mempool"
    );
}

/// Sent again after a leader dropped it, a message no block carries enters
/// no block and leaves the mempool again; a GLOBAL collector, which keeps
/// class shares, refuses it.
#[test]
fn a_message_no_block_carries_sent_again_enters_no_block() {
    use quil_consensus::leader_provider::LeaderProvider as _;
    let rig = Rig::new();
    let raw = empty_requests(crate::frame_bound::MAX_GLOBAL_FRAME_ITEMS);
    assert!(rig.collector.add_message(1, raw.clone()));
    propose_on_genesis(&rig);
    rig.collector.add_message(1, raw.clone());
    let state = rig
        .leader
        .prove_next_state(1, &[], 0, &rig.genesis.as_ref().to_vec())
        .unwrap();
    let checked = members_check(&state);
    assert!(
        checked.is_ok(),
        "RESENT-BLOCK-REFUSED: the leader proposed a block every member refuses: {checked:?}"
    );
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "RESENT-KEPT: a message no block carries stayed in the mempool"
    );
    rig.collector.set_class_shares();
    assert!(
        !rig.collector.add_message(1, raw),
        "RESENT-HELD: a GLOBAL collector held a message no block carries"
    );
}

/// Of two bundles that fit a block each but not together (past the 65,536
/// requests a follower takes over gossip), a leader over the public
/// mempool carries the first and keeps the second pending: once a frame
/// carried the first, the next proposal carries it.
#[test]
fn a_leader_defers_what_its_block_has_no_room_for() {
    let rig = Rig::new();
    let first = empty_requests(40_000);
    let second = empty_requests(40_001);
    assert!(rig.collector.add_message(1, first.clone()));
    assert!(rig.collector.add_message(1, second.clone()));
    let carried = propose_on_genesis(&rig);
    assert_eq!(
        carried.len(),
        1,
        "LEADER-BLOCK-PAST-GOSSIP: a proposal carried both bundles"
    );
    assert!(
        carried[0] == first || carried[0] == second,
        "the proposal carries a bundle as it was sent, byte for byte"
    );
    assert_eq!(
        rig.collector.total_pending(),
        2,
        "LEADER-DEFERRED-DROPPED: the second bundle did not stay pending"
    );
    rig.collector.mark_finalized(&carried);
    let rest = if carried[0] == first { second } else { first };
    assert_eq!(
        propose_on_genesis(&rig),
        vec![rest],
        "LEADER-DEFERRED-NEVER-RODE: the deferred bundle never rode"
    );
}

/// The line naming the shard headers a proposal left out.
const LEFT_OUT_LINE: &str = "shard headers left out of this GLOBAL proposal";

/// A bundle of the header of `shard`'s `frame`, anchored to GLOBAL `anchor`,
/// before the requests `more`.
fn shard_header(
    shard: u8,
    frame: u64,
    anchor: u64,
    more: Vec<Option<quil_execution::message_envelope::CanonicalMessageRequest>>,
) -> Vec<u8> {
    use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
    let header = FrameHeader {
        address: vec![shard; 32],
        frame_number: frame,
        global_frame_number: anchor,
        ..Default::default()
    };
    let mut requests = vec![Some(CanonicalMessageRequest {
        inner_type_prefix: TYPE_FRAME_HEADER,
        inner_bytes: header.to_canonical_bytes().unwrap(),
    })];
    requests.extend(more);
    CanonicalMessageBundle {
        requests,
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// What `propose` logs of the shard headers it leaves out.
fn left_out_lines(propose: impl FnOnce()) -> Vec<String> {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let guard = logs.install();
    propose();
    drop(guard);
    logs.lines_with(LEFT_OUT_LINE)
}

/// The one line `lines` holds, naming shard 0x11's frame 3 with `reason`.
fn assert_left_out(lines: &[String], reason: &str, tag: &str) {
    let example = format!("{}@3 ({reason})", "11".repeat(32));
    assert!(
        matches!(lines, [line] if line.contains(&format!("1× {reason}")) && line.contains(&example)),
        "{tag}: no single line names the header and its reason: {lines:?}"
    );
}

/// A proposal that carries every shard header it met logs nothing of
/// headers left out, over an execution branch or the public mempool.
#[test]
fn a_proposal_that_leaves_no_shard_header_out_logs_none() {
    let rig = Rig::new();
    let raw = shard_header(0x11, 3, 0, Vec::new());
    assert!(rig.collector.add_verified_message(1, raw.clone()));
    let mut lines = left_out_lines(|| assert_eq!(propose_on_genesis(&rig), vec![raw.clone()]));
    let parent = rig.deploy();
    rig.put(&parent);
    lines.extend(left_out_lines(|| {
        assert_eq!(propose_privately(&rig, &parent), vec![raw.clone()])
    }));
    assert!(lines.is_empty(), "LEFT-QUIET: {lines:?}");
}

/// A proposal over an execution branch logs a header its mempool replaced,
/// once, with the frame it proposes.
#[test]
fn a_private_proposal_logs_the_header_a_newer_one_replaced() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let tip = shard_header(0x11, 4, 1, Vec::new());
    for raw in [shard_header(0x11, 3, 1, Vec::new()), tip.clone()] {
        assert!(rig.collector.add_verified_message(1, raw));
    }
    let lines = left_out_lines(|| assert_eq!(propose_privately(&rig, &parent), vec![tip]));
    assert_left_out(
        &lines,
        "replaced in the mempool by a newer one",
        "LEFT-PRIVATE",
    );
    assert!(lines[0].contains("frame=2 "), "{lines:?}");
}

/// A leader over the public mempool names a header out of the frame's
/// anchor window on either side.
#[test]
fn a_leader_logs_the_headers_outside_its_anchor_window() {
    let rig = Rig::new();
    let ahead = shard_header(0x11, 3, 1, Vec::new());
    assert!(rig.collector.add_verified_message(1, ahead));
    let lines = left_out_lines(|| assert!(propose_on_genesis(&rig).is_empty()));
    assert_left_out(&lines, "anchor ahead", "LEFT-LEADER-AHEAD");
    let rig = Rig::new();
    let past = crate::message_collector::RETENTION_WINDOW + 1;
    let never = shard_header(0x11, 3, past, Vec::new());
    assert!(rig.collector.add_verified_message(1, never));
    let lines = left_out_lines(|| assert!(propose_on_genesis(&rig).is_empty()));
    assert_left_out(&lines, "anchor out of window", "LEFT-LEADER-OUT");
}

/// A bundle whose second request has no GLOBAL form does not encode back to
/// its own bytes.
#[test]
fn a_leader_logs_a_header_whose_bundle_is_not_canonical() {
    let rig = Rig::new();
    let unknown = quil_execution::message_envelope::CanonicalMessageRequest {
        inner_type_prefix: 0x7777,
        inner_bytes: vec![0, 0, 0x77, 0x77],
    };
    let raw = shard_header(0x11, 3, 0, vec![Some(unknown)]);
    assert!(rig.collector.add_verified_message(1, raw));
    let lines = left_out_lines(|| assert!(propose_on_genesis(&rig).is_empty()));
    assert_left_out(&lines, "not canonical", "LEFT-CANONICAL");
}

/// Trimmed to one frame's write or time budget. The line counts every header
/// and names at most eight.
#[test]
fn a_leader_logs_the_headers_past_its_write_budget_and_names_eight() {
    let rig = Rig::new();
    for shard in 1..=10 {
        let raw = shard_header(shard, 3, 0, Vec::new());
        assert!(rig.collector.add_verified_message(1, raw));
    }
    rig.leader.carry_only([]);
    let lines = left_out_lines(|| assert!(propose_on_genesis(&rig).is_empty()));
    assert!(
        matches!(&lines[..], [line] if line.contains("left_out=10 ")
            && line.contains("10× write or time budget")
            && line.matches("@3 (write or time budget)").count() == 8),
        "LEFT-WRITES: {lines:?}"
    );
}

/// Past the requests a block carries.
#[test]
fn a_leader_logs_a_header_no_block_has_room_for() {
    let rig = Rig::new();
    let more = vec![None; crate::frame_bound::MAX_GLOBAL_FRAME_ITEMS];
    let raw = shard_header(0x11, 3, 0, more);
    assert!(rig.collector.add_verified_message(1, raw));
    let lines = left_out_lines(|| assert!(propose_on_genesis(&rig).is_empty()));
    assert_left_out(&lines, "block limit", "LEFT-BLOCK");
}
