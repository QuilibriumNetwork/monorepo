//! Real Falcon certificates and RocksDB authorization through the production
//! frame validator, archive ingress and global FrameHeader admission paths.
//! Empty app frames use test inclusion/execution dependencies, not token proofs.

use std::{collections::HashMap, sync::Arc};

use num_bigint::BigInt;
use quil_cw_consensus::{
    _consensus::{
        simplex::{
            scheme::Namespace,
            types::{Finalization, Proposal, Subject},
        },
        types::{Epoch, Round, View},
    },
    _crypto::{sha256::Digest, Signer as _},
    _utils::{ordered::Set, N3f1},
    app_cert::{encode_finalization, wrap_cert_for_header},
    falcon_base::FalconPrivateKey,
    falcon_scheme::Generic,
    falcon_simplex::SimplexFalconScheme,
    handoff::{Checkpoint, Seal, Session},
};
use quil_engine::{
    archive_ingest::ArchiveAppShardIngest, frame_validator::BlsAppFrameValidator,
    test_support::TestProverRegistry,
};
use quil_execution::{
    global_intrinsic::{
        frame_header::FrameHeader as CanonicalHeader,
        handoff::{self, CertificateSubmission, DesiredCommittee},
        intrinsic::GlobalIntrinsic,
        prover_shard_update::verify_frame_header_in_state,
    },
    hypergraph_state::HypergraphState,
};
use quil_types::{
    consensus::{
        AppFrameValidator as _, ProverAllocation, ProverInfo, ProverRegistry as _, ProverStatus,
        RewardIssuance,
    },
    crypto::Signer as _,
    error::Result,
    proto::{
        global::{AppShardFrame, FrameHeader},
        keys::Bls48581AggregateSignature,
    },
};

fn keys() -> Vec<FalconPrivateKey> {
    (0..4)
        .map(|_| {
            let key = quil_crypto::FalconSigner::generate();
            FalconPrivateKey::from_bytes(key.private_key(), key.public_key()).unwrap()
        })
        .collect()
}

fn session(keys: &[FalconPrivateKey], filter: Vec<u8>) -> Session {
    let mut members: Vec<_> = keys
        .iter()
        .map(|key| key.public_key().as_ref().to_vec())
        .collect();
    members.sort();
    Session {
        chain_id: [0x21; 32],
        filter,
        generation: 1,
        genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
        base_frame: 0,
        authorization: [0x34; 32],
        members,
    }
}

fn sign(
    session: &Session,
    keys: &[FalconPrivateKey],
    view: u64,
    parent: u64,
    digest: [u8; 32],
) -> Vec<u8> {
    sign_by(session, keys, view, parent, digest, 3)
}

/// [`sign`] with the votes of the first `signers` of `keys`.
fn sign_by(
    session: &Session,
    keys: &[FalconPrivateKey],
    view: u64,
    parent: u64,
    digest: [u8; 32],
    signers: usize,
) -> Vec<u8> {
    let proposal = Proposal::new(
        Round::new(Epoch::new(session.generation), View::new(view)),
        View::new(parent),
        Digest(digest),
    );
    let participants: Set<_> = keys
        .iter()
        .map(|key| key.public_key())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let schemes: Vec<Generic<Namespace>> = keys
        .iter()
        .cloned()
        .map(|key| {
            Generic::signer(&session.namespace().unwrap(), participants.clone(), key).unwrap()
        })
        .collect();
    let votes: Vec<_> = schemes[..signers]
        .iter()
        .map(|scheme| {
            scheme
                .sign::<SimplexFalconScheme, Digest>(Subject::Finalize {
                    proposal: &proposal,
                })
                .unwrap()
        })
        .collect();
    let certificate = schemes[0]
        .assemble::<SimplexFalconScheme, _, N3f1>(votes)
        .unwrap();
    encode_finalization(&Finalization {
        proposal,
        certificate,
    })
}

fn stamp(header: &mut FrameHeader) {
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
        0,
        &header.settlements,
        &header.accumulator,
        &header.spends,
    );
}

fn certify(
    header: &mut FrameHeader,
    session: &Session,
    keys: &[FalconPrivateKey],
    parent_view: u64,
) {
    stamp(header);
    let certificate = sign(
        session,
        keys,
        header.rank,
        parent_view,
        quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap(),
    );
    header.public_key_signature_bls48581 = Some(Bls48581AggregateSignature {
        signature: wrap_cert_for_header(&certificate),
        ..Default::default()
    });
}

fn first_frame(session: &Session, keys: &[FalconPrivateKey]) -> AppShardFrame {
    let mut header = FrameHeader {
        address: session.filter.clone(),
        frame_number: session.base_frame + 1,
        rank: 5,
        difficulty: 1,
        parent_selector: session.genesis.to_vec(),
        requests_root: vec![0; 32],
        state_roots: vec![vec![0; 32]; 4],
        ..Default::default()
    };
    certify(&mut header, session, keys, 0);
    AppShardFrame {
        header: Some(header),
        ..Default::default()
    }
}

fn canonical(frame: &AppShardFrame) -> CanonicalHeader {
    let h = frame.header.as_ref().unwrap();
    CanonicalHeader {
        address: h.address.clone(),
        frame_number: h.frame_number,
        rank: h.rank,
        timestamp: h.timestamp,
        difficulty: h.difficulty,
        output: h.output.clone(),
        parent_selector: h.parent_selector.clone(),
        requests_root: h.requests_root.clone(),
        state_roots: h.state_roots.clone(),
        prover: h.prover.clone(),
        fee_multiplier_vote: h.fee_multiplier_vote as i64,
        public_key_signature_bls48581: h
            .public_key_signature_bls48581
            .as_ref()
            .map_or_else(Vec::new, |s| s.signature.clone()),
        ..Default::default()
    }
}

fn commit(state: &HypergraphState, number: u64) {
    state.commit().unwrap();
    state.abort();
    state
        .crdt()
        .commit_with_global_cursor(
            number,
            &quil_store::encoding::global_materialized_cursor_key(),
        )
        .unwrap();
}

struct ZeroRewards;
impl RewardIssuance for ZeroRewards {
    fn calculate(
        &self,
        _: u64,
        _: u64,
        _: u64,
        provers: &[HashMap<String, ProverAllocation>],
        _: quil_types::consensus::ShardRewardDivisor,
    ) -> Result<Vec<BigInt>> {
        Ok(vec![BigInt::from(0); provers.len()])
    }
}

/// Pays nothing, recording the difficulty each calculation was priced at.
#[derive(Default)]
struct DifficultyProbe(std::sync::Mutex<Vec<u64>>);
impl RewardIssuance for DifficultyProbe {
    fn calculate(
        &self,
        difficulty: u64,
        _: u64,
        _: u64,
        provers: &[HashMap<String, ProverAllocation>],
        _: quil_types::consensus::ShardRewardDivisor,
    ) -> Result<Vec<BigInt>> {
        self.0.lock().unwrap().push(difficulty);
        Ok(vec![BigInt::from(0); provers.len()])
    }
}

/// Pays every ring the same, whatever its state.
struct FixedRewards;
impl RewardIssuance for FixedRewards {
    fn calculate(
        &self,
        _: u64,
        _: u64,
        _: u64,
        provers: &[HashMap<String, ProverAllocation>],
        _: quil_types::consensus::ShardRewardDivisor,
    ) -> Result<Vec<BigInt>> {
        Ok(vec![BigInt::from(8_000_000); provers.len()])
    }
}

struct Fixture {
    _db: quil_store::RocksDb,
    store: Arc<quil_store::RocksHypergraphStore>,
    state: HypergraphState,
    registry: Arc<TestProverRegistry>,
    clock: Arc<quil_store::RocksClockStore>,
    inclusion: Arc<quil_hypergraph::testing::StubProver>,
    prover: Arc<quil_crypto::WesolowskiFrameProver>,
}

impl Fixture {
    fn new(session: &Session) -> Self {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let inclusion = Arc::new(quil_hypergraph::testing::StubProver);
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            inclusion.clone(),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        let state = HypergraphState::new(crdt);
        commit(&state, 1);
        let registry = Arc::new(TestProverRegistry::with_provers(
            session
                .members
                .iter()
                .map(|key| ProverInfo {
                    address: quil_crypto::poseidon::hash_bytes_to_32(key)
                        .unwrap()
                        .to_vec(),
                    public_key: key.clone(),
                    // Historical members need not be in today's active set.
                    status: ProverStatus::Historic,
                    kick_frame_number: 0,
                    allocations: Vec::new(),
                    available_storage: 0,
                    seniority: 0,
                    delegate_address: Vec::new(),
                })
                .collect(),
        ));
        Self {
            clock: Arc::new(quil_store::RocksClockStore::new(db.inner())),
            _db: db,
            state,
            store,
            registry,
            inclusion,
            prover: Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        }
    }

    fn validator(&self) -> BlsAppFrameValidator {
        BlsAppFrameValidator::new(
            self.registry.clone(),
            Arc::new(quil_crypto::FalconKeyConstructor),
            self.prover.clone(),
        )
        .with_clock_store(self.clock.clone())
        .with_handoff_authority(self.state.crdt().clone())
    }

    fn intrinsic(&self) -> GlobalIntrinsic {
        self.intrinsic_with(Arc::new(ZeroRewards))
    }

    fn intrinsic_with(&self, issuance: Arc<dyn RewardIssuance>) -> GlobalIntrinsic {
        GlobalIntrinsic::new_with_stores(
            Arc::new(quil_execution::testing::NoopKeyManager),
            Some(self.prover.clone()),
            Some(self.clock.clone()),
            None,
            None,
        )
        .with_kick_verify_deps(
            Arc::new(quil_crypto::FalconKeyConstructor),
            self.state.crdt().clone(),
            self.inclusion.clone(),
        )
        .with_frame_header_deps(self.registry.clone(), issuance)
    }

    fn archive(&self) -> ArchiveAppShardIngest {
        let crypto = quil_execution::testing::NoopExecutionCrypto::new();
        let manager = Arc::new(quil_execution::ExecutionEngineManager::new(
            self.inclusion.clone(),
            crypto.key_manager,
            self.state.crdt().clone(),
            crypto.circuit_compiler,
            self.clock.clone(),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            false,
        ));
        ArchiveAppShardIngest::new(
            self.registry.clone(),
            Arc::new(quil_crypto::FalconKeyConstructor),
            self.prover.clone(),
            manager,
            self.inclusion.clone(),
            self.state.crdt().clone(),
            self.clock.clone(),
        )
    }

    fn cursor(&self, filter: &[u8]) -> u64 {
        self.state
            .crdt()
            .read_frame_cursor(&quil_store::encoding::consensus_materialized_cursor_key(
                filter,
            ))
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn historical_certificate_reaches_archive_and_global_admission_after_committee_rotation() {
    let keys = keys();
    let original = session(&keys, vec![0x61; 32]);
    let fixture = Fixture::new(&original);
    let frame = first_frame(&original, &keys);
    let validator = fixture.validator();
    let intrinsic = fixture.intrinsic();
    let op = canonical(&frame);
    let wire = op.to_canonical_bytes().unwrap();
    assert!(validator.validate(&frame).is_err());
    handoff::initialize(&fixture.state, 2, &original).unwrap();
    assert!(
        validator.validate(&frame).is_err(),
        "uncommitted authorization cannot admit a network frame"
    );
    fixture.state.commit().unwrap();
    fixture.state.abort();
    fixture.store.fail_commit_for_test(true);
    assert!(fixture
        .state
        .crdt()
        .commit_with_global_cursor(2, &quil_store::encoding::global_materialized_cursor_key())
        .is_err());
    assert!(validator.validate(&frame).is_err());
    fixture.store.fail_commit_for_test(false);
    fixture
        .state
        .crdt()
        .commit_with_global_cursor(2, &quil_store::encoding::global_materialized_cursor_key())
        .unwrap();
    assert!(validator.validate(&frame).unwrap());
    assert!(intrinsic.validate(3, &wire, None, None).unwrap());
    assert!(fixture
        .registry
        .get_active_provers(&original.filter, 3)
        .unwrap()
        .is_empty());

    let next_keys = self::keys();
    let desired = session(&next_keys, original.filter.clone());
    let request = handoff::schedule(
        &fixture.state,
        3,
        vec![original.filter.clone()],
        vec![DesiredCommittee {
            filter: original.filter.clone(),
            members: desired.members,
        }],
    )
    .unwrap();
    let seal = Seal {
        request: request.id().unwrap(),
        session: original.id().unwrap(),
        view: 8,
        checkpoint: Checkpoint {
            frame: 1,
            view: 5,
            digest: quil_crypto::poseidon::hash_bytes_to_32(&op.output).unwrap(),
            state_roots: [[0; 32]; 4],
            history_root: [0x66; 32],
        },
    };
    let submission = CertificateSubmission {
        certificate: sign(&original, &keys, 8, 5, seal.digest()),
        seal,
    };
    // GLOBAL executed the source through its checkpoint.
    handoff::record_session_tip(
        &fixture.state,
        4,
        &submission.seal.session,
        &submission.seal.checkpoint,
    )
    .unwrap();
    assert!(handoff::apply_submission(&fixture.state, 4, &submission).unwrap());
    commit(&fixture.state, 4);
    assert_eq!(
        handoff::head(&fixture.state, &original.filter)
            .unwrap()
            .unwrap()
            .generation,
        2
    );
    assert!(validator.validate(&frame).unwrap());
    assert!(intrinsic.validate(5, &wire, None, None).unwrap());
    let mut beyond = frame.clone();
    let h = beyond.header.as_mut().unwrap();
    h.frame_number = 2;
    h.rank = 7;
    h.parent_selector = submission.seal.checkpoint.digest.to_vec();
    certify(h, &original, &keys, 5);
    assert!(validator.validate(&beyond).is_err());
    let beyond_wire = canonical(&beyond).to_canonical_bytes().unwrap();
    assert!(intrinsic.validate(5, &beyond_wire, None, None).is_err());
    assert!(intrinsic
        .invoke_step(5, &beyond_wire, &fixture.state)
        .is_err());
    let (members, bitmap) = verify_frame_header_in_state(
        &fixture.state,
        &op,
        fixture.prover.as_ref(),
        &quil_crypto::FalconKeyConstructor,
        fixture.registry.as_ref(),
        5,
        5,
    )
    .unwrap();
    assert_eq!(
        members
            .iter()
            .map(|p| p.public_key.clone())
            .collect::<Vec<_>>(),
        original.members
    );
    assert_eq!(quil_consensus::bitmask::set_bit_indices(&bitmap).count(), 3);

    let mut archive = fixture.archive();
    archive.ingest(&prost::Message::encode_to_vec(&frame));
    assert_eq!(
        fixture.cursor(&original.filter),
        1,
        "archive executes a certified historical frame despite a different current committee"
    );
    archive.ingest(&prost::Message::encode_to_vec(&frame));
    assert_eq!(fixture.cursor(&original.filter), 1);
    // The real archive materializer persisted the outgoing-history records.
    let snapshot = fixture
        .state
        .crdt()
        .capture_committed_shard(&original.filter)
        .unwrap();
    assert!(handoff::history::root(snapshot.records.as_ref(), &original, 1).is_ok());
    fixture.registry.set_provers(Vec::new());
    assert!(
        validator.validate(&frame).unwrap(),
        "frame authentication needs the authorized keys, not live metadata"
    );
    assert!(
        intrinsic.validate(5, &wire, None, None).is_err(),
        "reward attribution must not silently omit missing members"
    );
}

/// Frame `number` of `session` at `view`, extending `parent` (certified at
/// `parent_view`), anchored to GLOBAL frame `anchor` whose output is
/// `anchor_output`, certified by `keys` under the session's generation.
#[allow(clippy::too_many_arguments)]
fn anchored_frame(
    session: &Session,
    keys: &[FalconPrivateKey],
    number: u64,
    view: u64,
    parent_view: u64,
    parent: Vec<u8>,
    anchor: u64,
    anchor_output: &[u8],
) -> AppShardFrame {
    anchored_frame_with_roots(
        session,
        keys,
        number,
        view,
        parent_view,
        parent,
        anchor,
        anchor_output,
        vec![vec![0; 32]; 4],
    )
}

/// [`anchored_frame`] carrying `state_roots`, which its output binds.
#[allow(clippy::too_many_arguments)]
fn anchored_frame_with_roots(
    session: &Session,
    keys: &[FalconPrivateKey],
    number: u64,
    view: u64,
    parent_view: u64,
    parent: Vec<u8>,
    anchor: u64,
    anchor_output: &[u8],
    state_roots: Vec<Vec<u8>>,
) -> AppShardFrame {
    let mut header = FrameHeader {
        address: session.filter.clone(),
        frame_number: number,
        rank: view,
        difficulty: 1,
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64,
        global_frame_number: anchor,
        parent_selector: parent,
        requests_root: vec![0; 32],
        state_roots,
        ..Default::default()
    };
    header.output = quil_crypto::porep::deterministic_app_frame_output(
        &header.parent_selector,
        &header.requests_root,
        &header.state_roots,
        &quil_crypto::porep::derive_storage_beacon(anchor, anchor_output),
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
    let certificate = sign(
        session,
        keys,
        header.rank,
        parent_view,
        quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap(),
    );
    header.public_key_signature_bls48581 = Some(Bls48581AggregateSignature {
        signature: wrap_cert_for_header(&certificate),
        ..Default::default()
    });
    AppShardFrame {
        header: Some(header),
        ..Default::default()
    }
}

/// The first frame of `session`, anchored as [`anchored_frame`].
fn anchored_first_frame(
    session: &Session,
    keys: &[FalconPrivateKey],
    anchor: u64,
    anchor_output: &[u8],
) -> AppShardFrame {
    let number = session.base_frame + 1;
    anchored_frame(
        session,
        keys,
        number,
        5,
        0,
        session.genesis.to_vec(),
        anchor,
        anchor_output,
    )
}

/// Store GLOBAL frame `number` with `output`, without executing it.
fn store_global_frame(fixture: &Fixture, number: u64, output: &[u8]) {
    store_global_frame_at(fixture, number, output, 0);
}

/// [`store_global_frame`] at `difficulty`.
fn store_global_frame_at(fixture: &Fixture, number: u64, output: &[u8], difficulty: u32) {
    use quil_types::store::ClockStore as _;
    let txn = fixture.clock.new_transaction(false).unwrap();
    fixture
        .clock
        .put_global_clock_frame(
            &quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: number,
                    output: output.to_vec(),
                    difficulty,
                    ..Default::default()
                }),
                requests: Vec::new(),
            },
            txn.as_ref(),
        )
        .unwrap();
    txn.commit().unwrap();
}

// Committee-handoff seal copies. Every member of a closing committee gossips
// the same seal, and any peer can gossip another copy of it: a seal is
// identified by its request and session alone, both public in every copy. A
// GLOBAL leader carries one copy per seal, the one whose drain reaches
// furthest that validates (`order_handoff_copies` in the leader), trying the
// copies in that order.

/// The GLOBAL frame the crowding rigs' leader proposes, on stored frame
/// [`CROWD_FRAME`] - 1; seal drains are active from it.
const CROWD_FRAME: u64 = 6;

/// A structure-only VDF: the rigs check which messages a proposal carries.
struct CrowdFrameProver;
impl quil_types::crypto::FrameProver for CrowdFrameProver {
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
    ) -> Result<FrameHeader> {
        unreachable!("the crowding rigs prove only GLOBAL frames")
    }
    fn prove_global_frame_header(
        &self,
        parent: &quil_types::proto::global::GlobalFrameHeader,
        commitments: &[Vec<u8>],
        root: &[u8],
        auxiliary: &[Vec<u8>],
        requests: &[u8],
        size: u64,
        _: &dyn quil_types::crypto::Signer,
        timestamp: i64,
        difficulty: u32,
        _: u8,
    ) -> Result<quil_types::proto::global::GlobalFrameHeader> {
        Ok(quil_types::proto::global::GlobalFrameHeader {
            frame_number: parent.frame_number + 1,
            output: vec![0x5a; 516],
            parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&parent.output)
                .unwrap()
                .to_vec(),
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
    fn verify_global_frame_header(
        &self,
        header: &quil_types::proto::global::GlobalFrameHeader,
    ) -> Result<Vec<u8>> {
        Ok(header.output.clone())
    }
    fn calculate_multi_proof(&self, _: &[u8; 32], _: u32, _: &[&[u8]], _: u32) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }
    fn verify_multi_proof(&self, _: &[u8; 32], _: u32, _: &[&[u8]], _: &[&[u8]]) -> Result<bool> {
        Ok(true)
    }
}

/// One closing session's seal and the drain its members send with it.
struct CrowdSeal {
    filter: Vec<u8>,
    submission: CertificateSubmission,
    /// Its frames 1 to 3; GLOBAL executed frame 1 only.
    drain: Vec<CanonicalHeader>,
}

/// A GLOBAL archive leader and `n` closing sessions. Each session's frame 1
/// GLOBAL executed at frame 3; its frames 2 and 3 missed their window; a
/// request at GLOBAL frame 4 closes each, and each seal at frame 3 brings
/// frames 2 and 3 as its drain. The leader proposes GLOBAL frame
/// [`CROWD_FRAME`] with the engine manager validating, as an archive does.
struct CrowdRig {
    _fixture: Fixture,
    manager: Arc<quil_execution::ExecutionEngineManager>,
    collector: Arc<quil_engine::message_collector::MessageCollector>,
    leader: quil_engine::leader_provider::GlobalLeaderProvider,
    /// Identity of stored GLOBAL frame [`CROWD_FRAME`] - 1.
    parent: Vec<u8>,
    seals: Vec<CrowdSeal>,
}

impl CrowdRig {
    fn new(n: usize) -> Self {
        Self::with_frames(n, 3, 1)
    }

    /// As [`CrowdRig::new`], with each session's frames 1 to `last`, each
    /// seal at `last` draining all of them, and GLOBAL having executed frames
    /// 1 to `executed` (from frame 2 as in their lockstep windows).
    fn with_frames(n: usize, last: u64, executed: u64) -> Self {
        let keys = keys();
        let sources: Vec<Session> = (0..n)
            .map(|i| session(&keys, vec![0x70 + i as u8; 32]))
            .collect();
        let fixture = Fixture::new(&sources[0]);
        let intrinsic = fixture.intrinsic();
        handoff::set_presence_report_frame_for_thread(Some(0));
        for source in &sources {
            handoff::initialize(&fixture.state, 2, source).unwrap();
        }
        commit(&fixture.state, 2);
        let mut frames = Vec::new();
        for source in &sources {
            let mut chain = vec![first_frame(source, &keys)];
            for number in 2..=last {
                let (view, parent_view) = (2 * number + 3, 2 * number + 1);
                let previous = chain.last().unwrap().header.as_ref().unwrap();
                let mut header = FrameHeader {
                    address: source.filter.clone(),
                    frame_number: number,
                    rank: view,
                    difficulty: 1,
                    parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&previous.output)
                        .unwrap()
                        .to_vec(),
                    requests_root: vec![0; 32],
                    state_roots: vec![vec![0; 32]; 4],
                    ..Default::default()
                };
                certify(&mut header, source, &keys, parent_view);
                chain.push(AppShardFrame {
                    header: Some(header),
                    ..Default::default()
                });
            }
            intrinsic
                .invoke_step(
                    3,
                    &canonical(&chain[0]).to_canonical_bytes().unwrap(),
                    &fixture.state,
                )
                .unwrap();
            if executed > 1 {
                let tip = canonical(&chain[executed as usize - 1]);
                handoff::record_session_tip(
                    &fixture.state,
                    3,
                    &source.id().unwrap(),
                    &Checkpoint {
                        frame: executed,
                        view: tip.rank,
                        digest: quil_crypto::poseidon::hash_bytes_to_32(&tip.output).unwrap(),
                        state_roots: [[0; 32]; 4],
                        history_root: [0; 32],
                    },
                )
                .unwrap();
            }
            frames.push(chain);
        }
        commit(&fixture.state, 3);
        // One membership request per session: the sessions' shards belong to
        // different applications, which one transition cannot span.
        let next_keys = self::keys();
        let requests: Vec<_> = sources
            .iter()
            .map(|source| {
                handoff::schedule(
                    &fixture.state,
                    4,
                    vec![source.filter.clone()],
                    vec![DesiredCommittee {
                        filter: source.filter.clone(),
                        members: session(&next_keys, source.filter.clone()).members,
                    }],
                )
                .unwrap()
            })
            .collect();
        commit(&fixture.state, 4);
        let seals = sources
            .iter()
            .zip(&frames)
            .zip(&requests)
            .map(|((source, chain), request)| {
                let sealed = canonical(&chain[last as usize - 1]);
                let seal = Seal {
                    request: request.id().unwrap(),
                    session: source.id().unwrap(),
                    view: 2 * last + 5,
                    checkpoint: Checkpoint {
                        frame: last,
                        view: 2 * last + 3,
                        digest: quil_crypto::poseidon::hash_bytes_to_32(&sealed.output).unwrap(),
                        state_roots: [[0; 32]; 4],
                        history_root: [0x66; 32],
                    },
                };
                CrowdSeal {
                    filter: source.filter.clone(),
                    submission: CertificateSubmission {
                        certificate: sign(source, &keys, 2 * last + 5, 2 * last + 3, seal.digest()),
                        seal,
                    },
                    drain: chain.iter().map(canonical).collect(),
                }
            })
            .collect();
        handoff::set_seal_drain_frame_for_thread(Some(CROWD_FRAME));
        let ArchiveLeader {
            manager,
            collector,
            leader,
            parent,
        } = ArchiveLeader::new(&fixture);
        Self {
            _fixture: fixture,
            manager,
            collector,
            leader,
            parent,
            seals,
        }
    }

    fn bundle(requests: Vec<Vec<u8>>, timestamp: i64) -> Vec<u8> {
        quil_execution::message_envelope::CanonicalMessageBundle {
            requests: requests
                .into_iter()
                .map(|inner_bytes| {
                    Some(quil_execution::message_envelope::CanonicalMessageRequest {
                        inner_type_prefix: handoff::TYPE_COMMITTEE_HANDOFF,
                        inner_bytes,
                    })
                })
                .collect(),
            timestamp,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    fn sealed(submission: &CertificateSubmission, drain: Vec<Vec<u8>>) -> Vec<u8> {
        handoff::SealSubmission {
            submission: submission.clone(),
            drain,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// A closing member's copy of seal `seal` whose drain starts at frame
    /// `from` (headers GLOBAL executed are passed over).
    fn member(&self, seal: usize, from: usize, timestamp: i64) -> Vec<u8> {
        let sealed = &self.seals[seal];
        let drain = sealed.drain[from - 1..]
            .iter()
            .map(|header| header.to_canonical_bytes().unwrap())
            .collect();
        Self::bundle(vec![Self::sealed(&sealed.submission, drain)], timestamp)
    }

    /// Two members' copies of seal `seal`, both valid, gossiped at `rank`:
    /// one draining frames 2 and 3, a later one 1 to 3, which reaches as far
    /// with one header more and so is the one that rides. (Copies differing
    /// only by timestamp are one message to the mempool.)
    fn gossip_members(&self, seal: usize, rank: u64) -> Vec<Vec<u8>> {
        let copies = vec![self.member(seal, 2, 10), self.member(seal, 1, 11)];
        for copy in &copies {
            assert!(
                self.collector.add_message(rank, copy.clone()),
                "SETUP: the mempool must take a member's copy"
            );
        }
        copies
    }

    /// A header of seal `seal`'s shard numbered `frame_number`, nothing else set.
    fn junk_header(&self, seal: usize, frame_number: u64) -> Vec<u8> {
        CanonicalHeader {
            address: self.seals[seal].filter.clone(),
            frame_number,
            ..Default::default()
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// What any peer makes of a member's gossiped copy: the same submission
    /// and drain with one more header, numbered one past the checkpoint.
    fn extended(&self, seal: usize, timestamp: i64) -> Vec<u8> {
        let sealed = &self.seals[seal];
        let mut drain: Vec<_> = sealed
            .drain
            .iter()
            .map(|header| header.to_canonical_bytes().unwrap())
            .collect();
        drain.push(self.junk_header(seal, 4));
        Self::bundle(vec![Self::sealed(&sealed.submission, drain)], timestamp)
    }

    /// What any peer makes of a member's gossiped copy, its certificate
    /// included: one more header, numbered 0 (GLOBAL executed frame 1, so it
    /// is passed over), and the last header altered. The copy claims the
    /// members' reach with more headers than any of theirs, and validation
    /// checks the certificate before it refuses the altered header.
    fn padded(&self, seal: usize, timestamp: i64) -> Vec<u8> {
        let sealed = &self.seals[seal];
        let mut headers = sealed.drain.clone();
        headers.last_mut().unwrap().spends = vec![timestamp as u8];
        let drain = std::iter::once(self.junk_header(seal, 0))
            .chain(
                headers
                    .iter()
                    .map(|header| header.to_canonical_bytes().unwrap()),
            )
            .collect();
        Self::bundle(vec![Self::sealed(&sealed.submission, drain)], timestamp)
    }

    /// A copy of each of `seals` made from their request and session alone:
    /// a certificate nobody signed and one header numbered `reach`, all in
    /// one bundle.
    fn forged(&self, seals: &[usize], reach: u64, timestamp: i64) -> Vec<u8> {
        let requests = seals
            .iter()
            .map(|&seal| {
                let submission = CertificateSubmission {
                    seal: self.seals[seal].submission.seal.clone(),
                    certificate: vec![0xee; 64],
                };
                Self::sealed(&submission, vec![self.junk_header(seal, reach)])
            })
            .collect();
        Self::bundle(requests, timestamp)
    }

    /// A member's copy of seal `seal` with a certificate nobody signed in
    /// place of the members' and one more header, numbered 0 (GLOBAL
    /// executed frame 1, so it is passed over): it claims the members' reach
    /// with more headers than any of theirs, every header it carries passes,
    /// and validation refuses it on its certificate.
    fn unsigned(&self, seal: usize, timestamp: i64) -> Vec<u8> {
        let sealed = &self.seals[seal];
        let submission = CertificateSubmission {
            seal: sealed.submission.seal.clone(),
            certificate: vec![0xee; 64],
        };
        let drain = std::iter::once(self.junk_header(seal, 0))
            .chain(
                sealed
                    .drain
                    .iter()
                    .map(|header| header.to_canonical_bytes().unwrap()),
            )
            .collect();
        Self::bundle(vec![Self::sealed(&submission, drain)], timestamp)
    }

    fn validate(&self, bundle: &[u8]) -> Result<()> {
        self.manager
            .validate_message(CROWD_FRAME, &quil_execution::domains::GLOBAL, bundle)
    }

    /// Members' copies pass the leader's validation and `forged` does not, so
    /// a seal missing from a proposal is the choice's doing.
    fn check_setup(&self, members: &[Vec<u8>], forged: &[&[u8]]) {
        for copy in members {
            if let Err(error) = self.validate(copy) {
                panic!("SETUP: GLOBAL frame {CROWD_FRAME} must admit a member's copy: {error}");
            }
        }
        for copy in forged {
            assert!(
                self.validate(copy).is_err(),
                "UNEXPECTED: GLOBAL frame {CROWD_FRAME} admitted a forged copy"
            );
        }
    }

    /// The canonical bundles this leader's proposal of [`CROWD_FRAME`] at
    /// `rank` carries.
    fn propose(&self, rank: u64) -> Vec<Vec<u8>> {
        propose(&self.leader, &self.parent, rank)
    }
}

/// A GLOBAL archive leader over a fixture's state and clock, proposing
/// [`CROWD_FRAME`] with the engine manager validating, as an archive does.
struct ArchiveLeader {
    manager: Arc<quil_execution::ExecutionEngineManager>,
    collector: Arc<quil_engine::message_collector::MessageCollector>,
    leader: quil_engine::leader_provider::GlobalLeaderProvider,
    /// Identity of stored GLOBAL frame [`CROWD_FRAME`] - 1.
    parent: Vec<u8>,
}

impl ArchiveLeader {
    fn new(fixture: &Fixture) -> Self {
        let crypto = quil_execution::testing::NoopExecutionCrypto::new();
        let manager = Arc::new(quil_execution::ExecutionEngineManager::new(
            fixture.inclusion.clone(),
            crypto.key_manager,
            fixture.state.crdt().clone(),
            crypto.circuit_compiler,
            fixture.clock.clone(),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            true,
        ));
        manager
            .install_global_frame_header_deps(
                fixture.registry.clone(),
                Arc::new(ZeroRewards),
                Arc::new(quil_crypto::FalconKeyConstructor),
                fixture.inclusion.clone(),
                fixture.prover.clone(),
            )
            .unwrap();
        // The parent the leader builds on, as its materializer recorded it.
        let parent_output = vec![0x55; 516];
        store_global_frame(fixture, CROWD_FRAME - 1, &parent_output);
        fixture
            .state
            .crdt()
            .record_prover_root(CROWD_FRAME - 1, vec![0x77; 32]);
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let address = quil_crypto::poseidon::hash_bytes_to_32(signer.public_key())
            .unwrap()
            .to_vec();
        let registry = Arc::new(TestProverRegistry::with_provers(vec![ProverInfo {
            address: address.clone(),
            public_key: signer.public_key().to_vec(),
            status: ProverStatus::Active,
            kick_frame_number: 0,
            allocations: Vec::new(),
            available_storage: 0,
            seniority: 1,
            delegate_address: Vec::new(),
        }]));
        // An archive's collector feeds GLOBAL proposals: it verifies what it
        // holds, as the node wires it.
        let collector = Arc::new(quil_engine::message_collector::MessageCollector::new());
        let current = quil_engine::current_frame::CurrentFrame::new();
        current.observe(CROWD_FRAME - 1);
        collector.set_shard_frame_verifier_with_provenance(
            quil_engine::execution_deferral::collector_verifier(
                manager.clone(),
                current,
                fixture.state.crdt().clone(),
                Arc::new(quil_engine::execution_deferral::CollectorDeferrals::default()),
            ),
        );
        collector.set_certificate_committees(quil_engine::message_collector::session_committees(
            fixture.state.crdt().clone(),
        ));
        let leader = quil_engine::leader_provider::GlobalLeaderProvider::new(
            registry,
            Arc::new(CrowdFrameProver),
            Arc::new(quil_engine::difficulty::AsertDifficultyAdjuster::new(
                0, 0, 100,
            )),
            fixture.clock.clone(),
            collector.clone(),
            address,
            signer.public_key().to_vec(),
            signer,
            Arc::new(quil_tries::ShaInclusionProver),
            Some(manager.clone()),
            Some(fixture.state.crdt().clone()),
        );
        Self {
            manager,
            collector,
            leader,
            parent: quil_crypto::poseidon::hash_bytes_to_32(&parent_output)
                .unwrap()
                .to_vec(),
        }
    }
}

/// The canonical bundles `leader`'s proposal of [`CROWD_FRAME`] on `parent`
/// at `rank` carries.
fn propose(
    leader: &quil_engine::leader_provider::GlobalLeaderProvider,
    parent: &[u8],
    rank: u64,
) -> Vec<Vec<u8>> {
    use quil_consensus::leader_provider::LeaderProvider as _;
    let state = leader
        .prove_next_state(rank, &[], CROWD_FRAME - 1, &parent.to_vec())
        .unwrap_or_else(|error| {
            panic!("SETUP: the leader must propose GLOBAL frame {CROWD_FRAME}: {error}")
        });
    assert_eq!(state.state.frame_number, CROWD_FRAME);
    state
        .state
        .messages
        .iter()
        .map(|bundle| {
            quil_engine::consensus_wire::proto_message_bundle_to_canonical_bytes_at(
                bundle,
                Some(CROWD_FRAME),
            )
            .unwrap()
        })
        .collect()
}

impl Drop for CrowdRig {
    fn drop(&mut self) {
        handoff::set_seal_recovery_frame_for_thread(None);
        handoff::set_seal_drain_frame_for_thread(None);
        handoff::set_presence_report_frame_for_thread(None);
    }
}

/// How many of `members` (one seal's copies) `proposal` carries.
fn carried(proposal: &[Vec<u8>], members: &[Vec<u8>]) -> usize {
    proposal
        .iter()
        .filter(|bundle| members.contains(bundle))
        .count()
}

/// Every seal whose members' copies are in `members` rides `proposals`.
fn assert_seals_ride(proposals: &[Vec<Vec<u8>>], members: &[Vec<Vec<u8>>], what: &str) {
    let missing: Vec<String> = proposals
        .iter()
        .enumerate()
        .flat_map(|(n, proposal)| {
            members
                .iter()
                .enumerate()
                .filter(|(_, copies)| carried(proposal, copies) == 0)
                .map(move |(seal, _)| format!("proposal {} seal {seal}", n + 1))
        })
        .collect();
    assert!(
        missing.is_empty(),
        "CROWDED: GLOBAL frame {CROWD_FRAME}'s proposals carry no copy of a seal whose \
         members' copies validate, after {what} reached the mempool: the leader chose the \
         forged copy before validating any, validation refused it and the members' copies \
         stayed back. {} of {} seal slots missed: {missing:?}",
        missing.len(),
        proposals.len() * members.len()
    );
}

/// Members' copies of a seal alone in the mempool: exactly one rides, the
/// one reaching furthest with the most headers.
#[test]
fn seal_crowding_control_one_members_copy_rides() {
    let rig = CrowdRig::new(1);
    let members = rig.gossip_members(0, 1);
    rig.check_setup(&members, &[]);
    let proposal = rig.propose(1);
    assert_eq!(
        carried(&proposal, &members),
        1,
        "SETUP: one member's copy must ride, got {} of {} bundles",
        carried(&proposal, &members),
        proposal.len()
    );
    assert!(
        proposal.contains(&members[1]),
        "SETUP: the member's copy with the most headers must ride"
    );
}

/// A later copy reaching no further than the members' (its last header
/// altered) does not change which copy rides: the choice is by reach.
#[test]
fn seal_crowding_control_a_copy_reaching_no_further_leaves_the_members_copy() {
    let rig = CrowdRig::new(1);
    let members = rig.gossip_members(0, 1);
    let mut altered = rig.seals[0].drain.clone();
    altered[2].spends = vec![1, 2, 3];
    let equal = CrowdRig::bundle(
        vec![CrowdRig::sealed(
            &rig.seals[0].submission,
            altered
                .iter()
                .map(|header| header.to_canonical_bytes().unwrap())
                .collect(),
        )],
        12,
    );
    rig.check_setup(&members, &[&equal]);
    assert!(rig.collector.add_message(1, equal.clone()));
    let proposal = rig.propose(1);
    assert!(!proposal.contains(&equal));
    assert_eq!(
        carried(&proposal, &members),
        1,
        "SETUP: a copy reaching no further must leave a member's copy riding"
    );
}

/// A member's copy with one more header, numbered one past the checkpoint,
/// reaches further than every member's own copy.
#[test]
fn seal_crowding_a_members_copy_with_one_more_header_keeps_the_seal_out() {
    let rig = CrowdRig::new(1);
    let members = rig.gossip_members(0, 1);
    let extended = rig.extended(0, 12);
    rig.check_setup(&members, &[&extended]);
    assert!(rig.collector.add_message(1, extended.clone()));
    let proposal = rig.propose(1);
    assert!(
        !proposal.contains(&extended),
        "UNEXPECTED: the forged copy rode"
    );
    assert_seals_ride(
        &[proposal],
        &[members],
        "a member's copy with one header numbered past the checkpoint",
    );
}

/// A drain whose numbers cannot pass is refused on them, before any header
/// or certificate it carries is verified: a member's copy with one more
/// header, numbered past the checkpoint, is refused as running past it, not
/// on that header's missing certificate after the others were verified.
#[test]
fn a_drain_numbered_past_the_checkpoint_is_refused_before_any_header_is_verified() {
    let rig = CrowdRig::new(1);
    let refusal = rig.validate(&rig.extended(0, 12)).unwrap_err().to_string();
    assert!(
        refusal.contains("headers run past the sealed checkpoint"),
        "VERIFIED FIRST: GLOBAL frame {CROWD_FRAME} verified drain headers before refusing \
         a drain numbered past the checkpoint: {refusal}"
    );
}

/// No valid certificate is needed: a member's gossiped copy with its
/// certificate replaced, refused only on that certificate.
#[test]
fn seal_crowding_a_copy_with_no_valid_certificate_keeps_the_seal_out() {
    let rig = CrowdRig::new(1);
    let members = rig.gossip_members(0, 1);
    let forged = rig.unsigned(0, 12);
    rig.check_setup(&members, &[&forged]);
    let refusal = rig.validate(&forged).unwrap_err().to_string();
    assert!(
        refusal.contains("invalid source finalization certificate"),
        "SETUP: the copy must be refused on its certificate: {refusal}"
    );
    assert!(rig.collector.add_message(1, forged.clone()));
    let proposal = rig.propose(1);
    assert!(
        !proposal.contains(&forged),
        "UNEXPECTED: the forged copy rode"
    );
    assert_seals_ride(
        &[proposal],
        &[members],
        "a member's copy with an unsigned certificate and one more header",
    );
}

/// Three forged copies sent once hold the seal out of three proposals; the
/// leader drops one per proposal. Once they are spent a member's copy rides.
#[test]
fn seal_crowding_forged_copies_sent_once_keep_the_seal_out_of_as_many_proposals() {
    let rig = CrowdRig::new(1);
    let members = rig.gossip_members(0, 1);
    let forged: Vec<_> = (0..3)
        .map(|n| rig.forged(&[0], u64::MAX - n, 12 + n as i64))
        .collect();
    rig.check_setup(
        &members,
        &forged.iter().map(Vec::as_slice).collect::<Vec<_>>(),
    );
    for copy in &forged {
        assert!(rig.collector.add_message(1, copy.clone()));
    }
    let proposals: Vec<_> = (1..=4).map(|rank| rig.propose(rank)).collect();
    assert_eq!(
        carried(&proposals[3], &members),
        1,
        "SETUP: once the forged copies are spent a member's copy must ride"
    );
    assert_seals_ride(&proposals[..3], &[members], "three forged copies sent once");
}

/// One forged bundle naming two seals keeps both out.
#[test]
fn seal_crowding_one_forged_bundle_keeps_every_seal_it_names_out() {
    let rig = CrowdRig::new(2);
    let members: Vec<_> = (0..2).map(|seal| rig.gossip_members(seal, 1)).collect();
    let forged = rig.forged(&[0, 1], u64::MAX, 12);
    rig.check_setup(&members.concat(), &[&forged]);
    assert!(rig.collector.add_message(1, forged.clone()));
    let proposal = rig.propose(1);
    assert!(
        !proposal.contains(&forged),
        "UNEXPECTED: the forged bundle rode"
    );
    assert_seals_ride(&[proposal], &members, "one forged bundle naming both seals");
}

/// A forged copy is validated once, in the proposal that tries it, and
/// leaves the mempool; the seal rides that proposal. The other forged copies
/// wait unvalidated, as the seal rides: an attacker pays a message per
/// validation, and the members' copies stay until GLOBAL records the seal.
#[test]
fn seal_crowding_fix_refused_copies_leave_the_mempool_in_the_proposal_that_tries_them() {
    let rig = CrowdRig::new(1);
    let members = rig.gossip_members(0, 1);
    let forged: Vec<_> = (0..3)
        .map(|n| rig.forged(&[0], u64::MAX - n, 12 + n as i64))
        .collect();
    for copy in &forged {
        assert!(rig.collector.add_message(1, copy.clone()));
    }
    assert_eq!(rig.collector.total_pending(), 5);
    for rank in 1..=3 {
        let proposal = rig.propose(rank);
        assert_eq!(
            carried(&proposal, &members),
            1,
            "REFUSED ONCE: the seal rides"
        );
        assert!(forged.iter().all(|copy| !proposal.contains(copy)));
        assert_eq!(
            rig.collector.total_pending(),
            members.len() + forged.len() - rank as usize,
            "REFUSED ONCE: each proposal refuses one forged copy, which leaves the mempool; \
             the members' stay"
        );
    }
}

/// Forged copies made from a member's gossiped copy, its certificate
/// included, each with more headers than any member's copy and so tried
/// ahead of theirs: the leader validates one, refuses it, and then takes the
/// seal's copies in collection order, so a member's copy rides and the other
/// forged copies are never validated. Uncapped, each forged copy cost a
/// certificate check before a member's copy was reached, and enough of them
/// spent the proposal's validation budget.
#[test]
fn forged_copies_with_a_members_certificate_cost_one_refusal_before_a_members_copy_rides() {
    const FORGED: usize = 8;
    let rig = CrowdRig::new(1);
    let members = rig.gossip_members(0, 1);
    let forged: Vec<_> = (0..FORGED).map(|n| rig.padded(0, 20 + n as i64)).collect();
    rig.check_setup(
        &members,
        &forged.iter().map(Vec::as_slice).collect::<Vec<_>>(),
    );
    for copy in &forged {
        assert!(rig.collector.add_message(1, copy.clone()));
    }
    let proposal = rig.propose(1);
    assert!(
        forged.iter().all(|copy| !proposal.contains(copy)),
        "UNEXPECTED: a forged copy rode"
    );
    assert_eq!(
        carried(&proposal, &members),
        1,
        "CROWDED: GLOBAL frame {CROWD_FRAME}'s proposal carries no member's copy"
    );
    let validated = members.len() + FORGED - rig.collector.total_pending();
    assert_eq!(
        validated, 1,
        "VALIDATED AHEAD: GLOBAL frame {CROWD_FRAME}'s leader validated and refused \
         {validated} of {FORGED} forged copies before a member's copy of the seal rode: \
         a copy claiming more headers than the members' is tried first, so each one costs \
         a certificate check ahead of theirs"
    );
}

/// Members whose view of GLOBAL lags send the seal with a partial drain of
/// frames GLOBAL already executed in their lockstep windows (mainnet,
/// 2026-11-05: eight headers ending three below the checkpoint), which GLOBAL
/// refuses. It reaches further than a copy without a drain, so a leader that
/// chooses by reach before validating carries only it, and the seal misses
/// the proposal with no forged copy anywhere.
#[test]
fn a_stale_partial_drain_does_not_crowd_out_a_valid_seal_copy() {
    let rig = CrowdRig::with_frames(1, 11, 11);
    handoff::set_seal_recovery_frame_for_thread(Some(CROWD_FRAME));
    let valid = rig.member(0, 12, 10);
    let stale = CrowdRig::bundle(
        vec![CrowdRig::sealed(
            &rig.seals[0].submission,
            rig.seals[0].drain[..handoff::MAX_DRAIN_HEADERS]
                .iter()
                .map(|header| header.to_canonical_bytes().unwrap())
                .collect(),
        )],
        11,
    );
    rig.check_setup(std::slice::from_ref(&valid), &[&stale]);
    let refusal = rig.validate(&stale).unwrap_err().to_string();
    assert!(
        refusal.contains(handoff::superseded::PARTIAL_DRAIN_EXECUTED),
        "SETUP: GLOBAL must refuse the stale copy as already executed: {refusal}"
    );
    for copy in [&valid, &stale] {
        assert!(rig.collector.add_message(1, copy.clone()));
    }
    let proposal = rig.propose(1);
    assert!(
        !proposal.contains(&stale),
        "UNEXPECTED: the stale copy rode"
    );
    assert!(
        proposal.contains(&valid),
        "CROWDED: GLOBAL frame {CROWD_FRAME}'s proposal carries no copy of the seal: \
         the leader chose a lagging member's stale partial drain over the valid copy \
         without a drain, validation refused it and the valid copy stayed back"
    );
}

/// An archive whose GLOBAL execution trails its stored head verifies a frame
/// against executed state, which does not hold the session a later GLOBAL
/// frame authorized. A frame anchored past executed state that names its
/// shard's next generation waits for execution to reach its anchor instead
/// of being refused, and is admitted once it does; a frame naming any other
/// generation, or that no session authorizes by then, is refused.
#[test]
fn a_frame_anchored_past_executed_global_state_waits_for_execution() {
    use quil_engine::archive_ingest::FrameCheck;
    let keys = keys();
    let authorized = session(&keys, vec![0x63; 32]);
    let unauthorized = session(&keys, vec![0x64; 32]);
    let fixture = Fixture::new(&authorized);
    // GLOBAL frame 2 is stored; execution is at frame 1.
    let anchor_output = vec![0x42; 32];
    store_global_frame(&fixture, 2, &anchor_output);
    let frame = anchored_first_frame(&authorized, &keys, 2, &anchor_output);
    let stranger = anchored_first_frame(&unauthorized, &keys, 2, &anchor_output);
    let far = anchored_first_frame(
        &Session {
            generation: 9,
            ..authorized.clone()
        },
        &keys,
        2,
        &anchor_output,
    );
    let archive = fixture.archive();
    let verifier = archive.verifier();
    assert_eq!(
        verifier.check(&frame),
        FrameCheck::AwaitExecution {
            anchor: 2,
            executed: 1
        }
    );
    assert_eq!(
        verifier.check(&stranger),
        FrameCheck::AwaitExecution {
            anchor: 2,
            executed: 1
        },
        "unknown until GLOBAL frame 2 executes"
    );
    assert_eq!(
        verifier.check(&far),
        FrameCheck::Refused,
        "not the shard's next generation, which GLOBAL frames not yet executed could authorize"
    );

    // GLOBAL frame 2 executes and authorizes the session.
    handoff::initialize(&fixture.state, 2, &authorized).unwrap();
    commit(&fixture.state, 2);
    assert_eq!(
        verifier.check(&frame),
        FrameCheck::Admit { certified: true }
    );
    assert_eq!(
        verifier.check(&stranger),
        FrameCheck::Refused,
        "still unauthorized once execution reached its anchor"
    );
}

/// A forged header naming a shard's next generation and anchored past
/// executed GLOBAL state waits for execution, through ingest as through the
/// gap fetch, but cannot hold back the GLOBAL frame that needs the shard's
/// real frame at its height: that frame is asked for at once. A forged header
/// naming any other generation is refused, so it does not wait.
#[tokio::test(flavor = "multi_thread")]
async fn a_forged_frame_waiting_for_execution_does_not_hold_back_global_execution() {
    let keys = keys();
    let authorized = session(&keys, vec![0x65; 32]);
    let fixture = Fixture::new(&authorized);
    handoff::initialize(&fixture.state, 2, &authorized).unwrap();
    commit(&fixture.state, 2);
    // GLOBAL frame 3 is stored; execution is at frame 2.
    let anchor_output = vec![0x43; 32];
    store_global_frame(&fixture, 3, &anchor_output);
    let (gap_tx, mut gap_rx) = tokio::sync::mpsc::channel(64);
    let (prefetch_tx, mut prefetch_rx) = tokio::sync::mpsc::channel(64);
    let mut archive = fixture
        .archive()
        .with_gap_fetch(gap_tx)
        .with_prefetch(prefetch_tx)
        .sequenced();
    let drain = |rx: &mut tokio::sync::mpsc::Receiver<(Vec<u8>, u64)>| {
        let mut frames = Vec::new();
        while let Ok((_, number)) = rx.try_recv() {
            frames.push(number);
        }
        frames
    };
    // The archive holds the shard's first frame.
    let first = first_frame(&authorized, &keys);
    archive.ingest(&prost::Message::encode_to_vec(&first));
    assert!(archive.materialize_through(&authorized.filter, 1).unwrap());
    assert_eq!(fixture.cursor(&authorized.filter), 1);
    drain(&mut gap_rx);
    drain(&mut prefetch_rx);
    let parent = quil_crypto::poseidon::hash_bytes_to_32(&first.header.as_ref().unwrap().output)
        .unwrap()
        .to_vec();

    // A forged frame 2 names generation 2, which no GLOBAL frame executed so
    // far authorized; it is anchored to GLOBAL frame 3.
    let successor = Session {
        generation: 2,
        ..authorized.clone()
    };
    let forged = anchored_frame(
        &successor,
        &keys,
        2,
        7,
        5,
        parent.clone(),
        3,
        &anchor_output,
    );
    archive.ingest(&prost::Message::encode_to_vec(&forged));
    assert_eq!(
        archive.prefetch_through(&authorized.filter, 2).unwrap(),
        0,
        "the forged frame waits"
    );
    assert!(drain(&mut prefetch_rx).is_empty());
    assert!(!archive.materialize_through(&authorized.filter, 2).unwrap());
    assert_eq!(
        drain(&mut gap_rx),
        vec![2],
        "the GLOBAL frame waiting for frame 2 asks for it at once"
    );

    // The gap fetch does not count a frame that waits as recovered.
    let ingest = std::sync::Mutex::new(archive);
    let verifier = ingest.lock().unwrap().verifier();
    assert_eq!(
        quil_engine::archive_ingest::admit_fetched(
            &ingest,
            &verifier,
            &authorized.filter,
            vec![forged]
        ),
        quil_engine::archive_ingest::FetchedFrames::AwaitsExecution {
            anchor: 3,
            executed: 2
        }
    );
    let mut archive = ingest.into_inner().unwrap();

    // A forged frame 3 naming generation 9 is refused, not parked.
    let far = Session {
        generation: 9,
        ..authorized.clone()
    };
    let refused = anchored_frame(&far, &keys, 3, 9, 7, vec![0x77; 32], 3, &anchor_output);
    archive.ingest(&prost::Message::encode_to_vec(&refused));
    archive.prefetch_through(&authorized.filter, 3).unwrap();
    assert_eq!(
        drain(&mut prefetch_rx),
        vec![3],
        "asked for as any missing frame"
    );
}

/// A shard leader's header difficulty is bound into the certified output, but
/// no voter compares it with GLOBAL's: one below 10,000 prices issuance with
/// no square root, about 32 times as much at a 1 TiB world. And GLOBAL
/// executes a certified header again whenever a GLOBAL frame includes it.
/// From the anchored issuance epoch GLOBAL prices the header at the
/// difficulty of the GLOBAL frame it anchors to and credits each frame of a
/// session once; before it, both stay as they were.
#[test]
fn global_prices_a_header_at_its_anchor_and_credits_each_frame_once() {
    let keys = keys();
    let source = session(&keys, vec![0x67; 32]);
    let anchor_output = vec![0x45; 32];
    // The leader wrote difficulty 1 into the header; its GLOBAL anchor,
    // frame 2, has 160,000.
    let frame = anchored_first_frame(&source, &keys, 2, &anchor_output);
    let mut op = canonical(&frame);
    op.global_frame_number = 2;
    assert_eq!(op.difficulty, 1);
    let wire = op.to_canonical_bytes().unwrap();
    // GLOBAL frames 3 and 4 both include the header.
    let priced = |epoch: u64| {
        quil_types::consensus::set_anchored_issuance_epoch_for_thread(Some(epoch));
        let fixture = Fixture::new(&source);
        handoff::initialize(&fixture.state, 2, &source).unwrap();
        commit(&fixture.state, 2);
        store_global_frame_at(&fixture, 2, &anchor_output, 160_000);
        let probe = Arc::new(DifficultyProbe::default());
        let intrinsic = fixture.intrinsic_with(probe.clone());
        for number in [3, 4] {
            intrinsic
                .invoke_step(number, &wire, &fixture.state)
                .unwrap();
            commit(&fixture.state, number);
        }
        quil_types::consensus::set_anchored_issuance_epoch_for_thread(None);
        let difficulties = probe.0.lock().unwrap().clone();
        difficulties
    };
    assert_eq!(
        priced(u64::MAX),
        vec![1, 1],
        "before the epoch: the leader's difficulty, credited in every GLOBAL frame"
    );
    assert_eq!(
        priced(0),
        vec![160_000],
        "from the epoch: the anchor's difficulty, credited once"
    );
}

/// GLOBAL can execute a session's frame one GLOBAL frame after the frame's
/// successor. The anchored issuance rules credit nothing at or below the
/// session's executed tip, so that frame earned its signers nothing, though
/// GLOBAL never credited it. From the late header credit epoch GLOBAL credits
/// it once; a frame it executes again stays uncredited.
#[test]
fn a_header_executed_after_its_successor_is_credited_once() {
    let keys = keys();
    let source = session(&keys, vec![0x68; 32]);
    let anchor_output = vec![0x46; 32];
    // Frames 1-3 at views 5, 7, 9, each extending the last, all anchored to
    // GLOBAL frame 2.
    let mut frames = vec![anchored_first_frame(&source, &keys, 2, &anchor_output)];
    for (number, view, parent_view) in [(2u64, 7u64, 5u64), (3, 9, 7)] {
        let previous = frames.last().unwrap().header.as_ref().unwrap();
        let parent = quil_crypto::poseidon::hash_bytes_to_32(&previous.output)
            .unwrap()
            .to_vec();
        frames.push(anchored_frame(
            &source,
            &keys,
            number,
            view,
            parent_view,
            parent,
            2,
            &anchor_output,
        ));
    }
    let wire = |frame: &AppShardFrame| {
        let mut op = canonical(frame);
        op.global_frame_number = 2;
        op.to_canonical_bytes().unwrap()
    };
    // GLOBAL frames 3-7 execute frames 1, 3 and 2, then 2 and 3 again.
    let credited = |late_epoch: u64| {
        quil_types::consensus::set_anchored_issuance_epoch_for_thread(Some(0));
        quil_types::consensus::set_late_header_credit_epoch_for_thread(Some(late_epoch));
        let fixture = Fixture::new(&source);
        handoff::initialize(&fixture.state, 2, &source).unwrap();
        commit(&fixture.state, 2);
        store_global_frame_at(&fixture, 2, &anchor_output, 160_000);
        let probe = Arc::new(DifficultyProbe::default());
        let intrinsic = fixture.intrinsic_with(probe.clone());
        for (number, index) in [(3u64, 0usize), (4, 2), (5, 1), (6, 1), (7, 2)] {
            intrinsic
                .invoke_step(number, &wire(&frames[index]), &fixture.state)
                .unwrap();
            commit(&fixture.state, number);
        }
        eprintln!("late header executed: frame 2 after frame 3, then both again");
        let credited = probe.0.lock().unwrap().len();
        quil_types::consensus::set_late_header_credit_epoch_for_thread(None);
        quil_types::consensus::set_anchored_issuance_epoch_for_thread(None);
        credited
    };
    assert_eq!(
        credited(u64::MAX),
        2,
        "before_epoch_changed: before the epoch only frames 1 and 3 are credited"
    );
    assert_eq!(
        credited(0),
        3,
        "late_header_not_credited: from the epoch frame 2 is credited too, once"
    );
}

/// State root lists no honest leader makes: none, a wrong count, a wrong
/// length.
fn malformed_state_roots() -> [Vec<Vec<u8>>; 5] {
    [
        Vec::new(),
        vec![vec![0; 32]; 3],
        vec![vec![0; 32]; 5],
        vec![vec![0; 64]; 4],
        vec![vec![0; 32], vec![0; 32], vec![0; 32], vec![0; 31]],
    ]
}

/// What GLOBAL did with one certified header whose state roots are malformed,
/// carried by every GLOBAL frame of its anchor's window.
struct RootsRun {
    /// The GLOBAL frames whose validation accepted it.
    validated: Vec<u64>,
    /// The GLOBAL frames that raised its signers' balances.
    credited: Vec<u64>,
    /// The session's executed tip after them.
    tip: Option<u64>,
    /// Whether the first GLOBAL frame past the window accepted it.
    past_window: bool,
    /// Whether GLOBAL then executed and credited its well-formed successor.
    successor: bool,
}

/// Execute a header carrying `state_roots` under the rules mainnet runs, with
/// the strict validation epoch at `strict`. `with_tip`: it is frame 2, after a
/// well-formed frame 1; otherwise it is its session's first.
fn run_malformed_roots(state_roots: &[Vec<u8>], with_tip: bool, strict: u64) -> RootsRun {
    quil_types::consensus::set_required_anchor_epoch_for_thread(Some(0));
    quil_types::consensus::set_anchored_issuance_epoch_for_thread(Some(0));
    quil_types::consensus::set_late_header_credit_epoch_for_thread(Some(0));
    quil_types::consensus::set_strict_validation_epoch_for_thread(Some(strict));
    let keys = keys();
    let source = session(&keys, vec![0x69; 32]);
    let anchor_output = vec![0x47; 32];
    let fixture = Fixture::new(&source);
    handoff::initialize(&fixture.state, 2, &source).unwrap();
    commit(&fixture.state, 2);
    store_global_frame_at(&fixture, 2, &anchor_output, 160_000);
    store_global_frame_at(&fixture, 15, &anchor_output, 160_000);
    let intrinsic = fixture.intrinsic_with(Arc::new(FixedRewards));
    let digest = |frame: &AppShardFrame| {
        quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output)
            .unwrap()
            .to_vec()
    };
    let wire = |frame: &AppShardFrame| canonical_anchored(frame).to_canonical_bytes().unwrap();
    let balance = || -> BigInt {
        source
            .members
            .iter()
            .map(|key| {
                let address = quil_crypto::poseidon::hash_bytes_to_32(key).unwrap();
                quil_execution::global_intrinsic::prover_shard_update::read_reward_balance_for(
                    fixture.state.crdt(),
                    &address,
                )
                .unwrap()
            })
            .sum()
    };
    // Whether GLOBAL frame `number` executed `wire`, as a leader's frame does:
    // a refused operation writes nothing and the frame goes on.
    let execute = |number: u64, wire: &[u8]| {
        let checkpoint = fixture.state.changeset_len();
        let executed = match intrinsic.invoke_step(number, wire, &fixture.state) {
            Ok(_) => true,
            Err(error) => {
                assert!(
                    matches!(&error, quil_types::error::QuilError::InvalidArgument(_)),
                    "refused by its own content, not a local gap: {error}"
                );
                assert_eq!(
                    fixture.state.changeset_len(),
                    checkpoint,
                    "a refused header writes nothing"
                );
                false
            }
        };
        commit(&fixture.state, number);
        executed
    };

    let mut first_carrier = 3;
    let (mut number, mut view, mut parent_view) = (1, 5, 0);
    let mut parent = source.genesis.to_vec();
    if with_tip {
        let first = anchored_first_frame(&source, &keys, 2, &anchor_output);
        assert!(execute(3, &wire(&first)));
        first_carrier = 4;
        (number, view, parent_view) = (2, 7, 5);
        parent = digest(&first);
    }
    let malformed = anchored_frame_with_roots(
        &source,
        &keys,
        number,
        view,
        parent_view,
        parent,
        2,
        &anchor_output,
        state_roots.to_vec(),
    );
    let bytes = wire(&malformed);
    let (mut validated, mut credited) = (Vec::new(), Vec::new());
    let mut paid = balance();
    for carrier in first_carrier..=15 {
        if matches!(intrinsic.validate(carrier, &bytes, None, None), Ok(true)) {
            validated.push(carrier);
        }
        execute(carrier, &bytes);
        let now = balance();
        if now > paid {
            credited.push(carrier);
        }
        paid = now;
    }
    let tip = handoff::session_tip(&fixture.state, &source.id().unwrap())
        .unwrap()
        .map(|tip| tip.frame);
    let past_window = execute(16, &bytes);
    let successor = anchored_frame(
        &source,
        &keys,
        number + 1,
        view + 2,
        view,
        digest(&malformed),
        15,
        &anchor_output,
    );
    let successor = execute(17, &wire(&successor)) && balance() > paid;
    quil_types::consensus::set_strict_validation_epoch_for_thread(None);
    quil_types::consensus::set_late_header_credit_epoch_for_thread(None);
    quil_types::consensus::set_anchored_issuance_epoch_for_thread(None);
    quil_types::consensus::set_required_anchor_epoch_for_thread(None);
    RootsRun {
        validated,
        credited,
        tip,
        past_window,
        successor,
    }
}

/// GLOBAL credits a session's frame once because executing it moves the
/// session's executed tip. A header whose state roots are not four of 32 bytes
/// moves no tip, so before the strict validation epoch every GLOBAL frame that
/// carries it credits it again, until its anchor leaves the window.
#[test]
fn before_the_strict_epoch_malformed_state_roots_are_credited_in_every_frame() {
    for state_roots in malformed_state_roots() {
        for (with_tip, carriers) in [(false, 3..=15), (true, 4..=15)] {
            let run = run_malformed_roots(&state_roots, with_tip, u64::MAX);
            let carriers: Vec<u64> = carriers.collect();
            assert_eq!(run.validated, carriers, "ROOTS-OFF-CHANGED: validated");
            assert_eq!(run.credited, carriers, "ROOTS-OFF-CHANGED: credited");
            assert_eq!(run.tip, with_tip.then_some(1));
            assert!(!run.past_window, "the anchor's window ends the credit");
            assert!(run.successor);
        }
    }
}

/// From the strict validation epoch GLOBAL refuses such a header: no frame
/// validates or credits it, the tip stays, and the session's next well-formed
/// frame is executed and credited.
#[test]
fn from_the_strict_epoch_malformed_state_roots_are_never_credited() {
    for state_roots in malformed_state_roots() {
        for with_tip in [false, true] {
            let run = run_malformed_roots(&state_roots, with_tip, 0);
            assert!(
                run.credited.is_empty(),
                "ROOTS-CREDITED-AGAIN: one frame credited in GLOBAL frames {:?}",
                run.credited
            );
            assert!(
                run.validated.is_empty(),
                "ROOTS-VALIDATED: {:?}",
                run.validated
            );
            assert_eq!(run.tip, with_tip.then_some(1));
            assert!(run.successor, "the session goes on past a refused header");
        }
    }
}

/// A sealed session's last headers can miss their lockstep window for good,
/// and GLOBAL accepts a seal only at its executed tip (#699). The seal brings
/// them: GLOBAL checks each against the session and executes it, from the
/// drain frame, before accepting the seal. A gap, a forged or foreign header,
/// or a run not ending at the checkpoint is refused, and before the drain
/// frame so is any drain.
#[test]
fn a_seal_brings_the_drain_headers_global_never_executed() {
    let keys = keys();
    let source = session(&keys, vec![0x62; 32]);
    let fixture = Fixture::new(&source);
    let intrinsic = fixture.intrinsic();
    // Tip advances record their GLOBAL frame from here on.
    handoff::set_presence_report_frame_for_thread(Some(0));
    handoff::initialize(&fixture.state, 2, &source).unwrap();
    commit(&fixture.state, 2);

    // Frames 1–3 at views 5, 7, 9, each extending the last.
    let mut frames = vec![first_frame(&source, &keys)];
    for (number, view, parent_view) in [(2u64, 7u64, 5u64), (3, 9, 7)] {
        let previous = frames.last().unwrap().header.as_ref().unwrap();
        let mut header = FrameHeader {
            address: source.filter.clone(),
            frame_number: number,
            rank: view,
            difficulty: 1,
            parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&previous.output)
                .unwrap()
                .to_vec(),
            requests_root: vec![0; 32],
            state_roots: vec![vec![0; 32]; 4],
            ..Default::default()
        };
        certify(&mut header, &source, &keys, parent_view);
        frames.push(AppShardFrame {
            header: Some(header),
            ..Default::default()
        });
    }
    let wire = |frame: &AppShardFrame| canonical(frame).to_canonical_bytes().unwrap();
    // GLOBAL executed frame 1 only; 2 and 3 missed their window.
    intrinsic
        .invoke_step(3, &wire(&frames[0]), &fixture.state)
        .unwrap();
    commit(&fixture.state, 3);
    assert_eq!(
        handoff::session_tip(&fixture.state, &source.id().unwrap())
            .unwrap()
            .unwrap()
            .frame,
        1
    );
    assert_eq!(
        handoff::session_tip_frame(&fixture.state, &source.id().unwrap()).unwrap(),
        Some(3),
        "the executing GLOBAL frame, not the header's anchor"
    );

    let next_keys = self::keys();
    let request = handoff::schedule(
        &fixture.state,
        4,
        vec![source.filter.clone()],
        vec![DesiredCommittee {
            filter: source.filter.clone(),
            members: session(&next_keys, source.filter.clone()).members,
        }],
    )
    .unwrap();
    commit(&fixture.state, 4);
    let last = canonical(&frames[2]);
    let seal = Seal {
        request: request.id().unwrap(),
        session: source.id().unwrap(),
        view: 11,
        checkpoint: Checkpoint {
            frame: 3,
            view: 9,
            digest: quil_crypto::poseidon::hash_bytes_to_32(&last.output).unwrap(),
            state_roots: [[0; 32]; 4],
            history_root: [0x66; 32],
        },
    };
    let submission = CertificateSubmission {
        certificate: sign(&source, &keys, 11, 9, seal.digest()),
        seal,
    };
    let sealed = |drain: Vec<Vec<u8>>| {
        handoff::SealSubmission {
            submission: submission.clone(),
            drain,
        }
        .to_canonical_bytes()
        .unwrap()
    };
    let refused = |bytes: &[u8], frame: u64, expect: &str| {
        let error = intrinsic
            .invoke_step(frame, bytes, &fixture.state)
            .unwrap_err();
        assert!(
            error.to_string().contains(expect),
            "expected {expect:?}, got {error}"
        );
        assert!(intrinsic.validate(frame, bytes, None, None).is_err());
    };

    // The seal alone waits for frames GLOBAL never executed.
    refused(
        &submission.to_canonical_bytes().unwrap(),
        5,
        "not yet executed",
    );
    // Before the drain frame a drain is refused, as an older build would.
    handoff::set_seal_drain_frame_for_thread(Some(6));
    refused(
        &sealed(vec![wire(&frames[1]), wire(&frames[2])]),
        5,
        "not active",
    );

    // Malformed drains, from the drain frame on.
    refused(
        &sealed(vec![wire(&frames[2])]),
        6,
        "gap after the executed tip",
    );
    refused(
        &sealed(vec![wire(&frames[1])]),
        6,
        "do not end at the sealed checkpoint",
    );
    refused(
        &sealed(vec![wire(&frames[0]), wire(&frames[2])]),
        6,
        "not consecutive",
    );
    let mut forged = canonical(&frames[1]);
    forged.spends = vec![1, 2, 3];
    refused(
        &sealed(vec![forged.to_canonical_bytes().unwrap(), wire(&frames[2])]),
        6,
        "",
    );
    let other = session(&keys, vec![0x63; 32]);
    let mut foreign = frames[1].clone();
    foreign.header.as_mut().unwrap().address = other.filter.clone();
    refused(
        &sealed(vec![wire(&foreign), wire(&frames[2])]),
        6,
        "another shard",
    );
    assert_eq!(
        handoff::session_tip(&fixture.state, &source.id().unwrap())
            .unwrap()
            .unwrap()
            .frame,
        1,
        "a refused drain executes nothing"
    );

    // The full drain, an already-executed header included, is accepted.
    let drain = sealed(vec![wire(&frames[0]), wire(&frames[1]), wire(&frames[2])]);
    assert!(intrinsic.validate(6, &drain, None, None).unwrap());
    // Checking it against the execution state stages nothing, the tip's
    // GLOBAL frame included.
    let staged = fixture.state.changeset_len();
    let checked = handoff::SealSubmission {
        submission: submission.clone(),
        drain: vec![wire(&frames[0]), wire(&frames[1]), wire(&frames[2])],
    };
    intrinsic
        .verify_seal_submission(6, &checked, &fixture.state)
        .unwrap();
    assert_eq!(
        fixture.state.changeset_len(),
        staged,
        "a checked drain stages nothing"
    );
    assert_eq!(
        handoff::session_tip_frame(&fixture.state, &source.id().unwrap()).unwrap(),
        Some(3)
    );
    intrinsic.invoke_step(6, &drain, &fixture.state).unwrap();
    commit(&fixture.state, 6);
    let tip = handoff::session_tip(&fixture.state, &source.id().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        (tip.frame, tip.view, tip.digest),
        (3, 9, submission.seal.checkpoint.digest)
    );
    assert_eq!(
        handoff::session_tip_frame(&fixture.state, &source.id().unwrap()).unwrap(),
        Some(6),
        "the executed drain records its GLOBAL frame"
    );
    assert_eq!(
        handoff::head(&fixture.state, &source.filter)
            .unwrap()
            .unwrap()
            .generation,
        2,
        "the seal authorized the successor"
    );
    handoff::set_seal_drain_frame_for_thread(None);
    handoff::set_presence_report_frame_for_thread(None);
}

/// A seal's drain header reports what an executed header does. An attestation
/// of an orphaned block that GLOBAL cannot apply is skipped alone, with its
/// warning: the header's coins are recorded and the seal closes its session.
/// Refusing the seal would keep the shard from its successor, as no drain can
/// leave the header out.
#[test]
fn a_seal_applies_a_drain_header_whose_orphan_attestation_is_refused() {
    use quil_execution::token_intrinsic::{
        coin_blocks, global_accumulator, global_commit,
        shard_accumulator::{BlockAttestation, ShardReport, SubtreeReport},
    };
    use quil_lattice_ct::confidential::relation::membership::{Node, NODE_BYTES};
    use quil_types::execution::ShardPath;

    #[derive(Clone, Default)]
    struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    std::env::set_var("QUIL_ORPHAN_REPLACE_FRAME", "0");
    handoff::set_seal_drain_frame_for_thread(Some(0));
    const APP: [u8; 32] = [7; 32];
    let output = |n: u8| {
        let mut address = [n; 32];
        address[0] = 0b0000_0100;
        address
    };
    let holder: Vec<bool> = "00000100".chars().map(|bit| bit == '1').collect();
    let mut sibling = holder.clone();
    sibling[7] = true;
    let keys = keys();
    let source = session(&keys, quil_forest::encode_shard_bit_path(&APP, &holder));
    let fixture = Fixture::new(&source);
    let intrinsic = fixture.intrinsic();
    handoff::initialize(&fixture.state, 2, &source).unwrap();

    // Three outputs committed to a seven-bit block, which a split to eight
    // bits orphans: the sealed shard holds its records.
    let committed = global_commit::commit_entry(
        &fixture.state,
        2,
        &APP,
        &global_commit::SpendEntry {
            kind: 0x0512,
            tx_id: [1; 32],
            source_frame: 1,
            context: [8; 32],
            root_digest: None,
            consumptions: vec![[1; 32]],
            outputs: vec![output(2), output(3), output(4)],
            escrow_create: None,
            escrow_claim: None,
            fee: 5,
            settlement: None,
        },
        ShardPath::from_bits(&holder[..7]),
    )
    .unwrap();
    assert!(
        matches!(committed, global_commit::Outcome::Committed { .. }),
        "setup: {committed:?}"
    );
    let block = coin_blocks::block_for_address(7, &output(2)).unwrap();
    global_commit::raise_placement_width(&fixture.state, 2, &APP, 8).unwrap();
    global_commit::reconcile_orphans(
        &fixture.state,
        2,
        &APP,
        &[holder.clone(), sibling],
        &[holder[..7].to_vec()],
    )
    .unwrap();
    commit(&fixture.state, 2);
    let orphan_state = || {
        (
            global_commit::orphan(&fixture.state, &APP, block).unwrap(),
            global_commit::block_sequence(&fixture.state, &APP, block).unwrap(),
        )
    };
    let before = orphan_state();
    assert!(
        matches!(before, (Some(orphan), 3) if !orphan.moved),
        "setup: {before:?}"
    );

    // The session's one frame attests a coin more than was committed.
    let root = Node::from_bytes(&[1; NODE_BYTES]).unwrap();
    let mut frame = first_frame(&source, &keys);
    let header = frame.header.as_mut().unwrap();
    header.accumulator = ShardReport {
        context: [8; 32],
        subtrees: vec![SubtreeReport {
            width: 8,
            coins: 1,
            root: root.clone(),
        }],
        attestations: vec![BlockAttestation {
            block,
            coins: 4,
            escrows: 0,
        }],
    }
    .encode()
    .unwrap();
    certify(header, &source, &keys, 0);
    let mut drained = canonical(&frame);
    drained.accumulator = frame.header.as_ref().unwrap().accumulator.clone();

    let request = handoff::schedule(
        &fixture.state,
        4,
        vec![source.filter.clone()],
        vec![DesiredCommittee {
            filter: source.filter.clone(),
            members: session(&self::keys(), source.filter.clone()).members,
        }],
    )
    .unwrap();
    commit(&fixture.state, 4);
    let seal = Seal {
        request: request.id().unwrap(),
        session: source.id().unwrap(),
        view: 7,
        checkpoint: Checkpoint {
            frame: 1,
            view: 5,
            digest: quil_crypto::poseidon::hash_bytes_to_32(&drained.output).unwrap(),
            state_roots: [[0; 32]; 4],
            history_root: [0x66; 32],
        },
    };
    let sealed = handoff::SealSubmission {
        submission: CertificateSubmission {
            certificate: sign(&source, &keys, 7, 5, seal.digest()),
            seal,
        },
        drain: vec![drained.to_canonical_bytes().unwrap()],
    }
    .to_canonical_bytes()
    .unwrap();

    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let executed = tracing::subscriber::with_default(subscriber, || {
        intrinsic.invoke_step(6, &sealed, &fixture.state)
    });
    if let Err(error) = executed {
        panic!("SEAL REFUSED for its drain header's attestation: {error}");
    }
    commit(&fixture.state, 6);

    let tip = handoff::session_tip(&fixture.state, &source.id().unwrap()).unwrap();
    assert_eq!(tip.map(|tip| tip.frame), Some(1), "the header is executed");
    assert_eq!(
        handoff::head(&fixture.state, &source.filter)
            .unwrap()
            .unwrap()
            .generation,
        2,
        "the seal authorized the successor"
    );
    assert_eq!(
        global_accumulator::subtrees(&fixture.state, &APP).unwrap(),
        vec![(8, holder, 1, root)],
        "the header's report is recorded"
    );
    assert_eq!(orphan_state(), before, "the attestation is not applied");
    let logged = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    let warned: Vec<_> = logged
        .lines()
        .filter(|line| line.contains("orphaned coin blocks not re-placed as attested"))
        .collect();
    let reason = format!("block {block}: attested more than was committed to it");
    assert!(
        matches!(warned[..], [line] if line.contains("WARN") && line.contains(&reason)),
        "one warning naming the block and why: {logged}"
    );
    handoff::set_seal_drain_frame_for_thread(None);
}

/// Sign `header`, anchored at its GLOBAL frame whose output is
/// `anchor_output`, by `keys` under `session`, extending a frame certified
/// at `parent_view`.
fn certify_anchored(
    header: &mut FrameHeader,
    session: &Session,
    keys: &[FalconPrivateKey],
    parent_view: u64,
    anchor_output: &[u8],
) {
    certify_anchored_by(header, session, keys, parent_view, anchor_output, 3);
}

/// [`certify_anchored`] with the votes of the first `signers` of `keys`.
fn certify_anchored_by(
    header: &mut FrameHeader,
    session: &Session,
    keys: &[FalconPrivateKey],
    parent_view: u64,
    anchor_output: &[u8],
    signers: usize,
) {
    header.output = quil_crypto::porep::deterministic_app_frame_output(
        &header.parent_selector,
        &header.requests_root,
        &header.state_roots,
        &quil_crypto::porep::derive_storage_beacon(header.global_frame_number, anchor_output),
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
    let certificate = sign_by(
        session,
        keys,
        header.rank,
        parent_view,
        quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap(),
        signers,
    );
    header.public_key_signature_bls48581 = Some(Bls48581AggregateSignature {
        signature: wrap_cert_for_header(&certificate),
        ..Default::default()
    });
}

/// Sealed storage applies by a header's anchor epoch. A closing session's
/// last headers, anchored in the epoch before the sealed storage epoch,
/// missed their window, and the seal draining them reaches GLOBAL in the
/// sealed epoch's first frame. Their signers never sealed for the anchor
/// epoch, which did not require it: the drain and the seal are accepted and
/// the successor authorized. Judged by the executing frame, every copy was
/// refused and the shard halted for good (a release-candidate devnet,
/// 2026-11-08).
#[test]
fn a_seal_drains_headers_anchored_before_the_sealed_storage_epoch() {
    const SEALED: u64 = 1;
    let crossing = quil_types::consensus::epoch_start_frame(SEALED);
    let anchor = crossing - 1;
    let anchor_output = [0x48u8; 32];
    let keys = keys();
    let source = session(&keys, vec![0x64; 32]);
    let fixture = Fixture::new(&source);
    let intrinsic = fixture.intrinsic();
    handoff::set_presence_report_frame_for_thread(Some(0));
    handoff::set_seal_drain_frame_for_thread(Some(6));
    handoff::initialize(&fixture.state, 2, &source).unwrap();
    commit(&fixture.state, 2);
    store_global_frame(&fixture, anchor, &anchor_output);

    // GLOBAL executed frame 1 at frame 3. Frames 2 and 3, proposed by a
    // member and anchored in the last frame before the crossing, missed
    // their window.
    let prover = quil_crypto::poseidon::hash_bytes_to_32(&source.members[0])
        .unwrap()
        .to_vec();
    let mut frames = vec![first_frame(&source, &keys)];
    for (number, view, parent_view) in [(2u64, 7u64, 5u64), (3, 9, 7)] {
        let previous = frames.last().unwrap().header.as_ref().unwrap();
        let mut header = FrameHeader {
            address: source.filter.clone(),
            frame_number: number,
            rank: view,
            difficulty: 1,
            global_frame_number: anchor,
            prover: prover.clone(),
            parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&previous.output)
                .unwrap()
                .to_vec(),
            requests_root: vec![0; 32],
            state_roots: vec![vec![0; 32]; 4],
            ..Default::default()
        };
        certify_anchored(&mut header, &source, &keys, parent_view, &anchor_output);
        frames.push(AppShardFrame {
            header: Some(header),
            ..Default::default()
        });
    }
    let wire = |frame: &AppShardFrame| {
        let mut op = canonical(frame);
        op.global_frame_number = frame.header.as_ref().unwrap().global_frame_number;
        op.to_canonical_bytes().unwrap()
    };
    intrinsic
        .invoke_step(3, &wire(&frames[0]), &fixture.state)
        .unwrap();
    commit(&fixture.state, 3);
    let request = handoff::schedule(
        &fixture.state,
        4,
        vec![source.filter.clone()],
        vec![DesiredCommittee {
            filter: source.filter.clone(),
            members: session(&self::keys(), source.filter.clone()).members,
        }],
    )
    .unwrap();
    commit(&fixture.state, 4);
    let last = canonical(&frames[2]);
    let seal = Seal {
        request: request.id().unwrap(),
        session: source.id().unwrap(),
        view: 11,
        checkpoint: Checkpoint {
            frame: 3,
            view: 9,
            digest: quil_crypto::poseidon::hash_bytes_to_32(&last.output).unwrap(),
            state_roots: [[0; 32]; 4],
            history_root: [0x66; 32],
        },
    };
    let submission = CertificateSubmission {
        certificate: sign(&source, &keys, 11, 9, seal.digest()),
        seal,
    };
    let drain = handoff::SealSubmission {
        submission,
        drain: vec![wire(&frames[1]), wire(&frames[2])],
    }
    .to_canonical_bytes()
    .unwrap();

    quil_types::consensus::set_sealed_storage_epoch_for_thread(Some(SEALED));
    assert!(intrinsic
        .validate(crossing, &drain, None, None)
        .expect("old_anchor_refused"));
    intrinsic
        .invoke_step(crossing, &drain, &fixture.state)
        .expect("old_anchor_refused");
    commit(&fixture.state, crossing);
    assert_eq!(
        handoff::session_tip(&fixture.state, &source.id().unwrap())
            .unwrap()
            .unwrap()
            .frame,
        3,
        "the drain executed through the checkpoint"
    );
    assert_eq!(
        handoff::head(&fixture.state, &source.filter)
            .unwrap()
            .unwrap()
            .generation,
        2,
        "the seal authorized the successor"
    );
    quil_types::consensus::set_sealed_storage_epoch_for_thread(None);
    handoff::set_seal_drain_frame_for_thread(None);
    handoff::set_presence_report_frame_for_thread(None);
}

/// A closing session whose frame 1 GLOBAL executed (at frame 3) and whose
/// frames 2 to `last` are only notarized, frame n at view 2n + 3, sealed at
/// frame `last` by its members under a request GLOBAL made at frame 4.
struct NotarizedSeal {
    keys: Vec<FalconPrivateKey>,
    source: Session,
    fixture: Fixture,
    intrinsic: GlobalIntrinsic,
    frames: Vec<AppShardFrame>,
    submission: CertificateSubmission,
}

impl NotarizedSeal {
    fn new(filter: u8, last: u64) -> Self {
        let keys = keys();
        let source = session(&keys, vec![filter; 32]);
        let fixture = Fixture::new(&source);
        let intrinsic = fixture.intrinsic();
        handoff::initialize(&fixture.state, 2, &source).unwrap();
        commit(&fixture.state, 2);
        let mut frames = vec![first_frame(&source, &keys)];
        for number in 2..=last {
            let previous = frames.last().unwrap().header.as_ref().unwrap();
            let mut header = FrameHeader {
                address: source.filter.clone(),
                frame_number: number,
                rank: 2 * number + 3,
                difficulty: 1,
                parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&previous.output)
                    .unwrap()
                    .to_vec(),
                requests_root: vec![0; 32],
                state_roots: vec![vec![0; 32]; 4],
                ..Default::default()
            };
            stamp(&mut header);
            frames.push(AppShardFrame {
                header: Some(header),
                ..Default::default()
            });
        }
        intrinsic
            .invoke_step(
                3,
                &canonical(&frames[0]).to_canonical_bytes().unwrap(),
                &fixture.state,
            )
            .unwrap();
        commit(&fixture.state, 3);
        let request = handoff::schedule(
            &fixture.state,
            4,
            vec![source.filter.clone()],
            vec![DesiredCommittee {
                filter: source.filter.clone(),
                members: session(&self::keys(), source.filter.clone()).members,
            }],
        )
        .unwrap();
        commit(&fixture.state, 4);
        let checkpoint = canonical(&frames[last as usize - 1]);
        let seal = Seal {
            request: request.id().unwrap(),
            session: source.id().unwrap(),
            view: 2 * last + 5,
            checkpoint: Checkpoint {
                frame: last,
                view: 2 * last + 3,
                digest: quil_crypto::poseidon::hash_bytes_to_32(&checkpoint.output).unwrap(),
                state_roots: [[0; 32]; 4],
                history_root: [0x66; 32],
            },
        };
        let submission = CertificateSubmission {
            certificate: sign(&source, &keys, 2 * last + 5, 2 * last + 3, seal.digest()),
            seal,
        };
        Self {
            keys,
            source,
            fixture,
            intrinsic,
            frames,
            submission,
        }
    }
}

/// A seal built on a notarized checkpoint finalizes that frame, and a
/// notarized frame under it, with no certificate of their own: no proof
/// carries them to GLOBAL, and a session-certified drain cannot either (eight
/// sessions refused until the fence, 2026-10-15). From the checkpoint drain
/// frame the seal's certificate authenticates them: the checkpoint by its
/// frame and digest, the frame under it by its child's parent link. A forged
/// seal, a header the chain does not name, or one outside a drain reaching
/// the checkpoint stays refused.
#[test]
fn a_seal_drains_the_notarized_frames_its_certificate_finalized() {
    // Frame 1 certified; frames 2 and 3 (views 7 and 9) only notarized.
    let NotarizedSeal {
        keys,
        source,
        fixture,
        intrinsic,
        frames,
        submission,
    } = NotarizedSeal::new(0x65, 3);
    // Frames 1 to 10 of another, for a drain stopping short of its checkpoint.
    let longer = NotarizedSeal::new(0x66, 10);
    let wire = |frame: &AppShardFrame| canonical(frame).to_canonical_bytes().unwrap();
    let sealed = |submission: &CertificateSubmission, drain: Vec<Vec<u8>>| {
        handoff::SealSubmission {
            submission: submission.clone(),
            drain,
        }
        .to_canonical_bytes()
        .unwrap()
    };
    let refused = |bytes: &[u8], frame: u64, expect: &str| {
        let error = intrinsic
            .invoke_step(frame, bytes, &fixture.state)
            .unwrap_err();
        assert!(
            error.to_string().contains(expect),
            "expected {expect:?}, got {error}"
        );
        assert!(intrinsic.validate(frame, bytes, None, None).is_err());
    };
    // What refuses a header the seal does not authenticate.
    let uncertified = "authorized session requires its Simplex certificate";
    let tip = || {
        handoff::session_tip(&fixture.state, &source.id().unwrap())
            .unwrap()
            .unwrap()
            .frame
    };
    handoff::set_seal_drain_frame_for_thread(Some(5));
    let drain = sealed(&submission, vec![wire(&frames[1]), wire(&frames[2])]);

    // Before the checkpoint drain frame they need certificates of their own.
    handoff::set_seal_checkpoint_drain_frame_for_thread(Some(7));
    refused(&drain, 6, uncertified);
    // From it: a forged seal certifies nothing.
    let mut forged = submission.clone();
    forged.certificate = sign(&source, &keys, 11, 8, forged.seal.digest());
    refused(
        &sealed(&forged, vec![wire(&frames[1]), wire(&frames[2])]),
        7,
        "invalid source finalization certificate",
    );
    // A checkpoint header whose fields differ from the sealed frame's.
    let mut altered = frames[2].clone();
    altered.header.as_mut().unwrap().timestamp = 1;
    stamp(altered.header.as_mut().unwrap());
    refused(
        &sealed(&submission, vec![wire(&frames[1]), wire(&altered)]),
        7,
        uncertified,
    );
    // A frame under the checkpoint that it does not name as its parent.
    let mut stranger = frames[1].clone();
    stranger.header.as_mut().unwrap().timestamp = 1;
    stamp(stranger.header.as_mut().unwrap());
    refused(
        &sealed(&submission, vec![wire(&stranger), wire(&frames[2])]),
        7,
        uncertified,
    );
    // A drain stopping short of the checkpoint has nothing to chain to. Its
    // numbering must pass, so it is a partial drain (eight headers, from the
    // seal recovery frame) of a session sealed further on: frames 2 to 9 of
    // one sealed at frame 10.
    handoff::set_seal_recovery_frame_for_thread(Some(7));
    let partial = sealed(
        &longer.submission,
        longer.frames[1..=8].iter().map(wire).collect(),
    );
    let error = longer
        .intrinsic
        .invoke_step(7, &partial, &longer.fixture.state)
        .expect_err("UNANCHORED: a drain stopping short of the sealed checkpoint executed");
    assert!(
        error.to_string().contains(uncertified),
        "expected {uncertified:?}, got {error}"
    );
    assert!(longer.intrinsic.validate(7, &partial, None, None).is_err());
    handoff::set_seal_recovery_frame_for_thread(None);
    assert_eq!(
        handoff::session_tip(&longer.fixture.state, &longer.source.id().unwrap())
            .unwrap()
            .unwrap()
            .frame,
        1,
        "a refused partial drain executes nothing"
    );
    assert_eq!(tip(), 1, "a refused drain executes nothing");

    assert!(intrinsic.validate(7, &drain, None, None).unwrap());
    intrinsic.invoke_step(7, &drain, &fixture.state).unwrap();
    commit(&fixture.state, 7);
    let executed = handoff::session_tip(&fixture.state, &source.id().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        (executed.frame, executed.view, executed.digest),
        (3, 9, submission.seal.checkpoint.digest)
    );
    assert_eq!(
        handoff::head(&fixture.state, &source.filter)
            .unwrap()
            .unwrap()
            .generation,
        2,
        "the seal authorized the successor"
    );
    handoff::set_seal_checkpoint_drain_frame_for_thread(None);
    handoff::set_seal_drain_frame_for_thread(None);
}

/// More frames missing than one submission carries (a live shard: checkpoint
/// 575, GLOBAL executed 566) left the seal to the fence, which discarded nine
/// certified frames. From the partial drain frame a submission carries the
/// next eight; GLOBAL executes them under a valid closing certificate and
/// leaves the seal for the submission whose headers reach the checkpoint.
#[test]
fn a_seal_further_behind_than_one_drain_is_drained_in_parts() {
    let keys = keys();
    let source = session(&keys, vec![0x64; 32]);
    let fixture = Fixture::new(&source);
    let intrinsic = fixture.intrinsic();
    handoff::initialize(&fixture.state, 2, &source).unwrap();
    commit(&fixture.state, 2);
    // Frames 1–11 at views 5, 7, …, 25, each extending the last.
    let mut frames = vec![first_frame(&source, &keys)];
    for number in 2u64..=11 {
        let previous = frames.last().unwrap().header.as_ref().unwrap();
        let mut header = FrameHeader {
            address: source.filter.clone(),
            frame_number: number,
            rank: 2 * number + 3,
            difficulty: 1,
            parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&previous.output)
                .unwrap()
                .to_vec(),
            requests_root: vec![0; 32],
            state_roots: vec![vec![0; 32]; 4],
            ..Default::default()
        };
        certify(&mut header, &source, &keys, 2 * number + 1);
        frames.push(AppShardFrame {
            header: Some(header),
            ..Default::default()
        });
    }
    let wire = |frame: &AppShardFrame| canonical(frame).to_canonical_bytes().unwrap();
    // GLOBAL executed frame 1 only.
    intrinsic
        .invoke_step(3, &wire(&frames[0]), &fixture.state)
        .unwrap();
    commit(&fixture.state, 3);
    let request = handoff::schedule(
        &fixture.state,
        4,
        vec![source.filter.clone()],
        vec![DesiredCommittee {
            filter: source.filter.clone(),
            members: session(&self::keys(), source.filter.clone()).members,
        }],
    )
    .unwrap();
    commit(&fixture.state, 4);
    let last = canonical(&frames[10]);
    let seal = Seal {
        request: request.id().unwrap(),
        session: source.id().unwrap(),
        view: 27,
        checkpoint: Checkpoint {
            frame: 11,
            view: 25,
            digest: quil_crypto::poseidon::hash_bytes_to_32(&last.output).unwrap(),
            state_roots: [[0; 32]; 4],
            history_root: [0x66; 32],
        },
    };
    let submission = CertificateSubmission {
        certificate: sign(&source, &keys, 27, 25, seal.digest()),
        seal,
    };
    let sealed = |submission: &CertificateSubmission, range: std::ops::RangeInclusive<usize>| {
        handoff::SealSubmission {
            submission: submission.clone(),
            drain: frames[range].iter().map(wire).collect(),
        }
        .to_canonical_bytes()
        .unwrap()
    };
    let refused = |bytes: &[u8], frame: u64, expect: &str| {
        let error = intrinsic
            .invoke_step(frame, bytes, &fixture.state)
            .unwrap_err();
        assert!(
            error.to_string().contains(expect),
            "expected {expect:?}, got {error}"
        );
        assert!(intrinsic.validate(frame, bytes, None, None).is_err());
    };
    let tip = || {
        handoff::session_tip(&fixture.state, &source.id().unwrap())
            .unwrap()
            .unwrap()
            .frame
    };
    let generation = || {
        handoff::head(&fixture.state, &source.filter)
            .unwrap()
            .unwrap()
            .generation
    };
    handoff::set_seal_drain_frame_for_thread(Some(5));

    // Frames 2–9: eight headers short of the checkpoint. Refused as before
    // until the partial drain frame.
    handoff::set_seal_recovery_frame_for_thread(Some(7));
    refused(
        &sealed(&submission, 1..=8),
        6,
        "do not end at the sealed checkpoint",
    );
    // From it: fewer than eight short of it, or a forged closing certificate,
    // executes nothing.
    refused(&sealed(&submission, 1..=7), 7, "exactly the most headers");
    let mut forged = submission.clone();
    forged.certificate = sign(&source, &keys, 27, 24, forged.seal.digest());
    refused(
        &sealed(&forged, 1..=8),
        7,
        "invalid source finalization certificate",
    );
    assert_eq!(tip(), 1, "a refused partial drain executes nothing");

    let first = sealed(&submission, 1..=8);
    assert!(intrinsic.validate(7, &first, None, None).unwrap());
    intrinsic.invoke_step(7, &first, &fixture.state).unwrap();
    commit(&fixture.state, 7);
    assert_eq!(
        (tip(), generation()),
        (9, 1),
        "drained through frame 9; the seal waits"
    );
    // The same part again moves nothing and is refused.
    refused(&first, 8, "already executed");
    // The rest reaches the checkpoint: drained and sealed together.
    let rest = sealed(&submission, 9..=10);
    assert!(intrinsic.validate(8, &rest, None, None).unwrap());
    intrinsic.invoke_step(8, &rest, &fixture.state).unwrap();
    commit(&fixture.state, 8);
    assert_eq!(
        (tip(), generation()),
        (11, 2),
        "the seal authorized the successor"
    );
    handoff::set_seal_recovery_frame_for_thread(None);
    handoff::set_seal_drain_frame_for_thread(None);
}

#[test]
fn production_validators_reject_namespace_downgrades_and_unauthorized_coordinates() {
    let keys = keys();
    let original = session(&keys, vec![0x62; 32]);
    let fixture = Fixture::new(&original);
    handoff::initialize(&fixture.state, 2, &original).unwrap();
    commit(&fixture.state, 2);
    let validator = fixture.validator();
    let intrinsic = fixture.intrinsic();
    let good = first_frame(&original, &keys);
    assert!(validator.validate(&good).unwrap());
    let no_authority = BlsAppFrameValidator::new(
        fixture.registry.clone(),
        Arc::new(quil_crypto::FalconKeyConstructor),
        fixture.prover.clone(),
    );
    assert!(no_authority.validate(&good).is_err());
    let mut bad = Vec::new();
    let mut legacy = original.clone();
    legacy.generation = 0;
    bad.push(first_frame(&legacy, &keys));
    let mut unknown = original.clone();
    unknown.generation = 3;
    bad.push(first_frame(&unknown, &keys));
    let mut other_chain = original.clone();
    other_chain.chain_id[0] ^= 1;
    bad.push(first_frame(&other_chain, &keys));
    // A different filter in the same managed app cannot create a legacy
    // child before the authenticated split authorizes it.
    legacy.filter.extend_from_slice(&[0, 1, 0]);
    bad.push(first_frame(&legacy, &keys));
    let mut wrong_parent = good.clone();
    wrong_parent.header.as_mut().unwrap().parent_selector[0] ^= 1;
    certify(wrong_parent.header.as_mut().unwrap(), &original, &keys, 0);
    bad.push(wrong_parent);
    let mut wrong_height = good.clone();
    wrong_height.header.as_mut().unwrap().frame_number = 2;
    certify(wrong_height.header.as_mut().unwrap(), &original, &keys, 0);
    bad.push(wrong_height);
    let mut wrong_view = good.clone();
    wrong_view.header.as_mut().unwrap().rank = 6;
    stamp(wrong_view.header.as_mut().unwrap());
    let h = wrong_view.header.as_mut().unwrap();
    h.public_key_signature_bls48581.as_mut().unwrap().signature = wrap_cert_for_header(&sign(
        &original,
        &keys,
        5,
        0,
        quil_crypto::poseidon::hash_bytes_to_32(&h.output).unwrap(),
    ));
    bad.push(wrong_view);
    let mut trailing = good.clone();
    trailing
        .header
        .as_mut()
        .unwrap()
        .public_key_signature_bls48581
        .as_mut()
        .unwrap()
        .signature
        .push(0);
    bad.push(trailing);
    let mut unsigned_genesis = good.clone();
    let h = unsigned_genesis.header.as_mut().unwrap();
    h.frame_number = 0;
    h.public_key_signature_bls48581 = None;
    stamp(h);
    bad.push(unsigned_genesis);
    for frame in bad {
        assert!(validator.validate(&frame).is_err());
        let wire = canonical(&frame).to_canonical_bytes().unwrap();
        assert!(intrinsic.validate(3, &wire, None, None).is_err());
        assert!(intrinsic.invoke_step(3, &wire, &fixture.state).is_err());
    }
}

/// An archive stored frame 3 as its session certified it at view 10, before
/// GLOBAL sealed the session at frame 3's copy of view 9 (three archives
/// held generation 46's frame 16207 of …091000 after that session ended at
/// 16206, and GLOBAL halted at 944,910, 2026-10-27). After a restart the
/// stored copy is the first the gap fetch tries, and verification refuses it
/// as outside the terminal checkpoint. That refusal must not end the round:
/// the copy an endpoint serves, the one GLOBAL executed, is admitted and
/// replaces the stored one. A copy that cannot be verified yet still ends it.
#[test]
fn a_refused_stored_copy_does_not_end_the_gap_fetch_before_the_valid_one() {
    use quil_engine::archive_ingest::{admit_fetched, gap_fetch_asks_next_source, FetchedFrames};
    use quil_types::store::ClockStore as _;
    let keys = keys();
    let source = session(&keys, vec![0x68; 32]);
    let fixture = Fixture::new(&source);
    let intrinsic = fixture.intrinsic();
    handoff::set_presence_report_frame_for_thread(Some(0));
    handoff::initialize(&fixture.state, 2, &source).unwrap();
    commit(&fixture.state, 2);

    // Frames 1–3 at views 5, 7, 9, and another frame 3 at view 10, both
    // extending frame 2.
    let extend = |previous: &AppShardFrame, number: u64, view: u64, parent_view: u64| {
        let previous = previous.header.as_ref().unwrap();
        let mut header = FrameHeader {
            address: source.filter.clone(),
            frame_number: number,
            rank: view,
            difficulty: 1,
            parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&previous.output)
                .unwrap()
                .to_vec(),
            requests_root: vec![0; 32],
            state_roots: vec![vec![0; 32]; 4],
            ..Default::default()
        };
        certify(&mut header, &source, &keys, parent_view);
        AppShardFrame {
            header: Some(header),
            ..Default::default()
        }
    };
    let mut frames = vec![first_frame(&source, &keys)];
    frames.push(extend(&frames[0], 2, 7, 5));
    frames.push(extend(&frames[1], 3, 9, 7));
    let other = extend(&frames[1], 3, 10, 7);
    let output = |frame: &AppShardFrame| frame.header.as_ref().unwrap().output.clone();
    let stored = |fixture: &Fixture| {
        fixture
            .clock
            .get_shard_clock_frame(&source.filter, 3, false)
            .unwrap()
    };

    // Before the seal the other frame 3 verifies, and the archive stores it.
    let archive = fixture.archive();
    let verifier = archive.verifier();
    let ingest = std::sync::Mutex::new(archive);
    assert_eq!(
        admit_fetched(&ingest, &verifier, &source.filter, vec![other.clone()]),
        FetchedFrames::Admitted
    );
    assert_eq!(output(&stored(&fixture)), output(&other));
    drop(ingest);

    // GLOBAL executes frame 1, then the seal at frame 3 of view 9 drains
    // frames 2 and 3.
    let wire = |frame: &AppShardFrame| canonical(frame).to_canonical_bytes().unwrap();
    intrinsic
        .invoke_step(3, &wire(&frames[0]), &fixture.state)
        .unwrap();
    commit(&fixture.state, 3);
    let request = handoff::schedule(
        &fixture.state,
        4,
        vec![source.filter.clone()],
        vec![DesiredCommittee {
            filter: source.filter.clone(),
            members: session(&self::keys(), source.filter.clone()).members,
        }],
    )
    .unwrap();
    commit(&fixture.state, 4);
    let seal = Seal {
        request: request.id().unwrap(),
        session: source.id().unwrap(),
        view: 11,
        checkpoint: Checkpoint {
            frame: 3,
            view: 9,
            digest: quil_crypto::poseidon::hash_bytes_to_32(&output(&frames[2])).unwrap(),
            state_roots: [[0; 32]; 4],
            history_root: [0x66; 32],
        },
    };
    let submission = CertificateSubmission {
        certificate: sign(&source, &keys, 11, 9, seal.digest()),
        seal,
    };
    let drain = handoff::SealSubmission {
        submission,
        drain: frames.iter().map(wire).collect(),
    }
    .to_canonical_bytes()
    .unwrap();
    handoff::set_seal_drain_frame_for_thread(Some(6));
    intrinsic.invoke_step(6, &drain, &fixture.state).unwrap();
    commit(&fixture.state, 6);
    handoff::set_seal_drain_frame_for_thread(None);
    handoff::set_presence_report_frame_for_thread(None);
    assert_eq!(
        handoff::head(&fixture.state, &source.filter)
            .unwrap()
            .unwrap()
            .generation,
        2,
        "the seal authorized the successor"
    );

    // After a restart the gap fetch tries the stored copy first: refused.
    let archive = fixture.archive();
    let verifier = archive.verifier();
    let ingest = std::sync::Mutex::new(archive);
    assert_eq!(
        admit_fetched(&ingest, &verifier, &source.filter, vec![stored(&fixture)]),
        FetchedFrames::Refused
    );
    let refusal = fixture.validator().validate(&stored(&fixture)).unwrap_err();
    assert!(
        refusal
            .to_string()
            .contains("data frame is outside the terminal checkpoint"),
        "{refusal}"
    );
    assert!(
        gap_fetch_asks_next_source(Some(&refusal)),
        "the stored copy's refusal ({refusal}) ended the gap fetch's round: \
         the copy GLOBAL executed was never asked for"
    );
    // Nothing else could verify yet either: the round ends, and the ingest
    // asks again later.
    assert!(!gap_fetch_asks_next_source(Some(
        &quil_types::error::QuilError::ExecutionUnavailable(
            "peer lacks historical storage registration".into()
        )
    )));
    assert!(gap_fetch_asks_next_source(None));

    // The endpoints' copies are admitted, and frame 3 GLOBAL executed
    // replaces the stored one.
    for frame in &frames {
        assert_eq!(
            admit_fetched(&ingest, &verifier, &source.filter, vec![frame.clone()]),
            FetchedFrames::Admitted
        );
    }
    assert_eq!(fixture.cursor(&source.filter), 3);
    assert_eq!(output(&stored(&fixture)), output(&frames[2]));
}

// Seal-drain anchors. A seal submission's drain headers are frames that
// missed their GLOBAL window, so no window bounds the GLOBAL frame each names
// as its anchor, and each header's output check reads that frame from the
// clock store. The session certificate (or, for a notarized checkpoint, the
// seal's) signs the header's output digest, which commits to the anchor only
// through the anchor frame's output: a genuine header with its anchor
// rewritten to a frame no node holds still passes the certificate, and the
// read reports it unavailable. The materializer fails the whole GLOBAL frame
// on an unavailable error and retries it for ever (`frame_materializer.rs`).
// Validation checks the drain before the seal's own closing certificate.

/// The GLOBAL frame that checks the rigs' seals.
const DRAIN_FRAME: u64 = 10;
/// The GLOBAL frame the rigs' drain header is anchored to.
const DRAIN_ANCHOR: u64 = 3;
/// The oldest GLOBAL frame the rigs hold, as a network's first frame: they
/// hold frames 2 to 9 (`QUIL_SEAL_DRAIN_ANCHOR_FLOOR`, which a build without
/// a floor ignores).
const DRAIN_HISTORY_START: u64 = 2;
/// Anchors no store in the rigs holds at [`DRAIN_FRAME`]: the frame itself,
/// the next, far ahead, the largest number, and one below the held history.
const DRAIN_UNHELD_ANCHORS: [u64; 5] = [DRAIN_FRAME, DRAIN_FRAME + 1, 1_000_000, u64::MAX, 1];
/// Validations and executions of each submission, as the materializer
/// retries a failed frame.
const DRAIN_RETRIES: usize = 3;

/// The output GLOBAL frame `number` has in the rigs' clock stores.
fn drain_global_output(number: u64) -> Vec<u8> {
    vec![0x40 ^ (number as u8); 32]
}

/// `frame` as GLOBAL carries it, its anchor included.
fn canonical_anchored(frame: &AppShardFrame) -> CanonicalHeader {
    let mut header = canonical(frame);
    header.global_frame_number = frame.header.as_ref().unwrap().global_frame_number;
    header
}

/// One submission as the GLOBAL message bundle a leader packs.
fn handoff_bundle(sealed: &[u8]) -> Vec<u8> {
    quil_execution::message_envelope::CanonicalMessageBundle {
        requests: vec![Some(
            quil_execution::message_envelope::CanonicalMessageRequest {
                inner_type_prefix: handoff::TYPE_COMMITTEE_HANDOFF,
                inner_bytes: sealed.to_vec(),
            },
        )],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// A session whose frame 1 GLOBAL executed and whose frame 2, anchored to
/// GLOBAL frame `anchor`, missed its window; a successor scheduled and the
/// session's seal at frame 2. GLOBAL runs it as an archive does: the clock
/// store holds GLOBAL frames 2 to 9, the engine manager has the frame-header
/// dependencies, and seal drains are active from GLOBAL frame 6.
struct DrainRig {
    keys: Vec<FalconPrivateKey>,
    source: Session,
    fixture: Fixture,
    intrinsic: GlobalIntrinsic,
    manager: quil_execution::ExecutionEngineManager,
    /// Frame 1, which GLOBAL executed.
    first: CanonicalHeader,
    /// Frame 2: certified by the session, or only notarized, which the seal
    /// certifies from the checkpoint drain frame.
    header: CanonicalHeader,
    submission: CertificateSubmission,
}

impl DrainRig {
    fn new(anchor: u64, certified: bool) -> Self {
        Self::with_hole(anchor, certified, None)
    }

    /// [`Self::new`] on a store that lacks GLOBAL frame `hole`.
    fn with_hole(anchor: u64, certified: bool, hole: Option<u64>) -> Self {
        std::env::set_var(
            "QUIL_SEAL_DRAIN_ANCHOR_FLOOR",
            DRAIN_HISTORY_START.to_string(),
        );
        let keys = keys();
        let source = session(&keys, vec![0x66; 32]);
        let fixture = Fixture::new(&source);
        for number in DRAIN_HISTORY_START..DRAIN_FRAME {
            if Some(number) != hole {
                store_global_frame(&fixture, number, &drain_global_output(number));
            }
        }
        let intrinsic = fixture.intrinsic();
        handoff::initialize(&fixture.state, 2, &source).unwrap();
        commit(&fixture.state, 2);
        let first = first_frame(&source, &keys);
        let first_wire = canonical(&first);
        intrinsic
            .invoke_step(3, &first_wire.to_canonical_bytes().unwrap(), &fixture.state)
            .unwrap();
        commit(&fixture.state, 3);
        let parent = first.header.as_ref().unwrap();
        let mut frame = anchored_frame(
            &source,
            &keys,
            2,
            7,
            5,
            quil_crypto::poseidon::hash_bytes_to_32(&parent.output)
                .unwrap()
                .to_vec(),
            anchor,
            &if anchor == 0 {
                Vec::new()
            } else {
                drain_global_output(anchor)
            },
        );
        if !certified {
            frame.header.as_mut().unwrap().public_key_signature_bls48581 = None;
        }
        let header = canonical_anchored(&frame);
        let request = handoff::schedule(
            &fixture.state,
            4,
            vec![source.filter.clone()],
            vec![DesiredCommittee {
                filter: source.filter.clone(),
                members: session(&self::keys(), source.filter.clone()).members,
            }],
        )
        .unwrap();
        commit(&fixture.state, 4);
        let seal = Seal {
            request: request.id().unwrap(),
            session: source.id().unwrap(),
            view: 11,
            checkpoint: Checkpoint {
                frame: 2,
                view: 7,
                digest: quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap(),
                state_roots: [[0; 32]; 4],
                history_root: [0x66; 32],
            },
        };
        let submission = CertificateSubmission {
            certificate: sign(&source, &keys, 11, 7, seal.digest()),
            seal,
        };
        handoff::set_seal_drain_frame_for_thread(Some(6));
        handoff::set_seal_checkpoint_drain_frame_for_thread(if certified { None } else { Some(6) });
        let crypto = quil_execution::testing::NoopExecutionCrypto::new();
        let manager = quil_execution::ExecutionEngineManager::new(
            fixture.inclusion.clone(),
            crypto.key_manager,
            fixture.state.crdt().clone(),
            crypto.circuit_compiler,
            fixture.clock.clone(),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            true,
        );
        manager
            .install_global_frame_header_deps(
                fixture.registry.clone(),
                Arc::new(ZeroRewards),
                Arc::new(quil_crypto::FalconKeyConstructor),
                fixture.inclusion.clone(),
                fixture.prover.clone(),
            )
            .unwrap();
        Self {
            keys,
            source,
            fixture,
            intrinsic,
            manager,
            first: first_wire,
            header,
            submission,
        }
    }

    /// The rig's frame 2 with its anchor rewritten, nothing else changed.
    fn rewritten(&self, anchor: u64) -> CanonicalHeader {
        let mut header = self.header.clone();
        header.global_frame_number = anchor;
        header
    }

    fn sealed(&self, submission: &CertificateSubmission, drain: &[&CanonicalHeader]) -> Vec<u8> {
        handoff::SealSubmission {
            submission: submission.clone(),
            drain: drain
                .iter()
                .map(|header| header.to_canonical_bytes().unwrap())
                .collect(),
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// The rig's seal with a closing certificate the session never signed.
    fn forged(&self) -> CertificateSubmission {
        let mut forged = self.submission.clone();
        forged.certificate = sign(&self.source, &self.keys, 11, 6, forged.seal.digest());
        forged
    }

    /// What GLOBAL frame [`DRAIN_FRAME`] makes of `sealed` on each retry:
    /// the engine's validation (the leader's filter and the materializer's
    /// first step), then the intrinsic's execution (rolled back on error).
    fn outcomes(&self, sealed: &[u8]) -> Vec<Result<()>> {
        let global = quil_execution::domains::GLOBAL;
        let bundle = handoff_bundle(sealed);
        let mut outcomes = Vec::new();
        for _ in 0..DRAIN_RETRIES {
            outcomes.push(self.manager.validate_message(DRAIN_FRAME, &global, &bundle));
            outcomes.push(
                self.intrinsic
                    .invoke_step(DRAIN_FRAME, sealed, &self.fixture.state),
            );
        }
        outcomes
    }

    /// The genuine seal and header pass validation where the rig checks
    /// them, so a refusal below is the anchor's doing.
    fn check_setup(&self) {
        let honest = self.sealed(&self.submission, &[&self.header]);
        let global = quil_execution::domains::GLOBAL;
        let engine = self
            .manager
            .validate_message(DRAIN_FRAME, &global, &handoff_bundle(&honest));
        let intrinsic = self.intrinsic.validate(DRAIN_FRAME, &honest, None, None);
        assert!(
            engine.is_ok() && matches!(intrinsic, Ok(true)),
            "SD SETUP: GLOBAL frame {DRAIN_FRAME} must admit the genuine seal and drain \
             header (engine {engine:?}, intrinsic {intrinsic:?})"
        );
    }
}

/// Which of `anchors` fail GLOBAL frame [`DRAIN_FRAME`] as unavailable on
/// every retry when `rig`'s drain header names them, under `submission`.
fn drain_halts(
    rig: &DrainRig,
    submission: &CertificateSubmission,
    anchors: &[u64],
) -> Vec<(u64, String)> {
    let mut halts = Vec::new();
    for &anchor in anchors {
        let outcomes = rig.outcomes(&rig.sealed(submission, &[&rig.rewritten(anchor)]));
        if let Some(admitted) = outcomes.iter().position(|outcome| outcome.is_ok()) {
            panic!(
                "SD UNEXPECTED: GLOBAL frame {DRAIN_FRAME} admitted the drain header with its \
                 anchor rewritten to {anchor} (outcome {admitted})"
            );
        }
        let unavailable = outcomes
            .iter()
            .filter(|outcome| {
                outcome
                    .as_ref()
                    .is_err_and(|error| error.is_execution_unavailable())
            })
            .count();
        if unavailable == outcomes.len() {
            halts.push((anchor, outcomes[0].as_ref().unwrap_err().to_string()));
        } else if unavailable > 0 {
            panic!(
                "SD UNEXPECTED: anchor {anchor} is unavailable on {unavailable} of {} \
                 retries only: {outcomes:?}",
                outcomes.len()
            );
        }
    }
    halts
}

fn assert_no_drain_halt(halts: &[(u64, String)], what: &str) {
    assert!(
        halts.is_empty(),
        "SD HALT: GLOBAL frame {DRAIN_FRAME} fails as unavailable on every retry ({DRAIN_RETRIES} \
         engine validations and executions each) for {what}, for {} of {} anchors no node \
         holds; the materializer fails the whole frame on such an error, so every archive \
         stops there: {:?}",
        halts.len(),
        DRAIN_UNHELD_ANCHORS.len(),
        halts
            .iter()
            .map(|(anchor, error)| format!("{anchor}: {error}"))
            .collect::<Vec<_>>()
    );
}

/// A genuine session-certified drain header, its anchor rewritten to a frame
/// no node holds: the certificate does not cover the anchor, and the output
/// check reads it first.
#[test]
fn seal_drain_halt_a_certified_header_with_its_anchor_rewritten_fails_every_retry() {
    let rig = DrainRig::new(DRAIN_ANCHOR, true);
    rig.check_setup();
    let halts = drain_halts(&rig, &rig.submission, &DRAIN_UNHELD_ANCHORS);
    assert_no_drain_halt(
        &halts,
        "a genuine certified drain header with its anchor rewritten",
    );
}

/// The same header under a closing certificate the session never signed: the
/// drain is checked before the seal, so no valid seal is needed. The genuine
/// header under that certificate is refused deterministically.
#[test]
fn seal_drain_halt_the_drain_is_read_before_the_closing_certificate() {
    let rig = DrainRig::new(DRAIN_ANCHOR, true);
    rig.check_setup();
    let forged = rig.forged();
    for outcome in rig.outcomes(&rig.sealed(&forged, &[&rig.header])) {
        match outcome {
            Err(error) if !error.is_execution_unavailable() => {}
            other => panic!(
                "SD SETUP: the genuine header under a forged closing certificate must be \
                 refused deterministically, got {other:?}"
            ),
        }
    }
    let halts = drain_halts(&rig, &forged, &DRAIN_UNHELD_ANCHORS);
    assert_no_drain_halt(
        &halts,
        "a genuine certified drain header with its anchor rewritten, under a forged closing \
         certificate",
    );
}

/// A notarized checkpoint header the seal certifies by its output digest,
/// its anchor rewritten.
#[test]
fn seal_drain_halt_a_seal_certified_checkpoint_header_with_its_anchor_rewritten_fails() {
    let rig = DrainRig::new(DRAIN_ANCHOR, false);
    rig.check_setup();
    let halts = drain_halts(&rig, &rig.submission, &DRAIN_UNHELD_ANCHORS);
    assert_no_drain_halt(
        &halts,
        "a notarized checkpoint header the seal certifies, with its anchor rewritten",
    );
}

/// A frame the hole rigs' stores lack, above the network's first frame.
const DRAIN_HOLE: u64 = 8;
/// The oldest anchor once drain anchors are raised past [`DRAIN_HOLE`].
const DRAIN_RAISED_FLOOR: u64 = 9;

/// Every archive's history has holes above its first frame, so a floor at
/// that first frame leaves them: a genuine header, its anchor rewritten into
/// one, fails the frame as unavailable on every retry. Raising the floor
/// past the hole from a frame before [`DRAIN_FRAME`] refuses it. The
/// settings are environment variables, which a build without the raise
/// ignores, so this runs on that build too and halts there.
#[test]
fn seal_drain_halt_an_anchor_in_a_hole_of_the_history_fails_every_retry() {
    std::env::set_var("QUIL_SEAL_DRAIN_ANCHOR_RAISE_FRAME", "6");
    std::env::set_var(
        "QUIL_SEAL_DRAIN_ANCHOR_RAISED_FLOOR_FRAME",
        DRAIN_RAISED_FLOOR.to_string(),
    );
    for certified in [true, false] {
        let rig = DrainRig::with_hole(DRAIN_RAISED_FLOOR, certified, Some(DRAIN_HOLE));
        rig.check_setup();
        let halts = drain_halts(&rig, &rig.submission, &[DRAIN_HOLE]);
        assert_no_drain_halt(
            &halts,
            "a genuine drain header with its anchor rewritten into a hole of the history",
        );
    }
    eprintln!("SD HOLE: an anchor in a hole of the history is refused");
}

/// From the raise's frame a genuine header anchored to a held frame under the
/// raised floor is refused, deterministically; one at the floor still executes.
#[test]
fn seal_drain_raise_refuses_a_held_anchor_below_it_and_admits_its_edge() {
    for certified in [true, false] {
        let below = DrainRig::new(DRAIN_ANCHOR, certified);
        handoff::set_drain_anchor_raise_for_thread(Some((6, DRAIN_RAISED_FLOOR)));
        let genuine = below.sealed(&below.submission, &[&below.header]);
        for outcome in below.outcomes(&genuine) {
            match outcome {
                Err(quil_types::error::QuilError::InvalidArgument(reason))
                    if reason.contains("older than any committee session") => {}
                other => panic!(
                    "SD RAISE: anchor {DRAIN_ANCHOR} (certified {certified}) must be refused \
                     as older than any session, got {other:?}"
                ),
            }
        }
        let edge = DrainRig::new(DRAIN_RAISED_FLOOR, certified);
        edge.check_setup();
        edge.intrinsic
            .invoke_step(
                DRAIN_FRAME,
                &edge.sealed(&edge.submission, &[&edge.header]),
                &edge.fixture.state,
            )
            .unwrap_or_else(|error| {
                panic!("SD RAISE: a drain anchored at the raised floor must execute: {error}")
            });
        handoff::set_drain_anchor_raise_for_thread(None);
    }
}

/// A genuine drain header whose anchor this node's store lacks is unavailable
/// on every retry, in an error that names the frame so that an archive can
/// fetch it; with the frame stored the same seal executes.
#[test]
fn seal_drain_anchor_this_store_lacks_is_named_and_executes_once_stored() {
    for certified in [true, false] {
        let rig = DrainRig::with_hole(DRAIN_ANCHOR, certified, Some(DRAIN_ANCHOR));
        handoff::set_drain_anchor_raise_for_thread(Some((DRAIN_FRAME + 1, DRAIN_RAISED_FLOOR)));
        let genuine = rig.sealed(&rig.submission, &[&rig.header]);
        for outcome in rig.outcomes(&genuine) {
            let error = outcome.expect_err("SD MISSING: the anchor is not held");
            assert!(
                matches!(error, quil_types::error::QuilError::ExecutionUnavailable(_)),
                "SD MISSING: {error}"
            );
            assert_eq!(
                error.missing_global_record_frame(),
                Some(DRAIN_ANCHOR),
                "SD MISSING: the error must name the frame: {error}"
            );
        }
        store_global_frame(
            &rig.fixture,
            DRAIN_ANCHOR,
            &drain_global_output(DRAIN_ANCHOR),
        );
        rig.check_setup();
        rig.intrinsic
            .invoke_step(DRAIN_FRAME, &genuine, &rig.fixture.state)
            .unwrap_or_else(|error| panic!("SD MISSING: must execute once stored: {error}"));
        handoff::set_drain_anchor_raise_for_thread(None);
    }
}

/// Before the raise's frame every build agrees as before: a genuine header
/// under the raised floor executes, and an anchor in a hole stays unavailable.
#[test]
fn seal_drain_raise_changes_nothing_before_its_frame() {
    for certified in [true, false] {
        let rig = DrainRig::with_hole(DRAIN_ANCHOR, certified, Some(DRAIN_HOLE));
        handoff::set_drain_anchor_raise_for_thread(Some((DRAIN_FRAME + 1, DRAIN_RAISED_FLOOR)));
        rig.check_setup();
        let halts = drain_halts(&rig, &rig.submission, &[DRAIN_HOLE]);
        assert_eq!(
            halts.len(),
            1,
            "SD RAISE: a hole stays unavailable before the raise's frame"
        );
        rig.intrinsic
            .invoke_step(
                DRAIN_FRAME,
                &rig.sealed(&rig.submission, &[&rig.header]),
                &rig.fixture.state,
            )
            .unwrap_or_else(|error| {
                panic!("SD RAISE: a genuine drain under the floor must execute before: {error}")
            });
        handoff::set_drain_anchor_raise_for_thread(None);
    }
}

/// From the raise's frame a drain header must name an anchor, as voters have
/// required of every frame since the required-anchor epoch; a quorum's header
/// naming none is refused deterministically, and before the frame it is
/// admitted as before. A build without the rule executes it.
#[test]
fn seal_drain_raise_refuses_a_header_naming_no_anchor() {
    for certified in [true, false] {
        let rig = DrainRig::new(0, certified);
        handoff::set_drain_anchor_raise_for_thread(Some((DRAIN_FRAME + 1, DRAIN_RAISED_FLOOR)));
        rig.check_setup();
        handoff::set_drain_anchor_raise_for_thread(Some((6, DRAIN_RAISED_FLOOR)));
        let sealed = rig.sealed(&rig.submission, &[&rig.header]);
        for outcome in rig.outcomes(&sealed) {
            match outcome {
                Err(quil_types::error::QuilError::InvalidArgument(reason))
                    if reason.contains("anchor 0, which names no frame") => {}
                other => panic!(
                    "SD ZERO: GLOBAL frame {DRAIN_FRAME}, past the raise's frame, must refuse \
                     a drain header naming no anchor (certified {certified}), got {other:?}"
                ),
            }
        }
        handoff::set_drain_anchor_raise_for_thread(None);
    }
    eprintln!("SD ZERO: a drain header naming no anchor is refused from the raise's frame");
}

/// The raise reads only what a drain would execute: a passed-over header
/// naming no anchor stays unread, and the drain after it executes.
#[test]
fn seal_drain_raise_leaves_passed_over_headers_unread() {
    let rig = DrainRig::new(DRAIN_RAISED_FLOOR, true);
    handoff::set_drain_anchor_raise_for_thread(Some((6, DRAIN_RAISED_FLOOR)));
    assert_eq!(rig.first.global_frame_number, 0);
    let sealed = rig.sealed(&rig.submission, &[&rig.first, &rig.header]);
    rig.intrinsic
        .invoke_step(DRAIN_FRAME, &sealed, &rig.fixture.state)
        .unwrap_or_else(|error| {
            panic!("SD RAISE: a passed-over header naming no anchor stays unread: {error}")
        });
    handoff::set_drain_anchor_raise_for_thread(None);
}

/// A seal refused over its drain anchors costs its shard the close, not the
/// shard. The refusal changes nothing the fence reads: the session stays
/// closing, every retry is refused, and from its due frame, not before, GLOBAL
/// fences it at its executed tip and authorizes the successor. The refused
/// copy stays refused after that.
#[test]
fn seal_drain_refused_seal_recovers_through_the_fence() {
    use handoff::schedule::{activated, fence_due_frame, fence_stalled_sources};
    for certified in [true, false] {
        let rig = DrainRig::new(DRAIN_ANCHOR, certified);
        handoff::set_drain_anchor_raise_for_thread(Some((6, DRAIN_RAISED_FLOOR)));
        let state = &rig.fixture.state;
        let id = rig.source.id().unwrap();
        let filters = [rig.source.filter.clone()];
        let sealed = rig.sealed(&rig.submission, &[&rig.header]);
        for outcome in rig.outcomes(&sealed) {
            match outcome {
                Err(quil_types::error::QuilError::InvalidArgument(reason))
                    if reason.contains("older than any committee session") => {}
                other => panic!("SD FENCE: every retry must be refused, got {other:?}"),
            }
        }
        assert!(
            matches!(
                handoff::status(state, &id).unwrap(),
                handoff::Status::Sealing(_)
            ),
            "SD FENCE: a refused seal leaves the session closing (certified {certified})"
        );
        assert_eq!(handoff::session_tip(state, &id).unwrap().unwrap().frame, 1);
        let due = fence_due_frame(4);
        assert_eq!(
            fence_stalled_sources(state, due - 1, &filters, None).unwrap(),
            0,
            "SD FENCE: not before the due frame"
        );
        assert_eq!(
            fence_stalled_sources(state, due, &filters, None).unwrap(),
            1,
            "SD FENCE: the due frame fences the session a refused seal left closing \
             (certified {certified})"
        );
        commit(state, due);
        assert!(handoff::is_fenced(state, &id).unwrap());
        assert!(matches!(
            handoff::status(state, &id).unwrap(),
            handoff::Status::Closed(_)
        ));
        assert_eq!(
            handoff::closed_checkpoint(state, &id)
                .unwrap()
                .unwrap()
                .frame,
            1,
            "SD FENCE: fenced at the executed tip; the refused frame stays undrained"
        );
        let successor = handoff::head(state, &rig.source.filter).unwrap().unwrap();
        assert_eq!(
            (successor.generation, successor.base_frame),
            (rig.source.generation + 1, 1),
            "SD FENCE: the shard gets its successor"
        );
        assert!(activated(state, &rig.submission.seal.request).unwrap());
        let late = rig.intrinsic.invoke_step(due + 1, &sealed, state);
        assert!(
            late.as_ref()
                .is_err_and(|error| !error.is_execution_unavailable()),
            "SD FENCE: the seal must stay refused after the fence, got {late:?}"
        );
        handoff::set_drain_anchor_raise_for_thread(None);
    }
    eprintln!("SD FENCE: a refused seal's shard recovers through the fence");
}

/// A genuine drain, certified by the session or by the seal, is admitted
/// and executed: the session's tip moves to the checkpoint.
#[test]
fn seal_drain_control_a_genuine_drain_header_is_admitted_and_executed() {
    for certified in [true, false] {
        let rig = DrainRig::new(DRAIN_ANCHOR, certified);
        rig.check_setup();
        let honest = rig.sealed(&rig.submission, &[&rig.header]);
        rig.intrinsic
            .invoke_step(DRAIN_FRAME, &honest, &rig.fixture.state)
            .unwrap_or_else(|error| {
                panic!("control: the genuine drain (certified {certified}) must execute: {error}")
            });
        let tip = handoff::session_tip(&rig.fixture.state, &rig.source.id().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(tip.frame, 2, "control: the drain reached the checkpoint");
    }
    eprintln!("SD CONTROL: genuine drains are admitted and executed");
}

/// A rewritten anchor that the node holds is refused deterministically: the
/// output no longer matches its frame's.
#[test]
fn seal_drain_control_a_held_wrong_anchor_is_refused_deterministically() {
    for certified in [true, false] {
        let rig = DrainRig::new(DRAIN_ANCHOR, certified);
        rig.check_setup();
        for anchor in [DRAIN_HISTORY_START, 7, DRAIN_FRAME - 1] {
            let sealed = rig.sealed(&rig.submission, &[&rig.rewritten(anchor)]);
            for outcome in rig.outcomes(&sealed) {
                match outcome {
                    Err(error) if !error.is_execution_unavailable() => {}
                    other => panic!(
                        "control: a held wrong anchor {anchor} (certified {certified}) must be \
                         refused deterministically, got {other:?}"
                    ),
                }
            }
        }
    }
    eprintln!("SD CONTROL: held wrong anchors are refused deterministically");
}

/// A drain header GLOBAL already executed is passed over unread, its anchor
/// included: the submission is admitted whatever that anchor names.
#[test]
fn seal_drain_control_a_passed_over_header_is_never_read() {
    let rig = DrainRig::new(DRAIN_ANCHOR, true);
    rig.check_setup();
    let global = quil_execution::domains::GLOBAL;
    for anchor in DRAIN_UNHELD_ANCHORS {
        let mut first = rig.first.clone();
        first.global_frame_number = anchor;
        let sealed = rig.sealed(&rig.submission, &[&first, &rig.header]);
        let engine = rig
            .manager
            .validate_message(DRAIN_FRAME, &global, &handoff_bundle(&sealed));
        assert!(
            engine.is_ok(),
            "control: an executed header anchored to {anchor} is passed over: {engine:?}"
        );
    }
    eprintln!("SD CONTROL: passed-over drain headers are never read");
}

/// Every anchor no node holds is refused before it is read, by a
/// deterministic error naming it, whichever certificate covers the header.
#[test]
fn seal_drain_fix_refuses_anchors_no_node_holds_before_reading_them() {
    for certified in [true, false] {
        let rig = DrainRig::new(DRAIN_ANCHOR, certified);
        rig.check_setup();
        for anchor in DRAIN_UNHELD_ANCHORS {
            let sealed = rig.sealed(&rig.submission, &[&rig.rewritten(anchor)]);
            for outcome in rig.outcomes(&sealed) {
                match outcome {
                    Err(quil_types::error::QuilError::InvalidArgument(reason))
                        if reason.contains("a frame no node holds")
                            && reason.contains(&format!("anchor {anchor},")) => {}
                    other => panic!(
                        "SD FIX: anchor {anchor} (certified {certified}) must be refused as one \
                         no node holds, got {other:?}"
                    ),
                }
            }
        }
    }
    eprintln!("SD FIX: anchors no node holds are refused before the read");
}

/// Genuine drain headers anchored at both edges of what GLOBAL frame
/// [`DRAIN_FRAME`] admits, the network's first frame and the frame before
/// it, are admitted and executed.
#[test]
fn seal_drain_fix_admits_genuine_anchors_at_both_edges() {
    for anchor in [DRAIN_HISTORY_START, DRAIN_FRAME - 1] {
        for certified in [true, false] {
            let rig = DrainRig::new(anchor, certified);
            rig.check_setup();
            let honest = rig.sealed(&rig.submission, &[&rig.header]);
            rig.intrinsic
                .invoke_step(DRAIN_FRAME, &honest, &rig.fixture.state)
                .unwrap_or_else(|error| {
                    panic!(
                        "SD FIX: a genuine drain anchored to {anchor} (certified {certified}) \
                         must execute: {error}"
                    )
                });
        }
    }
    eprintln!("SD FIX: genuine anchors at both edges are admitted and executed");
}

/// Frames 1 to `votes.len()` of `session`, unanchored, each extending the
/// last, frame n at view 2n + 3 voting `votes[n - 1]`, certified by `keys`.
fn voting_chain(session: &Session, keys: &[FalconPrivateKey], votes: &[u64]) -> Vec<AppShardFrame> {
    let mut frames: Vec<AppShardFrame> = Vec::new();
    for (index, vote) in votes.iter().enumerate() {
        let number = session.base_frame + 1 + index as u64;
        let (parent, parent_view) = match frames.last() {
            Some(previous) => {
                let previous = previous.header.as_ref().unwrap();
                (
                    quil_crypto::poseidon::hash_bytes_to_32(&previous.output)
                        .unwrap()
                        .to_vec(),
                    previous.rank,
                )
            }
            None => (session.genesis.to_vec(), 0),
        };
        let mut header = FrameHeader {
            address: session.filter.clone(),
            frame_number: number,
            rank: 2 * (index as u64 + 1) + 3,
            difficulty: 1,
            fee_multiplier_vote: *vote,
            parent_selector: parent,
            requests_root: vec![0; 32],
            state_roots: vec![vec![0; 32]; 4],
            ..Default::default()
        };
        certify(&mut header, session, keys, parent_view);
        frames.push(AppShardFrame {
            header: Some(header),
            ..Default::default()
        });
    }
    frames
}

/// From the fee vote bound frame (here 0, so every header is judged), a
/// quorum of members without the bound certifies frame 3 voting 0 and
/// extends it with frame 4. Members carrying the bound refuse frame 3 and
/// cannot follow. GLOBAL executes neither: frame 3's header fences the
/// session at its executed tip, frame 2, and authorizes its successor from
/// there with the same committee, which then produces from a frame those
/// members hold. Frame 4 is refused past the fence, and the session is fenced
/// once. Headers in bounds execute as frames and fence nothing.
#[test]
fn a_frame_voting_out_of_bounds_fences_its_session_at_the_executed_tip() {
    let keys = keys();
    let source = session(&keys, vec![0x65; 32]);
    let fixture = Fixture::new(&source);
    let intrinsic = fixture.intrinsic();
    quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(Some(0));
    handoff::initialize(&fixture.state, 2, &source).unwrap();
    commit(&fixture.state, 2);
    let id = source.id().unwrap();
    let frames = voting_chain(&source, &keys, &[100, 110, 0, 90]);
    let wire = |frame: &AppShardFrame| canonical(frame).to_canonical_bytes().unwrap();

    // Frames 1 and 2, in bounds, execute as frames.
    for (index, global) in [(0usize, 3u64), (1, 4)] {
        assert!(intrinsic
            .validate(global, &wire(&frames[index]), None, None)
            .unwrap());
        intrinsic
            .invoke_step(global, &wire(&frames[index]), &fixture.state)
            .unwrap_or_else(|error| panic!("an honest header was refused: {error}"));
        commit(&fixture.state, global);
    }
    let tip = handoff::session_tip(&fixture.state, &id).unwrap().unwrap();
    assert_eq!(tip.frame, 2);
    assert!(!handoff::is_fenced(&fixture.state, &id).unwrap());

    // Frame 3, voting 0, then frame 4, which extends it, reach GLOBAL.
    let fenced = intrinsic.invoke_step(5, &wire(&frames[2]), &fixture.state);
    commit(&fixture.state, 5);
    let descendant = intrinsic.invoke_step(6, &wire(&frames[3]), &fixture.state);
    commit(&fixture.state, 6);
    assert!(
        handoff::is_fenced(&fixture.state, &id).unwrap(),
        "GLOBAL left a session that certified a frame voting out of bounds unfenced \
         (frame 3: {fenced:?}; frame 4: {descendant:?})"
    );
    fenced.expect("the header voting out of bounds fences its session");
    assert!(
        descendant.is_err(),
        "GLOBAL executed a frame extending one voting out of bounds"
    );
    assert_eq!(
        handoff::session_tip(&fixture.state, &id).unwrap().unwrap(),
        tip,
        "nothing of the refused frame or its descendant executed"
    );
    let fence = handoff::closed_checkpoint(&fixture.state, &id)
        .unwrap()
        .unwrap();
    assert_eq!(
        (fence.frame, fence.view, fence.digest),
        (tip.frame, tip.view, tip.digest),
        "fenced at the executed tip"
    );
    assert_eq!(
        handoff::schedule::fence_frame(&fixture.state, &id).unwrap(),
        Some(5)
    );
    let successor = handoff::head(&fixture.state, &source.filter)
        .unwrap()
        .unwrap();
    assert_eq!(successor.generation, 2);
    assert_eq!(
        successor.base_frame, tip.frame,
        "the successor starts at the tip"
    );
    assert_eq!(successor.members, source.members, "the same committee");

    // Once: frame 3 again fences nothing more.
    assert!(intrinsic
        .validate(7, &wire(&frames[2]), None, None)
        .is_err());
    assert!(intrinsic
        .invoke_step(7, &wire(&frames[2]), &fixture.state)
        .is_err());

    // The successor produces from the tip.
    let next = voting_chain(&successor, &keys, &[100]);
    assert!(intrinsic.validate(7, &wire(&next[0]), None, None).unwrap());
    intrinsic
        .invoke_step(7, &wire(&next[0]), &fixture.state)
        .unwrap();
    commit(&fixture.state, 7);
    assert_eq!(
        handoff::session_tip(&fixture.state, &successor.id().unwrap())
            .unwrap()
            .unwrap()
            .frame,
        tip.frame + 1
    );
    quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(None);
}

/// A certified frame voting out of bounds whose header no member submits
/// (devnet r6 d5, 2026-11-12: its members withheld it) reached GLOBAL never:
/// every archive refused its body at ingest and GLOBAL leaders held its
/// descendants back for that body, so the shard's GLOBAL inclusion halted
/// for every member, with no bound. An archive refusing it offers GLOBAL its
/// header, once, which fences the session at the executed tip. A frame in
/// bounds is not offered, nor one whose certificate is not its own.
#[test]
fn an_archive_refusing_a_certified_frame_voting_out_of_bounds_offers_its_fence() {
    use quil_engine::archive_ingest::{FeeFenceOffers, FrameCheck};
    let keys = keys();
    let source = session(&keys, vec![0x67; 32]);
    let fixture = Fixture::new(&source);
    let intrinsic = fixture.intrinsic();
    quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(Some(0));
    handoff::initialize(&fixture.state, 2, &source).unwrap();
    commit(&fixture.state, 2);
    let id = source.id().unwrap();
    let frames = voting_chain(&source, &keys, &[100, 0, 90]);
    let wire = |frame: &AppShardFrame| canonical(frame).to_canonical_bytes().unwrap();
    intrinsic
        .invoke_step(3, &wire(&frames[0]), &fixture.state)
        .unwrap();
    commit(&fixture.state, 3);
    let tip = handoff::session_tip(&fixture.state, &id).unwrap().unwrap();

    let offered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = offered.clone();
    let verifier = fixture
        .archive()
        .with_fee_fence_offers(FeeFenceOffers::new(Arc::new(move |bytes| {
            sink.lock().unwrap().push(bytes)
        })))
        .verifier();
    let mut borrowed = frames[1].clone();
    let certificate = frames[0].header.as_ref().unwrap();
    borrowed
        .header
        .as_mut()
        .unwrap()
        .public_key_signature_bls48581 = certificate.public_key_signature_bls48581.clone();
    for frame in [&frames[0], &frames[2], &borrowed] {
        let _ = verifier.check(frame);
    }
    assert!(
        offered.lock().unwrap().is_empty(),
        "offered a frame in bounds, or one under another frame's certificate"
    );
    for _ in 0..3 {
        assert_eq!(verifier.check(&frames[1]), FrameCheck::Refused);
    }
    let offered = offered.lock().unwrap().clone();
    assert_eq!(
        offered.len(),
        1,
        "HALT: an archive refusing a certified frame voting out of bounds offered GLOBAL \
         no fence, or offered it more than once"
    );

    intrinsic
        .invoke_step(4, &offered[0], &fixture.state)
        .unwrap_or_else(|error| panic!("GLOBAL refused the offered fence: {error}"));
    commit(&fixture.state, 4);
    assert!(handoff::is_fenced(&fixture.state, &id).unwrap());
    let fence = handoff::closed_checkpoint(&fixture.state, &id)
        .unwrap()
        .unwrap();
    assert_eq!((fence.frame, fence.digest), (tip.frame, tip.digest));
    assert!(
        intrinsic
            .invoke_step(5, &wire(&frames[2]), &fixture.state)
            .is_err(),
        "GLOBAL executed a descendant past the fence"
    );
    quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(None);
}

/// An archive offers no fence GLOBAL's committed state already refuses: a
/// certified frame voting out of bounds at or below its session's executed
/// tip. It cost a certificate verification here and one publish per
/// archive, to be refused by GLOBAL.
#[test]
fn an_archive_offers_no_fence_global_state_already_refuses() {
    use quil_engine::archive_ingest::{FeeFenceOffers, FrameCheck};
    let keys = keys();
    let source = session(&keys, vec![0x68; 32]);
    let fixture = Fixture::new(&source);
    let intrinsic = fixture.intrinsic();
    quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(Some(0));
    handoff::initialize(&fixture.state, 2, &source).unwrap();
    commit(&fixture.state, 2);
    let frames = voting_chain(&source, &keys, &[100, 0]);
    let wire = |frame: &AppShardFrame| canonical(frame).to_canonical_bytes().unwrap();
    intrinsic
        .invoke_step(3, &wire(&frames[0]), &fixture.state)
        .unwrap();
    commit(&fixture.state, 3);

    let offered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = offered.clone();
    let verifier = fixture
        .archive()
        .with_fee_fence_offers(FeeFenceOffers::new(Arc::new(move |bytes| {
            sink.lock().unwrap().push(bytes)
        })))
        .verifier();
    let at_tip = voting_chain(&source, &keys, &[0]).remove(0);
    assert_eq!(verifier.check(&at_tip), FrameCheck::Refused);
    assert!(
        offered.lock().unwrap().is_empty(),
        "AT_TIP: offered a fence at the session's executed tip"
    );
    assert_eq!(verifier.check(&frames[1]), FrameCheck::Refused);
    assert_eq!(
        offered.lock().unwrap().len(),
        1,
        "SETUP: the fence above the tip is offered"
    );
    quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(None);
}

/// An archive offers no fence of a session GLOBAL fenced since: its shard's
/// head is then the successor, a later generation than the header's
/// certificate claims, and GLOBAL refuses the header as another session's.
#[test]
fn an_archive_offers_no_fence_of_a_session_global_fenced_since() {
    use quil_engine::archive_ingest::{FeeFenceOffers, FrameCheck};
    let keys = keys();
    let source = session(&keys, vec![0x6a; 32]);
    let fixture = Fixture::new(&source);
    let intrinsic = fixture.intrinsic();
    quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(Some(0));
    handoff::initialize(&fixture.state, 2, &source).unwrap();
    commit(&fixture.state, 2);
    let id = source.id().unwrap();
    let frames = voting_chain(&source, &keys, &[100, 0, 0]);
    let wire = |frame: &AppShardFrame| canonical(frame).to_canonical_bytes().unwrap();
    intrinsic
        .invoke_step(3, &wire(&frames[0]), &fixture.state)
        .unwrap();
    commit(&fixture.state, 3);

    let offered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = offered.clone();
    let verifier = fixture
        .archive()
        .with_fee_fence_offers(FeeFenceOffers::new(Arc::new(move |bytes| {
            sink.lock().unwrap().push(bytes)
        })))
        .verifier();
    assert_eq!(verifier.check(&frames[1]), FrameCheck::Refused);
    let fence = offered.lock().unwrap().clone();
    assert_eq!(fence.len(), 1, "SETUP: the fence above the tip is offered");
    intrinsic.invoke_step(4, &fence[0], &fixture.state).unwrap();
    commit(&fixture.state, 4);
    assert!(handoff::is_fenced(&fixture.state, &id).unwrap());
    assert!(
        handoff::head(&fixture.state, &source.filter)
            .unwrap()
            .unwrap()
            .generation
            > source.generation,
        "SETUP: the fence authorized the successor"
    );

    assert_eq!(verifier.check(&frames[2]), FrameCheck::Refused);
    assert_eq!(
        offered.lock().unwrap().len(),
        1,
        "FENCED: offered a fence of a session GLOBAL fenced already"
    );
    quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(None);
}

/// GLOBAL judges a header voting out of bounds by its session's committed
/// state before its certificate: one at or below the executed tip is
/// refused for that, whatever certifies it, at no verification's cost.
#[test]
fn a_fence_global_state_refuses_is_refused_before_its_certificate_is_verified() {
    let keys = keys();
    let source = session(&keys, vec![0x69; 32]);
    let fixture = Fixture::new(&source);
    let intrinsic = fixture.intrinsic();
    quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(Some(0));
    handoff::initialize(&fixture.state, 2, &source).unwrap();
    commit(&fixture.state, 2);
    let wire = |frame: &AppShardFrame| canonical(frame).to_canonical_bytes().unwrap();
    let first = voting_chain(&source, &keys, &[100]).remove(0);
    intrinsic
        .invoke_step(3, &wire(&first), &fixture.state)
        .unwrap();
    commit(&fixture.state, 3);

    let forged = voting_chain(&source, &self::keys(), &[0]).remove(0);
    let refused = intrinsic
        .validate(4, &wire(&forged), None, None)
        .expect_err("a fence at the executed tip")
        .to_string();
    assert!(
        refused.contains("at or above frame 1"),
        "CERT_FIRST: refused by its certificate before its session's state: {refused}"
    );
    quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(None);
}

/// A header voting out of bounds is admitted as fence evidence only with its
/// session's certificate and above the executed tip: a forged certificate
/// is refused, and so is the header once GLOBAL executed a frame at or
/// above it (here its descendant, out of order), since a fence at the tip
/// would then name a descendant of the refused frame. Neither fences the
/// session.
#[test]
fn a_frame_voting_out_of_bounds_fences_only_with_its_certificate_above_the_tip() {
    let keys = keys();
    let source = session(&keys, vec![0x66; 32]);
    let fixture = Fixture::new(&source);
    let intrinsic = fixture.intrinsic();
    quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(Some(0));
    handoff::initialize(&fixture.state, 2, &source).unwrap();
    commit(&fixture.state, 2);
    let id = source.id().unwrap();
    let frames = voting_chain(&source, &keys, &[100, 0, 100]);
    let wire = |frame: &AppShardFrame| canonical(frame).to_canonical_bytes().unwrap();

    // Signed by keys that are not the session's.
    let forged = voting_chain(&source, &self::keys(), &[100, 0]);
    assert!(intrinsic
        .validate(3, &wire(&forged[1]), None, None)
        .is_err());
    assert!(intrinsic
        .invoke_step(3, &wire(&forged[1]), &fixture.state)
        .is_err());

    for (index, global) in [(0usize, 3u64), (2, 4)] {
        intrinsic
            .invoke_step(global, &wire(&frames[index]), &fixture.state)
            .unwrap();
        commit(&fixture.state, global);
    }
    assert_eq!(
        handoff::session_tip(&fixture.state, &id)
            .unwrap()
            .unwrap()
            .frame,
        3
    );
    assert!(intrinsic
        .validate(5, &wire(&frames[1]), None, None)
        .is_err());
    assert!(intrinsic
        .invoke_step(5, &wire(&frames[1]), &fixture.state)
        .is_err());
    commit(&fixture.state, 5);
    assert!(!handoff::is_fenced(&fixture.state, &id).unwrap());
    assert_eq!(
        handoff::head(&fixture.state, &source.filter)
            .unwrap()
            .unwrap()
            .generation,
        1
    );
    quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(None);
}

/// A session whose frame 1 GLOBAL executed at frame 3, judged from the fee
/// vote bound frame 0 (every header), and an archive leader proposing
/// [`CROWD_FRAME`] over it.
struct FenceRig {
    fixture: Fixture,
    keys: Vec<FalconPrivateKey>,
    source: Session,
    first: AppShardFrame,
    /// The timestamp of every frame 2 the rig makes, so that two of them
    /// differ only by their signers.
    timestamp: i64,
    archive: ArchiveLeader,
}

impl FenceRig {
    fn new(filter: u8) -> Self {
        let keys = keys();
        let source = session(&keys, vec![filter; 32]);
        let fixture = Fixture::new(&source);
        quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(Some(0));
        handoff::initialize(&fixture.state, 2, &source).unwrap();
        commit(&fixture.state, 2);
        let first = voting_chain(&source, &keys, &[100]).remove(0);
        fixture
            .intrinsic()
            .invoke_step(
                3,
                &canonical(&first).to_canonical_bytes().unwrap(),
                &fixture.state,
            )
            .unwrap();
        commit(&fixture.state, 3);
        let archive = ArchiveLeader::new(&fixture);
        Self {
            fixture,
            keys,
            source,
            first,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64,
            archive,
        }
    }

    /// The canonical header of frame 2, extending frame 1 and voting `vote`,
    /// anchored at GLOBAL frame `anchor` whose output is `anchor_output`,
    /// certified by `signers` of the session's four members.
    fn second(&self, vote: u64, anchor: u64, anchor_output: &[u8], signers: usize) -> Vec<u8> {
        let first = self.first.header.as_ref().unwrap();
        let mut header = FrameHeader {
            address: self.source.filter.clone(),
            frame_number: 2,
            rank: 7,
            difficulty: 1,
            timestamp: self.timestamp,
            global_frame_number: anchor,
            fee_multiplier_vote: vote,
            parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&first.output)
                .unwrap()
                .to_vec(),
            requests_root: vec![0; 32],
            state_roots: vec![vec![0; 32]; 4],
            ..Default::default()
        };
        certify_anchored_by(
            &mut header,
            &self.source,
            &self.keys,
            first.rank,
            anchor_output,
            signers,
        );
        quil_execution::global_intrinsic::conversions::frame_header_from_proto(&header)
            .to_canonical_bytes()
            .unwrap()
    }

    /// The canonical header of frame `frame` of `session`, a session GLOBAL
    /// has not authorized, voting `vote` at rank `rank`, anchored at GLOBAL
    /// frame 4 whose output is `anchor_output`, certified by three members.
    fn unauthorized(
        &self,
        session: &Session,
        frame: u64,
        vote: u64,
        rank: u64,
        anchor_output: &[u8],
    ) -> Vec<u8> {
        let mut header = FrameHeader {
            address: session.filter.clone(),
            frame_number: frame,
            rank,
            difficulty: 1,
            timestamp: self.timestamp,
            global_frame_number: 4,
            fee_multiplier_vote: vote,
            parent_selector: vec![0x5a; 32],
            requests_root: vec![0; 32],
            state_roots: vec![vec![0; 32]; 4],
            ..Default::default()
        };
        certify_anchored_by(&mut header, session, &self.keys, 1, anchor_output, 3);
        quil_execution::global_intrinsic::conversions::frame_header_from_proto(&header)
            .to_canonical_bytes()
            .unwrap()
    }

    fn propose(&self, rank: u64) -> Vec<Vec<u8>> {
        propose(&self.archive.leader, &self.archive.parent, rank)
    }

    fn validate(&self, bundle: &[u8]) -> Result<()> {
        self.archive
            .manager
            .validate_message(CROWD_FRAME, &quil_execution::domains::GLOBAL, bundle)
    }

    fn fenced(&self) -> bool {
        handoff::is_fenced(&self.fixture.state, &self.source.id().unwrap()).unwrap()
    }
}

impl Drop for FenceRig {
    fn drop(&mut self) {
        quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(None);
    }
}

/// A GLOBAL message bundle carrying the shard frame header bytes `header`.
fn header_bundle(header: Vec<u8>) -> Vec<u8> {
    quil_execution::message_envelope::CanonicalMessageBundle {
        requests: vec![Some(
            quil_execution::message_envelope::CanonicalMessageRequest {
                inner_type_prefix:
                    quil_execution::global_intrinsic::frame_header::TYPE_FRAME_HEADER,
                inner_bytes: header,
            },
        )],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// An archive lacking the GLOBAL frame a header voting out of bounds anchors
/// to, inside its window, cannot judge it: validation and execution give the
/// unavailable class, so the GLOBAL frame carrying it waits for the anchor,
/// as archive sync waits for its anchors. Refused instead, the archives
/// lacking the anchor would skip the header that the others execute as a
/// fence, and GLOBAL state would split. Once the anchor is held, the header
/// fences its session at the executed tip.
#[test]
fn a_header_voting_out_of_bounds_waits_for_its_anchor_and_then_fences() {
    let rig = FenceRig::new(0x67);
    let anchor_output = vec![0x46; 516];
    let header = rig.second(0, 4, &anchor_output, 3);
    let intrinsic = rig.fixture.intrinsic();
    let validated = intrinsic.validate(5, &header, None, None).map(|_| ());
    let executed = intrinsic.invoke_step(5, &header, &rig.fixture.state);
    for (what, outcome) in [("validation", validated), ("execution", executed)] {
        let error = outcome.expect_err("a header judged without its anchor");
        assert!(
            error.is_execution_unavailable(),
            "SPLIT: GLOBAL {what} without the anchor refused a header voting out of bounds \
             instead of waiting for the anchor: {error}"
        );
    }
    assert!(!rig.fenced());

    store_global_frame(&rig.fixture, 4, &anchor_output);
    intrinsic
        .invoke_step(5, &header, &rig.fixture.state)
        .unwrap_or_else(|error| {
            panic!("the header did not fence once its anchor was held: {error}")
        });
    commit(&rig.fixture.state, 5);
    assert!(rig.fenced());
    let id = rig.source.id().unwrap();
    assert_eq!(
        handoff::closed_checkpoint(&rig.fixture.state, &id)
            .unwrap()
            .unwrap()
            .frame,
        1,
        "fenced at the executed tip"
    );
}

/// A GLOBAL leader that cannot judge a header voting out of bounds yet (it
/// lacks the anchor) leaves it in the mempool, as it leaves a shard tip it
/// cannot judge, and carries it once it can. Dropped, the header would be
/// lost: its session's members already refused the frame, and GLOBAL would
/// never fence the session.
#[test]
fn a_leader_keeps_a_header_voting_out_of_bounds_it_cannot_judge_yet() {
    let rig = FenceRig::new(0x68);
    let anchor_output = vec![0x47; 516];
    let evidence = header_bundle(rig.second(0, 4, &anchor_output, 3));
    assert!(
        rig.archive.collector.add_message(1, evidence.clone()),
        "SETUP: the mempool must take the header"
    );
    let unavailable = rig
        .validate(&evidence)
        .expect_err("SETUP: the leader must lack the anchor");
    assert!(
        unavailable.is_execution_unavailable(),
        "SETUP: {unavailable}"
    );

    let proposal = rig.propose(1);
    assert!(!proposal.contains(&evidence));
    assert_eq!(
        rig.archive.collector.total_pending(),
        1,
        "LOST: the leader dropped a header voting out of bounds it could not judge yet"
    );

    store_global_frame(&rig.fixture, 4, &anchor_output);
    rig.validate(&evidence)
        .unwrap_or_else(|error| panic!("SETUP: the header must validate with its anchor: {error}"));
    assert!(
        rig.propose(2).contains(&evidence),
        "LOST: the header did not ride once the leader held its anchor"
    );
}

/// Copies of one header voting out of bounds: one with bytes appended that
/// still decodes to the header never reaches the mempool; one whose
/// appended bytes do not decode is no copy, validation refuses it and a
/// leader drops it; and of two valid copies, differing only by their
/// signers, one rides, the one with the most signers; the other waits.
/// Every copy that rode would cost every archive a certificate verification
/// before its refusal, and any peer can make copies.
#[test]
fn a_proposal_carries_one_copy_of_a_header_voting_out_of_bounds() {
    use quil_engine::message_collector::{Refusal, SubmitOutcome};
    let rig = FenceRig::new(0x69);
    let anchor_output = vec![0x48; 516];
    store_global_frame(&rig.fixture, 4, &anchor_output);
    let most = rig.second(0, 4, &anchor_output, 4);
    // An empty attestation trailer, then bytes the decoder ignores.
    let mut appended = most.clone();
    appended.extend_from_slice(&[0, 0, 0, 0, 0xee, 0xee, 0xee]);
    assert_eq!(
        CanonicalHeader::from_canonical_bytes(&appended).unwrap(),
        CanonicalHeader::from_canonical_bytes(&most).unwrap(),
        "SETUP: the header with bytes appended must decode to the header"
    );
    assert_eq!(
        rig.archive
            .collector
            .add_message_outcome(1, header_bundle(appended)),
        SubmitOutcome::Filtered(Refusal::InvalidShardFrame),
        "COPIES: a header with bytes appended reached the mempool"
    );
    let mut undecodable = most.clone();
    undecodable.extend_from_slice(&[0xee; 3]);
    let refused = rig
        .validate(&header_bundle(undecodable))
        .expect_err("COPIES: a header with bytes appended that do not decode validated");
    assert!(
        !refused.is_execution_unavailable(),
        "COPIES: a leader keeps a header that does not decode: {refused}"
    );
    let copies = [
        header_bundle(rig.second(0, 4, &anchor_output, 3)),
        header_bundle(most),
    ];
    for copy in &copies {
        assert!(
            rig.archive.collector.add_message(1, copy.clone()),
            "SETUP: the mempool must take each valid copy"
        );
        rig.validate(copy)
            .unwrap_or_else(|error| panic!("SETUP: each copy must validate: {error}"));
    }

    let proposal = rig.propose(1);
    assert_eq!(
        carried(&proposal, &copies),
        1,
        "COPIES: a proposal carried {} copies of one header voting out of bounds",
        carried(&proposal, &copies)
    );
    assert!(
        proposal.contains(&copies[1]),
        "the copy with the most signers rides"
    );
    assert_eq!(
        rig.archive.collector.total_pending(),
        2,
        "the other copy waits"
    );
}

/// A header voting out of bounds without its session's certificate (here a
/// legacy aggregate signature in its place) names no session to fence: it is
/// refused with the fee vote's refusal and fences nothing.
#[test]
fn a_header_voting_out_of_bounds_without_a_session_certificate_fences_nothing() {
    let rig = FenceRig::new(0x6a);
    let anchor_output = vec![0x49; 516];
    store_global_frame(&rig.fixture, 4, &anchor_output);
    let mut op =
        CanonicalHeader::from_canonical_bytes(&rig.second(0, 4, &anchor_output, 3)).unwrap();
    op.public_key_signature_bls48581 = vec![0xab; 74];
    let legacy = op.to_canonical_bytes().unwrap();
    let intrinsic = rig.fixture.intrinsic();
    let refused = intrinsic
        .validate(5, &legacy, None, None)
        .expect_err("LEGACY: a header without a session certificate admitted as fence evidence")
        .to_string();
    assert!(
        refused.contains("fee multiplier vote"),
        "LEGACY: refused for another reason: {refused}"
    );
    assert!(intrinsic
        .invoke_step(5, &legacy, &rig.fixture.state)
        .is_err());
    assert!(!rig.fenced());
    assert_eq!(
        handoff::head(&rig.fixture.state, &rig.source.filter)
            .unwrap()
            .unwrap()
            .generation,
        1
    );
}

/// An archive whose collector verifies what it holds files certified fee
/// vote fence evidence in its window as verified, once: a second copy is a
/// duplicate. A private proposal copy keeps it, as it keeps what the
/// collector held verified, and the leader carries it in its GLOBAL
/// proposal, whose execution fences the session at the executed tip.
/// Answered as a duplicate instead, the evidence was never filed, its
/// sender never sent it again, and no fixed archive fenced the session.
#[test]
fn an_archive_files_certified_fence_evidence_verified_and_its_leader_fences() {
    use quil_engine::message_collector::{MessageCollector, SubmitOutcome};
    let rig = FenceRig::new(0x6b);
    let anchor_output = vec![0x4a; 516];
    store_global_frame(&rig.fixture, 4, &anchor_output);
    let header = rig.second(0, 4, &anchor_output, 3);
    let evidence = header_bundle(header.clone());
    rig.validate(&evidence)
        .unwrap_or_else(|error| panic!("SETUP: the evidence must validate: {error}"));

    let collector = &rig.archive.collector;
    assert_eq!(
        collector.add_message_outcome(1, evidence.clone()),
        SubmitOutcome::Accepted,
        "EVIDENCE-DROPPED: the archive did not file certified fence evidence in its window"
    );
    assert!(
        collector.is_verified(&evidence),
        "EVIDENCE-UNVERIFIED: certified fence evidence was filed unverified"
    );
    assert_eq!(
        collector.add_message_outcome(1, evidence.clone()),
        SubmitOutcome::Duplicate,
        "a second copy of the evidence is a duplicate"
    );
    // A private proposal copy admits what the collector held verified so
    // (`MessageCollector::proposal_copy`).
    let copy = MessageCollector::new();
    assert!(
        copy.add_verified_message(1, evidence.clone()),
        "EVIDENCE-COPY-DROPPED: a proposal copy dropped the verified evidence"
    );
    assert!(copy.is_verified(&evidence));

    assert!(
        rig.propose(1).contains(&evidence),
        "EVIDENCE-NEVER-RODE: the leader's proposal left the evidence out"
    );
    assert!(!rig.fenced());
    rig.fixture
        .intrinsic()
        .invoke_step(CROWD_FRAME, &header, &rig.fixture.state)
        .unwrap_or_else(|error| panic!("the carried evidence did not fence: {error}"));
    commit(&rig.fixture.state, CROWD_FRAME);
    assert!(
        rig.fenced(),
        "EVIDENCE-UNFENCED: the evidence the leader carried fenced nothing"
    );
}

/// Fee vote fence evidence an archive cannot verify yet, its session
/// authorized by no GLOBAL frame executed here while it is anchored past
/// execution, is filed unverified for the leader to verify, as before the
/// archive verified evidence, when an active prover delivered it. Refused as
/// awaiting execution from every sender (until 2026-11-22), it was never
/// offered again. Any other sender's is refused retryably (2026-11-23):
/// anyone can write evidence, and held unverified it filled a rank's count.
#[test]
fn fence_evidence_a_lagging_archive_cannot_verify_is_filed_unverified() {
    use quil_engine::message_collector::{Provenance, Refusal, SubmitOutcome};
    let rig = FenceRig::new(0x6c);
    let anchor_output = vec![0x4b; 516];
    store_global_frame(&rig.fixture, 4, &anchor_output);
    let successor = session(&rig.keys, vec![0x6d; 32]);
    let evidence = header_bundle(rig.unauthorized(&successor, 2, 0, 7, &anchor_output));
    let error = rig
        .validate(&evidence)
        .expect_err("SETUP: no GLOBAL frame executed here authorized the session");
    assert!(
        quil_execution::global_intrinsic::handoff::frames::unauthorized_generation(&error),
        "SETUP: the evidence must be refused as unauthorized: {error}"
    );

    let collector = &rig.archive.collector;
    assert_eq!(
        collector.add_message_outcome_from(1, evidence.clone(), Provenance::Other),
        SubmitOutcome::Filtered(Refusal::AwaitingExecution),
        "EVIDENCE-OTHER: a sender no active prover had its unverifiable evidence held"
    );
    assert!(Refusal::AwaitingExecution.retryable());
    assert_eq!(collector.total_pending(), 0);
    assert_eq!(
        collector.add_message_outcome_from(1, evidence.clone(), Provenance::Prover),
        SubmitOutcome::Accepted,
        "EVIDENCE-AWAITS: an archive whose execution lags refused a prover's fence evidence"
    );
    assert!(!collector.is_verified(&evidence));
    assert_eq!(collector.total_pending(), 1);
}

/// A frame an archive cannot judge yet, as it lacks the GLOBAL frame it
/// anchors to, is refused retryably from a sender that is no active
/// prover; once the archive holds that anchor, the same copy from that
/// sender is verified and accepted, so the refusal's retry ends.
#[test]
fn a_frame_refused_awaiting_its_anchor_is_accepted_once_the_anchor_is_held() {
    use quil_engine::message_collector::{Provenance, Refusal, SubmitOutcome};
    let rig = FenceRig::new(0x71);
    let anchor_output = vec![0x4e; 516];
    let frame = header_bundle(rig.second(100, 4, &anchor_output, 3));
    let unavailable = rig
        .validate(&frame)
        .expect_err("SETUP: the archive must lack the anchor");
    assert!(
        unavailable.is_execution_unavailable(),
        "SETUP: {unavailable}"
    );
    let collector = &rig.archive.collector;
    let submit = || collector.add_message_outcome_from(1, frame.clone(), Provenance::Other);
    assert_eq!(
        submit(),
        SubmitOutcome::Filtered(Refusal::AwaitingExecution),
        "SETUP: a sender no active prover must be refused while the archive lacks the anchor"
    );
    assert_eq!(collector.total_pending(), 0);

    store_global_frame(&rig.fixture, 4, &anchor_output);
    rig.validate(&frame)
        .unwrap_or_else(|error| panic!("SETUP: the frame must validate with its anchor: {error}"));
    let outcome = submit();
    eprintln!("HELD-SEAL-FILL rank=1 awaiting execution gate end, anchor held: {outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "AWAIT-GATE-END: the archive holds the anchor, yet the frame refused while it lacked it \
         was refused again"
    );
    assert!(
        collector.is_verified(&frame),
        "AWAIT-GATE-END: accepted unverified"
    );
}

/// Fee vote fence evidence that waits for execution takes no place among
/// its shard's frames held while they wait: after it, a copy of the lowest
/// held frame is still admitted. Counted as a frame, a header voting out of
/// bounds, higher than every held frame, evicted the lowest one.
#[test]
fn fence_evidence_waiting_for_execution_leaves_its_shards_held_frames() {
    use quil_engine::execution_deferral::MAX_HELD_PER_SHARD;
    use quil_engine::message_collector::SubmitOutcome;
    let rig = FenceRig::new(0x6e);
    let anchor_output = vec![0x4c; 516];
    store_global_frame(&rig.fixture, 4, &anchor_output);
    let successor = session(&rig.keys, vec![0x6f; 32]);
    let collector = &rig.archive.collector;
    let held = 2..2 + MAX_HELD_PER_SHARD as u64;
    for frame in held.clone() {
        let bundle = header_bundle(rig.unauthorized(&successor, frame, 100, 7, &anchor_output));
        let error = rig
            .validate(&bundle)
            .expect_err("SETUP: no GLOBAL frame executed here authorized the session");
        assert!(
            quil_execution::global_intrinsic::handoff::frames::unauthorized_generation(&error),
            "SETUP: frame {frame} must be refused as unauthorized: {error}"
        );
        assert_eq!(
            collector.add_message_outcome(1, bundle),
            SubmitOutcome::Accepted,
            "SETUP: frame {frame} must be held while it waits"
        );
    }
    let evidence = header_bundle(rig.unauthorized(&successor, held.end, 0, 7, &anchor_output));
    assert_eq!(
        collector.add_message_outcome(1, evidence.clone()),
        SubmitOutcome::Accepted
    );
    assert!(!collector.is_verified(&evidence));

    let lowest = header_bundle(rig.unauthorized(&successor, held.start, 100, 8, &anchor_output));
    assert_eq!(
        collector.add_message_outcome(1, lowest),
        SubmitOutcome::Accepted,
        "EVIDENCE-EVICTED: fence evidence took the place of its shard's lowest held frame"
    );
}

/// A bundle carrying fee vote fence evidence beside a frame the archive
/// already holds verified files the evidence. Judged whole by the frame's
/// keys, the bundle was a duplicate and the evidence was dropped with it.
#[test]
fn a_bundle_carrying_fence_evidence_beside_a_held_frame_files_the_evidence() {
    use quil_engine::message_collector::SubmitOutcome;
    let rig = FenceRig::new(0x70);
    let anchor_output = vec![0x4d; 516];
    store_global_frame(&rig.fixture, 4, &anchor_output);
    let frame = rig.second(100, 4, &anchor_output, 3);
    let collector = &rig.archive.collector;
    assert_eq!(
        collector.add_message_outcome(1, header_bundle(frame.clone())),
        SubmitOutcome::Accepted,
        "SETUP: the archive must hold the frame"
    );
    assert!(
        collector.is_verified(&header_bundle(frame.clone())),
        "SETUP: the archive must hold the frame verified"
    );
    let evidence = rig.second(0, 4, &anchor_output, 3);
    let request = |inner_bytes| {
        Some(quil_execution::message_envelope::CanonicalMessageRequest {
            inner_type_prefix: quil_execution::global_intrinsic::frame_header::TYPE_FRAME_HEADER,
            inner_bytes,
        })
    };
    let mixed = quil_execution::message_envelope::CanonicalMessageBundle {
        requests: vec![request(frame), request(evidence.clone())],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap();

    assert_eq!(
        collector.add_message_outcome(1, mixed),
        SubmitOutcome::Accepted,
        "MIXED-DROPPED: a held frame beside fence evidence dropped the evidence"
    );
    assert!(
        collector.is_verified(&header_bundle(evidence)),
        "MIXED-DROPPED: the archive does not hold the evidence verified"
    );
}

/// No key signs twice: a session certifies frame 2, an archive buffers it,
/// and GLOBAL, which executed frame 1 only, fences the session there. The
/// successor, a committee of other keys, certifies its own frames 2 to 4.
/// GLOBAL carries frame 4 while the archive lacks the successor's 2 and 3:
/// the discarded frame 2 must not be applied, though it would be refused if
/// it arrived now. The archive waits, and applies the successor's frames.
#[tokio::test(flavor = "multi_thread")]
async fn a_frame_certified_before_its_session_was_fenced_is_not_applied_after_it() {
    use handoff::schedule::{fence_due_frame, fence_stalled_sources};
    use quil_types::store::ClockStore as _;
    let keys = keys();
    let next_keys = self::keys();
    let filter = vec![0x71; 32];
    let source = session(&keys, filter.clone());
    let desired = session(&next_keys, filter.clone());
    assert!(
        source
            .members
            .iter()
            .all(|key| !desired.members.contains(key)),
        "SETUP: no key may sit in both committees"
    );
    let mut everyone = source.clone();
    everyone.members.extend(desired.members.clone());
    let fixture = Fixture::new(&everyone);
    let state = &fixture.state;
    handoff::initialize(state, 2, &source).unwrap();
    commit(state, 2);

    // The session certifies frames 1 and 2; GLOBAL executes frame 1 only.
    let old = voting_chain(&source, &keys, &[100, 100]);
    let (gap_tx, _gap_rx) = tokio::sync::mpsc::channel(64);
    let mut archive = fixture.archive().with_gap_fetch(gap_tx).sequenced();
    let validator = fixture.validator();
    for frame in &old {
        assert!(validator.validate(frame).unwrap());
        archive.ingest(&prost::Message::encode_to_vec(frame));
    }
    assert!(archive.materialize_through(&filter, 1).unwrap());
    fixture
        .intrinsic()
        .invoke_step(3, &canonical(&old[0]).to_canonical_bytes().unwrap(), state)
        .unwrap();
    commit(state, 3);

    // The session never seals, so GLOBAL fences it at frame 1.
    handoff::schedule(
        state,
        4,
        vec![filter.clone()],
        vec![DesiredCommittee {
            filter: filter.clone(),
            members: desired.members,
        }],
    )
    .unwrap();
    commit(state, 4);
    let due = fence_due_frame(4);
    let filters = [filter.clone()];
    assert_eq!(
        fence_stalled_sources(state, due, &filters, None).unwrap(),
        1
    );
    commit(state, due);
    let successor = handoff::head(state, &filter).unwrap().unwrap();
    assert_eq!((successor.generation, successor.base_frame), (2, 1));
    assert!(
        validator.validate(&old[1]).is_err(),
        "SETUP: the discarded frame must be refused once the fence is in view"
    );

    let new = voting_chain(&successor, &next_keys, &[100, 100, 100]);
    for frame in &new {
        assert!(validator.validate(frame).unwrap());
    }
    let carried = HashMap::from([(4, new[2].header.clone().unwrap())]);
    archive.ingest(&prost::Message::encode_to_vec(&new[2]));
    let reached = archive
        .materialize_through_vouched(&filter, 4, &carried, due + 1)
        .unwrap();
    eprintln!("LATE-FRAME: the walk ran with the fenced session's frame 2 buffered");
    assert_eq!(
        fixture.cursor(&filter),
        1,
        "LATE-FRAME: the archive applied the frame the fence discarded"
    );
    assert!(!reached);

    for frame in [&new[1], &new[0]] {
        assert_eq!(fixture.cursor(&filter), 1);
        archive.ingest(&prost::Message::encode_to_vec(frame));
        archive
            .materialize_through_vouched(&filter, 4, &carried, due + 1)
            .unwrap();
    }
    assert_eq!(fixture.cursor(&filter), 4, "the successor's frames apply");
    assert_eq!(
        fixture
            .clock
            .get_shard_clock_frame(&filter, 2, false)
            .unwrap()
            .header
            .unwrap()
            .output,
        new[0].header.as_ref().unwrap().output,
        "the archive serves the successor's frame 2"
    );
}

// The named storage beacon epoch: a frame's storage root answers for the one
// beacon its parent's anchor fixes (`storage_seat::named_beacon`).

/// A shard GLOBAL executes in the hash proof epochs, the named storage beacon
/// rule from `epoch` on. Every member holds a sealed seat for epoch 0, which
/// all the rig's frames are anchored in.
struct BeaconRig {
    fixture: Fixture,
    intrinsic: GlobalIntrinsic,
    /// The highest GLOBAL frame stored.
    head: u64,
}

impl Drop for BeaconRig {
    fn drop(&mut self) {
        quil_types::consensus::set_named_storage_beacon_epoch_for_thread(None);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        quil_types::consensus::set_late_header_credit_epoch_for_thread(None);
        quil_types::consensus::set_anchored_issuance_epoch_for_thread(None);
        handoff::set_seal_drain_frame_for_thread(None);
    }
}

/// The address of member `index` of `session`.
fn beacon_member(session: &Session, index: usize) -> [u8; 32] {
    quil_crypto::poseidon::hash_bytes_to_32(&session.members[index]).unwrap()
}

impl BeaconRig {
    /// `source` authorized at GLOBAL frame 2; the members of `later` are
    /// known too.
    fn new(source: &Session, later: &[Vec<u8>], epoch: u64) -> Self {
        use quil_execution::global_intrinsic::storage_seat;
        quil_types::consensus::set_anchored_issuance_epoch_for_thread(Some(0));
        quil_types::consensus::set_late_header_credit_epoch_for_thread(Some(0));
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
        quil_types::consensus::set_named_storage_beacon_epoch_for_thread(Some(epoch));
        handoff::set_seal_drain_frame_for_thread(Some(6));
        let mut everyone = source.clone();
        everyone.members.extend_from_slice(later);
        let fixture = Fixture::new(&everyone);
        handoff::initialize(&fixture.state, 2, source).unwrap();
        for index in 0..everyone.members.len() {
            let mut seat =
                storage_seat::Seat::new(beacon_member(&everyone, index), source.filter.clone());
            seat.register(0, &[vec![0]], 1);
            assert!(seat.seal(0, 1));
            storage_seat::write(&fixture.state, 2, &seat).unwrap();
        }
        commit(&fixture.state, 2);
        let intrinsic = fixture.intrinsic();
        let mut rig = Self {
            fixture,
            intrinsic,
            head: 1,
        };
        rig.advance(4);
        rig
    }

    /// Store GLOBAL frames up to `head`.
    fn advance(&mut self, head: u64) {
        for number in self.head + 1..=head {
            store_global_frame_at(&self.fixture, number, &drain_global_output(number), 160_000);
        }
        self.head = self.head.max(head);
    }

    /// GLOBAL frame `number` executes `header`.
    fn execute(&mut self, number: u64, header: &CanonicalHeader) {
        self.advance(number - 1);
        self.intrinsic
            .invoke_step(
                number,
                &header.to_canonical_bytes().unwrap(),
                &self.fixture.state,
            )
            .expect("a certified header executes whatever its storage root names");
        commit(&self.fixture.state, number);
    }

    /// GLOBAL frame 15 seals `source` at `last`, which only the seal brings,
    /// and starts its successor with `next_members`.
    fn seal(
        &mut self,
        source: &Session,
        keys: &[FalconPrivateKey],
        last: &CanonicalHeader,
        next_members: Vec<Vec<u8>>,
    ) {
        let request = handoff::schedule(
            &self.fixture.state,
            14,
            vec![source.filter.clone()],
            vec![DesiredCommittee {
                filter: source.filter.clone(),
                members: next_members,
            }],
        )
        .unwrap();
        commit(&self.fixture.state, 14);
        let seal = Seal {
            request: request.id().unwrap(),
            session: source.id().unwrap(),
            view: last.rank + 2,
            checkpoint: Checkpoint {
                frame: last.frame_number,
                view: last.rank,
                digest: quil_crypto::poseidon::hash_bytes_to_32(&last.output).unwrap(),
                state_roots: [[0; 32]; 4],
                history_root: [0x66; 32],
            },
        };
        let sealed = handoff::SealSubmission {
            submission: CertificateSubmission {
                certificate: sign(source, keys, last.rank + 2, last.rank, seal.digest()),
                seal,
            },
            drain: vec![last.to_canonical_bytes().unwrap()],
        }
        .to_canonical_bytes()
        .unwrap();
        self.advance(14);
        self.intrinsic
            .invoke_step(15, &sealed, &self.fixture.state)
            .unwrap();
        commit(&self.fixture.state, 15);
    }

    /// The app frames of `member` GLOBAL chained, with their beacons.
    fn chained(&self, session: &Session, member: usize) -> Vec<(u64, u64)> {
        quil_execution::global_intrinsic::storage_seat::read(
            &self.fixture.state,
            &beacon_member(session, member),
            &session.filter,
        )
        .unwrap()
        .unwrap()
        .slot(0)
        .unwrap()
        .chained
        .iter()
        .map(|chained| (chained.frame, chained.beacon))
        .collect()
    }

    /// The beacon a proposer with the rig's GLOBAL frames names for a frame
    /// anchored at `anchor`; `None`: it commits no root.
    fn proposed_beacon(&self, anchor: u64, parent_anchor: u64) -> Option<u64> {
        quil_engine::app_engine::storage_beacon_frame(
            self.fixture.clock.as_ref(),
            anchor,
            &drain_global_output(anchor),
            parent_anchor,
        )
        .map(|(beacon, _)| beacon)
    }
}

/// A frame's storage commitment at `beacon`; `None`: the frame commits none.
fn beacon_commitment(beacon: Option<u64>) -> Vec<u8> {
    beacon
        .map(|beacon| {
            quil_execution::global_intrinsic::storage_seat::encode_commitment(&[0x11; 32], beacon)
        })
        .unwrap_or_default()
}

/// The certified frames of one session, each extending the last.
struct BeaconChain<'a> {
    session: &'a Session,
    keys: &'a [FalconPrivateKey],
    number: u64,
    view: u64,
    parent_view: u64,
    parent: Vec<u8>,
}

impl<'a> BeaconChain<'a> {
    fn new(session: &'a Session, keys: &'a [FalconPrivateKey]) -> Self {
        Self {
            session,
            keys,
            number: session.base_frame + 1,
            view: 5,
            parent_view: 0,
            parent: session.genesis.to_vec(),
        }
    }

    /// The next frame, proposed by `member` and anchored at `anchor`, its
    /// storage root answering for `beacon`.
    fn next(&mut self, member: usize, anchor: u64, beacon: u64) -> CanonicalHeader {
        self.next_with_roots(member, anchor, beacon, vec![vec![0; 32]; 4])
    }

    /// [`Self::next`] with the state roots `state_roots`.
    fn next_with_roots(
        &mut self,
        member: usize,
        anchor: u64,
        beacon: u64,
        state_roots: Vec<Vec<u8>>,
    ) -> CanonicalHeader {
        self.next_committing(member, anchor, beacon_commitment(Some(beacon)), state_roots)
    }

    /// [`Self::next_with_roots`] with the storage commitment `commitment`.
    fn next_committing(
        &mut self,
        member: usize,
        anchor: u64,
        commitment: Vec<u8>,
        state_roots: Vec<Vec<u8>>,
    ) -> CanonicalHeader {
        let mut header = FrameHeader {
            address: self.session.filter.clone(),
            frame_number: self.number,
            rank: self.view,
            difficulty: 1,
            timestamp: 1_700_000_000_000,
            global_frame_number: anchor,
            prover: beacon_member(self.session, member).to_vec(),
            parent_selector: self.parent.clone(),
            requests_root: vec![0; 32],
            state_roots,
            storage_attestation_root: commitment,
            ..Default::default()
        };
        certify_anchored(
            &mut header,
            self.session,
            self.keys,
            self.parent_view,
            &drain_global_output(anchor),
        );
        self.parent = quil_crypto::poseidon::hash_bytes_to_32(&header.output)
            .unwrap()
            .to_vec();
        self.parent_view = self.view;
        self.view += 2;
        self.number += 1;
        let root = header.storage_attestation_root.clone();
        let mut header = canonical_anchored(&AppShardFrame {
            header: Some(header),
            ..Default::default()
        });
        header.storage_attestation_root = root;
        header
    }
}

/// Whether GLOBAL chains the root of a frame anchored at `anchor` and
/// answering for `beacon`, proposed at GLOBAL head `head`; its parent is
/// anchored at GLOBAL frame 4.
fn chains_after_anchor_four(
    source: &Session,
    keys: &[FalconPrivateKey],
    (head, anchor, beacon): (u64, u64, u64),
) -> bool {
    let mut rig = BeaconRig::new(source, &[], 0);
    let mut chain = BeaconChain::new(source, keys);
    rig.execute(9, &chain.next(0, 4, 8));
    rig.execute(head + 1, &chain.next(1, anchor, beacon));
    assert_eq!(
        handoff::session_tip(&rig.fixture.state, &source.id().unwrap())
            .unwrap()
            .unwrap()
            .frame,
        2,
        "the frame executes either way"
    );
    match rig.chained(source, 1).as_slice() {
        [] => false,
        chained => {
            assert_eq!(chained, [(2, beacon)]);
            true
        }
    }
}

/// From the named storage beacon epoch GLOBAL chains a frame's storage root
/// only at its parent's anchor + 5. A root naming any other beacon, each
/// acceptable before the epoch, is not chained; its frame executes.
#[test]
fn a_storage_root_chains_only_at_the_beacon_its_parent_fixes() {
    let keys = keys();
    let source = session(&keys, vec![0x71; 32]);
    for beacon in [6, 8, 10] {
        assert!(
            !chains_after_anchor_four(&source, &keys, (10, 6, beacon)),
            "other_beacon_chained: beacon {beacon}, the parent's anchor is 4"
        );
    }
    assert!(
        chains_after_anchor_four(&source, &keys, (10, 6, 9)),
        "named_beacon_not_chained"
    );
}

/// The rule holds for a frame only its session's seal brings to GLOBAL.
#[test]
fn a_drained_storage_root_chains_only_at_the_beacon_its_parent_fixes() {
    let (keys, next_keys) = (keys(), self::keys());
    let source = session(&keys, vec![0x78; 32]);
    let next_members = session(&next_keys, source.filter.clone()).members;
    for (beacon, chained) in [(10, vec![]), (9, vec![(2, 9)])] {
        let mut rig = BeaconRig::new(&source, &next_members, 0);
        let mut chain = BeaconChain::new(&source, &keys);
        rig.execute(9, &chain.next(0, 4, 8));
        let last = chain.next(1, 6, beacon);
        rig.seal(&source, &keys, &last, next_members.clone());
        assert_eq!(
            rig.chained(&source, 1),
            chained,
            "drained_beacon: the parent's anchor is 4, the root names {beacon}"
        );
    }
}

/// A proposer that holds its frame back for later GLOBAL frames gains no
/// second beacon its root can answer for.
#[test]
fn waiting_for_later_global_frames_gives_no_second_beacon() {
    let keys = keys();
    let source = session(&keys, vec![0x72; 32]);
    let mut usable = std::collections::BTreeSet::new();
    for head in 9..=14u64 {
        let anchor = head - 4;
        for beacon in std::collections::BTreeSet::from([anchor, 9.max(anchor), head]) {
            if chains_after_anchor_four(&source, &keys, (head, anchor, beacon)) {
                usable.insert(beacon);
            }
        }
    }
    assert_eq!(
        usable.into_iter().collect::<Vec<_>>(),
        [9],
        "second_beacon_usable: the parent's anchor is 4"
    );
}

/// A root whose parent GLOBAL has no anchor of still chains at the beacon its
/// parent fixes: that of a session's first frame, of one whose parent GLOBAL
/// never executed, and of one executed after its successor.
#[test]
fn a_root_without_a_parent_record_still_chains() {
    let keys = keys();
    let source = session(&keys, vec![0x73; 32]);
    let mut rig = BeaconRig::new(&source, &[], 0);
    let mut chain = BeaconChain::new(&source, &keys);
    rig.execute(9, &chain.next(0, 4, 8));
    assert_eq!(
        rig.chained(&source, 0),
        [(1, 8)],
        "root_lost_without_parent: the session's first frame"
    );
    let late = chain.next(1, 6, 9);
    rig.execute(12, &chain.next(2, 7, 11));
    assert_eq!(
        rig.chained(&source, 2),
        [(3, 11)],
        "root_lost_without_parent: its parent was never executed"
    );
    rig.execute(13, &late);
    assert_eq!(
        rig.chained(&source, 1),
        [(2, 9)],
        "root_lost_without_parent: executed after its successor"
    );
    // The late header left the highest one's anchor recorded.
    rig.execute(14, &chain.next(3, 8, 12));
    assert_eq!(rig.chained(&source, 3), [(4, 12)]);
}

/// Where a frame of [`chains_unrecorded`] stands to the executed ones.
#[derive(Clone, Copy, Debug)]
enum Unrecorded {
    /// The session's first header.
    First,
    /// This many frames after the first, anchored at 4, were never executed.
    After(u64),
    /// Its successor, anchored at 12, executed before it.
    Late,
}

/// Whether GLOBAL chains the root for `beacon` of a frame anchored at
/// `anchor` whose parent's anchor it has no record of.
fn chains_unrecorded(
    source: &Session,
    keys: &[FalconPrivateKey],
    place: Unrecorded,
    (anchor, beacon): (u64, u64),
) -> bool {
    let mut rig = BeaconRig::new(source, &[], 0);
    let mut chain = BeaconChain::new(source, keys);
    if !matches!(place, Unrecorded::First) {
        rig.execute(9, &chain.next(0, 4, 8));
    }
    if let Unrecorded::After(skipped) = place {
        for number in 1..=skipped {
            chain.next(0, 4 + number, 8 + number);
        }
    }
    let number = chain.number;
    let header = chain.next(3, anchor, beacon);
    if matches!(place, Unrecorded::Late) {
        rig.execute(16, &chain.next(2, 12, 15));
    }
    // The last GLOBAL frame that takes an anchor at 4.
    rig.execute(17, &header);
    let tip = handoff::session_tip(&rig.fixture.state, &source.id().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(tip.frame, chain.number - 1, "the frame executes either way");
    match rig.chained(source, 3).as_slice() {
        [] => false,
        chained => {
            assert_eq!(chained, [(number, beacon)]);
            true
        }
    }
}

/// Without a record of the parent's anchor GLOBAL chains only a beacon a
/// parent can fix. Each frame anchors above its parent, so the parent is
/// anchored at most one below the frame, and after skipped frames at least as
/// many above the last executed one as were skipped.
#[test]
fn a_root_without_a_parent_record_chains_only_at_a_beacon_its_parent_can_fix() {
    let keys = keys();
    let source = session(&keys, vec![0x7a; 32]);
    for (place, anchor, chaining) in [
        (Unrecorded::First, 4, 4..=8),
        (Unrecorded::After(1), 9, 10..=13),
        (Unrecorded::After(2), 9, 11..=13),
        (Unrecorded::Late, 6, 6..=10),
    ] {
        let (lowest, highest) = (*chaining.start(), *chaining.end());
        for beacon in [lowest, highest] {
            assert!(
                chains_unrecorded(&source, &keys, place, (anchor, beacon)),
                "honest_root_lost: {place:?}, anchor {anchor}, beacon {beacon}"
            );
        }
        for (side, beacon) in [("above", highest + 1), ("below", lowest - 1)] {
            assert!(
                !chains_unrecorded(&source, &keys, place, (anchor, beacon)),
                "{side}_bound_chained: {place:?}, anchor {anchor}, beacon {beacon}"
            );
        }
    }
}

/// A frame that commits no storage root costs its proposer that root alone:
/// it executes, holds the same reward, counts as the same expected proposal,
/// and leaves the next frame's beacon as it would with a root.
#[test]
fn a_frame_without_a_storage_root_loses_only_that_root() {
    use quil_execution::global_intrinsic::storage_seat;
    let keys = keys();
    let source = session(&keys, vec![0x7b; 32]);
    let id = source.id().unwrap();
    let run = |beacon: Option<u64>| {
        let mut rig = BeaconRig::new(&source, &[], 0);
        rig.intrinsic = rig.fixture.intrinsic_with(Arc::new(FixedRewards));
        let mut chain = BeaconChain::new(&source, &keys);
        rig.execute(9, &chain.next(0, 4, 8));
        let roots = vec![vec![0; 32]; 4];
        rig.execute(
            11,
            &chain.next_committing(1, 6, beacon_commitment(beacon), roots),
        );
        rig.execute(12, &chain.next(2, 7, 11));
        assert_eq!(
            rig.chained(&source, 2),
            [(3, 11)],
            "next_root_lost: the frame before it commits {beacon:?}"
        );
        let slots: Vec<_> = (0..4)
            .map(|member| {
                let seat = storage_seat::read(
                    &rig.fixture.state,
                    &beacon_member(&source, member),
                    &source.filter,
                )
                .unwrap()
                .unwrap();
                let slot = seat.slot(0).unwrap();
                (
                    slot.expected,
                    slot.counted_through,
                    slot.held_through,
                    slot.pending.clone(),
                )
            })
            .collect();
        let tip = handoff::session_tip(&rig.fixture.state, &id)
            .unwrap()
            .unwrap();
        (
            rig.chained(&source, 1),
            (
                slots,
                tip.frame,
                handoff::executed_anchor(&rig.fixture.state, &id).unwrap(),
            ),
        )
    };
    let (named, with) = run(Some(9));
    let (empty, without) = run(None);
    eprintln!("REACH empty-root seats and tip: {with:?}");
    assert_eq!((named, empty), (vec![(2, 9)], vec![]));
    assert!(
        with.0
            .iter()
            .filter(|seat| seat.0 > 0 && !seat.3.is_empty())
            .count()
            == 3,
        "harness: the three signers must hold a reward"
    );
    assert_eq!(without, with, "empty_root_cost: more than the root is lost");
}

/// Proposers, voters and GLOBAL agree over a run of frames at an uneven
/// GLOBAL pace, of which GLOBAL never executes one and then two in a row: a
/// voter refuses no frame, and every root of an executed one chains. A pause
/// longer than the beacon's lead costs the frame after it its root alone.
#[test]
fn proposers_voters_and_global_agree_over_skipped_frames_and_a_pause() {
    use quil_execution::global_intrinsic::storage_seat;
    let keys = keys();
    let source = session(&keys, vec![0x7c; 32]);
    let mut rig = BeaconRig::new(&source, &[], 0);
    let mut chain = BeaconChain::new(&source, &keys);
    let (mut parent, mut executed, mut unrooted) = (0, Vec::new(), Vec::new());
    // Each proposer's GLOBAL head, and whether GLOBAL executes its frame.
    let frames = [
        (8u64, true),
        (10, true),
        (11, false),
        (12, true),
        (13, false),
        (14, false),
        (17, true),
        (24, true),
        (25, true),
        (27, true),
    ];
    for (index, (head, executes)) in frames.into_iter().enumerate() {
        let (number, anchor) = (index as u64 + 1, head - 4);
        rig.advance(head);
        let beacon = rig.proposed_beacon(anchor, parent);
        let commitment = beacon_commitment(beacon);
        assert!(
            storage_seat::commitment_acceptable(&commitment, anchor)
                && !storage_seat::names_other_beacon(&commitment, anchor, parent),
            "view_lost: frame {number} at GLOBAL head {head}, beacon {beacon:?}, \
             parent anchor {parent}"
        );
        let roots = vec![vec![0; 32]; 4];
        let header = chain.next_committing(index % 4, anchor, commitment, roots);
        if executes {
            rig.execute(head + 1, &header);
            executed.extend(beacon.map(|beacon| (number, beacon)));
        }
        if beacon.is_none() {
            unrooted.push(number);
        }
        parent = anchor;
    }
    let mut chained: Vec<_> = (0..4)
        .flat_map(|member| rig.chained(&source, member))
        .collect();
    chained.sort_unstable();
    assert_eq!(chained, executed, "proposed_root_not_chained");
    assert_eq!(unrooted, [8], "only the frame after the pause has no root");
    assert_eq!(
        rig.proposed_beacon(28, 27),
        None,
        "a proposer lacking the named beacon's frame commits no root"
    );
}

/// GLOBAL executes a header whose storage root names another beacon than its
/// parent fixes, with the state roots `state_roots`, then again as the
/// session's highest header and below a later one: its root is never chained.
fn never_chains_on_replay(filter: u8, state_roots: Vec<Vec<u8>>) {
    let keys = keys();
    let source = session(&keys, vec![filter; 32]);
    let mut rig = BeaconRig::new(&source, &[], 0);
    let mut chain = BeaconChain::new(&source, &keys);
    rig.execute(9, &chain.next(0, 4, 8));
    let other = chain.next_with_roots(1, 6, 10, state_roots);
    rig.execute(11, &other);
    assert!(
        rig.chained(&source, 1).is_empty(),
        "chained_at_first: the parent's anchor is 4, the root names 10"
    );
    rig.execute(12, &other);
    assert!(
        rig.chained(&source, 1).is_empty(),
        "chained_on_replay: executed again as the highest header"
    );
    rig.execute(13, &chain.next(2, 7, 11));
    rig.execute(14, &other);
    assert!(
        rig.chained(&source, 1).is_empty(),
        "chained_on_replay: executed again below the highest header"
    );
}

/// GLOBAL executes a certified header again whenever a GLOBAL frame includes
/// it. A root it did not chain is not chained then either: the frame earns
/// no credit again, and a frame without credit chains no root.
#[test]
fn a_root_not_chained_stays_so_when_its_header_executes_again() {
    never_chains_on_replay(0x74, vec![vec![0; 32]; 4]);
}

/// A header whose state roots are malformed never becomes its session's
/// executed tip, so before the strict validation epoch GLOBAL credits it
/// each time it executes. Only the record of executed headers
/// (`handoff::ParentAnchor::Decided`) then keeps its root out.
#[test]
fn a_root_not_chained_stays_so_when_its_header_is_credited_again() {
    never_chains_on_replay(0x79, vec![vec![0; 32]; 3]);
}

/// While the epoch is unset, and in the epochs before it, GLOBAL keeps no
/// record and chains what it chained before: any beacon from the anchor on.
/// The changes staged per frame and the state size are those measured on the
/// code without the rule.
#[test]
fn before_the_named_beacon_epoch_nothing_changes() {
    let keys = keys();
    let source = session(&keys, vec![0x75; 32]);
    let mut chain = BeaconChain::new(&source, &keys);
    let headers = [
        (9, chain.next(0, 4, 8)),
        (11, chain.next(1, 6, 10)),
        (12, chain.next(2, 7, 7)),
    ];
    let run = |epoch: u64| {
        let mut rig = BeaconRig::new(&source, &[], epoch);
        let mut staged = Vec::new();
        let mut roots = Vec::new();
        for (number, header) in &headers {
            rig.advance(number - 1);
            rig.intrinsic
                .invoke_step(
                    *number,
                    &header.to_canonical_bytes().unwrap(),
                    &rig.fixture.state,
                )
                .unwrap();
            staged.push(rig.fixture.state.changeset_len());
            rig.fixture.state.commit().unwrap();
            rig.fixture.state.abort();
            let frame: std::collections::BTreeMap<_, _> = rig
                .fixture
                .state
                .crdt()
                .commit_with_global_cursor(
                    *number,
                    &quil_store::encoding::global_materialized_cursor_key(),
                )
                .unwrap()
                .into_iter()
                .map(|(shard, roots)| ((shard.l1, shard.l2), roots))
                .collect();
            assert!(!frame.is_empty());
            roots.push(frame);
        }
        assert_eq!(
            handoff::executed_anchor(&rig.fixture.state, &source.id().unwrap()).unwrap(),
            None,
            "record_before_epoch: {epoch}"
        );
        let chained: Vec<_> = (0..3)
            .flat_map(|member| rig.chained(&source, member))
            .collect();
        assert_eq!(
            chained,
            [(1, 8), (2, 10), (3, 7)],
            "rule_before_epoch: {epoch}"
        );
        assert_eq!(
            rig.proposed_beacon(7, 5),
            Some(11),
            "rule_before_epoch: the freshest frame, not the named 10"
        );
        (
            staged,
            rig.fixture.state.crdt().total_size().to_string(),
            roots,
        )
    };
    let unset = run(u64::MAX);
    assert_eq!(
        (unset.0.as_slice(), unset.1.as_str()),
        ([9, 8, 8].as_slice(), "0"),
        "the changes and the state size without the rule"
    );
    assert_eq!(run(1), unset, "in the epoch before it");
}

/// The beacon a proposer names passes GLOBAL's check in every frame: at an
/// uneven GLOBAL pace, in a closing session's last frame that only its seal
/// brings, and in the first and second frames of the successor, the first of
/// which has that last frame as its parent.
#[test]
fn the_beacon_a_proposer_names_chains_across_a_handoff() {
    let (keys, next_keys) = (keys(), self::keys());
    let source = session(&keys, vec![0x76; 32]);
    let next_members = session(&next_keys, source.filter.clone()).members;
    let mut rig = BeaconRig::new(&source, &next_members, 0);
    let mut chain = BeaconChain::new(&source, &keys);
    // Each proposer's GLOBAL head; its frame executes one GLOBAL frame later.
    let mut parent = 0;
    let mut last = None;
    for (member, head) in [(0, 8u64), (1, 9), (2, 11), (3, 13)] {
        rig.advance(head);
        let anchor = head - 4;
        let beacon = rig.proposed_beacon(anchor, parent).unwrap();
        let header = chain.next(member, anchor, beacon);
        parent = anchor;
        if member < 3 {
            rig.execute(head + 1, &header);
            assert_eq!(
                rig.chained(&source, member),
                [(member as u64 + 1, beacon)],
                "proposed_beacon_not_chained: GLOBAL head {head}"
            );
        } else {
            last = Some((header, beacon));
        }
    }
    let (last, last_beacon) = last.unwrap();
    rig.seal(&source, &keys, &last, next_members);
    assert_eq!(
        rig.chained(&source, 3),
        [(4, last_beacon)],
        "proposed_beacon_not_chained: the drained frame"
    );

    let successor = handoff::head(&rig.fixture.state, &source.filter)
        .unwrap()
        .unwrap();
    assert_eq!((successor.generation, successor.base_frame), (2, 4));
    let mut chain = BeaconChain::new(&successor, &next_keys);
    for (member, head) in [(0, 16u64), (1, 18)] {
        rig.advance(head);
        let anchor = head - 4;
        let beacon = rig.proposed_beacon(anchor, parent).unwrap();
        assert_eq!(
            beacon,
            quil_execution::global_intrinsic::storage_seat::named_beacon(parent),
            "view_lost: the successor at GLOBAL head {head}"
        );
        rig.execute(head + 1, &chain.next(member, anchor, beacon));
        parent = anchor;
        assert_eq!(
            rig.chained(&successor, member),
            [(member as u64 + 5, beacon)],
            "proposed_beacon_not_chained: the successor at GLOBAL head {head}"
        );
    }
}

/// The record of a session's executed headers is GLOBAL's committed state: a
/// frame rolled back leaves it as it was and executes as the first time, and
/// a restart reads the same record.
#[test]
fn the_parent_record_survives_rollback_and_restart() {
    let keys = keys();
    let source = session(&keys, vec![0x77; 32]);
    let id = source.id().unwrap();
    let mut rig = BeaconRig::new(&source, &[], 0);
    let mut chain = BeaconChain::new(&source, &keys);
    rig.execute(9, &chain.next(0, 4, 8));
    let record = handoff::executed_anchor(&rig.fixture.state, &id).unwrap();
    assert_eq!(
        record,
        Some((handoff::CreditWindow { tip: 1, below: 0 }, 4)),
        "record_lost"
    );

    let second = chain.next(1, 5, 9);
    rig.advance(9);
    rig.intrinsic
        .invoke_step(
            10,
            &second.to_canonical_bytes().unwrap(),
            &rig.fixture.state,
        )
        .unwrap();
    assert_ne!(
        handoff::executed_anchor(&rig.fixture.state, &id).unwrap(),
        record
    );
    rig.fixture.state.abort();
    assert_eq!(
        handoff::executed_anchor(&rig.fixture.state, &id).unwrap(),
        record,
        "record_lost: a rolled back frame"
    );

    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        rig.fixture.store.clone(),
        rig.fixture.inclusion.clone(),
    ));
    crdt.set_forest(quil_forest::Forest::with_namespace(
        rig.fixture._db.inner(),
        quil_store::FOREST_NAMESPACE,
    ));
    rig.fixture.state = HypergraphState::new(crdt);
    rig.intrinsic = rig.fixture.intrinsic();
    assert_eq!(
        handoff::executed_anchor(&rig.fixture.state, &id).unwrap(),
        record,
        "record_lost: a restart"
    );
    rig.execute(10, &second);
    assert_eq!(rig.chained(&source, 1), [(2, 9)]);
    rig.execute(11, &chain.next(2, 6, 9));
    assert!(
        rig.chained(&source, 2).is_empty(),
        "record_lost: the parent is anchored at 5, its beacon is 10"
    );
}
