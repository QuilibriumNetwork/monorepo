//! A/B reproducers for shard header issuance at GLOBAL: a certified header's
//! difficulty, which its leader chooses, and how often GLOBAL credits it.
//! They run a localnet process's consensus settings (`initialize(1)`) with
//! `QUIL_ANCHORED_ISSUANCE_EPOCH=0`, so they expect the anchored issuance
//! rules from GLOBAL frame 0; a build without them prices and credits as
//! the header says. Real Falcon certificates and an authorized session.
//! Also the warning GLOBAL logs when a shard's executed headers leave source
//! frames outside every spend relay window.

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
    handoff::Session,
};
use quil_engine::test_support::TestProverRegistry;
use quil_execution::{
    global_intrinsic::{
        frame_header::FrameHeader as CanonicalHeader, handoff, intrinsic::GlobalIntrinsic,
    },
    hypergraph_state::HypergraphState,
};
use quil_types::{
    consensus::{ProverAllocation, ProverInfo, ProverStatus, RewardIssuance, ShardRewardDivisor},
    crypto::Signer as _,
    error::Result,
    proto::{global::FrameHeader, keys::Bls48581AggregateSignature},
};

/// The difficulty of the GLOBAL frame the header anchors to.
const ANCHOR_DIFFICULTY: u32 = 160_000;
/// The difficulty the shard's leader writes into the header: below 10,000,
/// issuance is priced with no square root.
const LEADER_DIFFICULTY: u32 = 1;

/// Pays nothing, recording the difficulty and divisor of each calculation.
#[derive(Default)]
struct IssuanceProbe(std::sync::Mutex<Vec<(u64, ShardRewardDivisor)>>);
impl RewardIssuance for IssuanceProbe {
    fn calculate(
        &self,
        difficulty: u64,
        _: u64,
        _: u64,
        provers: &[HashMap<String, ProverAllocation>],
        divisor: ShardRewardDivisor,
    ) -> Result<Vec<BigInt>> {
        self.0.lock().unwrap().push((difficulty, divisor));
        Ok(vec![BigInt::from(0); provers.len()])
    }
}

fn keys() -> Vec<FalconPrivateKey> {
    (0..4)
        .map(|_| {
            let key = quil_crypto::FalconSigner::generate();
            FalconPrivateKey::from_bytes(key.private_key(), key.public_key()).unwrap()
        })
        .collect()
}

fn session(keys: &[FalconPrivateKey]) -> Session {
    let mut members: Vec<_> = keys
        .iter()
        .map(|key| key.public_key().as_ref().to_vec())
        .collect();
    members.sort();
    Session {
        chain_id: [0x21; 32],
        filter: vec![0x68; 32],
        generation: 1,
        genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
        base_frame: 0,
        authorization: [0x34; 32],
        members,
    }
}

/// A finalization of `digest` at `view`, extending `parent`, by three of the
/// four `keys`.
fn sign(
    session: &Session,
    keys: &[FalconPrivateKey],
    view: u64,
    parent: u64,
    digest: [u8; 32],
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
    let votes: Vec<_> = schemes[..3]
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

/// The session's frame `frame_number`, anchored to GLOBAL frame `anchor`
/// whose output is `anchor_output`, at the leader's difficulty, as GLOBAL
/// receives it: certified at view `frame_number + 4` over the view before it,
/// the first frame over the session's genesis.
fn anchored_header(
    session: &Session,
    keys: &[FalconPrivateKey],
    frame_number: u64,
    anchor: u64,
    anchor_output: &[u8],
) -> CanonicalHeader {
    let first = frame_number == session.base_frame + 1;
    let mut header = FrameHeader {
        address: session.filter.clone(),
        frame_number,
        rank: frame_number + 4,
        difficulty: LEADER_DIFFICULTY,
        timestamp: 1_700_000_000_000,
        global_frame_number: anchor,
        parent_selector: if first {
            session.genesis.to_vec()
        } else {
            vec![0x51; 32]
        },
        requests_root: vec![0; 32],
        state_roots: vec![vec![0; 32]; 4],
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
        if first { 0 } else { header.rank - 1 },
        quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap(),
    );
    header.public_key_signature_bls48581 = Some(Bls48581AggregateSignature {
        signature: wrap_cert_for_header(&certificate),
        ..Default::default()
    });
    CanonicalHeader {
        address: header.address,
        frame_number: header.frame_number,
        rank: header.rank,
        timestamp: header.timestamp,
        difficulty: header.difficulty,
        output: header.output,
        parent_selector: header.parent_selector,
        requests_root: header.requests_root,
        state_roots: header.state_roots,
        prover: header.prover,
        global_frame_number: header.global_frame_number,
        public_key_signature_bls48581: header
            .public_key_signature_bls48581
            .map_or_else(Vec::new, |s| s.signature),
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

/// Executes the same certified header, anchored to a GLOBAL frame of
/// [`ANCHOR_DIFFICULTY`], in each GLOBAL frame of `frames`, and returns the
/// difficulty of every issuance calculation, in order.
fn priced_difficulties(frames: &[u64]) -> Vec<u64> {
    let executions: Vec<_> = frames.iter().map(|&frame| (frame, 1)).collect();
    execute_headers(&executions).0
}

/// Executes the session's certified header `shard_frame`, anchored to
/// GLOBAL frame 2 of [`ANCHOR_DIFFICULTY`], in GLOBAL frame `frame`, for each
/// `(frame, shard_frame)` in order. Returns the difficulty of every issuance
/// calculation, in order, and what was logged at warn and above.
fn execute_headers(executions: &[(u64, u64)]) -> (Vec<u64>, String) {
    let executions: Vec<_> = executions
        .iter()
        .map(|&(frame, shard_frame)| (frame, shard_frame, 2))
        .collect();
    let (issued, log) = execute_anchored(&executions);
    (issued.into_iter().map(|(d, _)| d).collect(), log)
}

/// A localnet process's consensus settings, as the node starts one, with the
/// anchored issuance rules from epoch 0.
fn localnet() {
    std::env::set_var("QUIL_ANCHORED_ISSUANCE_EPOCH", "0");
    crate::consensus_settings::initialize(1);
}

/// [`execute_headers`] for `(frame, shard_frame, anchor)`: each anchor is a
/// GLOBAL frame of [`ANCHOR_DIFFICULTY`] at or past frame 2, which authorizes
/// the session. Returns the difficulty and divisor of every issuance
/// calculation, in order, and what was logged at warn and above.
fn execute_anchored(executions: &[(u64, u64, u64)]) -> (Vec<(u64, ShardRewardDivisor)>, String) {
    localnet();

    let keys = keys();
    let session = session(&keys);
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
    let inclusion = Arc::new(quil_hypergraph::testing::StubProver);
    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        store,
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
                status: ProverStatus::Historic,
                kick_frame_number: 0,
                allocations: Vec::new(),
                available_storage: 0,
                seniority: 0,
                delegate_address: Vec::new(),
            })
            .collect(),
    ));
    let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
    let prover = Arc::new(quil_crypto::WesolowskiFrameProver::new(2048));

    // GLOBAL frame 2 authorizes the session; the headers anchor to it or to
    // later frames.
    handoff::initialize(&state, 2, &session).unwrap();
    commit(&state, 2);
    let anchor_output = vec![0x46; 32];
    {
        use quil_types::store::ClockStore as _;
        let txn = clock.new_transaction(false).unwrap();
        let mut anchors: Vec<u64> = executions.iter().map(|e| e.2).collect();
        anchors.sort_unstable();
        anchors.dedup();
        for anchor in anchors {
            clock
                .put_global_clock_frame(
                    &quil_types::proto::global::GlobalFrame {
                        header: Some(quil_types::proto::global::GlobalFrameHeader {
                            frame_number: anchor,
                            output: anchor_output.clone(),
                            difficulty: ANCHOR_DIFFICULTY,
                            ..Default::default()
                        }),
                        requests: Vec::new(),
                    },
                    txn.as_ref(),
                )
                .unwrap();
        }
        txn.commit().unwrap();
    }

    let probe = Arc::new(IssuanceProbe::default());
    let intrinsic = GlobalIntrinsic::new_with_stores(
        Arc::new(quil_execution::testing::NoopKeyManager),
        Some(prover),
        Some(clock),
        None,
        None,
    )
    .with_kick_verify_deps(
        Arc::new(quil_crypto::FalconKeyConstructor),
        state.crdt().clone(),
        inclusion,
    )
    .with_frame_header_deps(registry, probe.clone());
    let log = warnings(|| {
        for &(frame, shard_frame, anchor) in executions {
            let wire = anchored_header(&session, &keys, shard_frame, anchor, &anchor_output)
                .to_canonical_bytes()
                .unwrap();
            intrinsic.invoke_step(frame, &wire, &state).unwrap();
            commit(&state, frame);
        }
    });
    let issued = probe.0.lock().unwrap().clone();
    (issued, log)
}

/// Everything logged at warn and above while `run` runs on this thread.
fn warnings(run: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Buffer(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buffer = Buffer::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, run);
    let out = buffer.0.lock().unwrap().clone();
    String::from_utf8(out).unwrap()
}

/// The leader's difficulty, bound into the certified output but compared
/// with GLOBAL's by no one, must not price the header's issuance.
#[test]
fn reproduces_leader_chosen_issuance_difficulty() {
    let priced = priced_difficulties(&[3]);
    assert!(!priced.is_empty(), "the header was not rewarded at all");
    assert!(
        priced.iter().all(|d| *d == u64::from(ANCHOR_DIFFICULTY)),
        "header priced at its leader's difficulty {:?} instead of the anchor's {}",
        priced,
        ANCHOR_DIFFICULTY,
    );
}

/// A certified header GLOBAL already executed earns nothing when a later
/// GLOBAL frame includes it again.
#[test]
fn reproduces_repeated_header_credit() {
    let priced = priced_difficulties(&[3, 4]);
    assert_eq!(
        priced.len(),
        1,
        "header credited in {} GLOBAL frames (difficulties {:?}), not once",
        priced.len(),
        priced,
    );
}

/// Header 15 after header 1 relays source frames 7..=14 only: GLOBAL warns
/// that frames 1..=6 are relayed by no executed header, naming the shard,
/// both headers and the GLOBAL frame.
#[test]
fn a_header_past_the_relay_window_warns_of_the_uncovered_frames() {
    let (credited, log) = execute_headers(&[(3, 1), (4, 15)]);
    assert_eq!(credited.len(), 2, "both headers executed: {log}");
    let line = log
        .lines()
        .find(|line| line.contains("spend relay coverage skipped"))
        .unwrap_or_else(|| panic!("no relay coverage warning in: {log}"));
    for field in [
        "frame=4",
        &format!("shard={}", hex::encode([0x68; 32])),
        "shard_frame=15",
        "previous_shard_frame=1",
        "uncovered_first=1",
        "uncovered_last=6",
        "uncovered_frames=6",
    ] {
        assert!(line.contains(field), "{field} missing from: {line}");
    }
}

/// Header 9 after header 1 relays source frames 1..=8: every frame is
/// covered, and nothing is logged about relay coverage.
#[test]
fn a_header_within_the_relay_window_does_not_warn() {
    let (credited, log) = execute_headers(&[(3, 1), (4, 9)]);
    assert_eq!(credited.len(), 2, "both headers executed: {log}");
    assert!(!log.contains("spend relay coverage"), "{log}");
}

/// GLOBAL divides a header's reward by the rule of the epoch its anchor lies
/// in, not that of the frame executing it: a header anchored at the last
/// frame before the share divisor epoch, executed two frames into it, keeps
/// the data-object divisor; the next, anchored at the epoch's first frame,
/// takes byte chunks.
#[test]
fn an_anchored_header_takes_the_divisor_of_its_anchor_epoch() {
    localnet();
    let first = quil_types::consensus::epoch_length_frames();
    quil_types::consensus::set_share_divisor_epoch_for_thread(Some(1));
    let (issued, log) = execute_anchored(&[(first + 2, 1, first - 1), (first + 3, 2, first)]);
    quil_types::consensus::set_share_divisor_epoch_for_thread(None);
    let divisors: Vec<_> = issued.iter().map(|(_, divisor)| *divisor).collect();
    assert_eq!(
        divisors,
        vec![
            ShardRewardDivisor::DataObjects,
            ShardRewardDivisor::ByteChunks
        ],
        "{log}"
    );
}
