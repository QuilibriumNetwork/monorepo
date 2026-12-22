//! Confidential operations current state refuses before their proof, with
//! no verdict here: executing one verifies nothing only while nothing before
//! it in the frame lifts the refusal, and its sender chooses what comes
//! before it.
use super::*;
use crate::global_proof_lane::GlobalProofLane;
use crate::leader_provider::ConfidentialGate;
use quil_execution::token_intrinsic::{config, constants, conversions, materialize};
use quil_types::proto::global::{message_request::Request, MessageBundle, MessageRequest};

/// A token anyone may mint for free, not deployed yet: the paid bundle that
/// deploys it and the paid bundle that mints on it. One sender can submit
/// both together, the mint's proof being any bytes of the right shape.
struct Pair {
    deploy: PaidDeploy,
    mint: PaidDeploy,
}

impl Pair {
    fn new() -> Self {
        let config = config::TokenConfiguration {
            behavior: (constants::MINTABLE | constants::DIVISIBLE) as u32,
            mint_strategy: config::TokenMintStrategy {
                mint_behavior: constants::MINT_WITH_PAYMENT as u32,
                ..Default::default()
            }
            .to_canonical_bytes()
            .unwrap(),
            units: vec![1],
            name: b"refused-then-lifted token".to_vec(),
            symbol: b"RTL".to_vec(),
            owner_public_key: vec![1; 32],
            ..Default::default()
        };
        let application = materialize::token_deploy_domain(&config).unwrap();
        let deploy = quil_execution::token_intrinsic::TokenDeploy {
            config: config.to_canonical_bytes().unwrap(),
            rdf_schema: Vec::new(),
        };
        let request = |request| MessageRequest {
            timestamp: 0,
            request: Some(request),
        };
        Self {
            deploy: PaidDeploy::claiming(
                constants::token_base_domain(),
                vec![request(Request::TokenDeploy(
                    conversions::token_deploy_to_proto(&deploy).unwrap(),
                ))],
                [0xa1; 32],
            ),
            mint: PaidDeploy::claiming(
                application,
                vec![request(Request::TokenOperation(
                    quil_types::proto::token::TokenOperation {
                        canonical_bytes: mint(application),
                    },
                ))],
                [0xb2; 32],
            ),
        }
    }

    /// A rig whose genesis holds both bundles' settlement records and whose
    /// proofs verify through `worker`.
    fn rig(&self, worker: WorkerVerifier) -> Rig {
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let fixture = token_fixture_seeded(signer.public_key(), Some(worker), |crdt| {
            self.deploy.seed(crdt);
            self.mint.seed(crdt);
        });
        Rig::over(signer, fixture)
    }

    /// The two bundles, each proving its record at the rig's genesis.
    fn bundles(&self, rig: &Rig) -> [MessageBundle; 2] {
        let genesis = rig.clock.get_global_clock_frame(0).unwrap();
        let root: [u8; 32] = genesis
            .header
            .unwrap()
            .prover_tree_commitment
            .try_into()
            .unwrap();
        [&self.deploy, &self.mint].map(|paid| paid.bundle(&rig.source.hypergraph, root))
    }
}

/// A permissionless mint on `application` carrying well-formed proof bytes.
fn mint(application: [u8; 32]) -> Vec<u8> {
    use quil_lattice_ct::confidential::{
        address::RecipientAddress,
        custom_mint::{CustomMint, CustomMintStatement},
        memo::create_output,
        relation::membership::RecipientSecret,
        transfer::parameter_context,
    };
    let context = parameter_context(&network(), &application);
    let recipient = RecipientSecret::from_seed(&context, &[0x41; 32]);
    let address = RecipientAddress::new(&context, &recipient, &[7; 1158]).unwrap();
    let mut proof = vec![0; 40];
    proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
    CustomMint {
        statement: CustomMintStatement {
            network: network(),
            application,
            authority_key_type: 0,
            authority_public_key: Vec::new(),
            nonce: [9; 32],
            entitlement_proof: Vec::new(),
            amount: 256,
            outputs: vec![create_output(&context, &address, 256).unwrap().output],
        },
        signature: Vec::new(),
        proof,
    }
    .encode()
    .unwrap()
}

fn canonical(bundle: &MessageBundle) -> Vec<u8> {
    crate::consensus_wire::proto_message_bundle_to_canonical_bytes(bundle).unwrap()
}

/// The leader's gate on `message` for frame 2, offering to `lane`.
fn gate(rig: &Rig, lane: &Arc<GlobalProofLane>, message: &[u8]) -> ConfidentialGate {
    rig.leader
        .confidential_gate_with(Some(lane), &rig.source.execution_manager, 2, message)
}

/// A proposal on `parent`, proved on a thread of its own while this one
/// watches the held worker in `dir`: whether the lease was held while the
/// worker verified, and the messages it carries, in canonical bytes.
fn propose(
    rig: &Rig,
    parent: &GlobalFrame,
    dir: &Path,
) -> (bool, std::result::Result<Vec<Vec<u8>>, String>) {
    let executor = GlobalParentExecutor::new(
        rig.source.clone(),
        rig.leader.clone(),
        0,
        0,
        rig.genesis,
        GlobalParentLimits::default(),
    );
    let context = rig.context(parent);
    let (blocks, verifier) = (&rig.blocks, &*rig.verifier);
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let executor = &executor;
        scope.spawn(move || {
            let proposed = executor
                .prepare(context, 1, blocks, verifier, true)
                .and_then(|lease| lease.prove(&[]))
                .map(|state| {
                    crate::cw_global_seams::global_frame_from_state(&state)
                        .requests
                        .iter()
                        .map(canonical)
                        .collect()
                })
                .map_err(|error| format!("{error:#}"));
            let _ = done.send(proposed);
        });
        // Progress: the worker is asked, or the proposal ends first.
        let begun = Instant::now();
        let (held, proposed) = loop {
            if dir.join("started").exists() {
                let proposed = finished.recv_timeout(RETURN_WITHIN).ok();
                break (proposed.is_none() && executor.busy(), proposed);
            }
            if let Ok(ended) = finished.try_recv() {
                break (false, Some(ended));
            }
            assert!(
                begun.elapsed() < PROGRESS_LIMIT,
                "the proposal neither reached the worker nor ended"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        std::fs::write(dir.join("release"), b"").unwrap();
        let proposed = proposed.unwrap_or_else(|| finished.recv().unwrap());
        (held, proposed)
    })
}

/// A sender submits the deployment of a token and a mint on it together:
/// current state refuses the mint before its proof, and in the frame's order
/// the deployment lifts that. The proposal must not verify the mint's proof
/// under the lease.
#[test]
fn a_proposal_does_not_verify_what_an_earlier_message_makes_executable() {
    let dir = tempfile::tempdir().unwrap();
    let pair = Pair::new();
    let rig = pair.rig(held_worker(dir.path()));
    let parent = rig.deploy();
    rig.put(&parent);
    let [deploy, mint] = pair.bundles(&rig).map(|bundle| canonical(&bundle));
    assert!(rig.collector.add_message(1, deploy.clone()));
    assert!(rig.collector.add_message(1, mint));
    let (held, proposed) = propose(&rig, &parent, dir.path());
    assert!(
        !held,
        "LIFTED REFUSAL VERIFIED UNDER THE LEASE: the proposal waited {} s for the \
         proof of an operation a message before it made executable",
        RETURN_WITHIN.as_secs()
    );
    assert!(
        !dir.path().join("started").exists(),
        "LIFTED REFUSAL: the worker was asked during the proposal"
    );
    assert!(
        proposed.as_ref() == Ok(&vec![deploy]),
        "the deployment alone rides: {:?} messages carried",
        proposed.map(|messages| messages.len())
    );
}

/// The gate: an operation of an application this node has no engine for yet
/// is held, not carried as if the bundle had none.
#[test]
fn a_mint_on_a_token_not_deployed_yet_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let pair = Pair::new();
    let rig = pair.rig(held_worker(dir.path()));
    let lane = GlobalProofLane::new(1, false);
    let [_, mint] = pair.bundles(&rig).map(|bundle| canonical(&bundle));
    let gated = gate(&rig, &lane, &mint);
    assert!(
        matches!(gated, ConfidentialGate::Hold(_)),
        "UNDEPLOYED RODE: the leader carried a mint on a token not deployed yet: {gated:?}"
    );
    assert!(
        !lane.pending(&crate::admission_verify::digest(&mint)),
        "nothing is queued while state refuses it"
    );
}

/// The gate: an operation of a deployed application that state refuses
/// before its proof (a shield of a coin not held here) is held, not carried
/// as if its verdict were cached.
#[test]
fn a_shield_of_a_coin_not_held_here_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let worker = held_worker(dir.path());
    let rig = Rig::over(
        signer.clone(),
        token_fixture_seeded(signer.public_key(), Some(worker), |_| {}),
    );
    let lane = GlobalProofLane::new(1, false);
    let message = raw(shield());
    let gated = gate(&rig, &lane, &message);
    assert!(
        matches!(gated, ConfidentialGate::Hold(_)),
        "REFUSED RODE: the leader carried an unverified proof state refuses for now: {gated:?}"
    );
    assert!(
        !lane.pending(&crate::admission_verify::digest(&message)),
        "nothing is queued while state refuses it"
    );
}
