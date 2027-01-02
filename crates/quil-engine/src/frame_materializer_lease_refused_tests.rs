//! Confidential operations current state refuses before their proof, with
//! no verdict here: executing one verifies nothing only while nothing before
//! it in the frame lifts the refusal, and its sender chooses what comes
//! before it.
use super::*;
use crate::global_proof_lane::{GlobalProofLane, LaneVerdict};
use crate::leader_provider::{ConfidentialGate, REFUSED_HERE};
use quil_execution::manager::NOT_VERIFIED_HERE_YET;
use quil_execution::token_intrinsic::{config, constants, conversions, materialize};
use quil_lattice_ct::confidential::coin_tree::RootRecord;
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

/// An honest pair rides in two frames: once a frame deployed the token, the
/// mint held until then is offered to the lane, verified there and carried.
#[test]
fn a_held_mint_is_verified_and_rides_once_its_token_is_deployed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("release"), b"").unwrap();
    let pair = Pair::new();
    let rig = pair.rig(held_worker(dir.path()));
    let lane = GlobalProofLane::new(1, false);
    let [deploy, mint] = pair.bundles(&rig);
    let mint = canonical(&mint);
    assert_eq!(
        gate(&rig, &lane, &mint),
        ConfidentialGate::Hold(REFUSED_HERE),
        "held under its own reason before the deployment"
    );
    let mut frame = state_frame(&rig.source, 1, 41, rig.genesis);
    frame.requests.push(deploy);
    body_root(&mut frame);
    assert_eq!(rig.source.materialize(&frame).unwrap().processed, 1);
    assert_eq!(
        gate(&rig, &lane, &mint),
        ConfidentialGate::Hold(NOT_VERIFIED_HERE_YET),
        "NEVER VERIFIED: state stopped refusing the mint and it is not uncached"
    );
    assert!(
        lane.pending(&crate::admission_verify::digest(&mint)),
        "NEVER VERIFIED: the mint was not offered to the lane"
    );
    assert!(lane.run_one(), "the lane verified it");
    assert!(dir.path().join("started").exists(), "the worker was asked");
    // Progress: its settlement margin passes.
    let begun = Instant::now();
    while gate(&rig, &lane, &mint) != ConfidentialGate::Proceed {
        assert!(
            begun.elapsed() < PROGRESS_LIMIT,
            "NEVER RIDES: a verified mint on a deployed token stays held"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Liveness: a leader whose mempool holds only operations it may not carry,
/// one refused by state and one unverified, still proposes.
#[test]
fn a_leader_holding_only_refused_and_unverified_operations_proposes() {
    let dir = tempfile::tempdir().unwrap();
    let pair = Pair::new();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture =
        token_fixture_seeded(signer.public_key(), Some(held_worker(dir.path())), |crdt| {
            legacy_coin(Some(crdt));
            pair.mint.seed(crdt);
        });
    let rig = Rig::over(signer, fixture);
    let parent = rig.deploy();
    rig.put(&parent);
    let genesis = rig.clock.get_global_clock_frame(0).unwrap();
    let root: [u8; 32] = genesis
        .header
        .unwrap()
        .prover_tree_commitment
        .try_into()
        .unwrap();
    let mint = pair.mint.bundle(&rig.source.hypergraph, root);
    assert!(rig.collector.add_message(1, canonical(&mint)));
    assert!(rig.collector.add_message(1, raw(shield())));
    let (_, proposed) = propose(&rig, &parent, dir.path());
    assert_eq!(
        proposed.map(|messages| messages.len()),
        Ok(0),
        "NO PROPOSAL: the leader must propose without what it holds"
    );
    assert!(
        !dir.path().join("started").exists(),
        "the worker was asked during the proposal"
    );
}

/// The proposal's own trial verifies nothing either: a message whose
/// verdict is gone by then is left out, wherever it stands, and the rest
/// rides.
#[test]
fn a_proposal_trial_leaves_out_what_it_cannot_verify() {
    for unverified_first in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let pair = Pair::new();
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let fixture =
            token_fixture_seeded(signer.public_key(), Some(held_worker(dir.path())), |crdt| {
                legacy_coin(Some(crdt));
                pair.deploy.seed(crdt);
                pair.mint.seed(crdt);
            });
        let rig = Rig::over(signer, fixture);
        let parent = rig.deploy();
        rig.put(&parent);
        let deploy = canonical(&pair.bundles(&rig)[0]);
        let unverified = raw(shield());
        rig.leader.carry_ungated(&unverified);
        let messages = if unverified_first {
            [unverified, deploy.clone()]
        } else {
            [deploy.clone(), unverified]
        };
        for message in messages {
            assert!(rig.collector.add_message(1, message));
        }
        let (_, proposed) = propose(&rig, &parent, dir.path());
        assert!(
            !dir.path().join("started").exists(),
            "TRIAL VERIFIED UNDER THE LEASE: the worker was asked (unverified first: {unverified_first})"
        );
        assert!(
            proposed.as_ref() == Ok(&vec![deploy]),
            "TRIAL KEPT THE WRONG MESSAGES: {:?} carried (unverified first: {unverified_first})",
            proposed.map(|messages| messages.len())
        );
    }
}

/// A trial stops its first message for time and then ends at one it cannot
/// verify: the warning of that counts the stop, which no other line of that
/// trial tells.
#[test]
fn the_warning_of_an_unverified_proof_counts_the_messages_its_trial_stopped() {
    let dir = tempfile::tempdir().unwrap();
    // A worker asked against the rule answers at once: this thread proves.
    std::fs::write(dir.path().join("release"), b"").unwrap();
    let pair = Pair::new();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture =
        token_fixture_seeded(signer.public_key(), Some(held_worker(dir.path())), |crdt| {
            legacy_coin(Some(crdt));
            pair.deploy.seed(crdt);
            pair.mint.seed(crdt);
        });
    let rig = Rig::over(signer, fixture);
    let parent = rig.deploy();
    rig.put(&parent);
    let deploy = canonical(&pair.bundles(&rig)[0]);
    let unverified = raw(shield());
    rig.leader.carry_ungated(&unverified);
    for message in [deploy.clone(), unverified] {
        assert!(rig.collector.add_message(1, message));
    }
    let executor = executor_stopping_the_first(&rig);
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let proposed = {
        let _installed = logs.install_at(tracing::Level::WARN);
        proposed_frame(&rig, &executor, &parent)
    };
    let unverified = logs.lines_with("GLOBAL proposal carried a confidential proof not verified");
    assert_eq!(unverified.len(), 1, "one trial met the proof");
    assert!(
        unverified[0].contains(" stopped=1 "),
        "UNVERIFIED-STOPPED: the warning does not count the stop: {}",
        unverified[0]
    );
    assert!(
        proposed.requests.iter().map(canonical).eq([deploy]),
        "the next trial has time for the deployment"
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
    let digest = crate::admission_verify::digest(&message);
    assert!(
        !lane.pending(&digest),
        "nothing is queued while state refuses it"
    );
    legacy_coin(Some(&rig.source.hypergraph));
    assert_eq!(
        gate(&rig, &lane, &message),
        ConfidentialGate::Hold(NOT_VERIFIED_HERE_YET),
        "state holds the coin now: the proof is unverified, not refused"
    );
    assert!(lane.pending(&digest), "it goes to the lane as any other");
}

/// A turn that finds state refusing the operation is no verdict: nothing is
/// accepted, and it verifies once state stops refusing it.
#[test]
fn a_turn_on_an_operation_state_refuses_settles_nothing() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("release"), b"").unwrap();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let worker = held_worker(dir.path());
    let rig = Rig::over(
        signer.clone(),
        token_fixture_seeded(signer.public_key(), Some(worker), |_| {}),
    );
    let message = raw(shield());
    let (operations, job) = crate::global_proof_lane::verification_job(
        &rig.source.execution_manager,
        &APPLICATION,
        &message,
        2,
    )
    .unwrap();
    assert_eq!(operations.len(), 1);
    assert_eq!(
        job(),
        LaneVerdict::Refused,
        "REFUSAL ACCEPTED: the lane took a refusal by state for a verdict"
    );
    assert!(!dir.path().join("started").exists(), "nothing was verified");
    legacy_coin(Some(&rig.source.hypergraph));
    assert_eq!(job(), LaneVerdict::Accepted);
    assert!(dir.path().join("started").exists(), "the worker judged it");
}

/// Frame 1 carrying `messages`.
fn ancestor_of(rig: &Rig, messages: &[Vec<u8>]) -> GlobalFrame {
    let mut frame = state_frame(&rig.source, 1, 41, rig.genesis);
    for message in messages {
        frame
            .requests
            .push(crate::consensus_wire::decode_message_bundle_at(message, Some(1)).unwrap());
    }
    body_root(&mut frame);
    frame
}

/// Proposals over an unfinalized ancestor carrying `messages`, the last of
/// which executes only after an earlier one: the first misses a verdict and
/// queues them, and the one after the queue's turns no longer misses any.
fn proposes_once_the_queue_ran(rig: &Rig, messages: &[Vec<u8>]) {
    let ancestor = &ancestor_of(rig, messages);
    rig.put(ancestor);
    let executor = executor(rig);
    misses(rig, &executor, ancestor);
    queue_ran();
    let second = attempt(rig, &executor, ancestor);
    assert!(
        second.is_ok(),
        "ANCESTOR PROOF SKIPPED: the queue ran and the next proposal over the ancestor \
         ended as {second:?}"
    );
}

fn executor(rig: &Rig) -> GlobalParentExecutor {
    GlobalParentExecutor::new(
        rig.source.clone(),
        rig.leader.clone(),
        0,
        0,
        rig.genesis,
        GlobalParentLimits::default(),
    )
}

/// A proposal over the unfinalized `ancestor`, as far as its execution, and
/// the ancestors it took from an earlier one.
fn attempt(
    rig: &Rig,
    executor: &GlobalParentExecutor,
    ancestor: &GlobalFrame,
) -> quil_types::error::Result<usize> {
    prepared(rig, executor, ancestor, true)
}

/// An [`attempt`] at a proposal or a vote. A queued proof reads the source's
/// engines for a moment: one that finds them taken is asked again, as
/// consensus asks it.
fn prepared(
    rig: &Rig,
    executor: &GlobalParentExecutor,
    ancestor: &GlobalFrame,
    for_proposal: bool,
) -> quil_types::error::Result<usize> {
    let number = ancestor.header.as_ref().unwrap().frame_number;
    let context = rig.context(ancestor);
    let begun = Instant::now();
    loop {
        match executor.prepare(context, number, &rig.blocks, &rig.verifier, for_proposal) {
            Err(error)
                if quil_execution::source_busy(&error) && begun.elapsed() < PROGRESS_LIMIT =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            ended => break ended.map(|lease| lease.kept_ancestors()),
        }
    }
}

/// An [`attempt`] that misses a verdict.
fn misses(rig: &Rig, executor: &GlobalParentExecutor, ancestor: &GlobalFrame) {
    let missed = attempt(rig, executor, ancestor);
    assert!(
        missed
            .as_ref()
            .is_err_and(quil_execution::manager::is_not_verified_here_yet),
        "the proposal misses the verdict: {missed:?}"
    );
}

/// Wait until the process's queue verified all it holds.
fn queue_ran() {
    let queue = crate::admission_verify::global();
    let begun = Instant::now();
    while !matches!(queue.proof_load(), (0, _, 0)) {
        assert!(begun.elapsed() < PROGRESS_LIMIT, "the queue never ran");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[path = "frame_materializer_lease_missed_tests.rs"]
mod missed_tests;

#[path = "frame_materializer_vote_rule_tests.rs"]
mod vote_rule_tests;

#[path = "frame_materializer_lost_state_tests.rs"]
mod lost_state_tests;

/// An unfinalized ancestor deploys a token and mints on it. The published
/// state has no such token, yet the queued mint is verified.
#[test]
fn an_ancestor_mint_on_a_token_it_deploys_is_verified_by_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("release"), b"").unwrap();
    let pair = Pair::new();
    let rig = pair.rig(held_worker(dir.path()));
    let messages = pair.bundles(&rig).map(|bundle| canonical(&bundle));
    proposes_once_the_queue_ran(&rig, &messages);
    assert!(dir.path().join("started").exists(), "the worker judged it");
}

/// Two unfinalized ancestors, the second one carrying a proof the worker in
/// `dir` verifies.
fn proof_in_the_second_ancestor(dir: &Path) -> (Rig, GlobalFrame) {
    std::fs::write(dir.join("release"), b"").unwrap();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let rig = Rig::over(
        signer.clone(),
        token_fixture(signer.public_key(), held_worker(dir)),
    );
    let first = rig.deploy();
    let expected = token_fixture_with(signer.public_key(), None);
    expected.source.materialize(&first).unwrap();
    let mut second = state_frame(&expected.source, 2, 42, id(&first));
    second
        .requests
        .push(crate::consensus_wire::decode_message_bundle_at(&raw(shield()), Some(2)).unwrap());
    body_root(&mut second);
    rig.put(&first);
    rig.put(&second);
    (rig, second)
}

/// A proposal that stops at an ancestor whose proof is not verified here yet
/// leaves the ancestors below it executed. Nothing of the ancestor it stopped
/// in is left: the next attempt executes that one, over the state it names.
#[test]
fn a_proposal_past_a_missed_proof_starts_from_the_ancestors_below_it() {
    let dir = tempfile::tempdir().unwrap();
    let (rig, second) = proof_in_the_second_ancestor(dir.path());
    let executor = executor(&rig);
    misses(&rig, &executor, &second);
    queue_ran();
    let next = attempt(&rig, &executor, &second);
    assert!(
        matches!(next, Ok(1)),
        "PREFIX-MISSED: the next proposal ended as {next:?}, 1 ancestor executed before"
    );
    let after = attempt(&rig, &executor, &second);
    assert!(matches!(after, Ok(2)), "{after:?}");
}

/// A vote that stops at an ancestor whose check the proof worker failed,
/// which says nothing about the ancestor, leaves the ones below it executed
/// too.
#[test]
fn a_vote_past_a_failed_worker_starts_from_the_ancestors_below_it() {
    let dir = tempfile::tempdir().unwrap();
    let (rig, second) = proof_in_the_second_ancestor(dir.path());
    let executor = executor(&rig);
    let script = dir.path().join("held.sh");
    let works = std::fs::read(&script).unwrap();
    std::fs::write(&script, b"#!/bin/sh\ncat > /dev/null\nexit 1\n").unwrap();
    let failed = prepared(&rig, &executor, &second, false);
    assert!(
        failed
            .as_ref()
            .is_err_and(|error| error.is_execution_unavailable()),
        "PREFIX-SETUP: {failed:?}"
    );
    queue_ran();
    std::fs::write(&script, works).unwrap();
    crate::admission_verify::global().end_pauses();
    queue_ran();
    let next = prepared(&rig, &executor, &second, false);
    assert!(
        matches!(next, Ok(1)),
        "PREFIX-WORKER: the next vote ended as {next:?}, 1 ancestor executed before"
    );
}

/// A transfer on the root QUIL has once `shield` executed in frame 1.
fn transfer_after(shield: &[u8]) -> Vec<u8> {
    transfer_on(&root_after(shield))
}

/// The root QUIL has once `shield` executed in frame 1, read from a node of
/// its own that executed it.
fn root_after(shield: &[u8]) -> RootRecord {
    use quil_execution::{hypergraph_state::HypergraphState, token_intrinsic::global_accumulator};
    use quil_lattice_ct::confidential::{
        coin_tree::ROOT_RECORD_BYTES, transfer::parameter_context,
    };
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("release"), b"").unwrap();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture = token_fixture(signer.public_key(), held_worker(dir.path()));
    let rig = Rig::over(signer, fixture);
    let frame = ancestor_of(&rig, &[shield.to_vec()]);
    assert_eq!(rig.source.materialize(&frame).unwrap().processed, 1);
    let state = HypergraphState::new(rig.source.hypergraph.clone());
    let history = global_accumulator::read_root_history(&state, &APPLICATION)
        .unwrap()
        .expect("the shield published a root");
    let context = parameter_context(&network(), &APPLICATION);
    // The history leads with its version (8 bytes), then the current root.
    RootRecord::decode(&history[8..8 + ROOT_RECORD_BYTES], &context).unwrap()
}

/// A transfer on `current` with one output: each one made has its own, so its
/// own address.
fn transfer_on(current: &RootRecord) -> Vec<u8> {
    use quil_lattice_ct::confidential::{
        address::RecipientAddress,
        memo::create_output,
        relation::membership::{RecipientSecret, IDENTITY_BYTES},
        transfer::{parameter_context, Transfer, TransferStatement},
    };
    let context = parameter_context(&network(), &APPLICATION);
    let recipient = RecipientSecret::from_seed(&context, &[0x43; 32]);
    let address = RecipientAddress::new(&context, &recipient, &[7; 1158]).unwrap();
    let mut proof = vec![0; 40];
    proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
    Transfer {
        statement: TransferStatement {
            network: network(),
            application: APPLICATION,
            depth: current.depth,
            root: current.root.clone(),
            images: vec![[0x21; IDENTITY_BYTES]],
            outputs: vec![create_output(&context, &address, 256).unwrap().output],
            fee: FEE,
        },
        proof,
    }
    .encode()
    .unwrap()
}

/// An unfinalized ancestor shields a coin and spends on the root that
/// shield publishes. The published state does not hold the root, yet the
/// queued spend is verified.
#[test]
fn an_ancestor_spend_on_a_root_it_publishes_is_verified_by_the_queue() {
    let shield = raw(shield());
    let spend = raw(transfer_after(&shield));
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("release"), b"").unwrap();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture = token_fixture(signer.public_key(), held_worker(dir.path()));
    let rig = Rig::over(signer, fixture);
    proposes_once_the_queue_ran(&rig, &[shield, spend]);
    assert!(dir.path().join("started").exists(), "the worker judged it");
}

/// The leader's gate offers a proof from the proposal's own branch, which
/// is dropped before the lane's turn: the proof is verified all the same.
/// On the closed branch a deployed token reads as not deployed, while a
/// QUIL operation's failed reads refuse nothing.
#[test]
fn a_proof_offered_from_a_dropped_branch_is_verified() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("release"), b"").unwrap();
    let pair = Pair::new();
    let rig = pair.rig(held_worker(dir.path()));
    let lane = GlobalProofLane::new(1, false);
    let [deploy, message] = pair.bundles(&rig).map(|bundle| canonical(&bundle));
    let frame = ancestor_of(&rig, &[deploy]);
    assert_eq!(rig.source.materialize(&frame).unwrap().processed, 1);
    let branch = rig.source.capture_execution_branch(limits()).unwrap();
    let manager = branch.execution().manager();
    let gated = rig
        .leader
        .confidential_gate_with(Some(&lane), manager, 2, &message);
    assert_eq!(gated, ConfidentialGate::Hold(NOT_VERIFIED_HERE_YET));
    assert!(lane.pending(&crate::admission_verify::digest(&message)));
    drop(branch);
    assert!(lane.run_one(), "the lane took its turn");
    assert!(
        dir.path().join("started").exists(),
        "DROPPED BRANCH: the lane judged the proof on a closed state and verified nothing"
    );
}

/// A verified spend on a root that an unpublished ancestor publishes: members
/// that have not published that ancestor refuse it, offer no check and
/// decline. It waits until this node published the root, and rides then.
#[test]
fn a_verified_spend_on_an_unpublished_root_waits_for_its_publication() {
    let shield = raw(shield());
    let spend = raw(transfer_after(&shield));
    let node = || {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("release"), b"").unwrap();
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let fixture = token_fixture(signer.public_key(), held_worker(dir.path()));
        (dir, Rig::over(signer, fixture))
    };
    // The process keeps both verdicts, for the other node too.
    let (_judged, elsewhere) = node();
    proposes_once_the_queue_ran(&elsewhere, &[shield.clone(), spend.clone()]);
    let (dir, rig) = node();
    let ancestor = ancestor_of(&rig, &[shield]);
    rig.put(&ancestor);
    assert!(rig.collector.add_message(1, spend.clone()));
    let (_, before) = propose(&rig, &ancestor, dir.path());
    assert_eq!(
        before.map(|messages| messages.len()),
        Ok(0),
        "UNPUBLISHED ROOT SPENT: members at the published height refuse it"
    );
    assert!(!dir.path().join("started").exists(), "setup: all verified");
    assert_eq!(rig.source.materialize(&ancestor).unwrap().processed, 1);
    let lane = GlobalProofLane::new(1, false);
    assert_eq!(
        gate(&rig, &lane, &spend),
        ConfidentialGate::Proceed,
        "PUBLISHED ROOT HELD: nothing refuses the spend"
    );
}
