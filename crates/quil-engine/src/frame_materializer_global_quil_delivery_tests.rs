//! QUIL split in two, each half with a committee of its own, and a transfer
//! that a GLOBAL frame carries: does its coin reach the shard that owns its
//! block? One node holds the GLOBAL state and both halves, as an archive
//! does; the other only the first half, as a member's worker does.
//!
//! The transfers' proofs are not real: the archive's proof worker accepts
//! any. GLOBAL frames run in the archive's materializer. A shard frame's
//! relay is not signed here, so the global commit of its entry is called
//! directly. The GLOBAL leader, the shard leader's deliveries and the shard
//! frames that carry them are the node's own.
use super::lease_verify_tests::token_fixture_seeded;
use super::*;
use crate::delivery_sources::FetchedOperations;
use quil_execution::domains::QUIL_TOKEN;
use quil_execution::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
use quil_execution::token_intrinsic::{
    coin_blocks, delivery, dispatch::TokenPolicy, global_accumulator, global_commit, roots,
    spend_entries, state::coin_identity,
};
use quil_execution::ExecutionEngineManager;
use quil_hypergraph::HypergraphCrdt;
use quil_lattice_ct::confidential::{
    coin_tree::RootRecord,
    relation::{
        backend::worker_client::WorkerVerifier,
        membership::{Node, IDENTITY_BYTES, NODE_BYTES},
    },
    transfer::{parameter_context, Output, Transfer, TransferStatement, MEMO_BYTES},
    AmountOpening, CommitmentKey,
};
use quil_types::execution::ShardPath;
use quil_types::proto::global::{
    message_request::Request, AppShardFrame, FrameHeader, MessageBundle, MessageRequest,
};

const NETWORK: u8 = 1;
/// Above what any frame here asks for a transfer.
const FEE: u128 = 1 << 80;
/// Far past anything the proof lane takes to verify one transfer.
const PROGRESS_LIMIT: std::time::Duration = std::time::Duration::from_secs(600);
const TRANSFER: u32 = quil_execution::token_engine::TYPE_LATTICE_TRANSACTION;
/// The half both nodes hold.
const HALF: [bool; 1] = [false];

fn half() -> Vec<u8> {
    quil_forest::encode_shard_bit_path(&QUIL_TOKEN, &HALF)
}

/// The root every transfer cites; GLOBAL's history holds it from genesis.
fn cited_root() -> RootRecord {
    RootRecord {
        context: parameter_context(&TokenPolicy::for_network(NETWORK).network, &QUIL_TOKEN),
        depth: 1,
        coins: 1,
        root: Node::from_bytes(&[5; NODE_BYTES]).unwrap(),
    }
}

fn token_bundle(operation: Vec<u8>) -> MessageBundle {
    MessageBundle {
        requests: vec![MessageRequest {
            request: Some(Request::TokenOperation(
                quil_types::proto::token::TokenOperation {
                    canonical_bytes: operation,
                },
            )),
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// A proof worker that accepts every proof.
fn accepting_worker(dir: &std::path::Path) -> WorkerVerifier {
    use std::os::unix::fs::PermissionsExt;
    let script = dir.join("accept.sh");
    std::fs::write(&script, "#!/bin/sh\ncat > /dev/null\nexit 80\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    WorkerVerifier::new(script, 600, PROGRESS_LIMIT)
        .and_then(|worker| worker.with_concurrency(2))
        .unwrap()
}

/// One node's executor of the half's frames, and its stores.
struct HalfNode {
    manager: ExecutionEngineManager,
    crdt: Arc<HypergraphCrdt>,
    clock: Arc<quil_store::RocksClockStore>,
}

impl HalfNode {
    /// `whole`: an archive, whose store holds GLOBAL and every shard.
    fn new(
        db: &Arc<quil_store::RocksDb>,
        crdt: &Arc<HypergraphCrdt>,
        clock: &Arc<quil_store::RocksClockStore>,
        whole: bool,
    ) -> Self {
        crdt.set_app_shard_prefixes(
            QUIL_TOKEN,
            [false, true]
                .map(|high| quil_forest::bit_path_to_prefix(&[high]))
                .to_vec(),
        );
        let crypto = quil_execution::testing::NoopExecutionCrypto::new();
        let absent = std::path::PathBuf::from("/absent-worker");
        let verifier = WorkerVerifier::new(absent, 1, std::time::Duration::from_secs(2)).unwrap();
        let manager = ExecutionEngineManager::new_with_shards(
            Arc::new(quil_tries::ShaInclusionProver),
            crypto.key_manager,
            crdt.clone(),
            crypto.circuit_compiler,
            clock.clone(),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            whole,
            Some(Arc::new(quil_store::RocksShardsStore::new(db.inner()))),
            Some(db.clone()),
        )
        .with_pricing_network(NETWORK)
        .with_application_venue()
        .unwrap()
        .with_global_clock_store(clock.clone())
        .unwrap()
        .with_token_worker(TokenPolicy::for_network(NETWORK), verifier)
        .unwrap();
        Self {
            manager,
            crdt: crdt.clone(),
            clock: clock.clone(),
        }
    }

    /// Execute the half's frame `number`: how many of `bundles` took effect.
    fn execute(&self, number: u64, anchor: u64, bundles: &[MessageBundle]) -> usize {
        let done = crate::app_engine::materialize_app_shard_requests(
            &self.manager,
            bundles,
            number,
            200_000,
            1 << 30,
            100,
            &half(),
            anchor,
        )
        .unwrap();
        assert_eq!(done.processed + done.skipped, bundles.len());
        done.processed
    }

    fn holds(&self, address: &[u8; 32]) -> bool {
        let state = HypergraphState::new(self.crdt.clone());
        let disc = vertex_adds_discriminator().unwrap();
        let coin = state.get(&QUIL_TOKEN, address, &disc).unwrap();
        coin.is_some()
    }

    /// Coins counted in `block`.
    fn count(&self, block: u64) -> u64 {
        let policy = TokenPolicy::for_network(NETWORK);
        let state = HypergraphState::new(self.crdt.clone());
        roots::block_count(
            &state,
            &policy.network,
            &QUIL_TOKEN,
            block,
            policy.snapshots,
        )
        .unwrap()
    }

    fn roots(&self) -> Vec<Vec<u8>> {
        self.crdt.proposal_state_roots(&half()).unwrap().to_vec()
    }
}

/// A transfer a frame carried, and the one coin it makes there.
struct Sent {
    bytes: Vec<u8>,
    output: Output,
    address: [u8; 32],
    block: u64,
}

impl Sent {
    /// Its coin's address had frame `source_frame` executed it.
    fn address_in(&self, source_frame: u64) -> [u8; 32] {
        let context = cited_root().context;
        coin_identity(&context, source_frame, &self.output)
            .unwrap()
            .0
    }
}

struct Net {
    /// Holds the archive's proof worker.
    _worker: tempfile::TempDir,
    archive: Rig,
    archive_half: HalfNode,
    member: HalfNode,
    /// The operations the member fetched.
    fetched: FetchedOperations,
    /// The member keeps the headers of GLOBAL frames only.
    headers_only: bool,
    /// The last GLOBAL frame saved; its header holds the state before it.
    global: GlobalFrame,
    /// The half's last frame.
    shard: u64,
    /// The coin the last transfer spent.
    spent: u8,
    /// The transfers made.
    made: u8,
}

impl Net {
    fn new() -> Self {
        let keys: Vec<_> = (0..4)
            .map(|_| quil_crypto::FalconSigner::generate().public_key().to_vec())
            .collect();
        let worker = tempfile::tempdir().unwrap();
        let signer = Arc::new(quil_crypto::FalconSigner::generate());
        let verifier = accepting_worker(worker.path());
        let fixture = token_fixture_seeded(signer.public_key(), Some(verifier), |crdt| {
            for high in [false, true] {
                let filter = quil_forest::encode_shard_bit_path(&QUIL_TOKEN, &[high]);
                for key in &keys {
                    crate::genesis::seed_active_prover_on_filter(crdt, key, 1000, 0, &filter)
                        .unwrap();
                }
            }
            let state = HypergraphState::new(crdt.clone());
            global_accumulator::publish_root_for_tests(&state, 0, &QUIL_TOKEN, cited_root())
                .unwrap();
            state.commit().unwrap();
        });
        let archive = Rig::over(signer, fixture);
        let archive_half = HalfNode::new(
            &archive.db,
            &archive.source.hypergraph,
            &archive.clock,
            true,
        );
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let crdt = Arc::new(HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_tries::ShaInclusionProver),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        crdt.set_unified_tree(true);
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let member = HalfNode::new(&db, &crdt, &clock, false);
        let genesis = archive.clock.get_global_clock_frame(0).unwrap();
        save(member.clock.as_ref(), &genesis);
        let net = Self {
            _worker: worker,
            archive,
            archive_half,
            member,
            fetched: FetchedOperations::default(),
            headers_only: false,
            global: genesis,
            shard: 0,
            spent: 0,
            made: 0,
        };
        assert_eq!(net.archive_half.roots(), net.member.roots(), "setup");
        net
    }

    fn global_number(&self) -> u64 {
        self.global.header.as_ref().unwrap().frame_number
    }

    /// Both nodes store the next GLOBAL frame, over the state GLOBAL holds.
    fn next_global(&mut self, requests: Vec<MessageBundle>) -> u64 {
        let number = self.global_number() + 1;
        let mut frame = state_frame(&self.archive.source, number, number, id(&self.global));
        frame.requests = requests;
        body_root(&mut frame);
        save(self.archive.clock.as_ref(), &frame);
        let mut kept = frame.clone();
        if self.headers_only {
            kept.requests.clear();
        }
        save(self.member.clock.as_ref(), &kept);
        self.global = frame;
        number
    }

    /// The next GLOBAL frame carries `requests`, and the archive executes
    /// it: how many of them took effect.
    fn run_global(&mut self, requests: Vec<MessageBundle>) -> usize {
        let carried = requests.len();
        let number = self.next_global(requests);
        let done = self.archive.source.materialize(&self.global).unwrap();
        assert_eq!(done.processed + done.skipped, carried, "setup");
        assert_eq!(
            self.archive.source.last_materialized_frame(),
            number,
            "setup: GLOBAL frame {number} was not executed"
        );
        done.processed
    }

    /// Write GLOBAL frame `number`'s state and end its execution.
    fn write_global(&self, number: u64, write: impl FnOnce(&HypergraphState)) {
        let state = HypergraphState::new(self.archive.source.hypergraph.clone());
        write(&state);
        state.commit().unwrap();
        let source = &self.archive.source;
        source
            .hypergraph
            .commit_with_global_cursor(
                number,
                &quil_store::encoding::global_materialized_cursor_key(),
            )
            .unwrap();
        source.seed_cursor(number);
        source.record_current_prover_root();
    }

    /// A transfer executed in frame `source_frame` of its venue, whose coin
    /// falls in a block of the half that `wanted` accepts.
    fn transfer(&mut self, source_frame: u64, wanted: impl Fn(u64) -> bool) -> Sent {
        self.spent += 1;
        self.spending(source_frame, wanted)
    }

    /// Another transfer of the coin `last`, the last transfer, spent.
    fn rival(&mut self, source_frame: u64, last: &Sent) -> Sent {
        let rival = self.spending(source_frame, |block| block != last.block);
        assert_ne!(rival.bytes, last.bytes, "setup: the same transfer");
        rival
    }

    fn spending(&mut self, source_frame: u64, wanted: impl Fn(u64) -> bool) -> Sent {
        let root = cited_root();
        let network = TokenPolicy::for_network(NETWORK).network;
        self.made += 1;
        let key = CommitmentKey::derive(&root.context);
        let (output, address, block) = (0..100_000u32)
            .find_map(|n| {
                let mut seed = [self.made; 32];
                seed[..4].copy_from_slice(&n.to_be_bytes());
                let output = Output {
                    owner: [5; IDENTITY_BYTES],
                    commitment: key.commit(100, &AmountOpening::from_seed(&root.context, &seed)),
                    memo: [6; MEMO_BYTES],
                };
                let (address, _) = coin_identity(&root.context, source_frame, &output).unwrap();
                let block =
                    coin_blocks::block_for_address(coin_blocks::INITIAL_BLOCK_BITS, &address)
                        .unwrap();
                (coin_blocks::shard_owns_block(&HALF, block) && wanted(block))
                    .then_some((output, address, block))
            })
            .expect("one of 100,000 coins falls in a wanted block");
        let mut proof = vec![0; 40];
        proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
        let bytes = Transfer {
            statement: TransferStatement {
                network,
                application: QUIL_TOKEN,
                depth: root.depth,
                root: root.root,
                images: vec![[self.spent; IDENTITY_BYTES]],
                outputs: vec![output.clone()],
                fee: FEE,
            },
            proof,
        }
        .encode()
        .unwrap();
        Sent {
            bytes,
            output,
            address,
            block,
        }
    }

    /// The next GLOBAL frame carries a transfer, and executes it.
    fn sent_in_global(&mut self, wanted: impl Fn(u64) -> bool) -> Sent {
        let sent = self.transfer(self.global_number() + 1, wanted);
        let done = self.run_global(vec![token_bundle(sent.bytes.clone())]);
        assert_eq!(done, 1, "setup: GLOBAL did not execute the transfer");
        sent
    }

    /// `sent` arrives at the archive for GLOBAL, as a peer's submission, and
    /// is held until its proof is verified: its bytes there.
    fn submit(&self, sent: &Sent) -> Vec<u8> {
        use crate::global_proof_lane::{offer_arrival, Sender};
        use crate::leader_provider::ConfidentialGate;
        use crate::message_collector::{Provenance, SubmitOutcome};
        let raw = crate::consensus_wire::proto_message_bundle_to_canonical_bytes(&token_bundle(
            sent.bytes.clone(),
        ))
        .unwrap();
        let archive = &self.archive;
        let admitted =
            archive
                .collector
                .add_message_outcome_by(1, raw.clone(), Provenance::Other, b"a peer");
        assert_eq!(admitted, SubmitOutcome::Accepted, "INTAKE: admitted");
        let (manager, frame) = (&archive.source.execution_manager, self.global_number() + 1);
        let registry = archive.source.prover_registry.as_ref();
        assert!(
            offer_arrival(manager, registry, &raw, frame, Sender::Other).is_some(),
            "INTAKE: its proof is offered for verification"
        );
        let begun = std::time::Instant::now();
        while archive
            .leader
            .confidential_gate_with(None, manager, frame, &raw)
            != ConfidentialGate::Proceed
        {
            assert!(
                begun.elapsed() < PROGRESS_LIMIT,
                "INTAKE: the proof was not verified"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        raw
    }

    /// The half's next frame carries a transfer, and the next GLOBAL frame
    /// commits what that frame's header relays.
    fn sent_in_shard(&mut self, wanted: impl Fn(u64) -> bool) -> Sent {
        let sent = self.transfer(self.shard + 1, wanted);
        let outcome = self.relay(&sent);
        assert!(
            matches!(&outcome, global_commit::Outcome::Committed { placements, .. }
                if placements.len() == 1 && placements[0].address == sent.address),
            "setup: GLOBAL did not commit a relayed transfer: {outcome:?}"
        );
        sent
    }

    /// The half's next frame carries `sent`, and the next GLOBAL frame
    /// decides the entry its header relays.
    fn relay(&mut self, sent: &Sent) -> global_commit::Outcome {
        self.shard += 1;
        let source_frame = self.shard;
        let frame = AppShardFrame {
            header: Some(FrameHeader {
                address: half(),
                frame_number: source_frame,
                rank: source_frame,
                output: vec![source_frame as u8; 516],
                ..Default::default()
            }),
            requests: vec![token_bundle(sent.bytes.clone())],
            ..Default::default()
        };
        save_shard(self.archive.clock.as_ref(), &frame);
        save_shard(self.member.clock.as_ref(), &frame);
        let number = self.next_global(Vec::new());
        let network = TokenPolicy::for_network(NETWORK).network;
        let mut outcome = None;
        self.write_global(number, |state| {
            let entry = spend_entries::commit_entry(
                state,
                &network,
                &QUIL_TOKEN,
                TRANSFER,
                &sent.bytes,
                source_frame,
            )
            .unwrap();
            let decided = global_commit::commit_entry(
                state,
                number,
                &QUIL_TOKEN,
                &entry,
                ShardPath::from_bits(&HALF),
            );
            outcome = Some(decided.unwrap());
        });
        outcome.unwrap()
    }

    /// The half's next frame: the member leads it, reading the operations as
    /// a shard's leader does, and both nodes execute the deliveries it
    /// builds. How many deliveries the frame carries.
    fn deliver(&mut self) -> usize {
        let anchor = self.next_global(Vec::new());
        self.write_global(anchor, |_| {});
        self.shard += 1;
        let clock = self.member.clock.clone();
        let operation = |filter: &[u8], number: u64, tx: &[u8; 32]| {
            self.fetched
                .operation(clock.as_ref(), clock.as_ref(), filter, number, tx)
        };
        let bundles: Vec<_> = self
            .member
            .manager
            .coin_deliveries(
                self.archive.source.hypergraph.clone(),
                clock.as_ref(),
                &half(),
                anchor,
                delivery::MAX_DELIVERIES_PER_FRAME,
                &operation,
            )
            .unwrap()
            .into_iter()
            .map(token_bundle)
            .collect();
        let member = self.member.execute(self.shard, anchor, &bundles);
        assert_eq!(member, bundles.len(), "the member refused its deliveries");
        self.archive_half.execute(self.shard, anchor, &bundles);
        bundles.len()
    }

    /// Neither node holds a coin at `address`.
    fn assert_absent(&self, tag: &str, address: [u8; 32]) {
        let held = [&self.member, &self.archive_half].map(|node| node.holds(&address));
        assert_eq!(held, [false; 2], "{tag}: a second coin arrived");
    }

    /// Every coin of `sent` is at both nodes, once, and their roots agree.
    fn assert_delivered(&self, tag: &str, sent: &[Sent]) {
        let nodes = [&self.member, &self.archive_half];
        let held = nodes.map(|node| {
            sent.iter()
                .map(|s| node.holds(&s.address))
                .collect::<Vec<_>>()
        });
        let counts = nodes.map(|node| sent.iter().map(|s| node.count(s.block)).collect::<Vec<_>>());
        let expected: Vec<_> = sent
            .iter()
            .map(|s| sent.iter().filter(|o| o.block == s.block).count() as u64)
            .collect();
        let equal = self.member.roots() == self.archive_half.roots();
        assert!(
            held.iter().flatten().all(|held| *held)
                && counts.iter().all(|counts| *counts == expected)
                && equal,
            "{tag}: coins held at the member {:?}, at the archive {:?}; coins counted in their \
             blocks {:?} and {:?} of {expected:?}; equal shard roots: {equal}",
            held[0],
            held[1],
            counts[0],
            counts[1],
        );
    }
}

/// Store `frame` as its shard's finalized frame.
fn save_shard(clock: &dyn ClockStore, frame: &AppShardFrame) {
    let header = frame.header.as_ref().unwrap();
    let selector = [header.output[0]; 32];
    let txn = clock.new_transaction(false).unwrap();
    clock
        .stage_shard_clock_frame(&selector, frame, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    let txn = clock.new_transaction(false).unwrap();
    clock
        .commit_shard_clock_frame(
            &header.address,
            header.frame_number,
            &selector,
            txn.as_ref(),
            false,
        )
        .unwrap();
    txn.commit().unwrap();
}

/// A transfer in a GLOBAL frame, then one to the same block and one to
/// another block in shard frames.
fn one_in_global(net: &mut Net) -> [Sent; 3] {
    let first = net.sent_in_global(|_| true);
    let second = net.sent_in_shard(|block| block == first.block);
    let other = net.sent_in_shard(|block| block != first.block);
    [first, second, other]
}

#[test]
fn control_transfers_in_shard_frames_reach_their_owner_once() {
    let mut net = Net::new();
    let first = net.sent_in_shard(|_| true);
    let second = net.sent_in_shard(|block| block == first.block);
    let other = net.sent_in_shard(|block| block != first.block);
    assert_eq!(net.deliver(), 3, "BOTH-IN-SHARD: deliveries built");
    net.assert_delivered("BOTH-IN-SHARD", &[first, second, other]);
    assert_eq!(net.deliver(), 0, "BOTH-IN-SHARD: delivered again");
}

/// The coin of a transfer a GLOBAL frame carried reaches its owner, with the
/// later coin of its block, which waits for it.
#[test]
fn a_transfer_in_a_global_frame_reaches_its_owner() {
    let mut net = Net::new();
    let sent = one_in_global(&mut net);
    let built: Vec<_> = (0..3).map(|_| net.deliver()).collect();
    net.assert_delivered("ONE-IN-GLOBAL", &sent);
    assert_eq!(built, [3, 0, 0], "ONE-IN-GLOBAL: deliveries built");
}

/// A member that keeps only the headers of GLOBAL frames delivers the other
/// blocks' coins, and the waiting ones once it has fetched the operation.
#[test]
fn a_fetched_global_operation_delivers_the_coins_that_wait() {
    let mut net = Net::new();
    net.headers_only = true;
    let source_frame = net.global_number() + 1;
    let sent = one_in_global(&mut net);
    assert_eq!(net.deliver(), 1, "HEADERS-ONLY: the other block's coin");
    net.fetched
        .hold_for_test(&QUIL_TOKEN, source_frame, &sent[0].bytes);
    assert_eq!(net.deliver(), 2, "HEADERS-ONLY: the coins that waited");
    net.assert_delivered("HEADERS-ONLY", &sent);
}

/// A transfer of an application split into shards, each with its committee,
/// is admitted by GLOBAL's intake, proposed by its leader and executed there;
/// its coin reaches the shard that owns it.
#[test]
fn a_transfer_through_the_global_intake_reaches_its_owner() {
    let mut net = Net::new();
    let registry = &net.archive.source.prover_registry;
    for high in [false, true] {
        let filter = quil_forest::encode_shard_bit_path(&QUIL_TOKEN, &[high]);
        let active = registry.get_active_provers(&filter, 1).unwrap().len();
        assert_eq!(active, 4, "setup: a committee for each half");
    }
    let sent = net.transfer(1, |_| true);
    let submitted = net.submit(&sent);
    assert!(
        propose_on_genesis(&net.archive) == [submitted],
        "INTAKE: the leader's proposal"
    );
    let ran = net.run_global(vec![token_bundle(sent.bytes.clone())]);
    assert_eq!(ran, 1, "INTAKE: executed");
    assert_eq!(net.deliver(), 1, "INTAKE: deliveries built");
    net.assert_delivered("INTAKE", &[sent]);
    assert_eq!(net.deliver(), 0, "INTAKE: delivered again");
}

/// The same transfer in a frame of its own shard and then in a GLOBAL one:
/// GLOBAL refuses it, and any other spend of its input.
#[test]
fn a_transfer_its_shard_ran_first_arrives_once() {
    let mut net = Net::new();
    let sent = net.sent_in_shard(|_| true);
    let again = net.global_number() + 1;
    let ran = net.run_global(vec![token_bundle(sent.bytes.clone())]);
    assert_eq!(ran, 0, "SHARD-FIRST: GLOBAL ran it again");
    let rival = net.rival(net.global_number() + 1, &sent);
    let ran = net.run_global(vec![token_bundle(rival.bytes)]);
    assert_eq!(ran, 0, "SHARD-FIRST: its input was spent again");
    assert_eq!(net.deliver(), 1, "SHARD-FIRST: deliveries built");
    net.assert_absent("SHARD-FIRST", sent.address_in(again));
    net.assert_absent("SHARD-FIRST", rival.address);
    net.assert_delivered("SHARD-FIRST", &[sent]);
    assert_eq!(net.deliver(), 0, "SHARD-FIRST: delivered again");
}

/// The same transfer in a GLOBAL frame and then in one of its own shard: the
/// relayed entry adds nothing, and any other spend of its input is refused.
#[test]
fn a_transfer_global_ran_first_arrives_once() {
    let mut net = Net::new();
    // A coin's address holds its frame's number: keep the two apart.
    net.run_global(Vec::new());
    let sent = net.sent_in_global(|_| true);
    let again = net.shard + 1;
    assert_eq!(
        net.relay(&sent),
        global_commit::Outcome::AlreadyDecided,
        "GLOBAL-FIRST: the relayed entry"
    );
    let rival = net.rival(net.shard + 1, &sent);
    let decided = net.relay(&rival);
    assert!(
        matches!(decided, global_commit::Outcome::Rejected(_)),
        "GLOBAL-FIRST: its input was spent again: {decided:?}"
    );
    assert_eq!(net.deliver(), 1, "GLOBAL-FIRST: deliveries built");
    net.assert_absent("GLOBAL-FIRST", sent.address_in(again));
    net.assert_absent("GLOBAL-FIRST", rival.address);
    net.assert_delivered("GLOBAL-FIRST", &[sent]);
    assert_eq!(net.deliver(), 0, "GLOBAL-FIRST: delivered again");
}
