//! QUIL split in two, each half with a committee of its own, and a transfer
//! that a GLOBAL frame carries: does its coin reach the shard that owns its
//! block? One node holds the GLOBAL state and both halves, as an archive
//! does; the other only the first half, as a member's worker does.
//!
//! The transfers' proofs are not real, so what follows a verified proof is
//! called directly: `commit_and_place` for a GLOBAL frame, and the global
//! commit of the relayed entry for a shard frame. Routing, the leader's
//! deliveries and the shard frames that carry them are the node's own.
use super::*;
use crate::delivery_sources::FetchedOperations;
use quil_execution::domains::QUIL_TOKEN;
use quil_execution::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
use quil_execution::token_intrinsic::{
    coin_blocks, commit_apply, delivery, dispatch::TokenPolicy, global_accumulator, global_commit,
    global_commit_tx_id, roots, spend_entries, state::coin_identity,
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

/// The operation `tx` of a GLOBAL frame's bundles.
fn carried_operation(frame: &GlobalFrame, tx: &[u8; 32]) -> Option<(u32, Vec<u8>)> {
    let requests = frame.requests.iter().flat_map(|b| &b.requests);
    requests
        .filter_map(|request| match request.request.as_ref()? {
            Request::TokenOperation(operation) => Some(&operation.canonical_bytes),
            _ => None,
        })
        .find(|bytes| global_commit_tx_id(bytes) == *tx)
        .map(|bytes| (TRANSFER, bytes.clone()))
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

    fn holds(&self, sent: &Sent) -> bool {
        let state = HypergraphState::new(self.crdt.clone());
        let disc = vertex_adds_discriminator().unwrap();
        let coin = state.get(&QUIL_TOKEN, &sent.address, &disc).unwrap();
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

/// A transfer a frame carried, and the one coin it makes.
struct Sent {
    bytes: Vec<u8>,
    address: [u8; 32],
    block: u64,
}

struct Net {
    archive: Fixture,
    archive_half: HalfNode,
    member: HalfNode,
    /// The last GLOBAL frame saved; its header holds the state before it.
    global: GlobalFrame,
    /// The half's last frame.
    shard: u64,
    sent: u8,
}

impl Net {
    fn new() -> Self {
        let keys: Vec<_> = (0..4)
            .map(|_| quil_crypto::FalconSigner::generate().public_key().to_vec())
            .collect();
        let archive = Fixture::seeded(Some(&keys[0]), |crdt| {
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
        let genesis = state_frame(&archive.source, 0, 0, digest_from_identity([0; 32]));
        save(archive.clock.as_ref(), &genesis);
        save(member.clock.as_ref(), &genesis);
        let net = Self {
            archive,
            archive_half,
            member,
            global: genesis,
            shard: 0,
            sent: 0,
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
        save(self.member.clock.as_ref(), &frame);
        self.global = frame;
        number
    }

    /// Write GLOBAL frame `number`'s state.
    fn write_global(&self, number: u64, write: impl FnOnce(&HypergraphState)) {
        let state = HypergraphState::new(self.archive.source.hypergraph.clone());
        write(&state);
        state.commit().unwrap();
        self.archive.source.hypergraph.commit(number).unwrap();
    }

    /// A transfer executed in frame `source_frame` of its venue, whose coin
    /// falls in a block of the half that `wanted` accepts.
    fn transfer(&mut self, source_frame: u64, wanted: impl Fn(u64) -> bool) -> Sent {
        let root = cited_root();
        let network = TokenPolicy::for_network(NETWORK).network;
        self.sent += 1;
        let key = CommitmentKey::derive(&root.context);
        let (output, address, block) = (0..100_000u32)
            .find_map(|n| {
                let mut seed = [self.sent; 32];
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
                images: vec![[self.sent; IDENTITY_BYTES]],
                outputs: vec![output],
                fee: 0,
            },
            proof,
        }
        .encode()
        .unwrap();
        Sent {
            bytes,
            address,
            block,
        }
    }

    /// The next GLOBAL frame carries a transfer, and executes it.
    fn sent_in_global(&mut self, wanted: impl Fn(u64) -> bool) -> Sent {
        let sent = self.transfer(self.global_number() + 1, wanted);
        let number = self.next_global(vec![token_bundle(sent.bytes.clone())]);
        let policy = TokenPolicy::for_network(NETWORK);
        self.write_global(number, |state| {
            let placed = commit_apply::commit_and_place(
                state,
                number,
                &policy.network,
                &QUIL_TOKEN,
                TRANSFER,
                &sent.bytes,
                policy.snapshots,
            )
            .unwrap();
            assert_eq!(placed, [sent.address], "setup");
        });
        sent
    }

    /// The half's next frame carries a transfer, and the next GLOBAL frame
    /// commits what that frame's header relays.
    fn sent_in_shard(&mut self, wanted: impl Fn(u64) -> bool) -> Sent {
        self.shard += 1;
        let source_frame = self.shard;
        let sent = self.transfer(source_frame, wanted);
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
            let outcome = global_commit::commit_entry(
                state,
                number,
                &QUIL_TOKEN,
                &entry,
                ShardPath::from_bits(&HALF),
            )
            .unwrap();
            assert!(
                matches!(&outcome, global_commit::Outcome::Committed { placements, .. }
                    if placements.len() == 1 && placements[0].address == sent.address),
                "setup: GLOBAL did not commit a relayed transfer"
            );
        });
        sent
    }

    /// The half's next frame: the member leads it, and both nodes execute the
    /// deliveries it builds. `global_bytes`: the leader also takes the bytes
    /// of an operation GLOBAL executed from the GLOBAL frame that carried it,
    /// which no leader does today. How many deliveries the frame carries.
    fn deliver(&mut self, global_bytes: bool) -> usize {
        let anchor = self.next_global(Vec::new());
        self.shard += 1;
        let clock = self.member.clock.clone();
        let fetched = FetchedOperations::default();
        let operation = |filter: &[u8], number: u64, tx: &[u8; 32]| {
            let held = fetched.operation(clock.as_ref(), filter, number, tx);
            held.or_else(|| {
                (global_bytes && filter == QUIL_TOKEN)
                    .then(|| clock.get_global_clock_frame(number).ok())
                    .flatten()
                    .and_then(|frame| carried_operation(&frame, tx))
            })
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

    /// Every coin of `sent` is at both nodes, once, and their roots agree.
    fn assert_delivered(&self, tag: &str, sent: &[Sent]) {
        let nodes = [&self.member, &self.archive_half];
        let held = nodes.map(|node| sent.iter().map(|s| node.holds(s)).collect::<Vec<_>>());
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
    assert_eq!(net.deliver(false), 3, "BOTH-IN-SHARD: deliveries built");
    net.assert_delivered("BOTH-IN-SHARD", &[first, second, other]);
    assert_eq!(net.deliver(false), 0, "BOTH-IN-SHARD: delivered again");
}

/// Only the operation's bytes are missing: a delivery built from those in the
/// GLOBAL frame is one the member already accepts.
#[test]
fn control_a_delivery_with_the_global_frames_bytes_is_accepted() {
    let mut net = Net::new();
    let sent = one_in_global(&mut net);
    // The coins wait first, as a shard meets them.
    assert_eq!(net.deliver(false), 1, "GLOBAL-BYTES: deliveries built");
    assert_eq!(net.deliver(true), 2, "GLOBAL-BYTES: deliveries built");
    net.assert_delivered("GLOBAL-BYTES", &sent);
}

// Each reproducer below asserts what should hold and is expected to panic with
// what does; the change that fixes it removes its `should_panic`.

#[test]
#[should_panic(expected = "SPLIT-QUIL-TO-GLOBAL: GLOBAL executes a transfer of split QUIL: true")]
fn reproduces_global_routing_a_transfer_of_split_quil_to_itself() {
    let mut net = Net::new();
    let registry = &net.archive.source.prover_registry;
    for high in [false, true] {
        let filter = quil_forest::encode_shard_bit_path(&QUIL_TOKEN, &[high]);
        let active = registry.get_active_provers(&filter, 1).unwrap().len();
        assert_eq!(active, 4, "setup: a committee for each half");
    }
    let sent = net.transfer(1, |_| true);
    net.next_global(vec![token_bundle(sent.bytes)]);
    let routed = net
        .archive
        .source
        .routed_global_bundles(&net.global)
        .unwrap();
    assert_eq!(routed.len(), 1, "setup");
    let executes = routed[0].0 == QUIL_TOKEN;
    assert!(
        !executes,
        "SPLIT-QUIL-TO-GLOBAL: GLOBAL executes a transfer of split QUIL: {executes}"
    );
}

#[test]
#[should_panic(
    expected = "ONE-IN-GLOBAL: coins held at the member [false, false, true], at the archive \
                [true, false, true]; coins counted in their blocks [0, 0, 1] and [1, 1, 1] of \
                [2, 2, 1]; equal shard roots: false"
)]
fn reproduces_a_transfer_in_a_global_frame_never_reaching_its_owner() {
    let mut net = Net::new();
    let sent = one_in_global(&mut net);
    // More frames change nothing: no leader finds the operation.
    let built: Vec<_> = (0..4).map(|_| net.deliver(false)).collect();
    println!("deliveries built by four frames in turn: {built:?}");
    net.assert_delivered("ONE-IN-GLOBAL", &sent);
}
