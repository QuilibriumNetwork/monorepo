//! Chains that need more than one frame's limits, or whose proofs only the
//! chain itself can verify: wide limits, host slots, kept branches, and the
//! verifications left for after the view. Clock, limits, free space, memory
//! and verdicts are process-wide: nextest gives each test its own process.
use super::super::super::cited_frame_fetch_tests as cf;
use super::*;
use quil_execution::token_intrinsic::dispatch::TokenPolicy;
use quil_forest::{
    advance_execution_clock, set_execution_free_bytes, ExecutionViewAdmission,
    MIN_HELD_VIEW_FREE_BYTES,
};
use quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier;
use quil_types::proto::global::MessageBundle;
use std::sync::Mutex;

/// Gap filler leaves beside the proven records: enough for real paths.
const FILLER: usize = 64;

/// Coin deliveries into the QUIL shard, each proven against one GLOBAL forest
/// root among other leaves, as a GLOBAL commit leaves them.
struct ProvenDeliveries {
    bundles: Vec<MessageBundle>,
    /// The coin each delivery places, in order.
    addresses: Vec<[u8; 32]>,
    /// The GLOBAL frame holding the root every proof opens.
    cited: GlobalFrame,
}

fn proven_deliveries(count: usize, filler: usize) -> ProvenDeliveries {
    use num_bigint::BigInt;
    use quil_execution::token_intrinsic::{
        coin_blocks::{block_for_address, INITIAL_BLOCK_BITS},
        delivery::{CoinDelivery, Delivered},
        global_commit::delivery_address,
        state::coin_identity,
    };
    use quil_lattice_ct::confidential::{
        relation::membership::IDENTITY_BYTES,
        transfer::{parameter_context, Output, MEMO_BYTES},
        AmountOpening, CommitmentKey,
    };
    const SOURCE_FRAME: u64 = 40;
    let source_shard = quil_types::execution::ShardPath::WHOLE;
    let network = TokenPolicy::for_network(0).network;
    let application = quil_execution::domains::QUIL_TOKEN;
    let context = parameter_context(&network, &application);
    let key = CommitmentKey::derive(&context);
    let mut next = std::collections::HashMap::<u64, u64>::new();
    // (output, tx id, address, block, seq, record, record blob)
    let mut items = Vec::with_capacity(count);
    for n in 0..count as u32 {
        let mut tx_id = [0u8; 32];
        tx_id[..4].copy_from_slice(&n.to_be_bytes());
        let opening = AmountOpening::from_seed(&context, &tx_id);
        let output = Output {
            owner: [tx_id[3]; IDENTITY_BYTES],
            commitment: key.commit(u128::from(n), &opening),
            memo: [tx_id[3]; MEMO_BYTES],
        };
        let (address, _) = coin_identity(&context, SOURCE_FRAME, &output).unwrap();
        let block = block_for_address(INITIAL_BLOCK_BITS, &address).unwrap();
        let seq = *next.entry(block).and_modify(|s| *s += 1).or_insert(0);
        let record = delivery_address(&application, block, seq).unwrap();
        let mut tree = quil_tries::VectorCommitmentTree::new();
        let fields = quil_execution::testing::coin_delivery_record_fields(
            &address,
            SOURCE_FRAME,
            &tx_id,
            source_shard,
        );
        for (k, v) in fields.unwrap() {
            tree.insert(&k, &v, &[], &BigInt::from(v.len() as u64))
                .unwrap();
        }
        let blob = quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap();
        items.push((output, tx_id, address, block, seq, record, blob));
    }
    let forest_db = quil_store::RocksDb::open_in_memory().unwrap();
    let forest = quil_forest::Forest::with_namespace(forest_db.inner(), b"deliveries".to_vec());
    let (shard, phase) = (b"global".to_vec(), quil_forest::Phase::VertexAdds);
    let leaf_value = |blob: &[u8]| quil_tries::vertex_leaf_value(blob).unwrap();
    let mut leaves: Vec<(Vec<u8>, Vec<u8>)> = items
        .iter()
        .map(|item| (item.5.to_vec(), leaf_value(&item.6)))
        .collect();
    let filler_value = leaves[0].1.clone();
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..filler {
        let mut k = Vec::with_capacity(32);
        for _ in 0..4 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            k.extend_from_slice(&x.to_be_bytes());
        }
        leaves.push((k, filler_value.clone()));
    }
    let root = forest
        .commit_shard_phase_raw(&shard, phase, 0, leaves)
        .unwrap();
    let mut bundles = Vec::with_capacity(count);
    let mut addresses = Vec::with_capacity(count);
    for (output, tx_id, address, block, seq, record, blob) in items {
        let mut vertex = quil_execution::domains::GLOBAL.to_vec();
        vertex.extend_from_slice(&record);
        let proof = forest
            .build_vertex_membership_proof(&shard, phase, 0, &vertex, &blob)
            .unwrap();
        let forest_proof = quil_forest::MembershipProof {
            inputs: vec![proof],
        }
        .to_bytes();
        let operation = CoinDelivery {
            network,
            application,
            cited_global_frame: cf::CITED,
            global_root: root,
            block,
            seq,
            source_frame: SOURCE_FRAME,
            tx_id,
            source_shard,
            delivered: Delivered::Coin(output),
            forest_proof,
        }
        .encode()
        .unwrap();
        bundles.push(token_bundle(operation));
        addresses.push(address);
    }
    ProvenDeliveries {
        bundles,
        addresses,
        cited: GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: cf::CITED,
                prover_tree_commitment: root.to_vec(),
                world_state_size: 1234,
                ..Default::default()
            }),
            ..Default::default()
        },
    }
}

/// A bundle of one confidential token operation.
fn token_bundle(operation: Vec<u8>) -> MessageBundle {
    use quil_types::proto::global::{message_request::Request, MessageRequest};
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

/// A rig whose token suite reads GLOBAL frames from the rig's own clock, which
/// holds `cited` and the anchors of a full chain, and verifies proofs with
/// `worker`.
fn token_rig(cited: Option<&GlobalFrame>, worker: std::path::PathBuf, wall: Duration) -> Rig {
    token_rig_over(cited, WorkerVerifier::new(worker, 1, wall).unwrap())
}

/// [`token_rig`] over a configured `verifier`.
fn token_rig_over(cited: Option<&GlobalFrame>, verifier: WorkerVerifier) -> Rig {
    token_rig_under(TokenPolicy::for_network(0), cited, verifier)
}

/// [`token_rig_over`] under `policy`.
fn token_rig_under(
    policy: TokenPolicy,
    cited: Option<&GlobalFrame>,
    verifier: WorkerVerifier,
) -> Rig {
    let mut rig = rig();
    let txn = rig.clock.new_transaction(false).unwrap();
    if let Some(frame) = cited {
        rig.clock
            .put_global_clock_frame(frame, txn.as_ref())
            .unwrap();
    }
    for offset in 0..=MAX_PRIVATE_CHAIN as u64 {
        rig.clock
            .put_global_clock_frame(&cf::global_frame(cf::ANCHOR + offset), txn.as_ref())
            .unwrap();
    }
    txn.commit().unwrap();
    let manager = Arc::try_unwrap(rig.manager).ok().unwrap();
    rig.manager = Arc::new(
        manager
            .with_pricing_network(0)
            .with_application_venue()
            .unwrap()
            .with_global_clock_store(rig.clock.clone())
            .unwrap()
            .with_token_worker(policy, verifier)
            .unwrap(),
    );
    set_execution_free_bytes(Some(MIN_HELD_VIEW_FREE_BYTES));
    crate::storage_jobs::set_available_for_test(Some(64 << 30));
    rig
}

fn plain(rig: &Rig) -> Arc<AppParentExecutor> {
    Arc::new(executor(
        rig,
        rig.clock.clone(),
        true,
        Arc::new(|_: &AppShardFrame| Ok(())),
    ))
}

/// An unfinalized chain of delivery frames above the materialized tip.
struct DeliveryChain {
    rig: Rig,
    /// Each frame's digest and view, oldest first.
    frames: Vec<(Digest, u64)>,
    /// What the chain up to each frame adds to its branch and reads there.
    work: Vec<quil_forest::OverlayStats>,
    _dir: tempfile::TempDir,
}

impl DeliveryChain {
    fn selected(&self) -> (Digest, u64) {
        *self.frames.last().unwrap()
    }

    fn delta(&self) -> usize {
        self.work.last().unwrap().delta_bytes
    }

    /// Bound one frame's delta so that the whole chain exceeds it and none of
    /// its frames does.
    fn exceed_one_frame(&self) {
        let delta = |n: usize| self.work[n].delta_bytes;
        let largest = (0..self.work.len())
            .map(|n| delta(n) - n.checked_sub(1).map_or(0, delta))
            .max()
            .unwrap();
        let bound = (largest + self.delta()) / 2;
        assert!(largest < bound && bound < self.delta());
        TEST_FRAME_DELTA.store(bound, Ordering::SeqCst);
    }
}

/// A chain whose frames carry `deliveries` proven deliveries each. Asserts
/// every delivery placed its coin: execution skips a failing request.
fn delivery_chain(deliveries: &[usize], filler: usize) -> DeliveryChain {
    let fixtures = proven_deliveries(deliveries.iter().sum(), filler);
    let dir = tempfile::tempdir().unwrap();
    let rig = token_rig(
        Some(&fixtures.cited),
        dir.path().join("absent-worker"),
        Duration::from_secs(2),
    );
    let executor = plain(&rig);
    let mut bundles = &fixtures.bundles[..];
    let mut take = |count: usize| {
        let (taken, rest) = bundles.split_at(count);
        bundles = rest;
        taken.to_vec()
    };
    let (mut frame, _) = parent(&rig, cf::ANCHOR);
    frame.requests = take(deliveries[0]);
    let mut frames = vec![(offer(&rig, &frame), RANK)];
    let mut work = Vec::new();
    for next in 1..=deliveries.len() {
        let (digest, view) = frames[next - 1];
        let prepared = executor.prepare(digest, view).expect("the chain executes");
        work.push(prepared._branch.overlay().stats());
        if let Some(count) = deliveries.get(next) {
            let requests = take(*count);
            let anchor = cf::ANCHOR + next as u64;
            let child = child_with(&rig, &prepared, digest, view + 1, anchor, &requests);
            frames.push((offer(&rig, &child), view + 1));
            continue;
        }
        let state = quil_execution::hypergraph_state::HypergraphState::new(prepared.crdt.clone());
        let disc = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
        let token = quil_execution::domains::QUIL_TOKEN;
        let placed = fixtures
            .addresses
            .iter()
            .filter(|address| state.get(&token, &address[..], &disc).unwrap().is_some())
            .count();
        assert_eq!(placed, fixtures.addresses.len(), "deliveries that applied");
    }
    DeliveryChain {
        rig,
        frames,
        work,
        _dir: dir,
    }
}

/// This process's view of the host's slots in `dir`, as one node process has.
fn slots_in(dir: &tempfile::TempDir, slots: usize) -> Arc<WideSlots> {
    WideSlots::new(dir.path().to_path_buf(), slots, 1 << 30)
}

fn give(executor: &AppParentExecutor, slots: &Arc<WideSlots>) {
    *executor.wide_slots.lock().unwrap() = Some(slots.clone());
}

/// Every chain executes under wide limits.
fn all_wide() {
    TEST_NARROW_DELTA.store(1, Ordering::SeqCst);
}

fn holds_slot(prepared: &PrivateAppParent) -> bool {
    prepared.host_slot.lock().unwrap().is_some()
}

fn keeps_branch(executor: &AppParentExecutor) -> bool {
    executor.prepared.lock().unwrap().is_some()
}

/// Whether the one slot of `slots` is free.
fn slot_free(slots: &WideSlots) -> bool {
    // A wait that finds none on its first look ends with this refusal.
    let looked = AtomicBool::new(false);
    slots
        .acquire(&|| {
            if looked.swap(true, Ordering::SeqCst) {
                return Err(unavailable("taken"));
            }
            Ok(())
        })
        .is_ok_and(|acquired| acquired.slot.is_some())
}

/// Record the steps `executor` takes, running `act` at each.
fn at_steps(
    executor: &AppParentExecutor,
    act: impl Fn(Step) + Send + Sync + 'static,
) -> Arc<Mutex<Vec<Step>>> {
    let steps: Arc<Mutex<Vec<Step>>> = Arc::default();
    let seen = steps.clone();
    *executor.at_step.lock().unwrap() = Some(Arc::new(move |step| {
        seen.lock().unwrap().push(step);
        act(step);
    }));
    steps
}

fn count(steps: &Mutex<Vec<Step>>, step: Step) -> usize {
    steps.lock().unwrap().iter().filter(|s| **s == step).count()
}

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

#[test]
fn a_chain_over_one_frames_limits_executes_again_under_wide_ones() {
    let chain = delivery_chain(&[2, 2, 2, 2], FILLER);
    chain.exceed_one_frame();
    let dir = tempfile::tempdir().unwrap();
    let executor = plain(&chain.rig);
    give(&executor, &slots_in(&dir, 1));
    let steps = at_steps(&executor, |_| ());
    let (digest, view) = chain.selected();
    let prepared = executor
        .prepare(digest, view)
        .expect("each frame is within its limits, and the chain does not execute");
    assert_eq!(
        prepared._branch.overlay().stats().delta_bytes,
        chain.delta()
    );
    assert!(holds_slot(&prepared));
    assert_eq!(count(&steps, Step::Capture), 2);
}

#[test]
fn a_large_chain_executes_once_under_wide_limits() {
    let chain = delivery_chain(&[2, 2, 2], FILLER);
    chain.exceed_one_frame();
    all_wide();
    let dir = tempfile::tempdir().unwrap();
    let executor = plain(&chain.rig);
    give(&executor, &slots_in(&dir, 1));
    let steps = at_steps(&executor, |_| ());
    let (digest, view) = chain.selected();
    assert!(holds_slot(&executor.prepare(digest, view).unwrap()));
    assert_eq!(count(&steps, Step::Capture), 1);
}

/// A certified frame that alone exceeds one frame's limits executes with a
/// host slot, within a chain and as all of it: canonical execution takes it
/// without a limit, and a member that refuses it votes on no child of it.
#[test]
fn a_certified_frame_over_one_frames_limits_executes_under_wide_ones() {
    for deliveries in [&[1, 6, 1, 1][..], &[6]] {
        TEST_FRAME_DELTA.store(0, Ordering::SeqCst);
        let chain = delivery_chain(deliveries, FILLER);
        let at = deliveries.len().min(2) - 1;
        let before = at.checked_sub(1).map_or(0, |at| chain.work[at].delta_bytes);
        let alone = chain.work[at].delta_bytes - before;
        TEST_FRAME_DELTA.store(alone / 2, Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let executor = plain(&chain.rig);
        give(&executor, &slots_in(&dir, 1));
        let (digest, view) = chain.selected();
        let prepared = executor
            .prepare(digest, view)
            .unwrap_or_else(|refused| panic!("WIDE-FRAME: {deliveries:?}: {refused}"));
        assert!(holds_slot(&prepared), "WIDE-FRAME: {deliveries:?}");
    }
}

#[test]
fn without_a_host_slot_or_its_memory_one_frames_limits_apply() {
    let chain = delivery_chain(&[2, 2, 2], FILLER);
    let dir = tempfile::tempdir().unwrap();
    let executor = plain(&chain.rig);
    let slots = slots_in(&dir, 1);
    give(&executor, &slots);
    let (digest, view) = chain.selected();
    crate::storage_jobs::set_available_for_test(Some((1 << 30) - 1));
    all_wide();
    let prepared = executor
        .prepare(digest, view)
        .expect("a chain within one frame's limits needs no slot");
    assert!(!holds_slot(&prepared));
    assert!(slot_free(&slots), "a slot is held without its memory");
    drop(prepared);
    executor.clear();
    chain.exceed_one_frame();
    let refused = executor.prepare(digest, view).err().expect("refused");
    assert!(
        refused.to_string().contains("delta byte limit"),
        "{refused}"
    );
    // The memory is there, but nothing says where the host's slots are.
    crate::storage_jobs::set_available_for_test(Some(64 << 30));
    *executor.wide_slots.lock().unwrap() = None;
    let refused = executor.prepare(digest, view).err().expect("refused");
    assert!(
        refused.to_string().contains("delta byte limit"),
        "{refused}"
    );
}

/// The next parent of one executor takes over the slot of the branch it
/// replaces: it never waits for itself.
#[test]
fn an_executor_does_not_wait_for_its_own_slot() {
    let chain = delivery_chain(&[1, 1], FILLER);
    all_wide();
    let dir = tempfile::tempdir().unwrap();
    let executor = plain(&chain.rig);
    give(&executor, &slots_in(&dir, 1));
    let captured_beside = Arc::new(AtomicU32::new(0));
    let beside = captured_beside.clone();
    at_steps(&executor, move |step| {
        if step == Step::Capture {
            let live = ExecutionViewAdmission::process().active() as u32;
            beside.fetch_max(live, Ordering::SeqCst);
        }
    });
    for (digest, view) in &chain.frames {
        assert!(
            holds_slot(&executor.prepare(*digest, *view).unwrap()),
            "it waited for the slot its own kept branch holds"
        );
    }
    assert_eq!(
        captured_beside.load(Ordering::SeqCst),
        0,
        "views held at a capture"
    );
}

#[test]
fn a_released_branch_frees_its_slot() {
    let chain = delivery_chain(&[1], FILLER);
    all_wide();
    let dir = tempfile::tempdir().unwrap();
    let slots = slots_in(&dir, 1);
    let (digest, view) = chain.selected();
    let prepared = || {
        let executor = plain(&chain.rig);
        give(&executor, &slots);
        assert!(holds_slot(&executor.prepare(digest, view).unwrap()));
        assert!(!slot_free(&slots));
        executor
    };
    prepared().clear();
    assert!(slot_free(&slots), "clear");
    let retired = prepared();
    retired.retire_through(1);
    assert!(slot_free(&slots), "retire");
    drop(prepared());
    assert!(slot_free(&slots), "drop");
}

/// A panic inside a wide execution releases its slot and its turn.
#[test]
fn a_panicking_execution_frees_its_slot() {
    let chain = delivery_chain(&[1], FILLER);
    all_wide();
    let dir = tempfile::tempdir().unwrap();
    let slots = slots_in(&dir, 1);
    let executor = plain(&chain.rig);
    give(&executor, &slots);
    let (digest, view) = chain.selected();
    at_steps(&executor, |step| {
        assert_ne!(step, Step::Frame(0), "the planted panic");
    });
    std::thread::scope(|threads| {
        let ran = threads.spawn(|| executor.prepare(digest, view).map(|_| ()));
        assert!(ran.join().is_err(), "nothing panicked");
    });
    assert!(slot_free(&slots), "the slot stays with a dead execution");
    *executor.at_step.lock().unwrap() = None;
    assert!(holds_slot(&executor.prepare(digest, view).unwrap()));
}

/// Two shards of one host take turns on its one slot: each branch is kept for
/// the votes on its child before it gives the slot up, and none keeps it from
/// the other for good.
#[test]
fn a_kept_branch_gives_its_slot_up_after_its_votes() {
    let (first, second) = (
        delivery_chain(&[1], FILLER),
        delivery_chain(&[1], FILLER + 1),
    );
    all_wide();
    let dir = tempfile::tempdir().unwrap();
    let shards: Vec<_> = [&first, &second]
        .into_iter()
        .map(|chain| {
            let executor = plain(&chain.rig);
            // Each shard's worker is a process of its own.
            let slots = slots_in(&dir, 1);
            give(&executor, &slots);
            (executor, slots, chain.selected())
        })
        .collect();
    let (executor, _, (digest, view)) = &shards[0];
    assert!(holds_slot(&executor.prepare(*digest, *view).unwrap()));
    advance_execution_clock(secs(100));
    for turn in 0..4 {
        let (kept, seen, (digest, view)) = &shards[turn % 2];
        let (next, _, wanted) = &shards[(turn + 1) % 2];
        std::thread::scope(|threads| {
            let waiter = threads.spawn(|| {
                let prepared = next.prepare(wanted.0, wanted.1).unwrap();
                holds_slot(&prepared)
            });
            let started = std::time::Instant::now();
            while !seen.waiter_known() {
                assert!(started.elapsed() < secs(60), "nobody waits for the slot");
                std::thread::sleep(Duration::from_millis(5));
            }
            reaper::tick();
            assert!(keeps_branch(kept), "given up before its votes");
            // Its votes use it, which keeps it for a certification.
            let hit = kept.prepare(*digest, *view).unwrap();
            advance_execution_clock(secs(34));
            reaper::tick();
            assert!(keeps_branch(kept), "given up while its votes certify");
            advance_execution_clock(secs(2));
            reaper::tick();
            assert!(keeps_branch(kept), "given up while a vote reads it");
            drop(hit);
            reaper::tick();
            assert!(!keeps_branch(kept), "never given up");
            assert!(waiter.join().unwrap(), "the waiter got no slot");
        });
    }
}

/// A branch past its age serves nobody: its slot goes to the shard that waits
/// for one, and its own shard queues behind.
#[test]
fn an_expired_branchs_slot_goes_to_the_shard_that_waits() {
    ExecutionViewAdmission::process().set_policy(4, secs(60));
    let chain = delivery_chain(&[1], FILLER);
    all_wide();
    let dir = tempfile::tempdir().unwrap();
    let executor = plain(&chain.rig);
    let slots = slots_in(&dir, 1);
    give(&executor, &slots);
    let (digest, view) = chain.selected();
    drop(executor.prepare(digest, view).unwrap());
    let served: Arc<Mutex<Vec<&str>>> = Arc::default();
    let own = served.clone();
    at_steps(&executor, move |step| {
        if step == Step::Capture {
            own.lock().unwrap().push("the expired branch's shard");
        }
    });
    let over = AtomicBool::new(false);
    let again = std::thread::scope(|threads| {
        threads.spawn(|| {
            let acquired = slots.acquire(&|| {
                if over.load(Ordering::SeqCst) {
                    return Err(unavailable("over"));
                }
                Ok(())
            });
            if acquired.is_ok_and(|acquired| {
                served.lock().unwrap().push("the shard that waits");
                acquired.slot.is_some()
            }) {
                over.store(true, Ordering::SeqCst);
            }
        });
        let started = std::time::Instant::now();
        while !slots.waiter_known() && started.elapsed() < secs(60) {
            std::thread::sleep(Duration::from_millis(5));
        }
        advance_execution_clock(secs(61));
        let again = executor.prepare(digest, view);
        over.store(true, Ordering::SeqCst);
        again
    });
    assert_eq!(
        *served.lock().unwrap(),
        ["the shard that waits", "the expired branch's shard"],
        "who got the slot of an expired branch, in order"
    );
    assert!(holds_slot(&again.unwrap()));
}

/// A branch no vote used is kept as long as a waiter waits, no longer.
#[test]
fn an_unused_branch_gives_its_slot_up_within_a_wait() {
    let chain = delivery_chain(&[1], FILLER);
    all_wide();
    let dir = tempfile::tempdir().unwrap();
    let executor = plain(&chain.rig);
    let slots = slots_in(&dir, 1);
    give(&executor, &slots);
    let (digest, view) = chain.selected();
    drop(executor.prepare(digest, view).unwrap());
    let other = slots_in(&dir, 1);
    advance_execution_clock(secs(100));
    std::thread::scope(|threads| {
        let waiter = threads.spawn(|| other.acquire(&|| Ok(())).unwrap());
        let started = std::time::Instant::now();
        while !slots.waiter_known() {
            assert!(started.elapsed() < secs(60), "nobody waits for the slot");
            std::thread::sleep(Duration::from_millis(5));
        }
        reaper::tick();
        assert!(keeps_branch(&executor), "given up before its first vote");
        advance_execution_clock(secs(30));
        reaper::tick();
        assert!(!keeps_branch(&executor), "kept past a waiter's patience");
        assert!(waiter.join().unwrap().slot.is_some());
    });
}

/// Two reapers look at once: neither takes the other's look for a waiter.
#[test]
fn a_reaper_at_work_costs_no_kept_branch() {
    let chain = delivery_chain(&[1], FILLER);
    all_wide();
    let dir = tempfile::tempdir().unwrap();
    let executor = plain(&chain.rig);
    give(&executor, &slots_in(&dir, 1));
    let (digest, view) = chain.selected();
    drop(executor.prepare(digest, view).unwrap());
    advance_execution_clock(secs(131));
    // Another process's reaper is inside its look while this one ticks.
    let other = slots_in(&dir, 1);
    let looked = Arc::new(AtomicBool::new(false));
    *other.probing.lock().unwrap() = Some({
        let looked = looked.clone();
        Arc::new(move || {
            reaper::tick();
            looked.store(true, Ordering::SeqCst);
        })
    });
    assert!(!other.waiter_known());
    assert!(looked.load(Ordering::SeqCst));
    assert!(
        keeps_branch(&executor),
        "a kept branch was given up for nobody"
    );
}

/// A shard that goes quiet asks for nothing more: its last branch is released
/// all the same, at its age limit or when the volume fills.
#[test]
fn a_quiet_shards_branch_is_released() {
    ExecutionViewAdmission::process().set_policy(4, secs(600));
    let chain = delivery_chain(&[1], FILLER);
    let executor = plain(&chain.rig);
    let (digest, view) = chain.selected();
    let keep = || {
        drop(executor.prepare(digest, view).unwrap());
        assert!(reaper::running());
    };
    keep();
    advance_execution_clock(secs(590));
    reaper::tick();
    assert!(keeps_branch(&executor));
    advance_execution_clock(secs(11));
    reaper::tick();
    assert!(!keeps_branch(&executor), "kept past its age limit");
    assert_eq!(ExecutionViewAdmission::process().active(), 0);
    keep();
    set_execution_free_bytes(Some(MIN_HELD_VIEW_FREE_BYTES / 2));
    reaper::tick();
    assert!(keeps_branch(&executor));
    set_execution_free_bytes(Some(MIN_HELD_VIEW_FREE_BYTES / 2 - 1));
    reaper::tick();
    assert!(!keeps_branch(&executor), "kept on a full volume");
}

/// A kept branch past its age limit serves nobody: the call that finds it
/// executes the parent again.
#[test]
fn a_kept_branch_past_its_age_is_executed_again_by_the_same_call() {
    ExecutionViewAdmission::process().set_policy(4, secs(600));
    let rig = rig();
    let (frame, digest) = parent(&rig, 0);
    offer(&rig, &frame);
    let executor = plain(&rig);
    let kept = executor.prepare(digest, RANK).unwrap();
    advance_execution_clock(secs(601));
    let again = executor
        .prepare(digest, RANK)
        .expect("a call that finds an expired branch executes");
    assert!(!Arc::ptr_eq(&kept, &again), "an expired branch was used");
    assert_eq!(cursor(&again.crdt, &rig.filter), Some(1));
}

/// A branch executed over one tip is no answer over the next: the parent is
/// checked against what canonical state became, as a new executor checks it.
#[test]
fn a_kept_branch_is_not_used_over_another_tip() {
    let prepared_again = |diverged: bool| {
        let rig = rig();
        let (first, below) = parent(&rig, 0);
        offer(&rig, &first);
        let canonical = canonical_check(&rig);
        let checked = || -> AppRequestsRootCheck {
            let canonical = canonical.clone();
            // The fixture's first frame states no roots.
            Arc::new(move |frame: &AppShardFrame| {
                match frame.header.as_ref().unwrap().frame_number {
                    1 => Ok(()),
                    _ => canonical(frame),
                }
            })
        };
        let kept = executor(&rig, rig.clock.clone(), true, checked());
        let prepared = kept.prepare(below, RANK).unwrap();
        let selected = offer(&rig, &child_of(&rig, &prepared, below));
        let outflows = prepared.outflows.lock().unwrap().clone();
        drop(prepared);
        assert_eq!(kept.prepare(selected, RANK + 1).unwrap().base, 0);
        *rig.outflows.lock().unwrap() = outflows;
        if diverged {
            // One vertex the private execution of the first frame never saw.
            let mut tree = quil_tries::VectorCommitmentTree::new();
            tree.insert(&[0], &[1], &[], &1.into()).unwrap();
            let tree = quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap();
            let address = [3; 32];
            write_coins(&rig, &[LegacyCoin { address, tree }]);
        }
        materialize(&rig, &first);
        let base = |executor: &AppParentExecutor| {
            let prepared = executor.prepare(selected, RANK + 1);
            prepared
                .map(|parent| parent.base)
                .map_err(|error| error.to_string())
        };
        let new = executor(&rig, rig.clock.clone(), true, checked());
        (base(&kept), base(&new))
    };
    let (kept, new) = prepared_again(false);
    assert_eq!((kept, new), (Ok(1), Ok(1)), "the base of each answer");
    let (kept, new) = prepared_again(true);
    assert!(
        new.is_err(),
        "the state below the parent is the one it states"
    );
    assert_eq!(kept, new, "a branch over the tip before was used");
}

#[test]
fn a_running_execution_gives_its_view_up_on_a_full_volume() {
    let chain = delivery_chain(&[1, 1], FILLER);
    let executor = plain(&chain.rig);
    at_steps(&executor, |step| {
        if step == Step::Frame(1) {
            set_execution_free_bytes(Some(1));
            reaper::tick();
        }
    });
    let (digest, view) = chain.selected();
    assert!(executor.prepare(digest, view).is_err());
    assert_eq!(ExecutionViewAdmission::process().active(), 0);
    set_execution_free_bytes(Some(MIN_HELD_VIEW_FREE_BYTES));
    *executor.at_step.lock().unwrap() = None;
    executor.prepare(digest, view).expect("the volume has room");
}

/// Proofs and a slot may take hours, and the tip advances meanwhile: the
/// chain is walked again from there.
#[test]
fn a_tip_that_advanced_meanwhile_is_built_on() {
    let rig = rig();
    let (first, below) = parent(&rig, 0);
    offer(&rig, &first);
    let executor = plain(&rig);
    let prepared = executor.prepare(below, RANK).unwrap();
    let selected = offer(&rig, &child_of(&rig, &prepared, below));
    let outflows = prepared.outflows.lock().unwrap().clone();
    drop(prepared);
    executor.clear();
    let rig = Arc::new(rig);
    let (at, moved) = (rig.clone(), AtomicBool::new(false));
    let steps = at_steps(&executor, move |step| {
        if step == Step::Proofs && !moved.swap(true, Ordering::SeqCst) {
            *at.outflows.lock().unwrap() = outflows.clone();
            materialize(&at, &first);
        }
    });
    let prepared = executor.prepare(selected, RANK + 1);
    let built = prepared.map(|parent| (parent.base, parent.frame_number));
    assert!(
        matches!(built, Ok((1, 2))),
        "executed over the tip it no longer extends: {built:?}"
    );
    assert_eq!(count(&steps, Step::Proofs), 2);
    assert_eq!(count(&steps, Step::Capture), 1);
}

/// Have another thread do `act` while `executor` executes its first frame,
/// and see it done before the execution goes on.
fn during_execution(
    executor: &Arc<AppParentExecutor>,
    act: impl Fn(&AppParentExecutor) + Send + Sync + 'static,
) {
    let (parents, act) = (Arc::downgrade(executor), Arc::new(act));
    at_steps(executor, move |step| {
        if step != Step::Frame(0) {
            return;
        }
        let (parents, act) = (parents.upgrade().unwrap(), act.clone());
        let (done, seen) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            act(&parents);
            let _ = done.send(());
        });
        seen.recv_timeout(secs(60))
            .expect("canonical execution waits for a private one");
    });
}

/// Canonical materialization reaches a parent while it executes privately: it
/// does not wait, and the result is not kept. A discarded history starts over.
#[test]
fn a_parent_materialized_while_it_executes_is_not_kept() {
    let rig = rig();
    let (first, digest) = parent(&rig, 0);
    offer(&rig, &first);
    let executor = plain(&rig);
    during_execution(&executor, |parents| parents.retire_through(1));
    executor.prepare(digest, RANK).unwrap();
    assert!(!keeps_branch(&executor), "kept below the materialized tip");
    *executor.at_step.lock().unwrap() = None;
    executor.clear();
    executor.prepare(digest, RANK).unwrap();
    assert!(
        keeps_branch(&executor),
        "a discarded history's height still counts"
    );
}

#[test]
fn a_history_discarded_while_a_parent_executes_ends_it() {
    let rig = rig();
    let (first, digest) = parent(&rig, 0);
    offer(&rig, &first);
    let executor = plain(&rig);
    during_execution(&executor, AppParentExecutor::clear);
    let ended = executor.prepare(digest, RANK).err().expect("it went on");
    assert!(
        matches!(ended, QuilError::StorageWorkStopped(_)),
        "{ended:?}"
    );
    assert!(!keeps_branch(&executor));
}

/// A chain of one frame of shields, which this shard's proof worker verifies.
struct Shields {
    chain: Arc<Rig>,
    executor: Arc<AppParentExecutor>,
    selected: Digest,
    coins: Vec<LegacyCoin>,
    dir: tempfile::TempDir,
}

struct LegacyCoin {
    address: [u8; 32],
    tree: Vec<u8>,
}

/// The lock file of a rig's one proof worker slot, in the worker's directory.
const SLOTS: &str = "slots";

/// `count` shields, the coins they spend, which the rig does not hold yet, and
/// the directory of the rig's proof worker, which answers each run with the
/// next of `exits` and every later one with the last.
fn shield_requests(
    count: u8,
    exits: &[u8],
) -> (Rig, Vec<MessageBundle>, Vec<LegacyCoin>, tempfile::TempDir) {
    shield_requests_paying(2, count, exits)
}

/// [`shield_requests`] that each pay `fee`.
fn shield_requests_paying(
    fee: u128,
    count: u8,
    exits: &[u8],
) -> (Rig, Vec<MessageBundle>, Vec<LegacyCoin>, tempfile::TempDir) {
    shield_requests_under(TokenPolicy::for_network(0), fee, count, exits)
}

/// [`shield_requests_paying`], the rig under `policy`.
fn shield_requests_under(
    policy: TokenPolicy,
    fee: u128,
    count: u8,
    exits: &[u8],
) -> (Rig, Vec<MessageBundle>, Vec<LegacyCoin>, tempfile::TempDir) {
    use quil_execution::token_intrinsic::{legacy_migration, materialize as made};
    use quil_lattice_ct::confidential::{
        relation::membership::IDENTITY_BYTES,
        shield::{Shield, ShieldStatement},
        transfer::{parameter_context, Output, MEMO_BYTES},
        AmountOpening, CommitmentKey,
    };
    use quil_types::crypto::Signer as _;
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("worker.sh");
    // `mkdir` numbers the runs of concurrent workers.
    let text = format!(
        "#!/bin/sh\ncat > /dev/null\nn=0\nuntil mkdir {0}/run-$n 2>/dev/null; do n=$((n+1)); done\n\
         set -- {1}\nwhile [ $n -gt 0 ] && [ $# -gt 1 ]; do shift; n=$((n-1)); done\nexit $1\n",
        dir.path().display(),
        exits.iter().map(u8::to_string).collect::<Vec<_>>().join(" "),
    );
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Twice this is how long verifications may hold the view.
    let verifier = WorkerVerifier::new(script, 1, secs(30))
        .unwrap()
        .with_shared_admission(dir.path().join(SLOTS))
        .unwrap();
    let rig = token_rig_under(policy, None, verifier);
    let network = policy.network;
    let application = quil_execution::domains::QUIL_TOKEN;
    let private = [23; 57];
    let public = quil_crypto::Ed448Signer::derive_public(&private).unwrap();
    let coin = legacy_migration::TransparentCoin {
        owner_address: quil_crypto::poseidon::hash_bytes_to_32(&public).unwrap(),
        amount: 10 + fee,
    };
    let type_hash = legacy_migration::transparent_type_hash(&application).unwrap();
    let context = parameter_context(&network, &application);
    let mut proof = vec![0; 40];
    proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
    let (mut coins, mut requests) = (Vec::new(), Vec::new());
    for n in 0..count {
        let tree =
            legacy_migration::create_transparent_coin_tree(&coin, &type_hash, &[n; 32]).unwrap();
        let address = made::coin_content_address(&tree).unwrap();
        let statement = ShieldStatement {
            network,
            application,
            transparent_address: address,
            owner_public_key: public.clone().try_into().unwrap(),
            amount: coin.amount,
            fee,
            outputs: vec![Output {
                commitment: CommitmentKey::derive(&context)
                    .commit(10, &AmountOpening::from_seed(&context, &[n; 32])),
                owner: [5; IDENTITY_BYTES],
                memo: [6; MEMO_BYTES],
            }],
        };
        let signature = quil_crypto::Ed448Signer::from_bytes(&private, &public)
            .unwrap()
            .sign(&statement.context_bytes().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let shield = Shield {
            statement,
            signature,
            proof: proof.clone(),
        };
        requests.push(token_bundle(shield.encode().unwrap()));
        coins.push(LegacyCoin {
            address,
            tree: quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
        });
    }
    (rig, requests, coins, dir)
}

/// [`shield_requests`] as the one frame of a chain.
fn shields(count: u8, exits: &[u8]) -> Shields {
    shields_under(TokenPolicy::for_network(0), cf::ANCHOR, 2, count, exits)
}

/// [`shields`] whose execution gets as far as their proofs: a frame skips a
/// shield that pays less than its price, before its proof. Without an anchor
/// that price is one unit a byte.
fn payable_shields(policy: TokenPolicy, count: u8, exits: &[u8]) -> Shields {
    shields_under(policy, 0, 1 << 24, count, exits)
}

/// Shields that each pay `fee`, the rig under `policy`, the frame at `anchor`.
fn shields_under(policy: TokenPolicy, anchor: u64, fee: u128, count: u8, exits: &[u8]) -> Shields {
    let (rig, requests, coins, dir) = shield_requests_under(policy, fee, count, exits);
    let (mut frame, _) = parent(&rig, anchor);
    frame.requests = requests;
    let selected = offer(&rig, &frame);
    Shields {
        executor: plain(&rig),
        chain: Arc::new(rig),
        selected,
        coins,
        dir,
    }
}

/// Write the legacy coins the shields spend into the canonical store. Written
/// after the proofs were verified, they stand for coins an earlier frame of
/// the chain creates: only the captured view knows them.
fn write_coins(rig: &Rig, coins: &[LegacyCoin]) {
    write_coins_to(&rig.manager.crdt(), coins);
}

/// [`write_coins`] into the state `crdt`.
fn write_coins_to(crdt: &Arc<quil_hypergraph::HypergraphCrdt>, coins: &[LegacyCoin]) {
    let state = quil_execution::hypergraph_state::HypergraphState::new(crdt.clone());
    for coin in coins {
        state
            .set(
                &quil_execution::domains::QUIL_TOKEN,
                &coin.address,
                &quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap(),
                1,
                coin.tree.clone(),
            )
            .unwrap();
    }
    state.commit().unwrap();
    state.abort();
    crdt.commit(0).unwrap();
}

fn runs(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter(|entry| {
            let name = entry.as_ref().unwrap().file_name();
            name.to_string_lossy().starts_with("run-")
        })
        .count()
}

impl Shields {
    fn write_coins(&self) {
        write_coins(&self.chain, &self.coins);
    }

    /// The coins appear once the proofs were verified, before the view.
    fn coins_made_by_the_chain(
        &mut self,
        act: impl Fn(Step) + Send + Sync + 'static,
    ) -> Arc<Mutex<Vec<Step>>> {
        let (rig, coins) = (self.chain.clone(), std::mem::take(&mut self.coins));
        let written = AtomicBool::new(false);
        at_steps(&self.executor, move |step| {
            if step == Step::Capture && !written.swap(true, Ordering::SeqCst) {
                write_coins(&rig, &coins);
            }
            act(step);
        })
    }

    fn prepare(&self) -> Result<Arc<PrivateAppParent>> {
        self.executor.prepare(self.selected, RANK)
    }

    fn runs(&self) -> usize {
        runs(self.dir.path())
    }

    /// Take the proof worker's only slot, as another process of the node
    /// does; free again once dropped.
    fn take_slot(&self) -> std::fs::File {
        let slot = std::fs::File::open(self.dir.path().join(SLOTS)).unwrap();
        slot.try_lock().unwrap();
        slot
    }
}

#[test]
fn proofs_are_verified_before_a_view_is_held() {
    let shields = shields(3, &[80]);
    shields.write_coins();
    let dir = shields.dir.path().to_path_buf();
    let captures = Arc::new(Mutex::new(Vec::new()));
    let seen = captures.clone();
    at_steps(&shields.executor, move |step| {
        if step == Step::Capture {
            let views = ExecutionViewAdmission::process().active();
            seen.lock().unwrap().push((views, runs(&dir)));
        }
    });
    shields.prepare().unwrap();
    // Every capture counts: a second one follows proofs verified between
    // them, and would hide what the first one was taken without.
    assert_eq!(
        *captures.lock().unwrap(),
        [(0, 3)],
        "views held and proofs verified at each capture"
    );
    assert_eq!(shields.runs(), 3, "a proof was verified twice");
}

/// A proof the worker failed on twice before the view is verified under it,
/// once.
#[test]
fn a_proof_the_worker_failed_on_is_verified_under_the_view() {
    let shields = shields(1, &[1, 1, 80]);
    shields.write_coins();
    let steps = at_steps(&shields.executor, |_| ());
    shields.prepare().unwrap();
    assert_eq!(shields.runs(), 3);
    assert_eq!(count(&steps, Step::Residual), 0);
}

/// Ten proofs of coins the chain itself creates do not fit in the time they
/// may hold the view: none is verified under it, all are once it and the host
/// slot are released, and the chain then executes without verifying any.
#[test]
fn proofs_beyond_the_hold_window_are_verified_without_the_view_and_slot() {
    let mut shields = shields(10, &[80]);
    all_wide();
    let host = tempfile::tempdir().unwrap();
    give(&shields.executor, &slots_in(&host, 1));
    let (dir, other) = (shields.dir.path().to_path_buf(), slots_in(&host, 1));
    let steps = shields.coins_made_by_the_chain(move |step| {
        if step == Step::Residual {
            let views = ExecutionViewAdmission::process().active();
            assert_eq!(
                (views, runs(&dir), slot_free(&other)),
                (0, 0, true),
                "views, proofs verified and whether the slot is free, at the release"
            );
        }
    });
    let prepared = shields.prepare().unwrap();
    assert!(holds_slot(&prepared));
    let released = count(&steps, Step::Residual);
    assert_eq!(released, 1, "times the view was released for the proofs");
    assert_eq!(shields.runs(), 10);
    assert_eq!(count(&steps, Step::Capture), 2);
}

/// Few enough proofs fit: they are verified under the view, which is not
/// released for them.
#[test]
fn proofs_within_the_hold_window_are_verified_under_the_view() {
    let mut shields = shields(1, &[80]);
    let steps = shields.coins_made_by_the_chain(|_| ());
    shields.prepare().unwrap();
    assert_eq!(shields.runs(), 1);
    assert_eq!(count(&steps, Step::Residual), 0);
}

#[test]
fn a_proof_holds_no_view_on_a_volume_short_of_space() {
    let mut shields = shields(1, &[80]);
    let steps = shields.coins_made_by_the_chain(|step| {
        if step == Step::Capture {
            set_execution_free_bytes(Some(MIN_HELD_VIEW_FREE_BYTES - 1));
        }
    });
    shields.prepare().unwrap();
    assert_eq!(count(&steps, Step::Residual), 1);
    assert_eq!(shields.runs(), 1);
}

/// Verifications that give no verdict end the call instead of executing the
/// chain again for nothing. When the worker crashed on each, the error is the
/// crash.
#[test]
fn verifications_without_a_verdict_do_not_repeat_the_execution() {
    let mut shields = shields(10, &[1]);
    let steps = shields.coins_made_by_the_chain(|_| ());
    let refused = shields.prepare().err().expect("no proof has a verdict");
    assert_eq!(refused.to_string(), CRASHED);
    assert_eq!(count(&steps, Step::Capture), 1);
    assert_eq!(count(&steps, Step::Residual), 1);
}

const CRASHED: &str = "execution unavailable: token proof worker: Process(UnexpectedExit(Some(1)))";

/// When the worker had no free slot, they end it as busy, and the next call
/// goes on.
#[test]
fn verifications_refused_by_a_busy_worker_end_the_call_as_busy() {
    let mut shields = shields(10, &[80]);
    let steps = shields.coins_made_by_the_chain(|_| ());
    let slot = shields.take_slot();
    let refused = shields.prepare().err().expect("no proof has a verdict");
    assert!(
        quil_execution::token_intrinsic::is_proof_worker_busy(&refused),
        "not busy: {refused}"
    );
    assert_eq!(count(&steps, Step::Residual), 1);
    assert_eq!(shields.runs(), 0);
    drop(slot);
    shields.prepare().unwrap();
    assert_eq!(shields.runs(), 10);
}

/// The vote over a chain whose proofs the worker answers with `exits`; with
/// `taken`, another process holds its slot. `None`: it waits.
fn vote_over_ten_shields(exits: &[u8], taken: bool) -> Option<bool> {
    vote_over(&mut shields(10, exits), taken).0
}

/// A voter over `shields`' chain, and what it notes.
fn shields_voter(
    shields: &Shields,
) -> (
    crate::cw_app_seams::AppSeamProposer,
    Arc<quil_cw_consensus::adapters::Liveness>,
) {
    noting_voter(&shields.chain, &shields.executor)
}

/// A voter of `rig` over `executor`, and what it notes.
fn noting_voter(
    rig: &Rig,
    executor: &Arc<AppParentExecutor>,
) -> (
    crate::cw_app_seams::AppSeamProposer,
    Arc<quil_cw_consensus::adapters::Liveness>,
) {
    let liveness = Arc::default();
    let voter = seam(
        rig,
        leader(rig, rig.clock.clone()),
        executor.clone(),
        Arc::new(Sent::default()),
    )
    .with_liveness(Some(Arc::clone(&liveness)));
    (voter, liveness)
}

/// The vote of `rig`'s member on a child of the frame selected in a view, and
/// what it counts as refused if that vote was its last answer in the view.
fn vote_on_child(
    rig: &Rig,
    executor: &Arc<AppParentExecutor>,
    (selected, view): (Digest, u64),
) -> (Option<bool>, quil_cw_consensus::adapters::Decisions) {
    use quil_cw_consensus::adapters::{GlobalProposer as _, ProposalContext};
    let (voter, liveness) = noting_voter(rig, executor);
    // Never checked: no vote gets past the parent.
    let child = AppShardFrame {
        header: Some(FrameHeader {
            address: rig.filter.clone(),
            frame_number: view + 2 - RANK,
            rank: view + 1,
            output: vec![7; 32],
            parent_selector: selected.as_ref().to_vec(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let context = ProposalContext {
        epoch: 0,
        view: view + 1,
        parent_view: view,
        parent: selected,
        leader: None,
    };
    let digest = app_frame_digest(&child).unwrap();
    let vote = voter
        .verify_or_defer(context, digest, Some(prost::Message::encode_to_vec(&child)))
        .ok();
    liveness.settle(
        quil_cw_consensus::adapters::Step::Verify,
        context.view,
        false,
    );
    (vote, liveness.decisions())
}

/// Assert that `executor`'s member refuses a child of `selected` for its own
/// limit, whose text holds `limit`: no fault of the store, and no wait blamed
/// on the proposal.
fn assert_refused_by_limit(
    rig: &Rig,
    executor: &Arc<AppParentExecutor>,
    selected: (Digest, u64),
    limit: &str,
) {
    let (vote, decided) = vote_on_child(rig, executor, selected);
    assert_eq!(vote, Some(false), "the vote stays a refusal");
    let (reason, action) = only_refusal(&decided);
    let last = format!("{:?}", decided.last_refused);
    assert_eq!(
        reason, "parent execution stopped at this node's limit",
        "{last}"
    );
    assert!(last.contains(limit), "{last}");
    assert!(!action.contains("check the disk"), "{action}");
    assert!(action.contains("a limit this node sets"), "{action}");
}

/// A parent over one frame's limits, with no host slot to widen them, is
/// refused as before, for the limit and not as a fault of a healthy store.
/// Once a slot is free it executes. Control:
/// `QUIL_MUTATION_LIMIT_READS_AS_STORE_FAULT`.
#[test]
fn a_vote_over_a_parent_past_a_limit_names_the_limit() {
    let chain = delivery_chain(&[2, 2, 2], FILLER);
    chain.exceed_one_frame();
    let dir = tempfile::tempdir().unwrap();
    let executor = plain(&chain.rig);
    crate::storage_jobs::set_available_for_test(Some((1 << 30) - 1));
    give(&executor, &slots_in(&dir, 1));
    let selected = chain.selected();
    assert_refused_by_limit(&chain.rig, &executor, selected, "delta byte limit");
    crate::storage_jobs::set_available_for_test(Some(64 << 30));
    assert!(executor.prepare(selected.0, selected.1).is_ok());
}

/// A parent whose view of the store reached its age while it executed is
/// refused as before, for that limit. The next call executes it over a new
/// view. Control: `QUIL_MUTATION_EXPIRED_VIEW_READS_AS_STORE_FAULT`.
#[test]
fn a_vote_over_a_parent_whose_view_expired_names_the_limit() {
    ExecutionViewAdmission::process().set_policy(4, secs(600));
    let chain = delivery_chain(&[1, 1], FILLER);
    let executor = plain(&chain.rig);
    at_steps(&executor, |step| {
        if step == Step::Frame(1) {
            advance_execution_clock(secs(601));
            reaper::tick();
        }
    });
    let selected = chain.selected();
    assert_refused_by_limit(&chain.rig, &executor, selected, "view expired");
    *executor.at_step.lock().unwrap() = None;
    assert!(executor.prepare(selected.0, selected.1).is_ok());
}

/// [`vote_over_ten_shields`] over the chain of `shields`; what the voter
/// counts as refused if that vote was its last answer in the view; and how
/// often the execution left proofs for after its view.
fn vote_over(
    shields: &mut Shields,
    taken: bool,
) -> (Option<bool>, quil_cw_consensus::adapters::Decisions, usize) {
    use quil_cw_consensus::adapters::{GlobalProposer as _, ProposalContext};
    let steps = shields.coins_made_by_the_chain(|_| ());
    let (voter, liveness) = shields_voter(shields);
    let rig = &shields.chain;
    // Never checked: no vote gets past the parent.
    let child = AppShardFrame {
        header: Some(FrameHeader {
            address: rig.filter.clone(),
            frame_number: 2,
            rank: RANK + 1,
            output: vec![7; 32],
            parent_selector: shields.selected.as_ref().to_vec(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let context = ProposalContext {
        epoch: 0,
        view: RANK + 1,
        parent_view: RANK,
        parent: shields.selected,
        leader: None,
    };
    let _slot = taken.then(|| shields.take_slot());
    let digest = app_frame_digest(&child).unwrap();
    let vote = voter
        .verify_or_defer(context, digest, Some(prost::Message::encode_to_vec(&child)))
        .ok();
    liveness.settle(
        quil_cw_consensus::adapters::Step::Verify,
        context.view,
        false,
    );
    (vote, liveness.decisions(), count(&steps, Step::Residual))
}

/// The one refusal in `refused`, by its reason, with the action of a stall it
/// causes.
pub(super) fn only_refusal(
    decided: &quil_cw_consensus::adapters::Decisions,
) -> (&'static str, &'static str) {
    let own = crate::app_stall::OwnDecisions {
        refused: decided.refused.clone(),
        ..Default::default()
    };
    let reasons: Vec<_> = decided.refused.iter().collect();
    let [(reason, 1)] = reasons[..] else {
        panic!("not one refusal: {reasons:?}");
    };
    (reason, own.refusal_action())
}

/// A vote refused because the proof worker crashed names the crash, on a proof
/// checked in the execution as on one left for after it, and its stall is no
/// wait. Control: `QUIL_MUTATION_CRASH_READS_AS_WAIT`.
#[test]
fn a_vote_refused_by_a_crashed_proof_worker_names_the_crash() {
    for (count, released) in [(1u8, 0), (10, 1)] {
        let (vote, decided, residual) = vote_over(
            &mut payable_shields(TokenPolicy::for_network(0), count, &[1]),
            false,
        );
        assert_eq!(vote, Some(false), "{count} shields");
        assert_eq!(residual, released, "proofs of {count} left for later");
        let (reason, action) = only_refusal(&decided);
        assert!(!action.contains("ends by itself"), "{action}");
        assert!(
            action.contains("crashed"),
            "crash not named: {:?}",
            decided.last_refused
        );
        assert_eq!(reason, "proof worker failed on the parent");
        let last = decided.last_refused.expect("refused");
        assert!(format!("{last:?}").contains("UnexpectedExit"), "{last:?}");
    }
}

/// The child an honest leader builds over the chain of one shield. Its own
/// verdict on the proof is kept under another native budget, so a voter in
/// this process still has the proof to verify.
fn honest_child_of_one_shield() -> (Digest, AppShardFrame) {
    let mut policy = TokenPolicy::for_network(0);
    policy.native_budget.max_native_bytes -= 1;
    let mut led = payable_shields(policy, 1, &[80]);
    led.coins_made_by_the_chain(|_| ());
    let prepared = led.prepare().unwrap();
    let child = child_with(&led.chain, &prepared, led.selected, RANK + 1, 0, &[]);
    (led.selected, child)
}

/// A proof the busy worker refuses in the execution itself, not among those
/// left for after it, leaves the vote waiting: asked again in the same view
/// once the worker is free, it is given. Control:
/// `QUIL_MUTATION_BUSY_REFUSES`.
#[test]
fn a_vote_whose_proof_is_refused_busy_in_the_execution_is_given_once_it_is_free() {
    use quil_cw_consensus::adapters::{GlobalProposer as _, ProposalContext};
    let (selected, child) = honest_child_of_one_shield();
    let mut shields = payable_shields(TokenPolicy::for_network(0), 1, &[80]);
    assert_eq!(shields.selected, selected, "setup: one chain for both");
    let steps = shields.coins_made_by_the_chain(|_| ());
    let (voter, liveness) = shields_voter(&shields);
    let context = ProposalContext {
        epoch: 0,
        view: RANK + 1,
        parent_view: RANK,
        parent: selected,
        leader: None,
    };
    let ask = || {
        voter.verify_or_defer(
            context,
            app_frame_digest(&child).unwrap(),
            Some(prost::Message::encode_to_vec(&child)),
        )
    };
    let slot = shields.take_slot();
    for asked in 1..=2 {
        let Err(deferral) = ask() else {
            liveness.settle(
                quil_cw_consensus::adapters::Step::Verify,
                context.view,
                false,
            );
            panic!("a busy worker refused the vote: {:?}", liveness.decisions());
        };
        assert!(deferral.until_view_end, "{deferral:?}");
        let why = deferral.why.unwrap_or_default();
        assert!(
            why.contains(quil_execution::token_intrinsic::PROOF_WORKER_BUSY),
            "{why}"
        );
        assert_eq!(count(&steps, Step::Capture), asked, "executions");
        assert_eq!(count(&steps, Step::Residual), 0, "refused in the execution");
    }
    assert_eq!(shields.runs(), 0);
    drop(slot);
    let vote = ask();
    assert_eq!(vote, Ok(true), "{:?}", liveness.decisions());
    assert_eq!(shields.runs(), 1, "the voter verified the proof itself");
}

/// A crashing worker refuses the vote at once, as any failed execution does.
#[test]
fn a_vote_is_refused_when_the_proof_worker_crashes() {
    assert_eq!(vote_over_ten_shields(&[1], false), Some(false));
}

#[test]
fn a_vote_waits_when_another_process_holds_the_proof_worker() {
    assert_eq!(vote_over_ten_shields(&[80], true), None);
}

/// An execution that left proofs goes no further: later frames may consume
/// what those proofs decide.
#[test]
fn an_execution_that_left_proofs_reaches_no_later_frame() {
    let mut shields = shields(10, &[80]);
    let child = AppShardFrame {
        header: Some(FrameHeader {
            address: shields.chain.filter.clone(),
            frame_number: 2,
            rank: RANK + 1,
            output: vec![7; 32],
            parent_selector: shields.selected.as_ref().to_vec(),
            global_frame_number: cf::ANCHOR + 1,
            ..Default::default()
        }),
        ..Default::default()
    };
    let selected = offer(&shields.chain, &child);
    let steps = shields.coins_made_by_the_chain(|_| ());
    // Its roots are not those of the state below it, which only the second
    // execution gets to see.
    assert!(shields.executor.prepare(selected, RANK + 1).is_err());
    let taken: Vec<Step> = steps
        .lock()
        .unwrap()
        .iter()
        .copied()
        .filter(|step| matches!(step, Step::Frame(_) | Step::Residual))
        .collect();
    assert_eq!(
        taken,
        [
            Step::Frame(0),
            Step::Residual,
            Step::Frame(0),
            Step::Frame(1)
        ]
    );
}

/// A discarded history ends the verification of its chain's proofs.
#[test]
fn a_discarded_chain_verifies_no_more_proofs() {
    let shields = shields(2, &[80]);
    shields.write_coins();
    let executor = Arc::downgrade(&shields.executor);
    at_steps(&shields.executor, move |step| {
        if step == Step::Proofs {
            executor.upgrade().unwrap().clear();
        }
    });
    let ended = shields.prepare().err().expect("nobody wants it");
    assert!(
        matches!(ended, QuilError::StorageWorkStopped(_)),
        "{ended:?}"
    );
    assert_eq!(shields.runs(), 0);
}

/// The selected parent two frames above the tip, over an empty frame, and
/// what a member holds under its digest.
struct Deeper {
    rig: Rig,
    selected: Digest,
    /// The leader's body, whose root the header commits to.
    leaders: AppShardFrame,
    executor: Arc<AppParentExecutor>,
    /// Views held and proofs verified at each capture.
    captures: Arc<Mutex<Vec<(usize, usize)>>>,
    dir: tempfile::TempDir,
}

impl Deeper {
    /// The leader's body carries `leaders`.
    fn new(rig: Rig, leaders: &[MessageBundle], dir: tempfile::TempDir) -> Self {
        let (first, below) = parent(&rig, cf::ANCHOR);
        offer(&rig, &first);
        let prepared = plain(&rig).prepare(below, RANK).unwrap();
        let leaders = child_with(&rig, &prepared, below, RANK + 1, cf::ANCHOR + 1, leaders);
        drop(prepared);
        let executor = plain(&rig);
        let captures: Arc<Mutex<Vec<(usize, usize)>>> = Arc::default();
        let (seen, ran) = (captures.clone(), dir.path().to_path_buf());
        at_steps(&executor, move |step| {
            if step == Step::Capture {
                let views = ExecutionViewAdmission::process().active();
                seen.lock().unwrap().push((views, runs(&ran)));
            }
        });
        Self {
            selected: app_frame_digest(&leaders).unwrap(),
            rig,
            leaders,
            executor,
            captures,
            dir,
        }
    }

    /// The parent above whose digest `count` shields are held, `leaders` of
    /// them in the leader's body and the others in a member's.
    fn of_shields(count: u8, leaders: usize) -> (Self, Vec<MessageBundle>) {
        let (rig, mut requests, coins, dir) = shield_requests(count, &[80]);
        write_coins(&rig, &coins);
        let others = requests.split_off(leaders);
        (Self::new(rig, &requests, dir), others)
    }

    /// A voter at the rig's latest GLOBAL frame refuses the leader's body as a
    /// live proposal, by the content rule `rule`.
    fn assert_a_voter_refuses_by(&self, rule: &'static str) {
        let voter = crate::frame_validator::BlsAppFrameValidator::new(
            Arc::new(crate::test_support::TestProverRegistry::default()),
            Arc::new(quil_crypto::FalconKeyConstructor),
            Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        )
        .with_clock_store(self.rig.clock.clone());
        assert_eq!(
            voter.content_rule_escaped_now(&self.leaders, voter.latest_global().unwrap()),
            Some((cf::ANCHOR + MAX_PRIVATE_CHAIN as u64, rule)),
            "setup: a voter at the latest GLOBAL frame refuses the body"
        );
    }

    /// Hold the body with the leader's header and `requests`, sent by `member`.
    fn hold(&self, requests: Vec<MessageBundle>, member: &[u8]) -> Vec<u8> {
        let mut body = self.leaders.clone();
        body.requests = requests;
        assert_eq!(app_frame_digest(&body), Some(self.selected));
        let bytes = prost::Message::encode_to_vec(&body);
        self.rig
            .blocks
            .put_from(self.selected, bytes.clone(), member);
        bytes
    }

    fn prepare(&self) -> Result<Arc<PrivateAppParent>> {
        self.executor.prepare(self.selected, RANK + 1)
    }

    /// Hold a member's body of `others` first and the leader's, of one
    /// shield, beside it: only the leader's proof is verified, before the
    /// view, and the leader's body executes.
    fn assert_only_the_leaders_proof_is_verified(&self, others: Vec<MessageBundle>) {
        self.hold(others, b"member");
        let leaders = self.hold(self.leaders.requests.clone(), b"leader");
        let prepared = self.prepare().expect("the leader's body executes");
        assert_eq!(cursor(&prepared.crdt, &self.rig.filter), Some(2));
        assert_eq!(prepared.chain_bodies[1].2, leaders);
        assert_eq!(
            *self.captures.lock().unwrap(),
            [(0, 1)],
            "views held and proofs verified at each capture"
        );
        assert_eq!(runs(self.dir.path()), 1, "proofs verified");
    }
}

/// A member's body above the tip's child, with the leader's header and other
/// proofs, is refused by its requests root: none of its proofs is verified
/// before that, and the leader's body beside it is the one verified.
#[test]
fn a_members_body_under_a_deeper_frame_has_no_proof_verified() {
    let (deeper, others) = Deeper::of_shields(3, 1);
    deeper.assert_only_the_leaders_proof_is_verified(others);
}

/// So is one with more proofs than a frame may carry.
#[test]
fn a_members_body_past_the_proof_cap_has_no_proof_verified() {
    let past = crate::frame_bound::MAX_PROOF_UNITS as u8 + 1;
    let (deeper, others) = Deeper::of_shields(past + 1, 1);
    deeper.assert_only_the_leaders_proof_is_verified(others);
}

/// The proof cap binds the leader's own body, whose requests root passes.
#[test]
fn a_leaders_body_past_the_proof_cap_has_no_proof_verified() {
    let past = crate::frame_bound::MAX_PROOF_UNITS as u8 + 1;
    let (deeper, _) = Deeper::of_shields(past, past.into());
    deeper.hold(deeper.leaders.requests.clone(), b"leader");
    let refused = deeper
        .prepare()
        .err()
        .expect("a body past the cap executed");
    let refused = refused.to_string();
    assert!(
        refused.contains(crate::frame_bound::PAST_PROOF_CAP),
        "{refused}"
    );
    let verified = runs(deeper.dir.path());
    assert_eq!(verified, 0, "proofs verified of a body past the cap");
}

/// A notarized parent anchored before the proof cap frame, with more proofs
/// than the cap, executes on a node past that frame, which refuses to vote
/// for such a proposal: the notarized body is judged by its anchor.
#[test]
fn a_notarized_body_that_escapes_the_proof_cap_executes() {
    let from = cf::ANCHOR + 2;
    std::env::set_var("QUIL_PROOF_CAP_FRAME", from.to_string());
    let past = crate::frame_bound::MAX_PROOF_UNITS as u8 + 1;
    let (deeper, _) = Deeper::of_shields(past, past.into());
    deeper.assert_a_voter_refuses_by("proof cap");
    deeper.hold(deeper.leaders.requests.clone(), b"leader");
    let prepared = deeper.prepare();
    assert!(
        prepared.is_ok(),
        "NOTARIZED-REFUSED: {:?}",
        prepared.err().map(|error| error.to_string())
    );
}

/// With no other body held the parent is refused at its execution, by the
/// requests root, and no proof was verified for it.
#[test]
fn a_members_body_held_alone_is_refused_with_no_proof_verified() {
    let (deeper, others) = Deeper::of_shields(2, 0);
    deeper.hold(others, b"member");
    let refused = deeper.prepare().err().expect("another's requests executed");
    let refused = refused.to_string();
    assert!(
        refused.contains("requests root differs from the body"),
        "{refused}"
    );
    let verified = runs(deeper.dir.path());
    assert_eq!(verified, 0, "proofs verified of a body held alone");
}

/// The leader's body may arrive once the chain was walked: execution, which
/// judges each body itself, takes it, and verifies only its proof.
#[test]
fn a_leaders_body_that_arrives_after_the_walk_executes() {
    let (deeper, others) = Deeper::of_shields(3, 1);
    deeper.hold(others, b"member");
    let (blocks, selected) = (deeper.rig.blocks.clone(), deeper.selected);
    let leaders = prost::Message::encode_to_vec(&deeper.leaders);
    let late = leaders.clone();
    at_steps(&deeper.executor, move |step| {
        if step == Step::Capture {
            blocks.put_from(selected, late.clone(), b"leader");
        }
    });
    let prepared = deeper.prepare().expect("the late body executes");
    assert_eq!(prepared.chain_bodies[1].2, leaders);
    assert_eq!(runs(deeper.dir.path()), 1, "proofs verified");
}

/// The deliveries of a member's body do not make its chain a wide one, which
/// would take a host slot from the shards that need it.
#[test]
fn a_members_deliveries_take_no_host_slot() {
    let fixtures = proven_deliveries(1, FILLER);
    let dir = tempfile::tempdir().unwrap();
    let absent = dir.path().join("absent-worker");
    let rig = token_rig(Some(&fixtures.cited), absent, secs(2));
    let deeper = Deeper::new(rig, &[], dir);
    TEST_NARROW_DELTA.store(2 * FRAME_DELTA_BYTES, Ordering::SeqCst);
    let host = tempfile::tempdir().unwrap();
    give(&deeper.executor, &slots_in(&host, 1));
    let free = Arc::new(Mutex::new(Vec::new()));
    let (seen, other) = (free.clone(), slots_in(&host, 1));
    at_steps(&deeper.executor, move |step| {
        if step == Step::Capture {
            seen.lock().unwrap().push(slot_free(&other));
        }
    });
    deeper.hold(fixtures.bundles, b"member");
    assert!(deeper.prepare().is_err(), "no body held passes");
    deeper.hold(Vec::new(), b"leader");
    let prepared = deeper.prepare().unwrap();
    assert_eq!(
        *free.lock().unwrap(),
        [true, true],
        "whether the host slot is free at each capture"
    );
    assert!(!holds_slot(&prepared));
}

/// The delivery cap binds the leader's own body, whose requests root passes.
#[test]
fn a_leaders_body_past_the_delivery_cap_is_refused() {
    let fixtures = proven_deliveries(65, FILLER);
    let dir = tempfile::tempdir().unwrap();
    let absent = dir.path().join("absent-worker");
    let rig = token_rig(Some(&fixtures.cited), absent, secs(2));
    let deeper = Deeper::new(rig, &fixtures.bundles, dir);
    deeper.hold(deeper.leaders.requests.clone(), b"leader");
    let refused = deeper
        .prepare()
        .err()
        .expect("a body past the delivery cap executed");
    let refused = refused.to_string();
    assert!(
        refused.contains("more coin deliveries than a proposal may carry"),
        "{refused}"
    );
}

/// So does one with more coin deliveries than the delivery cap, anchored
/// before that cap's frame.
#[test]
fn a_notarized_body_that_escapes_the_delivery_cap_executes() {
    let from = cf::ANCHOR + 2;
    std::env::set_var("QUIL_DELIVERY_CAP_FRAME", from.to_string());
    let fixtures = proven_deliveries(65, FILLER);
    let dir = tempfile::tempdir().unwrap();
    let absent = dir.path().join("absent-worker");
    let rig = token_rig(Some(&fixtures.cited), absent, secs(2));
    let deeper = Deeper::new(rig, &fixtures.bundles, dir);
    deeper.assert_a_voter_refuses_by("delivery cap");
    deeper.hold(deeper.leaders.requests.clone(), b"leader");
    let prepared = deeper.prepare();
    assert!(
        prepared.is_ok(),
        "NOTARIZED-REFUSED: {:?}",
        prepared.err().map(|error| error.to_string())
    );
}

/// The longest private chain, every frame at the delivery cap, fits the limits
/// one branch executes under. Two frames execute and stand for all of them: in
/// a chain of eight each frame above the first added the same delta to within
/// 5%, and the first frame's work with eight times the second's was more than
/// the whole chain's.
#[test]
fn a_full_chain_of_full_delivery_frames_passes_the_cap() {
    let chain = delivery_chain(&[64, 64], FILLER);
    let (one, two) = (chain.work[0], chain.work[1]);
    let limits = private_branch_limits().state.overlay;
    let whole = |one: u64, two: u64| one + MAX_PRIVATE_CHAIN as u64 * (two - one);
    let delta = whole(one.delta_bytes as u64, two.delta_bytes as u64);
    let entries = whole(one.delta_entries as u64, two.delta_entries as u64);
    let read = whole(one.read_bytes, two.read_bytes);
    let operations = whole(one.read_operations, two.read_operations);
    println!("a full chain: {delta} B in {entries} entries, {read} B in {operations} reads");
    assert!(
        delta <= limits.max_delta_bytes as u64,
        "FULL-CHAIN: delta bytes {delta}"
    );
    assert!(
        entries <= limits.max_delta_entries as u64,
        "FULL-CHAIN: delta entries {entries}"
    );
    assert!(
        read <= limits.max_read_bytes,
        "FULL-CHAIN: read bytes {read}"
    );
    assert!(
        operations <= limits.max_read_operations,
        "FULL-CHAIN: read operations {operations}"
    );
}

/// The cap bounds proposals only: a frame that finalized past it executes
/// whole after the cap frame, or members would leave the certified state.
#[test]
fn a_finalized_frame_past_the_delivery_cap_executes_whole() {
    let fixtures = proven_deliveries(65, FILLER);
    let dir = tempfile::tempdir().unwrap();
    let absent = dir.path().join("absent-worker");
    let rig = token_rig(Some(&fixtures.cited), absent, secs(2));
    crate::app_engine::materialize_app_shard_requests(
        &rig.manager,
        &fixtures.bundles,
        1,
        0,
        0,
        0,
        &rig.filter,
        cf::ANCHOR,
    )
    .unwrap();
    let state = quil_execution::hypergraph_state::HypergraphState::new(rig.manager.crdt());
    let disc = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
    let token = quil_execution::domains::QUIL_TOKEN;
    let placed = fixtures
        .addresses
        .iter()
        .filter(|address| state.get(&token, &address[..], &disc).unwrap().is_some())
        .count();
    assert_eq!(placed, 65, "EXEC-CAP: deliveries of a finalized frame");
}

#[path = "app_parent_progress_tests.rs"]
mod progress;
#[path = "app_parent_readiness_tests.rs"]
mod readiness;
