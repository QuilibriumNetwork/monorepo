//! The start of a shard that a split re-created: split, merged, split again.
use super::tests::{import_owned_coin_blocks, shared_db_manager, stopped_install, sub_shard_roots};
use super::*;
use crate::app_handoff::successor_tests::{commit, global_state};
use crate::prover_tree_syncer::{
    recover_shard_from_latest, ProverTreeSyncer, ShardHeight, ShardRecoveryProgress,
};
use quil_cw_consensus::handoff::{Checkpoint, Seal, Session};
use quil_execution::global_intrinsic::handoff::{self, CertificateSubmission, DesiredCommittee};
use quil_types::crypto::Signer as _;
use quil_types::proto::global::AppShardFrame;

const APPLICATION: [u8; 32] = quil_execution::domains::QUIL_TOKEN;
/// The last frame of the half's first session.
pub(super) const BASE: u64 = 40;

struct RestorePolicy(Option<quil_types::consensus::CommitteeHandoffPolicy>);

impl Drop for RestorePolicy {
    fn drop(&mut self) {
        quil_types::consensus::set_committee_handoff_policy(self.0);
    }
}

fn install_policy() -> RestorePolicy {
    let restore = RestorePolicy(quil_types::consensus::committee_handoff_policy());
    quil_types::consensus::set_committee_handoff_policy(Some(
        quil_types::consensus::CommitteeHandoffPolicy {
            activation_frame: 0,
            chain_id: [7; 32],
            legacy_history: quil_types::consensus::LegacyHistory::Discard,
            membership_boundary_frame: u64::MAX,
            first_session_boundary_frame: u64::MAX,
        },
    ));
    restore
}

/// GLOBAL state in which `half` split off `whole`, merged back and split off
/// again, and what an archive holds of both shards.
pub(super) struct Recreated {
    _policy: RestorePolicy,
    global: Arc<quil_hypergraph::HypergraphCrdt>,
    state: quil_execution::hypergraph_state::HypergraphState,
    /// The half's committee, in the session's member order.
    signers: Vec<quil_crypto::FalconSigner>,
    whole: Vec<u8>,
    half: Vec<u8>,
    /// The half's last frame before the merge.
    pub(super) old_frame: AppShardFrame,
}

fn falcon(signer: &quil_crypto::FalconSigner) -> Box<quil_crypto::FalconSigner> {
    Box::new(quil_crypto::FalconSigner::from_bytes(
        signer.private_key(),
        signer.public_key(),
    ))
}

/// Frame `number` of `filter` at view `rank` over `parent`, its output the
/// one its header produces.
fn frame(filter: &[u8], number: u64, rank: u64, parent: &[u8]) -> AppShardFrame {
    let mut header = quil_types::proto::global::FrameHeader {
        address: filter.to_vec(),
        frame_number: number,
        rank,
        parent_selector: parent.to_vec(),
        state_roots: vec![vec![1; 32]; 4],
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

/// [`recreated_with`] one member and certified origins.
pub(super) fn recreated() -> Recreated {
    recreated_with(1, true)
}

/// A half of `members` members. Unless `certified`, its origin's seal names
/// no state roots.
fn recreated_with(members: usize, certified: bool) -> Recreated {
    recreated_sealed(
        members,
        |roots| if certified { roots } else { [[0; 32]; 4] },
    )
}

/// A half of `members` members, its origin's seal naming its roots as
/// `sealed` gives them.
fn recreated_sealed(
    members: usize,
    sealed: impl FnOnce([[u8; 32]; 4]) -> [[u8; 32]; 4],
) -> Recreated {
    let policy = install_policy();
    let path = |bits: &[bool]| quil_forest::encode_shard_bit_path(&APPLICATION, bits);
    let whole = path(&[false, false]);
    let halves = [path(&[false, false, false]), path(&[false, false, true])];
    let mut signers: Vec<_> = std::iter::repeat_with(quil_crypto::FalconSigner::generate)
        .take(members)
        .collect();
    signers.sort_by(|a, b| a.public_key().cmp(b.public_key()));
    let members: Vec<_> = signers.iter().map(|s| s.public_key().to_vec()).collect();
    let committee = |filter: &Vec<u8>| DesiredCommittee {
        filter: filter.clone(),
        members: members.clone(),
    };
    let (_db, _clock, archive) = shared_db_manager();
    import_owned_coin_blocks(&archive, APPLICATION, &whole, 0);
    let merged_roots = archive
        .crdt()
        .capture_committed_shard(&whole)
        .unwrap()
        .roots;
    let old_frame = frame(&halves[0], BASE, BASE, &[0x39; 32]);
    let old_output = &old_frame.header.as_ref().unwrap().output;
    let old_digest = quil_crypto::poseidon::hash_bytes_to_32(old_output).unwrap();

    let (global, state) = global_state();
    commit(&global, &state, 1);
    let first = Session {
        chain_id: [7; 32],
        filter: whole.clone(),
        generation: 1,
        genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
        base_frame: 0,
        authorization: [0; 32],
        members: members.clone(),
    };
    handoff::initialize(&state, 2, &first).unwrap();
    commit(&global, &state, 2);
    // Execute `filter`'s session through `frame` and close it for `request`.
    let close = |at: u64, request: [u8; 32], filter: &[u8], frame, digest, state_roots| {
        let session = handoff::head(&state, filter).unwrap().unwrap();
        let seal = Seal {
            request,
            session: session.id().unwrap(),
            view: frame + 2,
            checkpoint: Checkpoint {
                frame,
                view: frame + 1,
                digest,
                state_roots,
                history_root: [0x67; 32],
            },
        };
        let certificate = crate::test_support::certify_seal(&session, &signers, &seal);
        handoff::record_session_tip(&state, at, &seal.session, &seal.checkpoint).unwrap();
        handoff::apply_submission(&state, at, &CertificateSubmission { seal, certificate })
            .unwrap();
        commit(&global, &state, at);
    };
    let schedule = |at: u64, sources: &[Vec<u8>], targets: &[Vec<u8>]| {
        let targets = targets.iter().map(committee).collect();
        let request = handoff::schedule(&state, at, sources.to_vec(), targets).unwrap();
        commit(&global, &state, at);
        request.id().unwrap()
    };
    let wholes = std::slice::from_ref(&whole);
    let split = schedule(3, wholes, &halves);
    close(4, split, &whole, 6, [0x66; 32], [[0x51; 32]; 4]);
    let merge = schedule(5, &halves, wholes);
    close(6, merge, &halves[0], BASE, old_digest, [[0x52; 32]; 4]);
    close(7, merge, &halves[1], BASE - 1, [0x39; 32], [[0x53; 32]; 4]);
    let again = schedule(8, wholes, &halves);
    close(9, again, &whole, 50, [0x50; 32], sealed(merged_roots));
    let session = handoff::head(&state, &halves[0]).unwrap().unwrap();
    assert_eq!((session.generation, session.base_frame), (2, BASE));
    Recreated {
        _policy: policy,
        global,
        state,
        signers,
        whole,
        half: halves[0].clone(),
        old_frame,
    }
}

/// The parent selector a child of `frame` carries.
fn identity(frame: &AppShardFrame) -> [u8; 32] {
    quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output).unwrap()
}

impl Recreated {
    /// Frame `number` over `parent`, certified by the half's session of
    /// `generation`.
    fn certified(&self, generation: u64, number: u64, parent: &[u8]) -> AppShardFrame {
        let session = Session {
            generation,
            ..handoff::head(&self.state, &self.half).unwrap().unwrap()
        };
        let view = if generation == 2 {
            number - BASE
        } else {
            number
        };
        let mut frame = frame(&self.half, number, view, parent);
        let certificate = crate::test_support::certify_proposal(
            &session,
            &self.signers,
            view,
            0,
            identity(&frame),
        );
        frame.header.as_mut().unwrap().public_key_signature_bls48581 =
            Some(quil_types::proto::keys::Bls48581AggregateSignature {
                signature: quil_cw_consensus::app_cert::wrap_cert_for_header(&certificate),
                ..Default::default()
            });
        frame
    }

    /// The frame the half's first session finalized past [`BASE`], which
    /// GLOBAL discarded.
    fn discarded(&self) -> AppShardFrame {
        self.certified(1, BASE + 1, &identity(&self.old_frame))
    }

    /// The half's first frame after its second split.
    fn first_frame(&self) -> AppShardFrame {
        let session = handoff::head(&self.state, &self.half).unwrap().unwrap();
        self.certified(2, BASE + 1, &session.genesis)
    }

    /// Frame `number` over `parent` at view `rank`, held without a
    /// certificate.
    fn uncertified(&self, number: u64, rank: u64, parent: &AppShardFrame) -> AppShardFrame {
        frame(&self.half, number, rank, &identity(parent))
    }

    /// GLOBAL executed the half's first frame after its second split.
    fn execute_first_frame(&self) {
        let session = handoff::head(&self.state, &self.half).unwrap().unwrap();
        let tip = Checkpoint {
            frame: BASE + 1,
            view: 1,
            digest: [0x41; 32],
            state_roots: [[0x54; 32]; 4],
            history_root: [0; 32],
        };
        handoff::record_session_tip(&self.state, 10, &session.id().unwrap(), &tip).unwrap();
        commit(&self.global, &self.state, 10);
    }
}

/// A worker's stores, which outlive its engine.
pub(super) struct Stores {
    _db: Arc<quil_store::RocksDb>,
    clock: Arc<quil_store::RocksClockStore>,
    manager: Arc<quil_execution::ExecutionEngineManager>,
}

/// The stores of a worker that holds nothing of the half. Its flag-day
/// discard ran: a start without that record deletes every shard frame first.
pub(super) fn stores() -> Stores {
    let (db, clock, manager) = shared_db_manager();
    clock.discard_app_frame_history(0).unwrap();
    let global_frame = quil_types::proto::global::GlobalFrame {
        header: Some(quil_types::proto::global::GlobalFrameHeader {
            frame_number: 9,
            output: vec![9; 516],
            ..Default::default()
        }),
        ..Default::default()
    };
    let txn = clock.new_transaction(false).unwrap();
    clock
        .put_global_clock_frame(&global_frame, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    Stores {
        _db: db,
        clock,
        manager,
    }
}

impl Stores {
    /// This worker finalized `frames`, the last its clock head.
    fn hold(&self, shard: &Recreated, frames: &[AppShardFrame]) {
        for frame in frames {
            let number = frame.header.as_ref().unwrap().frame_number;
            crate::app_handoff::commit_clock_head(self.clock.as_ref(), &shard.half, frame, number)
                .unwrap();
        }
    }

    /// This worker applied the half's frames through `cursor`.
    fn apply(&self, shard: &Recreated, cursor: u64) {
        self.manager
            .checkpoint_app_materialized_cursor(cursor, &shard.half)
            .unwrap();
    }

    fn head(&self, shard: &Recreated) -> Option<u64> {
        self.clock
            .get_latest_shard_clock_frame_number(&shard.half)
            .unwrap()
    }

    fn holds(&self, shard: &Recreated, frame: &AppShardFrame) -> bool {
        let number = frame.header.as_ref().unwrap().frame_number;
        self.clock
            .get_shard_clock_frame(&shard.half, number, false)
            .is_ok_and(|held| held.header == frame.header)
    }
}

/// Start the half's first member from what `stores` hold: its refusal, if
/// any.
async fn refusal(shard: &Recreated, stores: &Stores) -> Option<String> {
    let (mut engine, _handle, _events) = engine(shard, stores);
    match engine.start_consensus_cw(falcon(&shard.signers[0])).await {
        Ok(host) => {
            host.shutdown_and_join().await.unwrap();
            None
        }
        Err(error) => Some(error.to_string()),
    }
}

type Engine = (
    AppConsensusEngine,
    AppEngineHandle,
    mpsc::UnboundedReceiver<AppEngineEvent>,
);

/// [`member_engine`] of the half's first member.
pub(super) fn engine(shard: &Recreated, stores: &Stores) -> Engine {
    member_engine(shard, &shard.signers[0], stores)
}

/// The engine of the half's member `signer` over `stores`, its cursor
/// restored.
fn member_engine(shard: &Recreated, signer: &quil_crypto::FalconSigner, stores: &Stores) -> Engine {
    let public = signer.public_key().to_vec();
    let address = quil_crypto::poseidon::hash_bytes_to_32(&public)
        .unwrap()
        .to_vec();
    let seat =
        super::started_leader_tests::seated(public.clone(), address.clone(), shard.half.clone());
    let (events, received) = mpsc::unbounded_channel();
    let deps = AppEngineDeps {
        delivery_frame_source: None,
        clock_store: stores.clock.clone(),
        global_anchor_store: Some(stores.clock.clone()),
        global_hypergraph: Some(shard.global.clone()),
        prover_registry: Arc::new(crate::test_support::TestProverRegistry::with_prover(seat)),
        frame_prover: Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        message_collector: Arc::new(MessageCollector::new()),
        fee_manager: Arc::new(crate::fees::InMemoryDynamicFeeManager::new(10)),
        local_prover_address: address,
        local_bls_pubkey: public,
        bls_signer: falcon(signer),
        reward_greedy: false,
        min_active_provers_for_propose: 1,
        coverage_publish: None,
        hypergraph: Some(stores.manager.crdt()),
        storage_source_hypergraph: None,
        topology: None,
        execution_engine: Some(stores.manager.clone()),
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
    let (mut engine, handle) = AppConsensusEngine::new(1, shard.half.clone(), deps, events);
    let cursor = engine.load_materialized_cursor().unwrap();
    engine.set_materialized_frame(cursor);
    (engine, handle, received)
}

fn signer_source(
    signer: &quil_crypto::FalconSigner,
) -> Arc<dyn Fn() -> Box<dyn quil_types::crypto::Signer> + Send + Sync> {
    let (private, public) = (signer.private_key().to_vec(), signer.public_key().to_vec());
    Arc::new(move || Box::new(quil_crypto::FalconSigner::from_bytes(&private, &public)))
}

/// Install the state the merged shard sealed.
pub(super) fn install_sealed(shard: &Recreated, stores: &Stores) {
    import_owned_coin_blocks(&stores.manager, APPLICATION, &shard.whole, 0);
}

/// Install the merged shard's state at another of its frames: a coin block's
/// root differs.
pub(super) fn install_other(shard: &Recreated, stores: &Stores) {
    use quil_execution::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
    use quil_execution::token_intrinsic::{coin_blocks, state};
    install_sealed(shard, stores);
    let staged = HypergraphState::new(stores.manager.crdt());
    let block = coin_blocks::block_id(6, 0).unwrap();
    let address = state::block_record_address(state::BLOCK_ROOT_TAG, block);
    let disc = vertex_adds_discriminator().unwrap();
    staged
        .set(&APPLICATION, &address, &disc, 0, vec![0x77; 64])
        .unwrap();
    staged.commit().unwrap();
    stores
        .manager
        .commit_frame_with_app_cursor(0, &shard.whole)
        .unwrap();
}

/// Leave an install of the half unfinished over the state the merged shard
/// sealed: the roots are the sealed ones, and the blob of a record is missing.
fn install_torn(shard: &Recreated, stores: &Stores) {
    use quil_execution::token_intrinsic::{coin_blocks, state};
    use quil_types::store::HypergraphStore as _;
    let crdt = stores.manager.crdt();
    let edge = quil_hypergraph::Location {
        app_address: APPLICATION,
        data_address: [1; 32],
    };
    crdt.add_hyperedge(&edge, b"edge").unwrap();
    install_sealed(shard, stores);
    stopped_install(&crdt, &APPLICATION, &[false, false, false]);
    let store = quil_store::RocksHypergraphStore::new(stores._db.inner());
    let key = quil_types::store::ShardKey {
        l1: quil_hypergraph::addressing::get_bloom_filter_indices(&APPLICATION, 256, 3),
        l2: APPLICATION,
    };
    let block = coin_blocks::block_id(6, 0).unwrap();
    let address = state::block_record_address(state::BLOCK_ROOT_TAG, block);
    let id = [&APPLICATION[..], &address[..]].concat();
    assert!(crdt.peek_synced_blob(&key, 0, &id).is_some(), "premise");
    let txn = store.new_transaction(false).unwrap();
    store
        .delete_vertex_underlying_versions_from(txn.as_ref(), "vertex", "adds", &key, &id, 0)
        .unwrap();
    txn.commit().unwrap();
    assert!(crdt.peek_synced_blob(&key, 0, &id).is_none(), "premise");
    assert!(
        !settle(stores, &[false, false]),
        "premise: a record is missing"
    );
}

/// Whether this worker's state at `bits` is whole, its listings there ended.
fn settle(stores: &Stores, bits: &[bool]) -> bool {
    let crdt = stores.manager.crdt();
    let filter = quil_forest::encode_shard_bit_path(&APPLICATION, bits);
    let held = crdt.capture_committed_shard(&filter).unwrap().roots;
    crdt.settle_synced_subtree(&APPLICATION, bits, &held)
        .unwrap()
}

/// This worker's roots of the merged shard's range.
fn roots(shard: &Recreated, stores: &Stores) -> [[u8; 32]; 4] {
    stores
        .manager
        .crdt()
        .capture_committed_shard(&shard.whole)
        .unwrap()
        .roots
}

/// The roots the merged shard sealed.
fn sealed_roots(shard: &Recreated) -> [[u8; 32]; 4] {
    let sealed = stores();
    install_sealed(shard, &sealed);
    roots(shard, &sealed)
}

/// What one archive answers to a sync pinned to the sealed roots.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Copy {
    Sealed,
    /// It lags the seal, or no longer keeps that state.
    Other,
    /// It fails the read, once.
    Unreachable,
}

/// Archives asked in turn, the next one after a failure. Unpinned, each
/// serves the range as it stands there, which is not as sealed.
struct Archives<'a> {
    shard: &'a Recreated,
    stores: &'a Stores,
    copies: std::sync::Mutex<std::collections::VecDeque<Copy>>,
    /// Each sync: the copy asked, and whether it was pinned.
    asked: std::sync::Mutex<Vec<(Copy, bool)>>,
    /// The height each sync was told its state was checked at.
    since: std::sync::Mutex<Vec<Option<ShardHeight>>>,
}

impl<'a> Archives<'a> {
    fn new(shard: &'a Recreated, stores: &'a Stores, copies: &[Copy]) -> Self {
        Self {
            shard,
            stores,
            copies: std::sync::Mutex::new(copies.iter().copied().collect()),
            asked: Default::default(),
            since: Default::default(),
        }
    }

    fn asked(&self) -> Vec<(Copy, bool)> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl ProverTreeSyncer for Archives<'_> {
    async fn sync_prover_tree(&self, _: &[Vec<u8>]) -> Result<bool> {
        unreachable!("a shard recovery syncs no prover tree")
    }
    async fn get_app_shard_frame(&self, _: &[u8], number: u64) -> Result<Option<AppShardFrame>> {
        Ok((number == 0 || number == BASE).then(|| self.shard.old_frame.clone()))
    }
    fn shard_height(&self, filter: &[u8]) -> Result<Option<ShardHeight>> {
        ShardHeight::read(self.stores.manager.crdt().as_ref(), filter).map(Some)
    }
    async fn sync_shard_tree_since(
        &self,
        filter: &[u8],
        roots: &[Vec<u8>],
        _: bool,
        since: Option<&ShardHeight>,
    ) -> Result<Option<usize>> {
        self.since.lock().unwrap().push(since.cloned());
        let synced = self.sync_shard_tree(filter, roots).await?;
        Ok(synced.then_some(0))
    }
    async fn sync_shard_tree(&self, _: &[u8], roots: &[Vec<u8>]) -> Result<bool> {
        let mut copies = self.copies.lock().unwrap();
        let copy = *copies.front().expect("an archive is known");
        self.asked.lock().unwrap().push((copy, !roots.is_empty()));
        if roots.is_empty() {
            install_other(self.shard, self.stores);
            return Ok(true);
        }
        if copy == Copy::Sealed {
            install_sealed(self.shard, self.stores);
            let held = sub_shard_roots(self.stores.manager.crdt().as_ref(), &self.shard.whole);
            return Ok(held == roots && settle(self.stores, &[false, false]));
        }
        copies.pop_front();
        if copy == Copy::Unreachable {
            return Err(QuilError::Internal("archive connect: refused".into()));
        }
        Ok(false)
    }
}

/// Run `engine` while its shard recovers from `archives`, at most `attempts`
/// times, until an attempt installs its state. Each attempt's outcome, with
/// whether the worker could vote after it.
async fn recover(
    archives: &Archives<'_>,
    signer: &quil_crypto::FalconSigner,
    engine: AppConsensusEngine,
    handle: &AppEngineHandle,
    attempts: usize,
) -> Vec<(Result<ShardRecoveryProgress>, bool)> {
    let ready = engine.data_ready.clone();
    let recovery = async {
        let mut outcomes = Vec::new();
        for _ in 0..attempts {
            let half = &archives.shard.half;
            let outcome = recover_shard_from_latest(archives, half, None, handle, &[], None).await;
            let installed = matches!(outcome, Ok(ShardRecoveryProgress::Inherited { .. }));
            outcomes.push((outcome, ready.load(std::sync::atomic::Ordering::Acquire)));
            if installed {
                break;
            }
        }
        outcomes
    };
    tokio::select! {
        () = engine.run(signer_source(signer)) => panic!("the engine stopped"),
        outcomes = recovery => outcomes,
    }
}

/// Whether `outcomes` are `failures` attempts that left the worker unable to
/// vote, then the sealed state.
fn waited_for_sealed(outcomes: &[(Result<ShardRecoveryProgress>, bool)], failures: usize) -> bool {
    let Some(((last, ready), failed)) = outcomes.split_last() else {
        return false;
    };
    failed.len() == failures
        && failed.iter().all(|(outcome, ready)| {
            matches!(outcome, Ok(ShardRecoveryProgress::NotReady(_))) && !ready
        })
        && matches!(last, Ok(ShardRecoveryProgress::Inherited { pinned: true }))
        && *ready
}

/// The seat of a member that staged its session's base from the sealed state.
async fn staged(shard: &Recreated, stores: &Stores) -> Engine {
    let (mut engine, handle, mut events) = engine(shard, stores);
    install_sealed(shard, stores);
    let base = engine.unstaged_inherited_base().unwrap().unwrap();
    assert!(base.state_held);
    engine
        .complete_inherited_base(base.session, Some(shard.old_frame.clone()))
        .await
        .unwrap();
    assert!(engine.data_ready.load(std::sync::atomic::Ordering::Acquire));
    assert_eq!(engine.last_materialized_frame, BASE);
    state_requests(&mut events);
    (engine, handle, events)
}

/// Six seals in a row named other roots than this worker's.
fn disagree(engine: &mut AppConsensusEngine) {
    engine.pre_state_heal = (engine.last_materialized_frame, None);
    engine
        .seal_roots
        .1
        .store(6, std::sync::atomic::Ordering::Release);
    engine.heal_disagreeing_pre_state();
}

/// An archive whose newest frame of the half is its last from before the
/// merge, and which holds the merged shard's sealed state.
struct Archive<'a> {
    shard: &'a Recreated,
    stores: &'a Stores,
    synced: std::sync::Mutex<Vec<Vec<u8>>>,
}

#[async_trait::async_trait]
impl ProverTreeSyncer for Archive<'_> {
    async fn sync_prover_tree(&self, _: &[Vec<u8>]) -> Result<bool> {
        unreachable!("a shard recovery syncs no prover tree")
    }
    async fn get_app_shard_frame(&self, _: &[u8], number: u64) -> Result<Option<AppShardFrame>> {
        Ok((number == 0 || number == BASE).then(|| self.shard.old_frame.clone()))
    }
    async fn sync_shard_tree(&self, filter: &[u8], roots: &[Vec<u8>]) -> Result<bool> {
        self.synced.lock().unwrap().push(filter.to_vec());
        if filter != self.shard.whole {
            return Ok(false);
        }
        let manager = &self.stores.manager;
        import_owned_coin_blocks(manager, APPLICATION, filter, 0);
        Ok(sub_shard_roots(manager.crdt().as_ref(), filter) == roots)
    }
}

fn state_requests(events: &mut mpsc::UnboundedReceiver<AppEngineEvent>) -> usize {
    std::iter::from_fn(|| events.try_recv().ok())
        .filter(|event| matches!(event, AppEngineEvent::ShardDataBootstrapRequested { .. }))
        .count()
}

/// A worker seated in a shard that a split re-created holds no cursor at the
/// session's base: its start asks for the shard's state, once and not at each
/// retry, and says what it waits for. It asked for nothing, and a committee
/// of such workers never started (a devnet, 20 minutes to its end).
#[tokio::test]
async fn a_worker_below_its_sessions_base_asks_for_the_shards_state() {
    let shard = recreated();
    let stores = stores();
    let (mut engine, _handle, mut events) = engine(&shard, &stores);
    for asked in [1, 0] {
        let refused = match engine.start_consensus_cw(falcon(&shard.signers[0])).await {
            Ok(_) => panic!("started without the shard's state"),
            Err(error) => error,
        };
        assert_eq!(
            state_requests(&mut events),
            asked,
            "base_state_requests: refused with {refused}"
        );
        let text = refused.to_string();
        for part in ["starts at frame 40", "through 0;", "shard sync: "] {
            assert!(
                text.contains(part),
                "refusal_unexplained: {part:?} not in {text}"
            );
        }
        let (state, blocker, _) =
            classify_start_refusal(&refused, &StartContext::default()).record();
        assert_eq!(
            (state, blocker),
            ("waiting", "staging shard data"),
            "refusal_unclassified"
        );
    }
}

/// The recovery serves that request from the merged shard's sealed state,
/// though an archive still holds the shard's last frame from before the
/// merge, and stages the base: the frame, the cursor and no relay record of
/// the old session. The worker then starts and proposes the next frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_re_created_shard_starts_from_its_origins_state() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logging = logs.install();
    let shard = recreated();
    let stores = stores();
    // The worker relayed a fee in the old session.
    record_fee_total(
        &Default::default(),
        stores.clock.as_ref(),
        &shard.half,
        BASE,
        77,
    );
    let (running, handle, _events) = engine(&shard, &stores);
    let archive = Archive {
        shard: &shard,
        stores: &stores,
        synced: Default::default(),
    };
    let signers = signer_source(&shard.signers[0]);
    let recovery = recover_shard_from_latest(&archive, &shard.half, None, &handle, &[], None);
    let recovered = tokio::select! {
        () = running.run(signers) => panic!("the engine stopped"),
        recovered = recovery => recovered,
    };
    assert!(
        matches!(
            recovered,
            Ok(ShardRecoveryProgress::Inherited { pinned: true })
        ),
        "base_state_unserved: {:?}, synced {:?}",
        recovered.as_ref().err(),
        archive.synced.lock().unwrap()
    );
    assert_eq!(*archive.synced.lock().unwrap(), [shard.whole.clone()]);
    // The sync ran, and logged, under the merged shard's filter.
    let line = logs.lines_with("shard bootstrapped from its origins");
    assert!(
        line.len() == 1
            && line[0].contains(&format!("filter={} ", hex::encode(&shard.half)))
            && line[0].contains(&format!("\"{}\"", hex::encode(&shard.whole))),
        "bootstrapped_shard_unnamed: {line:?}"
    );
    assert_eq!(
        stores
            .clock
            .get_shard_frame_fee_total(&shard.half, BASE)
            .unwrap(),
        Some(0),
        "old_relay_record_kept"
    );

    // Restarted, so from what the stores hold.
    let (mut restarted, _handle, mut events) = engine(&shard, &stores);
    assert_eq!(
        restarted.last_materialized_frame, BASE,
        "base_cursor_unwritten"
    );
    restarted
        .data_ready
        .store(true, std::sync::atomic::Ordering::Release);
    let host = restarted
        .start_consensus_cw(falcon(&shard.signers[0]))
        .await
        .unwrap_or_else(|error| panic!("start_refused_with_state_held: {error}"));
    assert_eq!(state_requests(&mut events), 0);
    // The test runner bounds the wait.
    while !restarted
        .frame_requests
        .lock()
        .unwrap()
        .contains_key(&(BASE + 1))
    {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    host.shutdown_and_join().await.unwrap();
}

/// Once GLOBAL executed a frame of the new session, archives hold its state:
/// the recovery installs their checkpoint and does not replay the lineage
/// from before the merge.
#[tokio::test]
async fn a_lineage_from_before_the_merge_is_replaced_once_the_new_session_ran() {
    let shard = recreated();
    let stores = stores();
    let (mut engine, _handle, _events) = engine(&shard, &stores);
    engine
        .data_ready
        .store(true, std::sync::atomic::Ordering::Release);
    engine.set_materialized_frame(BASE - 1);
    let now = std::time::Instant::now();
    assert_eq!(engine.recovery_installs(now), None);
    shard.execute_first_frame();
    assert!(
        engine.recovery_installs(now).is_some(),
        "old_lineage_replayed"
    );
}

/// A failed read of the sealed state ends the attempt, and the next one
/// installs it: no attempt takes a copy that nothing certifies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_sync_of_the_sealed_state_installs_no_other_copy() {
    let shard = recreated();
    let stores = stores();
    let archives = Archives::new(&shard, &stores, &[Copy::Unreachable, Copy::Sealed]);
    let (engine, handle, _events) = engine(&shard, &stores);
    let outcomes = recover(&archives, &shard.signers[0], engine, &handle, 2).await;
    assert_eq!(
        archives.asked(),
        [(Copy::Unreachable, true), (Copy::Sealed, true)],
        "uncertified_copy_installed: {outcomes:?}"
    );
    assert!(waited_for_sealed(&outcomes, 1), "{outcomes:?}");
    assert_eq!(roots(&shard, &stores), sealed_roots(&shard));
}

/// The sealed state is installed only over the state the shard had when its
/// base was looked up: the sync, which is of the origin's filter, is told the
/// height of the shard itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_base_install_is_told_the_height_of_its_own_shard() {
    let shard = recreated();
    let stores = stores();
    let before = ShardHeight::read(stores.manager.crdt().as_ref(), &shard.half).unwrap();
    let archives = Archives::new(&shard, &stores, &[Copy::Sealed]);
    let (engine, handle, _events) = engine(&shard, &stores);
    let outcomes = recover(&archives, &shard.signers[0], engine, &handle, 1).await;
    assert!(waited_for_sealed(&outcomes, 0), "{outcomes:?}");
    assert_eq!(
        *archives.since.lock().unwrap(),
        [Some(before)],
        "BASE-INSTALLED-UNGUARDED"
    );
}

/// An archive that lags the seal, or no longer keeps its state, is not the
/// last one asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_archive_without_the_sealed_state_leaves_it_to_another() {
    let shard = recreated();
    let stores = stores();
    let archives = Archives::new(&shard, &stores, &[Copy::Other, Copy::Other, Copy::Sealed]);
    let (engine, handle, _events) = engine(&shard, &stores);
    let outcomes = recover(&archives, &shard.signers[0], engine, &handle, 3).await;
    assert!(
        waited_for_sealed(&outcomes, 2),
        "lagging_archive_settled: {outcomes:?}, asked {:?}",
        archives.asked()
    );
    assert_eq!(roots(&shard, &stores), sealed_roots(&shard));
}

/// Members that sync from different archives hold the same state before any
/// of them can vote.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn members_synced_from_different_archives_hold_the_same_roots_before_a_vote() {
    let shard = recreated_with(3, true);
    let sealed = sealed_roots(&shard);
    let known: [&[Copy]; 3] = [
        &[Copy::Sealed],
        &[Copy::Other, Copy::Sealed],
        &[Copy::Unreachable, Copy::Other, Copy::Sealed],
    ];
    for (signer, copies) in shard.signers.iter().zip(known) {
        let stores = stores();
        let archives = Archives::new(&shard, &stores, copies);
        let (engine, handle, _events) = member_engine(&shard, signer, &stores);
        assert!(!engine.data_ready.load(std::sync::atomic::Ordering::Acquire));
        let outcomes = recover(&archives, signer, engine, &handle, copies.len()).await;
        assert_eq!(
            roots(&shard, &stores),
            sealed,
            "members_differ: {copies:?} gave {outcomes:?}"
        );
        assert!(
            waited_for_sealed(&outcomes, copies.len() - 1),
            "{outcomes:?}"
        );
    }
}

/// A member that holds the sealed state keeps its vote when others propose
/// from another state: it was gated for a sync that found nothing to do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_heal_at_the_base_on_the_sealed_state_ends_able_to_vote() {
    let shard = recreated();
    let stores = stores();
    let (mut engine, handle, mut events) = staged(&shard, &stores).await;
    let ready = engine.data_ready.clone();
    disagree(&mut engine);
    let requested = state_requests(&mut events);
    let archives = Archives::new(&shard, &stores, &[Copy::Sealed]);
    let outcomes = recover(&archives, &shard.signers[0], engine, &handle, requested).await;
    assert!(
        ready.load(std::sync::atomic::Ordering::Acquire),
        "vote_gated_for_good: {requested} requested, {outcomes:?}"
    );
    assert_eq!(roots(&shard, &stores), sealed_roots(&shard));
}

/// A member at the base whose state is not the sealed one installs that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_heal_at_the_base_on_other_state_ends_on_the_sealed_state() {
    let shard = recreated();
    let stores = stores();
    let (mut engine, handle, mut events) = staged(&shard, &stores).await;
    install_other(&shard, &stores);
    assert_ne!(roots(&shard, &stores), sealed_roots(&shard));
    disagree(&mut engine);
    assert_eq!(state_requests(&mut events), 1, "other_state_kept");
    assert!(!engine.data_ready.load(std::sync::atomic::Ordering::Acquire));
    let archives = Archives::new(&shard, &stores, &[Copy::Sealed]);
    let outcomes = recover(&archives, &shard.signers[0], engine, &handle, 1).await;
    assert_eq!(
        roots(&shard, &stores),
        sealed_roots(&shard),
        "other_state_kept: {outcomes:?}"
    );
    assert!(waited_for_sealed(&outcomes, 0), "{outcomes:?}");
}

/// Other state than sealed admits no vote, whoever brought it: neither the
/// check for staged data nor the end of a shard sync takes it. The check asks
/// for the sealed state, at the pace of the start's requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_state_at_the_base_admits_no_vote() {
    let shard = recreated();
    let stores = stores();
    let (mut engine, handle, mut events) = engine(&shard, &stores);
    install_other(&shard, &stores);
    let ready = engine.data_ready.clone();
    let voting = || ready.load(std::sync::atomic::Ordering::Acquire);
    engine.request_data_bootstrap_if_unstaged();
    engine.request_data_bootstrap_if_unstaged();
    assert!(!voting(), "other_state_counted_as_staged");
    assert_eq!(
        state_requests(&mut events),
        1,
        "base_state_requests_unpaced"
    );
    let synced = async {
        let message = AppEngineMessage::ShardSyncCompleted { synced_to_frame: 0 };
        assert!(handle.msg_tx.send(message).await.is_ok());
        // Answered after the message above.
        handle.unstaged_inherited_base().await.unwrap().unwrap()
    };
    tokio::select! {
        () = engine.run(signer_source(&shard.signers[0])) => panic!("the engine stopped"),
        base = synced => assert!(!base.state_held),
    }
    assert!(!voting(), "synced_other_state_admitted");
}

/// The origins sealed a phase that is empty here too, in the form members
/// with other siblings read: this member holds their state.
#[test]
fn a_base_sealed_in_the_other_empty_form_is_held() {
    let shard = recreated_sealed(1, |roots| {
        assert!(roots.contains(&[0; 32]), "a phase is empty");
        roots.map(|root| {
            if root == [0; 32] {
                quil_forest::subtree_proof::EMPTY_ROOT
            } else {
                root
            }
        })
    });
    let stores = stores();
    install_sealed(&shard, &stores);
    let (engine, _handle, _events) = engine(&shard, &stores);
    let base = engine.unstaged_inherited_base().unwrap().unwrap();
    assert!(base.state_held, "BASE-FORM-REFUSED");
}

/// Install a merged state that holds nothing of the half: `leaves`, each at
/// its first byte, all in the other half.
fn install_beside(shard: &[u8], stores: &Stores, leaves: &[u8]) {
    use quil_execution::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
    let staged = HypergraphState::new(stores.manager.crdt());
    let disc = vertex_adds_discriminator().unwrap();
    for first in leaves {
        staged
            .set(&APPLICATION, &[*first; 32], &disc, 0, vec![0x77; 64])
            .unwrap();
    }
    staged.commit().unwrap();
    stores
        .manager
        .commit_frame_with_app_cursor(0, shard)
        .unwrap();
}

/// The half's range is empty in the state its origin sealed, which reads as
/// zeros beside one leaf and as an empty range beside two; the origin's own
/// empty phases are sealed in either form. The member holds its base, stages
/// it and starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_whose_half_holds_nothing_starts() {
    use quil_forest::subtree_proof::EMPTY_ROOT;
    let whole = quil_forest::encode_shard_bit_path(&APPLICATION, &[false, false]);
    for (leaves, empty) in [(&[0x21][..], [0; 32]), (&[0x21, 0x31][..], EMPTY_ROOT)] {
        for sealed_empty in [[0; 32], EMPTY_ROOT] {
            let case = format!("{} beside, sealed {:x}", leaves.len(), sealed_empty[0]);
            let stores = stores();
            install_beside(&whole, &stores, leaves);
            let crdt = stores.manager.crdt();
            let origin = crdt.capture_committed_shard(&whole).unwrap().roots;
            let shard = recreated_sealed(1, |_| {
                origin.map(|root| if root == [0; 32] { sealed_empty } else { root })
            });
            assert_eq!(shard.whole, whole);
            assert_ne!(origin[0], [0; 32], "premise: the origin holds leaves");
            let half = crdt.capture_committed_shard(&shard.half).unwrap().roots;
            assert_eq!(half[0], empty, "premise: the half holds none, {case}");

            let (mut engine, _handle, _events) = engine(&shard, &stores);
            let base = engine.unstaged_inherited_base().unwrap().unwrap();
            assert!(base.state_held, "EMPTY-HALF-REFUSED: {case}");
            engine
                .complete_inherited_base(base.session, Some(shard.old_frame.clone()))
                .await
                .unwrap_or_else(|error| panic!("EMPTY-HALF-UNSTAGED: {case}: {error}"));
            assert!(engine.data_ready.load(std::sync::atomic::Ordering::Acquire));
            drop(engine);
            assert_eq!(
                refusal(&shard, &stores).await,
                None,
                "EMPTY-HALF-UNSTARTED: {case}"
            );
        }
    }
}

/// A member that restarts at its session's base with the sealed roots and an
/// install of the shard unfinished lacks records of that state: it does not
/// vote, and starts once an archive sent them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_at_the_base_with_an_unfinished_install_waits_for_its_records() {
    let shard = recreated();
    let stores = stores();
    stores.hold(&shard, std::slice::from_ref(&shard.old_frame));
    install_torn(&shard, &stores);
    stores.apply(&shard, BASE);
    assert_eq!(roots(&shard, &stores), sealed_roots(&shard), "premise");
    let (mut engine, handle, _events) = engine(&shard, &stores);
    assert_eq!(engine.last_materialized_frame, BASE, "premise");
    let admitted = engine.admit_inherited_base().await;
    assert!(
        admitted.is_err() && !engine.data_ready.load(std::sync::atomic::Ordering::Acquire),
        "GATE-OPEN-AT-THE-BASE: a record of the state is missing"
    );
    let archives = Archives::new(&shard, &stores, &[Copy::Sealed]);
    let outcomes = recover(&archives, &shard.signers[0], engine, &handle, 1).await;
    assert!(waited_for_sealed(&outcomes, 0), "{outcomes:?}");
    assert_eq!(archives.asked(), [(Copy::Sealed, true)]);
    let crdt = stores.manager.crdt();
    let listed = crdt.incomplete_scopes(&APPLICATION, &[false, false, false]);
    assert_eq!(listed.unwrap(), []);
}

/// At the sealed roots with an install unfinished, a member whose session
/// GLOBAL executed is on the new shard's lineage: what its recovery installs
/// over is the install, and a replay may end that when no archive can.
#[tokio::test]
async fn an_unfinished_install_at_the_sealed_roots_is_no_old_lineage() {
    let shard = recreated();
    let stores = stores();
    stores.hold(&shard, std::slice::from_ref(&shard.old_frame));
    install_torn(&shard, &stores);
    stores.apply(&shard, BASE);
    shard.execute_first_frame();
    let (engine, _handle, _events) = engine(&shard, &stores);
    assert_eq!(
        engine.recovery_installs(std::time::Instant::now()),
        Some(UNFINISHED_INSTALL),
        "NEW-LINEAGE-TAKEN-FOR-OLD"
    );
}

/// A base without certified roots is not staged over an unfinished install
/// either: no root tells that a record is missing.
#[tokio::test]
async fn a_base_without_certified_roots_waits_for_an_unfinished_install() {
    let shard = recreated_with(1, false);
    let stores = stores();
    install_torn(&shard, &stores);
    let (mut engine, _handle, _events) = engine(&shard, &stores);
    let base = engine.unstaged_inherited_base().unwrap().unwrap();
    assert!(base.anchors.is_empty(), "premise");
    let frame = Some(shard.old_frame.clone());
    let staged = engine
        .complete_inherited_base(base.session, frame.clone())
        .await;
    assert!(
        staged.is_err() && !engine.data_ready.load(std::sync::atomic::Ordering::Acquire),
        "UNCERTIFIED-GATE-OPEN: a record of the state is missing"
    );
    install_sealed(&shard, &stores);
    assert!(settle(&stores, &[false, false, false]), "premise");
    engine
        .complete_inherited_base(base.session, frame)
        .await
        .unwrap();
    assert!(engine.data_ready.load(std::sync::atomic::Ordering::Acquire));
}

/// Origins narrower than the shard partition its range: once each is whole,
/// an install listed at the shard's own path has ended.
#[tokio::test]
async fn an_install_of_the_shard_ends_with_the_last_of_its_narrower_origins() {
    let shard = recreated();
    let stores = stores();
    let crdt = stores.manager.crdt();
    let edge = quil_hypergraph::Location {
        app_address: APPLICATION,
        data_address: [1; 32],
    };
    crdt.add_hyperedge(&edge, b"edge").unwrap();
    install_sealed(&shard, &stores);
    let whole = [false, false];
    stopped_install(&crdt, &APPLICATION, &whole);
    assert!(settle(&stores, &[false, false, false]));
    assert!(
        crdt.sync_incomplete(&APPLICATION, &whole).unwrap(),
        "one origin ended the listing of the other's range"
    );
    assert!(settle(&stores, &[false, false, true]));
    let listed = crdt.incomplete_scopes(&APPLICATION, &whole).unwrap();
    assert_eq!(listed, [], "LISTED-AFTER-EVERY-ORIGIN");
}

/// Without certified roots for the origins' state nothing tells copies apart:
/// the member starts from the archive's, and a heal installs it anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_base_without_certified_roots_starts_from_an_archives_copy() {
    let shard = recreated_with(1, false);
    let stores = stores();
    let archives = Archives::new(&shard, &stores, &[Copy::Sealed]);
    let (mut engine, handle, mut events) = engine(&shard, &stores);
    let base = engine.unstaged_inherited_base().unwrap().unwrap();
    assert!(base.anchors.is_empty());
    install_other(&shard, &stores);
    engine
        .complete_inherited_base(base.session, Some(shard.old_frame.clone()))
        .await
        .expect("uncertified_start_refused");
    assert!(engine.data_ready.load(std::sync::atomic::Ordering::Acquire));
    state_requests(&mut events);
    disagree(&mut engine);
    assert_eq!(state_requests(&mut events), 1, "uncertified_heal_unserved");
    let outcomes = recover(&archives, &shard.signers[0], engine, &handle, 1).await;
    assert!(
        matches!(
            outcomes[..],
            [(Ok(ShardRecoveryProgress::Inherited { pinned: false }), true)]
        ),
        "uncertified_heal_unserved: {outcomes:?}"
    );
    assert_eq!(archives.asked(), [(Copy::Sealed, false)]);
}

/// The first session finalized a frame past the last one GLOBAL sealed, and
/// this member never applied it. It stayed the clock head, so each start of
/// the new session waited for a base frame this member held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_the_old_session_left_past_the_base_does_not_hold_the_start() {
    let shard = recreated();
    let stores = stores();
    install_sealed(&shard, &stores);
    let left = shard.discarded();
    stores.hold(&shard, &[shard.old_frame.clone(), left.clone()]);
    stores.apply(&shard, BASE - 1);
    let (mut engine, _handle, _events) = engine(&shard, &stores);
    let storage = tempfile::tempdir().unwrap();
    engine.cw_storage_base = Some(storage.path().to_path_buf());
    let directory = engine.finalized_records_directory().unwrap();
    crate::cw_app_seams::FinalizedRecords::open(directory.clone())
        .unwrap()
        .persist_implied(BASE + 1, false, &prost::Message::encode_to_vec(&left))
        .unwrap();
    let record = directory.join(format!("{:020}.implied", BASE + 1));
    assert!(record.exists());
    match engine.start_consensus_cw(falcon(&shard.signers[0])).await {
        Ok(host) => host.shutdown_and_join().await.unwrap(),
        Err(error) => panic!("held_by_an_old_frame: {error}"),
    }
    assert_eq!(stores.head(&shard), Some(BASE), "old_frame_kept");
    assert!(!stores.holds(&shard, &left), "old_frame_kept");
    assert!(!record.exists(), "old_record_kept");
    assert_eq!(engine.shard_frame_number, BASE, "old_frame_kept");
}

/// The same frame above a base frame that the member fetches with the
/// shard's state: once staged, nothing holds the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fetched_base_frame_becomes_the_head_below_an_old_one() {
    let shard = recreated();
    let stores = stores();
    let left = shard.discarded();
    stores.hold(&shard, std::slice::from_ref(&left));
    let archives = Archives::new(&shard, &stores, &[Copy::Sealed]);
    let (engine, handle, _events) = engine(&shard, &stores);
    let outcomes = recover(&archives, &shard.signers[0], engine, &handle, 1).await;
    assert!(waited_for_sealed(&outcomes, 0), "{outcomes:?}");
    assert_eq!(
        stores.head(&shard),
        Some(BASE),
        "fetched_base_below_old_head"
    );
    assert!(!stores.holds(&shard, &left), "fetched_base_below_old_head");
    let refused = refusal(&shard, &stores).await;
    assert_eq!(refused, None, "fetched_base_below_old_head");
}

/// A member restarted after the new session's first frame was finalized and
/// before it applied it: that frame is the session's own, kept, and holds
/// nothing back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sessions_own_frame_past_the_base_is_kept_and_starts() {
    let shard = recreated();
    let stores = stores();
    install_sealed(&shard, &stores);
    let own = shard.first_frame();
    stores.hold(&shard, &[shard.old_frame.clone(), own.clone()]);
    stores.apply(&shard, BASE);
    let refused = refusal(&shard, &stores).await;
    assert_eq!(refused, None, "held_by_its_own_frame");
    assert_eq!(stores.head(&shard), Some(BASE + 1), "own_frame_dropped");
    assert!(stores.holds(&shard, &own), "own_frame_dropped");
}

/// A member that applied the old frame past the base holds other state than
/// the session starts from. It goes back to the base without the records of
/// that frame, asks for the sealed state, and starts from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_past_the_base_on_the_old_session_starts_from_the_sealed_state() {
    let shard = recreated();
    let stores = stores();
    install_other(&shard, &stores);
    stores.hold(&shard, &[shard.old_frame.clone(), shard.discarded()]);
    let clock = stores.clock.as_ref();
    record_fee_total(&Default::default(), clock, &shard.half, BASE + 1, 77);
    stores.apply(&shard, BASE + 1);
    let (mut running, handle, mut events) = engine(&shard, &stores);
    assert_eq!(running.last_materialized_frame, BASE + 1);
    let refused = match running.start_consensus_cw(falcon(&shard.signers[0])).await {
        Ok(_) => panic!("old_state_started"),
        Err(error) => error.to_string(),
    };
    assert!(
        refused.contains("starts at frame 40"),
        "old_state_started: {refused}"
    );
    assert_eq!(state_requests(&mut events), 1, "old_state_unreplaced");
    assert_eq!(
        (
            running.last_materialized_frame,
            running.load_materialized_cursor().unwrap(),
            stores.head(&shard)
        ),
        (BASE, BASE, Some(BASE)),
        "old_cursor_kept"
    );
    assert_eq!(
        clock
            .get_shard_frame_fee_total(&shard.half, BASE + 1)
            .unwrap(),
        None,
        "old_relay_record_past_base_kept"
    );
    let archives = Archives::new(&shard, &stores, &[Copy::Sealed]);
    let outcomes = recover(&archives, &shard.signers[0], running, &handle, 1).await;
    assert!(waited_for_sealed(&outcomes, 0), "{outcomes:?}");
    assert_eq!(roots(&shard, &stores), sealed_roots(&shard));
    let refused = refusal(&shard, &stores).await;
    assert_eq!(refused, None, "old_state_unreplaced");
}

/// A member on the new session's chain is not taken back to the base: one
/// that applied its frames, nor one that installed an archive's checkpoint
/// on it over an old frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_past_the_base_on_its_own_session_stays() {
    let shard = recreated();
    let own = shard.first_frame();
    let second = shard.certified(2, BASE + 2, &identity(&own));
    for frames in [
        [shard.old_frame.clone(), own, second.clone()],
        [shard.old_frame.clone(), shard.discarded(), second],
    ] {
        let stores = stores();
        install_sealed(&shard, &stores);
        stores.hold(&shard, &frames);
        stores.apply(&shard, BASE + 2);
        let refused = refusal(&shard, &stores).await;
        let (engine, _handle, _events) = engine(&shard, &stores);
        assert_eq!(
            (engine.last_materialized_frame, stores.head(&shard)),
            (BASE + 2, Some(BASE + 2)),
            "own_state_dropped: {refused:?}"
        );
    }
}

/// An archive's checkpoint is installed at the frame below the one it names,
/// which may carry no certificate, and that next frame may wait. Old frames
/// the member holds that do not link to it, below or above, say nothing of
/// its state: the state stays with its records, and one line names the shard.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpoint_without_a_certificate_over_an_old_frame_stays() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logging = logs.install();
    let shard = recreated();
    let half = hex::encode(&shard.half);
    let second = shard.certified(2, BASE + 2, &identity(&shard.first_frame()));
    let checkpoint = shard.uncertified(BASE + 3, 3, &second);
    let below = shard.certified(1, BASE + 2, &identity(&shard.discarded()));
    let above = shard.certified(1, BASE + 4, &[0x43; 32]);
    for executed in [false, true] {
        if executed {
            // A frame this member does not hold.
            shard.execute_first_frame();
        }
        for frames in [
            [shard.discarded(), checkpoint.clone()],
            [below.clone(), checkpoint.clone()],
            [checkpoint.clone(), above.clone()],
        ] {
            let stores = stores();
            install_sealed(&shard, &stores);
            stores.hold(&shard, &frames);
            let clock = stores.clock.as_ref();
            record_fee_total(&Default::default(), clock, &shard.half, BASE + 3, 77);
            stores.apply(&shard, BASE + 3);
            let head = stores.head(&shard);
            let refused = refusal(&shard, &stores).await;
            let (engine, _handle, _events) = engine(&shard, &stores);
            let record = clock.get_shard_frame_fee_total(&shard.half, BASE + 3);
            assert_eq!(
                (
                    engine.last_materialized_frame,
                    stores.head(&shard),
                    record.unwrap()
                ),
                (BASE + 3, head, Some(77)),
                "undecided_state_dropped: executed {executed}, {refused:?}"
            );
            assert!(stores.holds(&shard, &checkpoint), "undecided_state_dropped");
        }
    }
    let said = logs.lines_with("cannot tell whether this worker's state");
    assert!(
        matches!(&said[..], [line] if line.contains("WARN") && line.contains(&half)),
        "undecided_unsaid: {said:?}"
    );
}

/// The old shard's frame that an archive's checkpoint leaves at GLOBAL's
/// executed tip, certified or not, says nothing of the state above it: the
/// member is not said to hold another frame than GLOBAL executed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_frame_left_at_the_tip_under_a_checkpoint_is_not_named() {
    let shard = recreated();
    let second = shard.certified(2, BASE + 2, &identity(&shard.first_frame()));
    let checkpoint = shard.uncertified(BASE + 3, 3, &second);
    shard.execute_first_frame();
    for (case, left) in [
        ("certified", shard.discarded()),
        (
            "uncertified",
            shard.uncertified(BASE + 1, BASE + 1, &shard.old_frame),
        ),
    ] {
        let stores = stores();
        install_sealed(&shard, &stores);
        stores.hold(&shard, &[left.clone(), checkpoint.clone()]);
        stores.apply(&shard, BASE + 3);
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logging = logs.install();
        let refused = refusal(&shard, &stores).await;
        assert!(stores.holds(&shard, &left), "{case}: {refused:?}");
        let (engine, _handle, _events) = engine(&shard, &stores);
        let tip = crate::app_handoff::head_at_tip(
            &shard.global,
            stores.clock.as_ref(),
            &shard.half,
            engine.last_materialized_frame,
        );
        assert!(tip.unwrap().is_some(), "{case}: no frame at the tip judged");
        let named = logs.lines_with("do not vouch for this worker's shard head");
        assert_eq!(named, Vec::<String>::new(), "{case}: {refused:?}");
    }
}

/// A member whose old state ends at a frame without a certificate is taken
/// back to the base when held frames link it to the old session: to its
/// certified frame below or above, or to the frame after the base, which
/// names another parent than the session's genesis.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_state_that_held_frames_link_to_the_old_session_is_left() {
    let shard = recreated();
    let first = shard.discarded();
    let bare = shard.uncertified(BASE + 1, BASE + 1, &shard.old_frame);
    let second = shard.uncertified(BASE + 2, BASE + 2, &first);
    let third = shard.certified(1, BASE + 3, &identity(&second));
    let old = shard.old_frame.clone();
    for (link, frames, cursor) in [
        ("below", vec![old.clone(), first, second.clone()], BASE + 2),
        ("above", vec![old.clone(), second, third], BASE + 2),
        ("first", vec![old, bare], BASE + 1),
    ] {
        let stores = stores();
        install_other(&shard, &stores);
        stores.hold(&shard, &frames);
        stores.apply(&shard, cursor);
        let refused = refusal(&shard, &stores).await;
        let (engine, _handle, _events) = engine(&shard, &stores);
        assert_eq!(
            (engine.last_materialized_frame, stores.head(&shard)),
            (BASE, Some(BASE)),
            "linked_old_state_kept: {link}, {refused:?}"
        );
    }
}

impl Recreated {
    /// Frame `number` of the half's new session over its frame `parent`,
    /// which its certificate names by view: a start accepts it as the head.
    fn certified_over(&self, number: u64, parent: &[u8]) -> AppShardFrame {
        let session = handoff::head(&self.state, &self.half).unwrap().unwrap();
        let mut frame = self.certified(2, number, parent);
        let certificate = crate::test_support::certify_proposal(
            &session,
            &self.signers,
            number - BASE,
            number - BASE - 1,
            identity(&frame),
        );
        frame.header.as_mut().unwrap().public_key_signature_bls48581 =
            Some(quil_types::proto::keys::Bls48581AggregateSignature {
                signature: quil_cw_consensus::app_cert::wrap_cert_for_header(&certificate),
                ..Default::default()
            });
        frame
    }

    /// GLOBAL executed the half's new session through `frame`.
    fn executed_through(&self, frame: &AppShardFrame) {
        let session = handoff::head(&self.state, &self.half).unwrap().unwrap();
        let header = frame.header.as_ref().unwrap();
        let tip = Checkpoint {
            frame: header.frame_number,
            view: header.rank,
            digest: identity(frame),
            state_roots: [[0x54; 32]; 4],
            history_root: [0; 32],
        };
        handoff::record_session_tip(&self.state, 10, &session.id().unwrap(), &tip).unwrap();
        commit(&self.global, &self.state, 10);
    }

    /// The half's first frame after its second split, over the state `stores`
    /// hold: a worker there can apply it.
    async fn first_frame_over(&self, stores: &Stores) -> AppShardFrame {
        let session = handoff::head(&self.state, &self.half).unwrap().unwrap();
        let (engine, _handle, _events) = engine(self, stores);
        let mut frame = frame(&self.half, BASE + 1, 1, &session.genesis);
        let header = frame.header.as_mut().unwrap();
        header.state_roots = sub_shard_roots(stores.manager.crdt().as_ref(), &self.half);
        header.requests_root = engine
            .recompute_requests_root_offloaded(Vec::new(), BASE + 1)
            .await
            .unwrap();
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
        let digest = quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap();
        let certificate =
            crate::test_support::certify_proposal(&session, &self.signers, 1, 0, digest);
        header.public_key_signature_bls48581 =
            Some(quil_types::proto::keys::Bls48581AggregateSignature {
                signature: quil_cw_consensus::app_cert::wrap_cert_for_header(&certificate),
                ..Default::default()
            });
        frame
    }
}

impl Stores {
    /// This worker executed the half's frames after the base through
    /// `cursor`, none with an outgoing record: their history is audited.
    fn execute(&self, shard: &Recreated, cursor: u64) {
        use quil_execution::token_intrinsic::{settlement_record, spend_relay};
        use quil_store::encoding as keys;
        let session = handoff::head(&shard.state, &shard.half).unwrap().unwrap();
        for number in BASE + 1..=cursor {
            for (key, value) in [
                (
                    keys::clock_shard_frame_fee_total_key(&shard.half, number),
                    vec![0; 16],
                ),
                (
                    keys::clock_shard_frame_settlements_key(&shard.half, number),
                    settlement_record::encode_entries(&[]).unwrap(),
                ),
                (
                    keys::clock_shard_frame_spends_key(&shard.half, number),
                    spend_relay::encode_frame_entries(&[]).unwrap(),
                ),
                (
                    keys::clock_shard_frame_accumulator_key(&shard.half, number),
                    Vec::new(),
                ),
            ] {
                self._db.inner().put(key, value).unwrap();
            }
            self.apply(shard, number);
            assert!(crate::app_history_recovery::extend_audited(
                self.manager.as_ref(),
                &session,
                number
            )
            .unwrap());
        }
    }

    /// Frame `number` of the half is stored, and cannot be decoded.
    fn unreadable(&self, shard: &Recreated, number: u64) {
        self._db
            .inner()
            .put(
                quil_store::encoding::clock_shard_frame_key(&shard.half, number),
                [0xff; 16],
            )
            .unwrap();
        assert!(matches!(
            self.clock.get_shard_clock_frame(&shard.half, number, false),
            Err(QuilError::Serialization(_))
        ));
    }
}

/// Whose state a checkpoint without a certificate is stays undecided when a
/// frame around it cannot be read. With its history audited, the start needs
/// none of them but the head: it is not refused, and the line that says so
/// names the frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_that_cannot_be_read_does_not_refuse_an_undecided_start() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logging = logs.install();
    let shard = recreated();
    let second = shard.certified_over(BASE + 2, &identity(&shard.first_frame()));
    let checkpoint = shard.uncertified(BASE + 3, 3, &second);
    let head = shard.certified_over(BASE + 5, &[0x44; 32]);
    for unread in [BASE + 1, BASE + 2, BASE + 3, BASE + 4] {
        let stores = stores();
        install_sealed(&shard, &stores);
        stores.hold(&shard, &[checkpoint.clone(), head.clone()]);
        stores.execute(&shard, BASE + 3);
        stores.unreadable(&shard, unread);
        let refused = refusal(&shard, &stores).await;
        assert_eq!(refused, None, "start_refused_by_a_frame_unread: {unread}");
        let (engine, _handle, _events) = engine(&shard, &stores);
        assert_eq!(
            (engine.last_materialized_frame, stores.head(&shard)),
            (BASE + 3, Some(BASE + 5)),
            "unread_state_dropped: {unread}"
        );
    }
    let said = logs.lines_with("cannot tell whether this worker's state");
    assert!(
        matches!(&said[..], [line] if line.contains("WARN") && line.contains("local frame 41 of shard")),
        "unread_unsaid: {said:?}"
    );
}

/// A base frame that is stored and cannot be read is one this member does not
/// hold: it asks for it and starts, and one line names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_base_frame_that_cannot_be_read_is_fetched() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logging = logs.install();
    let shard = recreated();
    let stores = stores();
    install_sealed(&shard, &stores);
    let own = shard.first_frame();
    stores.hold(&shard, &[shard.old_frame.clone(), own.clone()]);
    stores.apply(&shard, BASE);
    stores.unreadable(&shard, BASE);
    let (mut engine, handle, mut events) = engine(&shard, &stores);
    let refused = match engine.start_consensus_cw(falcon(&shard.signers[0])).await {
        Ok(_) => panic!("started without the base frame"),
        Err(error) => error.to_string(),
    };
    assert_eq!(
        state_requests(&mut events),
        1,
        "unread_base_unrequested: {refused}"
    );
    assert!(refused.contains("frame 40: not held"), "{refused}");
    let archives = Archives::new(&shard, &stores, &[Copy::Sealed]);
    let outcomes = recover(&archives, &shard.signers[0], engine, &handle, 1).await;
    assert!(waited_for_sealed(&outcomes, 0), "{outcomes:?}");
    assert!(stores.holds(&shard, &shard.old_frame), "unread_base_kept");
    assert!(stores.holds(&shard, &own), "own_frame_dropped");
    assert_eq!(refusal(&shard, &stores).await, None, "unread_base_kept");
    let said = logs.lines_with("base frame cannot be read");
    assert!(
        matches!(&said[..], [line] if line.contains("WARN") && line.contains(&hex::encode(&shard.half))),
        "unread_base_unsaid: {said:?}"
    );
}

/// GLOBAL executed the session's first frame before this member, which held
/// old frames past the base and not the base, had its state: the recovery
/// installs that frame from an archive. The old ones above it stayed the
/// clock head, which the start refused until the shard passed them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_frames_above_an_installed_checkpoint_do_not_hold_the_start() {
    let shard = recreated();
    let stores = stores();
    let first = shard.discarded();
    let second = shard.certified(1, BASE + 2, &identity(&first));
    let third = shard.certified(1, BASE + 3, &identity(&second));
    stores.hold(&shard, &[first, second.clone(), third.clone()]);
    install_sealed(&shard, &stores);
    let own = shard.first_frame_over(&stores).await;
    shard.executed_through(&own);
    let (mut engine, _handle, _events) = engine(&shard, &stores);
    assert!(
        engine
            .install_archive_bootstrap(own.clone(), Some(shard.old_frame.clone()))
            .await
    );
    assert_eq!(engine.last_materialized_frame, BASE + 1);
    let storage = tempfile::tempdir().unwrap();
    engine.cw_storage_base = Some(storage.path().to_path_buf());
    let directory = engine.finalized_records_directory().unwrap();
    let records = crate::cw_app_seams::FinalizedRecords::open(directory.clone()).unwrap();
    let files = || -> std::collections::HashSet<std::path::PathBuf> {
        let entries = std::fs::read_dir(&directory).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    };
    // The file a record of `frame` is kept in.
    let record = |frame: &AppShardFrame| {
        let number = frame.header.as_ref().unwrap().frame_number;
        let before = files();
        records
            .persist_implied(number, false, &prost::Message::encode_to_vec(frame))
            .unwrap();
        files().difference(&before).next().unwrap().clone()
    };
    let own_record = record(&shard.uncertified(BASE + 2, 2, &own));
    let old_records = [record(&second), record(&third)];
    match engine.start_consensus_cw(falcon(&shard.signers[0])).await {
        Ok(host) => host.shutdown_and_join().await.unwrap(),
        Err(error) => panic!("held_by_old_frames_above: {error}"),
    }
    assert_eq!(stores.head(&shard), Some(BASE + 1), "old_frames_above_kept");
    assert_eq!(engine.shard_frame_number, BASE + 1, "old_frames_above_kept");
    assert!(stores.holds(&shard, &own), "own_frame_dropped");
    for old in [&second, &third] {
        assert!(!stores.holds(&shard, old), "old_frames_above_kept");
    }
    assert!(own_record.exists(), "own_record_dropped");
    for old in old_records {
        assert!(!old.exists(), "old_record_kept: {old:?}");
    }
}

/// A finalized record of the old shard above an installed checkpoint, whose
/// delete failed once, is dropped by the next start: with the frames that
/// tell it gone, every later start replayed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_records_whose_delete_fails_are_dropped_by_the_next_start() {
    let shard = recreated();
    let stores = stores();
    let first = shard.discarded();
    let second = shard.certified(1, BASE + 2, &identity(&first));
    let third = shard.certified(1, BASE + 3, &identity(&second));
    stores.hold(&shard, &[first, second.clone(), third.clone()]);
    install_sealed(&shard, &stores);
    let own = shard.first_frame_over(&stores).await;
    shard.executed_through(&own);
    let (mut engine, _handle, _events) = engine(&shard, &stores);
    assert!(
        engine
            .install_archive_bootstrap(own.clone(), Some(shard.old_frame.clone()))
            .await
    );
    let storage = tempfile::tempdir().unwrap();
    engine.cw_storage_base = Some(storage.path().to_path_buf());
    let directory = engine.finalized_records_directory().unwrap();
    let records = crate::cw_app_seams::FinalizedRecords::open(directory.clone()).unwrap();
    for (number, frame) in [(BASE + 2, &second), (BASE + 3, &third)] {
        records
            .persist_implied(number, false, &prost::Message::encode_to_vec(frame))
            .unwrap();
    }
    // An earlier start did that scan, which would refuse this one before it
    // comes to the old frames.
    engine.discarded_records_dropped = true;
    // Named like a record, and neither read nor deleted like one.
    let stuck = directory.join(format!("{:020}", BASE + 9));
    std::fs::create_dir(&stuck).unwrap();
    let first_start = engine.start_consensus_cw(falcon(&shard.signers[0])).await;
    assert!(first_start.is_err(), "premise: the start is refused");
    std::fs::remove_dir(&stuck).unwrap();
    match engine.start_consensus_cw(falcon(&shard.signers[0])).await {
        Ok(host) => host.shutdown_and_join().await.unwrap(),
        Err(error) => panic!("OLD-RECORDS-HOLD-THE-START: {error}"),
    }
    assert!(!records.any_above(BASE + 1), "OLD-RECORDS-REPLAYED");
    assert_eq!(stores.head(&shard), Some(BASE + 1));
    assert_eq!(engine.shard_frame_number, BASE + 1);
}

/// The old shard's frames above an installed checkpoint, whose delete
/// failed, are dropped by the next start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_frames_whose_delete_fails_are_dropped_by_the_next_start() {
    let shard = recreated();
    let stores = stores();
    let first = shard.discarded();
    let second = shard.certified(1, BASE + 2, &identity(&first));
    stores.hold(&shard, &[first, second.clone()]);
    install_sealed(&shard, &stores);
    let own = shard.first_frame_over(&stores).await;
    shard.executed_through(&own);
    let (mut engine, _handle, _events) = engine(&shard, &stores);
    assert!(
        engine
            .install_archive_bootstrap(own.clone(), Some(shard.old_frame.clone()))
            .await
    );
    drop(engine);
    let fault = quil_store::testing::UnreadableValue::new(
        &stores._db.inner(),
        &quil_store::encoding::clock_prover_trie_key(&shard.half, 0, BASE + 2),
    );
    let stopped = refusal(&shard, &stores).await;
    assert!(stopped.is_some(), "premise: the start is refused");
    fault.repair();
    let refused = refusal(&shard, &stores).await;
    assert!(
        refused.is_none() && !stores.holds(&shard, &second),
        "OLD-FRAMES-UNFINISHED: {refused:?}"
    );
    assert_eq!(stores.head(&shard), Some(BASE + 1));
}

/// Above the session's own state only the old shard's frames go, from the
/// clock head down to the first that is not shown to be one: a frame of the
/// session, one that nothing tells, or one that cannot be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_old_frames_above_the_sessions_state_are_dropped() {
    let shard = recreated();
    let own = shard.first_frame();
    let own_second = shard.certified_over(BASE + 2, &identity(&own));
    let bare_second = shard.uncertified(BASE + 2, 2, &own);
    let own_third = shard.certified_over(BASE + 3, &identity(&own_second));
    let old_second = shard.certified(1, BASE + 2, &identity(&shard.discarded()));
    let old_bare = shard.uncertified(BASE + 2, BASE + 2, &shard.discarded());
    let old_third = shard.certified(1, BASE + 3, &identity(&old_second));
    let old_over_bare = shard.certified(1, BASE + 3, &identity(&old_bare));
    let old_end = shard.uncertified(BASE + 4, BASE + 4, &old_third);
    let old_fourth = shard.certified(1, BASE + 4, &identity(&old_third));
    for (case, above, unread, left) in [
        ("old", vec![&old_second, &old_third], None, 1),
        ("old_bare", vec![&old_bare, &old_over_bare], None, 1),
        ("old_end", vec![&old_second, &old_third, &old_end], None, 1),
        ("old_gap", vec![&old_second, &old_fourth], None, 1),
        ("own_below", vec![&own_second, &old_third], None, 2),
        ("bare_below", vec![&bare_second, &old_third], None, 2),
        ("own", vec![&own_second, &own_third], None, 3),
        ("unread", vec![&old_second, &old_fourth], Some(BASE + 2), 4),
    ] {
        let stores = stores();
        install_sealed(&shard, &stores);
        let mut frames = vec![shard.old_frame.clone(), own.clone()];
        frames.extend(above.iter().copied().cloned());
        stores.hold(&shard, &frames);
        stores.execute(&shard, BASE + 1);
        if let Some(number) = unread {
            stores.unreadable(&shard, number);
        }
        let refused = refusal(&shard, &stores).await;
        assert_eq!(
            stores.head(&shard),
            Some(BASE + left),
            "frames_above_judged_wrong: {case}, {refused:?}"
        );
        assert!(stores.holds(&shard, &own), "own_frame_dropped: {case}");
        let started = !matches!(case, "bare_below" | "unread");
        assert_eq!(refused.is_none(), started, "{case}: {refused:?}");
    }

    // GLOBAL's executed tip shows whose the state is.
    let checkpoint = shard.uncertified(BASE + 3, 3, &own_second);
    shard.executed_through(&checkpoint);
    let stores = stores();
    install_sealed(&shard, &stores);
    stores.hold(&shard, &[checkpoint.clone(), old_fourth]);
    stores.apply(&shard, BASE + 3);
    let refused = refusal(&shard, &stores).await;
    assert_eq!(
        stores.head(&shard),
        Some(BASE + 3),
        "frames_above_judged_wrong: executed, {refused:?}"
    );
    assert!(stores.holds(&shard, &checkpoint), "own_frame_dropped");
}

/// A member on its way back to the base stopped before its cursor moved, the
/// records of the old frames already gone, or right after: the next start
/// completes it, and the sealed state replaces the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_way_back_to_the_base_that_was_interrupted_is_completed() {
    let shard = recreated();
    let second = shard.certified(1, BASE + 2, &identity(&shard.discarded()));
    for moved in [false, true] {
        let stores = stores();
        install_other(&shard, &stores);
        let frames = [shard.old_frame.clone(), shard.discarded(), second.clone()];
        stores.hold(&shard, &frames);
        stores.apply(&shard, BASE + 2);
        for number in [BASE + 1, BASE + 2] {
            stores
                .manager
                .crdt()
                .invalidate_domain_shard_commit(number, &APPLICATION)
                .unwrap();
        }
        if moved {
            let key = quil_store::encoding::consensus_materialized_cursor_key(&shard.half);
            let crdt = stores.manager.crdt();
            crdt.checkpoint_frame_cursor(BASE, &key).unwrap();
        }
        let (mut running, handle, mut events) = engine(&shard, &stores);
        let started = running.start_consensus_cw(falcon(&shard.signers[0])).await;
        assert!(started.is_err(), "old_state_started: moved {moved}");
        assert_eq!(state_requests(&mut events), 1, "old_state_unreplaced");
        assert_eq!(
            (
                running.load_materialized_cursor().unwrap(),
                stores.head(&shard)
            ),
            (BASE, Some(BASE)),
            "way_back_incomplete: moved {moved}"
        );
        let archives = Archives::new(&shard, &stores, &[Copy::Sealed]);
        let outcomes = recover(&archives, &shard.signers[0], running, &handle, 1).await;
        assert!(waited_for_sealed(&outcomes, 0), "{outcomes:?}");
        assert_eq!(roots(&shard, &stores), sealed_roots(&shard));
        assert_eq!(refusal(&shard, &stores).await, None, "moved {moved}");
    }
}

/// The certificate that tells is looked for in a bounded number of frames:
/// found in the last of them, the old state is left; one frame further, the
/// state is undecided and stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_beyond_the_walk_leaves_the_state_undecided() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logging = logs.install();
    let shard = recreated();
    let walk = crate::app_handoff::MAX_OWN_CHAIN_FRAMES;
    let mut chain = vec![shard.discarded()];
    for number in BASE + 2..=BASE + walk + 1 {
        let next = shard.uncertified(number, number, chain.last().unwrap());
        chain.push(next);
    }
    for (applied, left) in [(walk, BASE), (walk + 1, BASE + walk + 1)] {
        let stores = stores();
        install_other(&shard, &stores);
        stores.hold(&shard, std::slice::from_ref(&shard.old_frame));
        stores.hold(&shard, &chain[..applied as usize]);
        stores.apply(&shard, BASE + applied);
        let refused = refusal(&shard, &stores).await;
        let (engine, _handle, _events) = engine(&shard, &stores);
        assert_eq!(
            (engine.last_materialized_frame, stores.head(&shard)),
            (left, Some(left)),
            "walk_limit_missed: {applied}, {refused:?}"
        );
        let said = logs.lines_with("cannot tell whether this worker's state");
        assert_eq!(said.len(), usize::from(applied > walk), "{said:?}");
    }
}

/// The lines that report `shard`'s seat's first vote.
fn first_votes(logs: &crate::outage::test_logs::CapturedLogs, shard: &Recreated) -> usize {
    logs.lines_with("this seat sent its first vote")
        .iter()
        .filter(|line| line.contains(&hex::encode(&shard.half)))
        .count()
}

/// Replaces the count of `engine`'s host by one the test votes in: this
/// shard's one member hands no vote to the node.
fn count_votes(engine: &mut AppConsensusEngine) -> crate::own_votes::SentVotes {
    let sent = crate::own_votes::SentVotes::default();
    let now = std::time::Instant::now();
    engine.own_votes.restart(sent.clone(), Some(0), now, 0);
    sent
}

/// A first vote sent since the last tick is logged though its host is then
/// replaced: a later host's vote would be logged as the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_vote_is_logged_when_its_host_is_replaced() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logging = logs.install();
    let (shard, stores) = (recreated(), stores());
    let (mut engine, _handle, _events) = staged(&shard, &stores).await;
    count_votes(&mut engine).note();
    let host = engine
        .start_consensus_cw(falcon(&shard.signers[0]))
        .await
        .unwrap();
    assert_eq!(first_votes(&logs, &shard), 1, "replaced_hosts_vote_lost");
    host.shutdown_and_join().await.unwrap();
}

/// [`a_first_vote_is_logged_when_its_host_is_replaced`], for a host whose
/// session GLOBAL retired: the tick retires it before it reads its votes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_vote_is_logged_when_its_session_retires() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logging = logs.install();
    let (shard, stores) = (recreated(), stores());
    let (mut engine, _handle, _events) = staged(&shard, &stores).await;
    let host = engine
        .start_consensus_cw(falcon(&shard.signers[0]))
        .await
        .unwrap();
    engine.cw_handle = Some(host);
    count_votes(&mut engine).note();
    engine.cw_session.as_mut().unwrap().generation += 1;
    engine.maintain_committee_session().await;
    assert!(engine.cw_handle.is_none(), "not retired");
    assert_eq!(first_votes(&logs, &shard), 1, "retired_hosts_vote_lost");
}

/// [`a_first_vote_is_logged_when_its_host_is_replaced`], for an engine that
/// ends: the shard's next engine in this process counts its own votes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_vote_is_logged_when_its_engine_ends() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logging = logs.install();
    let (shard, stores) = (recreated(), stores());
    let (mut engine, handle, _events) = staged(&shard, &stores).await;
    let host = engine
        .start_consensus_cw(falcon(&shard.signers[0]))
        .await
        .unwrap();
    engine.cw_handle = Some(host);
    let sent = count_votes(&mut engine);
    let vote_and_stop = async {
        // The first tick reports the count; the next is ten seconds off.
        // The test runner bounds the wait.
        while handle.execution.snapshot().own_votes != Some(0) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(first_votes(&logs, &shard), 0, "nothing sent yet");
        sent.note();
        handle.stop();
    };
    let signers = signer_source(&shard.signers[0]);
    tokio::join!(engine.run(signers), vote_and_stop);
    assert_eq!(first_votes(&logs, &shard), 1, "ended_engines_vote_lost");
}
