//! A pull of the GLOBAL prover tree that stops partway leaves a tree that is
//! no frame's state: GLOBAL execution waits until a pull completes it.
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;

use quil_engine::frame_materializer::{
    DeclaredState, ForkTarget, CONTESTED_FORK_TARGET_AGE, FORK_TARGET_AGE, LONE_FORK_TARGET_AGE,
};
use quil_hypergraph::HypergraphCrdt;
use quil_types::{proto::global::GlobalFrame, store::ClockStore as _};

use super::{
    adopt_synced_state, checked_pull_anchor, fh_r1_tests::Rig, fork_settled, prover_tree_pull,
    prover_tree_pull_at, reconcile_hold_tests::refuse_long_ago, ProverTreePull, ReconcileRefusal,
    RegistrySyncAnchor, TreeHold,
};

/// The GLOBAL prover tree.
const GLOBAL: [u8; 32] = [0xff; 32];

/// More leaves than one chunk of a pull installs.
const TWO_CHUNKS: u16 = 1500;

/// An archive's trees, whose archive stops answering: it serves the first
/// `blobs` vertices, and nothing but heads from phase `ends_at` on. There it
/// names a head for a phase it holds nothing of, and leaves a request open
/// until `hangs` is set, if given.
pub(super) struct DyingArchive {
    trees: crate::master_node::grpc::CrdtForestServer,
    blobs: AtomicU64,
    ends_at: u32,
    hangs: Option<Arc<AtomicBool>>,
    /// Its own tree, and after how many lookups of a phase-0 root it executes
    /// a frame on it.
    moves_on: Option<(Arc<HypergraphCrdt>, AtomicU64)>,
    /// Whether that frame is frame 3 and changes no phase but the first.
    moves_one_phase: bool,
    /// The same after each of the first so many reads of its phase-0 head.
    moves_on_heads: Option<(Arc<HypergraphCrdt>, AtomicU64)>,
    /// The phase whose roots it keeps no record of.
    unindexed: Option<u32>,
}

impl DyingArchive {
    fn of(crdt: &Arc<HypergraphCrdt>, blobs: u64, ends_at: u32) -> Self {
        Self {
            trees: crate::master_node::grpc::CrdtForestServer(crdt.clone()),
            blobs: AtomicU64::new(blobs),
            ends_at,
            hangs: None,
            moves_on: None,
            moves_one_phase: false,
            moves_on_heads: None,
            unindexed: None,
        }
    }

    /// Whether it answers for `phase`.
    fn answers(&self, phase: u32) -> bool {
        if phase < self.ends_at {
            return true;
        }
        if let Some(released) = &self.hangs {
            tokio::task::block_in_place(|| {
                while !released.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
        }
        false
    }

    /// One that answers everything.
    pub(super) fn alive(crdt: &Arc<HypergraphCrdt>) -> Self {
        Self::of(crdt, u64::MAX, 4)
    }
}

impl quil_rpc::global_service::ForestServer for DyingArchive {
    fn serve_node(&self, shard: &[u8], phase: u32, key: &[u8]) -> Option<Vec<u8>> {
        self.answers(phase)
            .then(|| self.trees.serve_node(shard, phase, key))
            .flatten()
    }
    fn serve_value(
        &self,
        shard: &[u8],
        phase: u32,
        version: u64,
        key_hash: [u8; 32],
    ) -> Option<Vec<u8>> {
        self.answers(phase)
            .then(|| self.trees.serve_value(shard, phase, version, key_hash))
            .flatten()
    }
    fn serve_head(&self, shard: &[u8], phase: u32) -> Option<(u64, [u8; 32])> {
        let head = self.trees.serve_head(shard, phase);
        if let Some((crdt, moves)) = self.moves_on_heads.as_ref().filter(|_| phase == 0) {
            let left = moves.load(Ordering::SeqCst);
            if left > 0 {
                moves.store(left - 1, Ordering::SeqCst);
                executes_a_frame(crdt, left);
            }
        }
        head.or((phase >= self.ends_at).then_some((1, [7; 32])))
    }
    fn serve_preimage(&self, shard: &[u8], phase: u32, key_hash: [u8; 32]) -> Option<Vec<u8>> {
        self.trees.serve_preimage(shard, phase, key_hash)
    }
    fn serve_vertex_blob(
        &self,
        shard: &[u8],
        phase: u32,
        id: &[u8],
        version: Option<u64>,
    ) -> Option<Vec<u8>> {
        if !self.answers(phase) {
            return None;
        }
        self.blobs
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .ok()?;
        self.trees.serve_vertex_blob(shard, phase, id, version)
    }
    fn serve_leaves(
        &self,
        shard: &[u8],
        phase: u32,
        version: u64,
        first: &[u8; 32],
        last: &[u8; 32],
        after: Option<&[u8; 32]>,
    ) -> Option<(Vec<([u8; 32], Vec<u8>)>, bool)> {
        self.answers(phase)
            .then(|| {
                self.trees
                    .serve_leaves(shard, phase, version, first, last, after)
            })
            .flatten()
    }
    fn resolve_root(&self, shard: &[u8], phase: u32, root: [u8; 32]) -> Option<(u64, u64)> {
        let held = self.trees.resolve_root(shard, phase, root);
        if let Some((crdt, lookups)) = self.moves_on.as_ref().filter(|_| phase == 0) {
            if lookups.fetch_sub(1, Ordering::SeqCst) == 1 {
                match self.moves_one_phase {
                    true => executes_a_frame_of_one_phase(crdt, 300, 3),
                    false => executes_a_frame(crdt, 1),
                }
            }
        }
        held.filter(|_| self.unindexed != Some(phase))
    }
    fn serve_app_manifest(
        &self,
        app: &[u8],
        phase: u32,
        root: [u8; 32],
    ) -> Option<Vec<(Vec<u8>, [u8; 32], u64)>> {
        self.trees.serve_app_manifest(app, phase, root)
    }
}

/// Commit frame `1 + nth` in `crdt`, which changes phases 0 to 2 of its GLOBAL
/// tree.
fn executes_a_frame(crdt: &HypergraphCrdt, nth: u64) {
    let added = at(100 + nth as u16);
    let blob = added.data_address[..8].repeat(5);
    crdt.add_vertex(&added, &blob).unwrap();
    crdt.add_hyperedge(&added, &blob).unwrap();
    crdt.remove_vertex(&at(nth as u16)).unwrap();
    crdt.commit(1 + nth).unwrap();
}

struct NoFrames;
impl quil_rpc::global_service::FrameLookup for NoFrames {
    fn get_latest_frame(&self) -> std::result::Result<GlobalFrame, String> {
        Err("no frames".into())
    }
    fn get_frame(&self, _: u64) -> std::result::Result<GlobalFrame, String> {
        Err("no frames".into())
    }
}

/// A client of `archive`, served on this host.
async fn connected(archive: DyingArchive) -> quil_rpc::ArchiveClient {
    let server =
        quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames)).with_forest_server(Arc::new(archive));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let incoming =
        tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                quil_types::proto::global::global_service_server::GlobalServiceServer::new(server),
            )
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    quil_rpc::ArchiveClient::connect_plaintext(&addr)
        .await
        .unwrap()
}

/// Pull `archive`'s GLOBAL tree into `crdt`, pinned to the phase-0 root
/// `pinned`, as the reconcile of an archive does.
pub(super) async fn pull(
    crdt: &Arc<HypergraphCrdt>,
    archive: DyingArchive,
    pinned: [u8; 32],
) -> quil_types::error::Result<Option<u64>> {
    pull_pinned(crdt, archive, [&pinned, &[], &[], &[]]).await
}

/// The same pinned to `pins`, by phase.
async fn pull_pinned(
    crdt: &Arc<HypergraphCrdt>,
    archive: DyingArchive,
    pins: [&[u8]; 4],
) -> quil_types::error::Result<Option<u64>> {
    let mut client = connected(archive).await;
    crate::forest_sync::sync_shard_phases_on(
        &mut client,
        crdt.clone(),
        &GLOBAL,
        pins,
        false,
        false,
        None,
        None,
    )
    .await
    .map(|pulled| pulled.ok())
}

fn at(i: u16) -> quil_hypergraph::Location {
    let mut data_address = [0x5a; 32];
    data_address[..2].copy_from_slice(&i.to_be_bytes());
    quil_hypergraph::Location {
        app_address: GLOBAL,
        data_address,
    }
}

/// Another archive of `rig`'s network, whose GLOBAL tree also holds `count`
/// records and, with `removes`, has one of them removed and an edge at it; and
/// its root.
fn ahead(rig: &Rig, count: u16, removes: bool) -> (Rig, [u8; 32]) {
    let archive = rig.twin();
    for i in 0..count {
        archive
            .crdt
            .add_vertex(&at(i), &at(i).data_address[..8].repeat(5))
            .unwrap();
    }
    if removes {
        archive.crdt.remove_vertex(&at(0)).unwrap();
        let blob = at(0).data_address[..8].repeat(5);
        archive.crdt.add_hyperedge(&at(0), &blob).unwrap();
    }
    archive.crdt.commit(1).unwrap();
    let root = root_of(&archive.crdt);
    (archive, root)
}

fn root_of(crdt: &HypergraphCrdt) -> [u8; 32] {
    crdt.current_forest_phase_root(&GLOBAL, 0).unwrap()
}

/// The first frame after `rig`'s genesis, stored.
fn first_frame(rig: &Rig) -> GlobalFrame {
    let frame = rig.next_frame(&rig.genesis, Vec::new());
    rig.clock.put_global_frame(&frame, None).unwrap();
    frame
}

/// The archive a node pulls from stops answering between two chunks of a
/// phase: the frame it executes next would run on part of each tree.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_waits_after_a_pull_stopped_inside_a_phase() {
    let rig = Rig::new();
    let frame = first_frame(&rig);
    let before = root_of(&rig.crdt);
    let (archive, whole) = ahead(&rig, TWO_CHUNKS, false);
    let stopped = pull(&rig.crdt, DyingArchive::of(&archive.crdt, 1024, 4), whole).await;
    assert!(stopped.is_err(), "SETUP: the pull stops: {stopped:?}");
    let mixed = root_of(&rig.crdt);
    assert!(
        mixed != before && mixed != whole,
        "SETUP: one chunk installed"
    );

    let executed = tokio::task::block_in_place(|| rig.source.materialize(&frame));
    assert_eq!(
        rig.source.last_materialized_frame(),
        0,
        "EXECUTED_ON_MIX: a frame ran on a partly pulled phase: {:?}",
        executed.map(|done| done.prover_root_matched)
    );
}

/// The same between two phases: the first is whole, so its root is a
/// frame's, but the others are not of that frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_waits_after_a_pull_stopped_between_phases() {
    let rig = Rig::new();
    let frame = first_frame(&rig);
    let (archive, whole) = ahead(&rig, 8, true);
    let stopped = pull(&rig.crdt, DyingArchive::of(&archive.crdt, 1024, 1), whole).await;
    assert!(stopped.is_err(), "SETUP: the pull stops: {stopped:?}");
    assert_eq!(root_of(&rig.crdt), whole, "SETUP: the first phase is whole");

    let executed = tokio::task::block_in_place(|| rig.source.materialize(&frame));
    assert_eq!(
        rig.source.last_materialized_frame(),
        0,
        "EXECUTED_BETWEEN_PHASES: a frame ran between two pulled phases: {:?}",
        executed.map(|done| done.prover_root_matched)
    );
}

/// `rig` after a pull that stopped between two phases; the archive it pulled
/// from, and that archive's root.
pub(super) async fn stopped(rig: &Rig) -> (Rig, [u8; 32]) {
    let (archive, whole) = ahead(rig, 8, true);
    let pulled = pull(&rig.crdt, DyingArchive::of(&archive.crdt, 1024, 1), whole).await;
    assert!(pulled.is_err(), "SETUP: the pull stops: {pulled:?}");
    assert!(
        rig.source.prover_tree_unfinished().unwrap(),
        "SETUP: the tree is listed"
    );
    (archive, whole)
}

/// The first frame after the genesis, whose parent state is `archive`'s, as
/// `rig` stores it.
fn frame_over(archive: &Rig, rig: &Rig) -> GlobalFrame {
    let frame = archive.next_frame(&rig.genesis, Vec::new());
    rig.clock.put_global_frame(&frame, None).unwrap();
    frame
}

/// A pull of all of `archive`'s tree into `crdt` leaves it whole, and `frame`
/// executes on it.
async fn repairs(
    crdt: &Arc<HypergraphCrdt>,
    source: &quil_engine::frame_materializer::FrameMaterializer,
    archive: &Rig,
    frame: &GlobalFrame,
) {
    let whole = root_of(&archive.crdt);
    let pulled = pull(crdt, DyingArchive::alive(&archive.crdt), whole).await;
    assert!(matches!(pulled, Ok(Some(_))), "REPAIR_FAILED: {pulled:?}");
    assert!(
        !source.prover_tree_unfinished().unwrap(),
        "NEVER_ENDS: a pull that ended whole left the tree listed"
    );
    for phase in 0..4 {
        assert_eq!(
            crdt.current_forest_phase_root(&GLOBAL, phase).unwrap(),
            archive
                .crdt
                .current_forest_phase_root(&GLOBAL, phase)
                .unwrap()
        );
    }
    // As the adoption of a repaired state records it above the genesis.
    crdt.record_prover_root(0, whole.to_vec());
    let executed = tokio::task::block_in_place(|| source.materialize(frame)).unwrap();
    assert!(executed.prover_root_matched);
    assert_eq!(source.last_materialized_frame(), 1);
    assert!(!source.held_in_place());
}

/// A source that fails: the next archive's pull ends the hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_next_archive_ends_the_hold_a_failed_one_left() {
    let rig = Rig::new();
    let (archive, _) = stopped(&rig).await;
    let frame = frame_over(&archive, &rig);
    assert!(tokio::task::block_in_place(|| rig.source.materialize(&frame)).is_err());
    assert!(
        rig.source.held_in_place(),
        "STOPS_THE_NODE: a frame refused before it staged anything is not retried in place"
    );
    repairs(&rig.crdt, &rig.source, &archive, &frame).await;
    assert_eq!(
        prover_tree_pull(Some(&rig.source), true),
        ProverTreePull::Healthy,
        "a whole tree at the network's root is not pulled again"
    );
}

/// No source answers: every cycle pulls again, with no mismatch flagged, and
/// the hold's start and end are logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_archive_pulls_each_cycle_and_logs_its_hold() {
    use crate::sync_spent::tests::{field, Lines};
    let lines = Lines::default();
    let _logged = tracing::subscriber::set_default(lines.subscriber());
    let rig = Rig::new();
    let (archive, _) = stopped(&rig).await;
    let frame = frame_over(&archive, &rig);
    let mut hold = TreeHold::new(rig.clock.clone());
    for _ in 0..3 {
        assert!(hold.holds(&rig.source).unwrap());
        assert!(!rig.source.prover_root_mismatch_detected());
        assert_eq!(
            prover_tree_pull(Some(&rig.source), true),
            ProverTreePull::Pull {
                mismatch_recovery: true,
                fork: None,
            },
            "NO_REPAIR: an archive holding execution for a partly pulled tree pulled nothing"
        );
    }
    let starts = lines.with("GLOBAL execution waits: a prover tree pull");
    assert!(!starts.is_empty(), "the hold's start is logged");
    assert_eq!(field(&starts[0], "frame"), 1);
    assert!(
        starts[0].contains("phases_done=Some(1)"),
        "the phases done are named: {}",
        starts[0]
    );
    assert_eq!(lines.with("prover tree pull stopped partway").len(), 1);

    repairs(&rig.crdt, &rig.source, &archive, &frame).await;
    assert!(!hold.holds(&rig.source).unwrap());
    assert!(!hold.holds(&rig.source).unwrap());
    let ends = lines.with("GLOBAL execution continues: the prover tree is whole again");
    assert_eq!(ends.len(), 1, "the hold's end is logged once");
    assert_eq!(field(&ends[0], "frame"), 1);
}

/// A pull that fails after a chunk says how much it installed, also when the
/// chunk, cut by its bytes, held too few leaves for a progress line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_pull_logs_the_chunks_it_installed() {
    use crate::sync_spent::tests::{field, Lines};
    let lines = Lines::default();
    let _logged = tracing::subscriber::set_default(lines.subscriber());
    let rig = Rig::new();
    let archive = rig.twin();
    // One record more than a chunk takes; two fill an archive's answer.
    let size = 4 * 1024 * 1024;
    let fit = (quil_hypergraph::crdt::MAX_SYNC_CHUNK_BYTES / size) as u16;
    for i in 0..=fit {
        archive
            .crdt
            .add_vertex(&at(i), &at(i).data_address[..8].repeat(size / 8))
            .unwrap();
    }
    archive.crdt.commit(1).unwrap();
    let whole = root_of(&archive.crdt);
    let dying = DyingArchive::of(&archive.crdt, u64::from(fit), 4);
    let pulled = pull(&rig.crdt, dying, whole).await;
    assert!(pulled.is_err(), "SETUP: the pull stops: {pulled:?}");
    assert!(
        lines.with(" planned=").is_empty(),
        "SETUP: no progress line"
    );
    let ends = lines.with("outcome=\"failed\"");
    assert_eq!(ends.len(), 1, "UNLOGGED: the failed install left no line");
    assert_eq!(field(&ends[0], "chunks"), 1);
    // A record of the genesis may sort among these.
    let installed = field(&ends[0], "installed");
    assert!((u64::from(fit)..1024).contains(&installed), "{}", ends[0]);
}

/// A pull cancelled between two phases leaves the hold, and the next one ends
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_pull_keeps_the_hold_until_the_next_one() {
    let rig = Rig::new();
    let (archive, whole) = ahead(&rig, 8, true);
    let frame = frame_over(&archive, &rig);
    let released = Arc::new(AtomicBool::new(false));
    let mut hanging = DyingArchive::of(&archive.crdt, 1024, 1);
    hanging.hangs = Some(released.clone());
    let crdt = rig.crdt.clone();
    let running = tokio::spawn(async move { pull(&crdt, hanging, whole).await });
    while root_of(&rig.crdt) != whole {
        assert!(!running.is_finished(), "SETUP: the pull hangs");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    released.store(true, Ordering::SeqCst);

    let _ = tokio::task::block_in_place(|| rig.source.materialize(&frame));
    assert_eq!(
        rig.source.last_materialized_frame(),
        0,
        "EXECUTED_AFTER_CANCEL: a frame ran after a cancelled pull"
    );
    repairs(&rig.crdt, &rig.source, &archive, &frame).await;
}

/// A restart keeps the hold, asks for the pull, and that pull ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_keeps_the_hold_and_pulls() {
    let rig = Rig::new();
    let (archive, _) = stopped(&rig).await;
    let frame = frame_over(&archive, &rig);
    let (crdt, source) = rig.restarted();
    let _ = tokio::task::block_in_place(|| source.materialize(&frame));
    assert_eq!(
        source.last_materialized_frame(),
        0,
        "EXECUTED_AFTER_RESTART: a frame ran on the tree an earlier process left partly pulled"
    );
    assert_eq!(
        prover_tree_pull(Some(&source), true),
        ProverTreePull::Pull {
            mismatch_recovery: true,
            fork: None,
        },
        "NO_REPAIR: a restarted archive did not pull"
    );
    repairs(&crdt, &source, &archive, &frame).await;
}

/// A pull that empties a phase its source holds nothing of, and stops there,
/// wrote no chunk but left a mix all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_waits_after_a_pull_that_only_emptied_a_phase() {
    let rig = Rig::new();
    let (archive, whole) = ahead(&rig, 8, false);
    // The first pull into a tree no sync has checked installs each of its
    // leaves again, equal or not, and lists the tree with them. After a whole
    // one, an equal phase writes nothing.
    let pulled = pull(&rig.crdt, DyingArchive::alive(&archive.crdt), whole).await;
    assert!(matches!(pulled, Ok(Some(_))), "SETUP: whole: {pulled:?}");
    rig.crdt.remove_vertex(&at(0)).unwrap();
    rig.crdt.commit(2).unwrap();
    assert_eq!(root_of(&rig.crdt), whole, "SETUP: the first phase is equal");
    assert!(
        !rig.source.prover_tree_unfinished().unwrap(),
        "SETUP: the tree is not listed yet"
    );
    let removes = || rig.crdt.current_forest_phase_root(&GLOBAL, 1).unwrap();
    let before = removes();
    let pulled = pull(&rig.crdt, DyingArchive::of(&archive.crdt, 1024, 2), whole).await;
    assert!(pulled.is_err(), "SETUP: the pull stops: {pulled:?}");
    assert_ne!(removes(), before, "SETUP: the phase was emptied");
    assert!(
        rig.source.prover_tree_unfinished().unwrap(),
        "EMPTIED_UNLISTED: a pull emptied a phase, stopped, and listed nothing"
    );
}

/// The branches that proposals, votes and atomic publication execute on are
/// not captured from a partly pulled tree. Within the process that pulled, the
/// cursor's recorded root differs from the tree's; a restart records the root
/// it finds, so there only the listing tells.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_branch_executes_on_a_partly_pulled_tree() {
    let rig = Rig::new();
    let first = first_frame(&rig);
    tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
    let limits = quil_engine::frame_materializer::GlobalParentLimits::default().ancestry_branch();
    let captures = |source: &quil_engine::frame_materializer::FrameMaterializer| {
        tokio::task::block_in_place(|| source.capture_execution_branch(limits).map(|_| ()))
    };
    captures(&rig.source).expect("SETUP: a whole tree is captured");
    captures(&rig.restarted().1).expect("SETUP: a whole tree is captured after a restart");
    stopped(&rig).await;
    assert!(
        captures(&rig.source).is_err(),
        "a branch was captured in the process whose pull stopped"
    );
    let (crdt, source) = rig.restarted();
    assert_eq!(
        crdt.prover_root_at(1),
        Some(root_of(&crdt).to_vec()),
        "SETUP: the restart took the mix for the cursor's state"
    );
    assert!(
        captures(&source).is_err(),
        "BRANCHES_ON_MIX: a branch was captured from a partly pulled tree"
    );
}

/// The row that lists the GLOBAL tree of `rig` as partly pulled.
fn listing_of(rig: &Rig) -> (Box<[u8]>, Box<[u8]>) {
    rig.db
        .inner()
        .prefix_iterator(b"quil/forest-sync/incomplete/v1/")
        .map(|row| row.unwrap())
        .find(|(key, _)| key.ends_with(&GLOBAL))
        .expect("SETUP: the listing is in the store")
}

/// The marker of an execution that began in `rig`'s store.
fn marker_of(rig: &Rig) -> Option<Vec<u8>> {
    rig.db
        .inner()
        .get(quil_store::encoding::global_execution_pending_key())
        .unwrap()
}

/// The same pull, and the store then refuses the write that withdraws the
/// frame's marker: the marker holds every pull back until a restart recovers
/// it, so the frame must stop the node and not be retried in place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_whose_marker_stays_is_not_held_in_place() {
    let rig = Rig::new();
    let twin = rig.twin();
    let (archive, _) = stopped(&twin).await;
    let listing = listing_of(&twin);
    let frame = frame_over(&archive, &rig);
    let source = rig.source.clone();
    let running = tokio::task::block_in_place(|| {
        let guard = rig.crdt.lock_forest_writes();
        let running = std::thread::spawn(move || source.materialize(&frame).map(|_| ()));
        while marker_of(&rig).is_none() {
            assert!(!running.is_finished(), "SETUP: the frame waits");
            std::thread::sleep(Duration::from_millis(1));
        }
        rig.db.inner().put(&listing.0, &listing.1).unwrap();
        rig.db.inner().refuse_writes("injected");
        drop(guard);
        running.join().unwrap()
    });
    assert!(running.is_err(), "SETUP: the frame is refused");
    assert!(marker_of(&rig).is_some(), "SETUP: the marker stays");
    assert!(
        !rig.source.held_in_place(),
        "NEVER_ENDS: the node runs on with a marker that only a restart clears"
    );
}

/// No certified state names the tree to pull and none will come: the command
/// the log names ends the hold, whether the pull stopped with part of the tree
/// to install or only before the store noted that it was whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_command_ends_the_hold_of_a_partly_pulled_tree() {
    for installed in [false, true] {
        let rig = Rig::new();
        let (archive, whole) = stopped(&rig).await;
        if installed {
            let listing = listing_of(&rig);
            let pulled = pull(&rig.crdt, DyingArchive::alive(&archive.crdt), whole).await;
            assert!(matches!(pulled, Ok(Some(_))), "SETUP: {pulled:?}");
            rig.db.inner().put(&listing.0, &listing.1).unwrap();
        }
        let crdt = rig.restarted().0;
        assert!(crdt.prover_tree_unfinished().unwrap(), "SETUP");
        // The head is the frame whose state the archive serves.
        let (_, head) = quil_rpc::global_service::ForestServer::resolve_root(
            &DyingArchive::alive(&archive.crdt),
            &GLOBAL,
            0,
            whole,
        )
        .expect("SETUP: the archive holds the root");
        stored(&rig, head, 7, Vec::new());
        for commit in [false, true] {
            let service = quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames))
                .with_forest_server(Arc::new(DyingArchive::alive(&archive.crdt)));
            crate::adopt_prover_root::tests::adopts(&rig.db, service, whole, commit)
                .await
                .unwrap();
            assert_eq!(
                crdt.prover_tree_unfinished().unwrap(),
                !commit,
                "NEVER_ENDS: installed {installed}, commit {commit}"
            );
        }
        assert_eq!(root_of(&rig.restarted().0), whole);
    }
}

/// The roots of the four phases of `crdt`'s GLOBAL tree.
fn phases_of(crdt: &HypergraphCrdt) -> [[u8; 32]; 4] {
    std::array::from_fn(|phase| crdt.current_forest_phase_root(&GLOBAL, phase).unwrap())
}

/// The command adopts the tree of an archive that executes a frame after
/// `lookups` lookups of the root to adopt. Whether it succeeds; what it left is
/// one frame's tree, or is listed as partly pulled.
async fn adopted_from_an_archive_that_moves_on(lookups: u64) -> bool {
    let rig = Rig::new();
    let (archive, whole) = stopped(&rig).await;
    let target = phases_of(&archive.crdt);
    let mut moving = DyingArchive::alive(&archive.crdt);
    let (_, head) =
        quil_rpc::global_service::ForestServer::resolve_root(&moving, &GLOBAL, 0, whole)
            .expect("SETUP: the archive holds the root");
    stored(&rig, head, 7, Vec::new());
    moving.moves_on = Some((archive.crdt.clone(), AtomicU64::new(lookups)));
    let service =
        quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames)).with_forest_server(Arc::new(moving));
    let adopted = crate::adopt_prover_root::tests::adopts(&rig.db, service, whole, true).await;
    let moved = phases_of(&archive.crdt);
    assert!(
        (0..3).all(|phase| moved[phase] != target[phase]),
        "SETUP: the archive executed a frame"
    );
    let crdt = rig.restarted().0;
    assert!(
        crdt.prover_tree_unfinished().unwrap() || phases_of(&crdt) == target,
        "MIXED: frames execute on phases of two frames: {adopted:?}"
    );
    adopted.is_ok()
}

/// The archive executes a frame between the command's lookup of the root and
/// its reads of the other phases: they are of the later frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_command_refuses_phases_read_after_the_archive_moved_on() {
    assert!(
        !adopted_from_an_archive_that_moves_on(1).await,
        "ADOPTED: phases of a later frame"
    );
}

/// An archive whose later frames left the other phases alone still gives the
/// root's tree.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_command_adopts_from_an_archive_ahead_that_kept_the_other_phases() {
    let rig = Rig::new();
    let (archive, whole) = stopped(&rig).await;
    let target = phases_of(&archive.crdt);
    let serving = DyingArchive::alive(&archive.crdt);
    let (_, head) =
        quil_rpc::global_service::ForestServer::resolve_root(&serving, &GLOBAL, 0, whole)
            .expect("SETUP: the archive holds the root");
    stored(&rig, head, 7, Vec::new());
    let added = at(100);
    let blob = added.data_address[..8].repeat(5);
    archive.crdt.add_vertex(&added, &blob).unwrap();
    archive.crdt.commit(2).unwrap();
    assert_ne!(root_of(&archive.crdt), whole, "SETUP: it is ahead");
    let service =
        quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames)).with_forest_server(Arc::new(serving));
    let adopted = crate::adopt_prover_root::tests::adopts(&rig.db, service, whole, true).await;
    assert!(
        adopted.is_ok(),
        "REFUSED_AHEAD: no other phase changed: {adopted:?}"
    );
    let crdt = rig.restarted().0;
    assert!(!crdt.prover_tree_unfinished().unwrap());
    assert_eq!(phases_of(&crdt), target);
}

/// The archive executes a frame during the pull, between the first phase and
/// the second: it still holds the phases the command read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_command_pulls_every_phase_as_it_was_when_it_began() {
    assert!(
        adopted_from_an_archive_that_moves_on(2).await,
        "REFUSED: the archive still holds all four phases"
    );
}

/// A pull that lists the tree while a frame waits for the write guard: the
/// frame is refused, and leaves no marker, which would hold the repair back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_refused_under_the_guard_leaves_no_marker() {
    let rig = Rig::new();
    let twin = rig.twin();
    let (archive, _) = stopped(&twin).await;
    let listing = listing_of(&twin);
    let frame = frame_over(&archive, &rig);
    let marker = || marker_of(&rig);
    let source = rig.source.clone();
    let running = tokio::task::block_in_place(|| {
        let guard = rig.crdt.lock_forest_writes();
        let running = std::thread::spawn(move || source.materialize(&frame).map(|_| ()));
        while marker().is_none() {
            assert!(!running.is_finished(), "SETUP: the frame waits");
            std::thread::sleep(Duration::from_millis(1));
        }
        rig.db.inner().put(&listing.0, &listing.1).unwrap();
        drop(guard);
        running.join().unwrap()
    });
    assert!(
        running.is_err() && rig.source.last_materialized_frame() == 0,
        "EXECUTED_UNDER_PULL: a frame ran on the tree a pull began to write as it waited"
    );
    assert_eq!(marker(), None, "MARKER_LEFT: the refused frame is held");
    assert_eq!(rig.source.execution_held_frame(), None);
}

/// Store frame `number` of `rig`, whose header commits `commitment`.
fn stored(
    rig: &Rig,
    number: u64,
    commitment: u8,
    requests: Vec<quil_types::proto::global::MessageBundle>,
) {
    let mut frame = rig.genesis.clone();
    let header = frame.header.as_mut().unwrap();
    header.frame_number = number;
    header.prover_tree_commitment = vec![commitment; 32];
    frame.requests = requests;
    rig.clock.put_global_frame(&frame, None).unwrap();
}

/// The anchor of the pull that repairs `rig`'s tree.
async fn repair_anchor(rig: &Rig) -> Result<RegistrySyncAnchor, ReconcileRefusal> {
    repair_anchor_of(rig, &rig.source).await
}

/// The same for `source`, a process of `rig`'s archive.
async fn repair_anchor_of(
    rig: &Rig,
    source: &quil_engine::frame_materializer::FrameMaterializer,
) -> Result<RegistrySyncAnchor, ReconcileRefusal> {
    checked_pull_anchor(
        &rig.clock,
        Arc::new(quil_store::RocksShardsStore::new(rig.db.inner())),
        source.fork_target(),
        Some(source),
    )
    .await
}

/// Too few archives are left to finalize the next frame: the pull stopped,
/// they restarted, and no header over the cursor arrives. A proposal declares
/// the cursor's state, which the repair is then pinned to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proposal_pins_the_repair_when_no_frame_finalizes() {
    let rig = Rig::new();
    let first = first_frame(&rig);
    tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
    let (archive, whole) = stopped(&rig).await;
    let (crdt, source, seam) = rig.restarted_voter();
    assert_eq!(
        repair_anchor_of(&rig, &source).await.err(),
        Some(ReconcileRefusal::Awaits {
            cursor: 1,
            from: 2,
            to: 2,
        }),
        "SETUP: no stored header names the cursor's state"
    );

    let second = archive.next_frame(&first, Vec::new());
    let third = archive.next_frame(&second, Vec::new());
    let votes = |parent: &GlobalFrame, proposal: &GlobalFrame| {
        tokio::task::block_in_place(|| rig.votes(&seam, parent, proposal))
    };
    assert!(!votes(&first, &second), "no vote from a partly pulled tree");
    let anchor = repair_anchor_of(&rig, &source).await;
    assert_eq!(
        anchor.map(|anchor| (anchor.root[..].to_vec(), anchor.synced)),
        Ok((whole.to_vec(), Some(1))),
        "WAITS_FOR_EVER: the proposal over the cursor did not pin the repair"
    );
    assert!(!votes(&second, &third));
    // The usable state has had its turn: another one would be next.
    prover_tree_pull(Some(&source), true);
    assert_eq!(
        source.fork_target().map(|target| target.frame),
        Some(1),
        "OVERWRITTEN: a proposal over a later parent replaced the usable state"
    );
    let later = std::time::Instant::now() + FORK_TARGET_AGE * 60;
    assert_eq!(
        source.due_fork_target(later).map(|due| due.target.frame),
        Some(1),
        "EXPIRED: the pin went by its age alone, before the tree is whole"
    );
    repairs_to_the_pinned_state(&rig, &crdt, &source, &archive, &second).await;
}

/// The pull pinned as `source` now names it leaves the state of frame 1,
/// `archive`'s, on which `second` executes.
async fn repairs_to_the_pinned_state(
    rig: &Rig,
    crdt: &Arc<HypergraphCrdt>,
    source: &quil_engine::frame_materializer::FrameMaterializer,
    archive: &Rig,
    second: &GlobalFrame,
) {
    let whole = root_of(&archive.crdt);
    let pulls = prover_tree_pull(Some(source), true);
    assert!(
        matches!(
            &pulls,
            ProverTreePull::Pull {
                mismatch_recovery: true,
                fork: Some(due),
            } if due.target.root == whole
        ),
        "the pinned state is due: {pulls:?}"
    );
    let anchor = repair_anchor_of(rig, source).await.unwrap();
    let pulled = pull(crdt, DyingArchive::alive(&archive.crdt), whole).await;
    assert!(matches!(pulled, Ok(Some(_))), "REPAIR_FAILED: {pulled:?}");
    adopt_synced_state(source, &anchor);
    assert_eq!(
        prover_tree_pull(Some(source), true),
        ProverTreePull::Healthy,
        "the repaired tree is not pulled again"
    );
    rig.clock.put_global_frame(second, None).unwrap();
    let executed = tokio::task::block_in_place(|| source.materialize(second)).unwrap();
    assert!(executed.prover_root_matched);
    assert_eq!(source.last_materialized_frame(), 2);
}

/// `frame` as its leader proposes it: no certificate yet.
fn uncertified(mut frame: GlobalFrame) -> GlobalFrame {
    frame.header.as_mut().unwrap().public_key_signature_bls48581 = None;
    frame
}

/// The frame over the cursor was notarized, not finalized, and then too few
/// archives were left to finalize: every proposal extends that frame, so none
/// declares the cursor's state. The notarized frame does. `recovers`: this
/// archive notarized it before it restarted, and restores it; otherwise only
/// its body is here, and its height is not known.
async fn repaired_by_the_notarized_frame(recovers: bool) {
    let rig = Rig::new();
    let first = first_frame(&rig);
    tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
    let (archive, whole) = stopped(&rig).await;
    let second = uncertified(archive.next_frame(&first, Vec::new()));
    // A frame changes the state, so the proposal over it declares another.
    let mut third = uncertified(archive.next_frame(&second, Vec::new()));
    third.header.as_mut().unwrap().prover_tree_commitment[0] ^= 1;
    let (crdt, source, seam) = rig.restarted_voter();
    let vote = || tokio::task::block_in_place(|| rig.votes_for(&seam, &second, &third, None));
    assert!(!vote());
    assert_eq!(
        source.fork_target(),
        None,
        "SETUP: a parent without its body names no state"
    );

    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .put_global_clock_frame_candidate(&second, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    if recovers {
        let restored = seam
            .recover_pending(
                Some(rig.clock.get_latest_global_clock_frame().unwrap()),
                &quil_cw_consensus::adapters::BlockStore::new(),
            )
            .unwrap();
        assert_eq!(restored.len(), 1, "SETUP: the notarized frame is restored");
    }
    assert!(!vote(), "no vote from a partly pulled tree");
    let anchor = repair_anchor_of(&rig, &source).await;
    assert_eq!(
        anchor.map(|anchor| (anchor.root[..].to_vec(), anchor.synced)),
        Ok((whole.to_vec(), Some(1))),
        "NOTARIZED_IGNORED: the notarized frame over the cursor did not pin the repair"
    );
    repairs_to_the_pinned_state(&rig, &crdt, &source, &archive, &second).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_notarized_frame_pins_the_repair() {
    repaired_by_the_notarized_frame(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_notarized_frame_of_unknown_height_pins_the_repair() {
    repaired_by_the_notarized_frame(false).await;
}

/// A leader may declare any state over the published frame, and nothing
/// certified it: the repair is pinned once more leaders than can be faulty
/// declared the same one, and then no longer held back than a state two
/// leaders declare. One leader's word never pins it, however old.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_forged_declaration_pins_nothing() {
    let rig = Rig::new();
    let first = rig.finalized_by_three(rig.next_frame(&rig.genesis, Vec::new()));
    rig.clock.put_global_frame(&first, None).unwrap();
    tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
    let (archive, whole) = stopped(&rig).await;
    let (_, source, seam) = rig.restarted_voter_of_four();
    let honest = uncertified(archive.next_frame(&first, Vec::new()));
    let mut forged = honest.clone();
    forged.header.as_mut().unwrap().prover_tree_commitment = vec![7; 32];
    let pinned = |proposal: &GlobalFrame, leader: u8| {
        assert!(!tokio::task::block_in_place(|| {
            rig.votes_for(&seam, &first, proposal, Some([leader; 32]))
        }));
        source.fork_target().map(|target| target.root)
    };
    for _ in 0..2 {
        assert_eq!(
            pinned(&forged, 1),
            None,
            "FORGED: one leader's declaration pinned the repair"
        );
    }
    let later = std::time::Instant::now() + CONTESTED_FORK_TARGET_AGE;
    assert_eq!(
        source.due_fork_target(later),
        None,
        "FORGED_LATE: one leader's declaration pins the repair in the end"
    );
    assert_eq!(pinned(&honest, 2), None, "two leaders that differ");
    assert_eq!(
        pinned(&honest, 3),
        Some(whole.to_vec()),
        "WAITS_FOR_EVER: two of four leaders agree, so one is honest"
    );
    assert_eq!(
        pinned(&forged, 1),
        Some(whole.to_vec()),
        "FORGED: a later forged declaration replaced the pinned state"
    );
}

/// The same for an archive with a whole tree but no receipt for it, which
/// reconciles toward the state the proposals declare. There one leader's word
/// is only held back longer: in a halt it may be the one leader up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_forged_declaration_starts_no_reconcile() {
    let rig = Rig::new();
    let first = rig.finalized_by_three(rig.next_frame(&rig.genesis, Vec::new()));
    rig.clock.put_global_frame(&first, None).unwrap();
    tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
    rig.db
        .inner()
        .delete(quil_store::encoding::global_execution_checkpoint_key())
        .unwrap();
    let (_, source, seam) = rig.restarted_voter_of_four();
    let mut other = uncertified(rig.next_frame(&first, Vec::new()));
    other.header.as_mut().unwrap().prover_tree_commitment = vec![7; 32];
    let flagged = |leader: u8| {
        assert!(!tokio::task::block_in_place(|| {
            rig.votes_for(&seam, &first, &other, Some([leader; 32]))
        }));
        source
            .fork_target()
            .map(|target| (target.root, target.frame))
    };
    for _ in 0..2 {
        assert_eq!(
            flagged(1),
            None,
            "FORGED_FORK: one leader's declaration started a reconcile"
        );
    }
    let late = std::time::Instant::now() + LONE_FORK_TARGET_AGE;
    assert_eq!(
        source.due_fork_target(late).map(|due| due.target.root),
        Some(vec![7; 32]),
        "WAITS_FOR_EVER: the one leader's state never comes due"
    );
    assert_eq!(
        flagged(2),
        Some((vec![7; 32], 1)),
        "NO_RECONCILE: two of four leaders declare another state"
    );
}

/// Leader `leader` of the next proposal declares `root` as the state after
/// frame 1, and is refused for it at `now`.
fn declares(rig: &Rig, leader: u8, root: [u8; 32], now: std::time::Instant) {
    let state = ForkTarget {
        root: root.to_vec(),
        frame: 1,
    };
    let declared = DeclaredState::refused(state, Some([leader; 32]));
    rig.source.note_declared_state_at(declared, now);
}

/// The declared state the pull loop chooses at `now`, which so has its turn.
fn chosen(rig: &Rig, now: std::time::Instant) -> Option<ForkTarget> {
    let ProverTreePull::Pull { fork, .. } = prover_tree_pull_at(Some(&rig.source), true, now)
    else {
        return None;
    };
    let due = fork?;
    rig.source.note_fork_pull(&due, now);
    Some(due.target)
}

/// What the pull toward `target` is pinned to.
async fn pinned_to(rig: &Rig, target: ForkTarget) -> RegistrySyncAnchor {
    let shards = Arc::new(quil_store::RocksShardsStore::new(rig.db.inner()));
    checked_pull_anchor(&rig.clock, shards, Some(target), Some(&rig.source))
        .await
        .unwrap()
}

/// In a halt an honest leader and a faulty one each declare a state while the
/// tree is whole. The honest one's comes first, and its pull stops partway.
/// The forged one has no turn then, however old it grows, though it was heard
/// before the tree was listed; the honest one's pull is tried until it ends
/// whole, as no other leader may be up to vouch for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lone_word_heard_over_a_whole_tree_pins_only_its_own_repair() {
    for contested in [false, true] {
        let rig = Rig::new();
        let first = first_frame(&rig);
        tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
        let here = root_of(&rig.crdt);
        let (archive, whole) = ahead(&rig, 8, true);
        let start = std::time::Instant::now();
        let second = Duration::from_secs(1);
        declares(&rig, 2, whole, start);
        declares(&rig, 1, [7; 32], start + second);
        let mut now = start + second + LONE_FORK_TARGET_AGE;
        if contested {
            let state = ForkTarget {
                root: here.to_vec(),
                frame: 1,
            };
            let agreed = DeclaredState::agreed(state, Some([3; 32]));
            rig.source.note_declared_state_at(agreed, start);
            assert_eq!(chosen(&rig, now), None, "SETUP: both wait longer");
            now = start + second + CONTESTED_FORK_TARGET_AGE;
        }
        let target = chosen(&rig, now).expect("SETUP: a lone state is due");
        assert_eq!(target.root, whole, "SETUP: the older one first");
        let anchor = pinned_to(&rig, target.clone()).await;
        assert_eq!(anchor.root, whole, "SETUP");
        let dying = DyingArchive::of(&archive.crdt, 1024, 1);
        assert!(pull(&rig.crdt, dying, whole).await.is_err(), "SETUP");
        assert!(rig.source.prover_tree_unfinished().unwrap(), "SETUP");

        let mut turns = Vec::new();
        for wait in [LONE_FORK_TARGET_AGE, CONTESTED_FORK_TARGET_AGE] {
            for cycle in 0..3 {
                turns.push(chosen(&rig, now + wait + second * cycle));
            }
        }
        assert!(
            turns.iter().flatten().all(|turn| turn.root != [7; 32]),
            "FORGED: one leader's word pinned the repair, contested {contested}: {turns:?}"
        );
        assert!(
            turns.iter().all(|turn| turn.as_ref() == Some(&target)),
            "OPERATOR_ONLY: the one honest leader's state is not pulled again, contested \
             {contested}: {turns:?}"
        );
        let anchor = pinned_to(&rig, target).await;
        let pulled = pull(&rig.crdt, DyingArchive::alive(&archive.crdt), whole).await;
        assert!(matches!(pulled, Ok(Some(_))), "REPAIR_FAILED: {pulled:?}");
        adopt_synced_state(&rig.source, &anchor);
        assert_eq!(
            prover_tree_pull_at(Some(&rig.source), true, now + CONTESTED_FORK_TARGET_AGE * 2),
            ProverTreePull::Healthy,
            "the repaired tree is not pulled again"
        );
    }
}

/// The same where the pull that stopped was of no declared state: the lone
/// word heard before it pins nothing until more leaders than can be faulty
/// declare that state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lone_word_does_not_pin_the_repair_of_another_pull() {
    let rig = Rig::new();
    let first = first_frame(&rig);
    tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
    let start = std::time::Instant::now();
    declares(&rig, 1, [7; 32], start);
    stopped(&rig).await;
    let late = start + CONTESTED_FORK_TARGET_AGE;
    for now in [start + LONE_FORK_TARGET_AGE, late] {
        assert_eq!(
            chosen(&rig, now),
            None,
            "FORGED_EARLIER: a word from before the tree was listed pinned its repair"
        );
        assert!(!rig.source.take_fork_target_wake(now), "WOKEN for it");
    }
    declares(&rig, 2, [7; 32], late);
    assert_eq!(
        chosen(&rig, late).map(|target| target.root),
        Some(vec![7; 32]),
        "WAITS_FOR_EVER: two leaders declare it"
    );
}

/// In a committee of one no leader can be faulty, yet the word of one leader
/// alone is held back over a whole tree as in any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lone_declaration_is_held_back_in_the_smallest_committee() {
    let rig = Rig::new();
    let first = first_frame(&rig);
    tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
    rig.db
        .inner()
        .delete(quil_store::encoding::global_execution_checkpoint_key())
        .unwrap();
    let (_, source, seam) = rig.restarted_voter();
    let mut other = uncertified(rig.next_frame(&first, Vec::new()));
    other.header.as_mut().unwrap().prover_tree_commitment = vec![7; 32];
    assert!(!tokio::task::block_in_place(|| {
        rig.votes(&seam, &first, &other)
    }));
    assert_eq!(
        source.fork_target(),
        None,
        "TOO_EARLY: one leader's word is due as soon as two leaders'"
    );
    let late = std::time::Instant::now() + LONE_FORK_TARGET_AGE;
    assert_eq!(
        source.due_fork_target(late).map(|due| due.target.root),
        Some(vec![7; 32]),
        "SETUP: the declaration was heard"
    );
}

/// A header over the published frame that carries a later height declares the
/// state of a frame the repair cannot adopt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proposal_that_skips_a_height_pins_nothing() {
    let rig = Rig::new();
    let first = first_frame(&rig);
    tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
    let (archive, _) = stopped(&rig).await;
    let (_, source, seam) = rig.restarted_voter();
    let mut skips = uncertified(archive.next_frame(&first, Vec::new()));
    skips.header.as_mut().unwrap().frame_number = 3;
    assert!(!tokio::task::block_in_place(|| {
        rig.votes(&seam, &first, &skips)
    }));
    assert_eq!(
        source.fork_target(),
        None,
        "SKIPS_A_HEIGHT: the state of frame 2 was pinned over frame 1"
    );
}

/// The repair reaches the cursor's state or a later one: the latest stored
/// header commits the state before the cursor's until the next is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repair_waits_for_the_header_over_the_cursor() {
    let rig = Rig::new();
    let first = first_frame(&rig);
    tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
    stopped(&rig).await;
    assert_eq!(
        repair_anchor(&rig).await.err(),
        Some(ReconcileRefusal::Awaits {
            cursor: 1,
            from: 2,
            to: 2,
        }),
        "BELOW_CURSOR: a repair would leave the state before a frame already executed"
    );
    stored(&rig, 2, 5, Vec::new());
    let anchor = repair_anchor(&rig).await.unwrap();
    assert_eq!((anchor.root[0], anchor.synced), (5, Some(1)));
    adopt_synced_state(&rig.source, &anchor);
    assert_eq!(rig.source.last_materialized_frame(), 1);
}

/// GLOBAL stands still, the state of a refused proposal was pulled, and that
/// pull stopped partway. The repair goes to the cursor's own state, on a
/// header's word, not to the refused one: that is no reason to skip it, as
/// nothing else makes the tree whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_proposal_does_not_keep_back_the_repair() {
    let rig = Rig::new();
    let first = first_frame(&rig);
    tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
    let (archive, whole) = stopped(&rig).await;
    let second = archive.next_frame(&first, Vec::new());
    rig.clock.put_global_frame(&second, None).unwrap();
    refuse_long_ago(
        &rig.source,
        ForkTarget {
            root: vec![7; 32],
            frame: 2,
        },
    );
    let pull = prover_tree_pull(Some(&rig.source), true);
    let ProverTreePull::Pull {
        fork: Some(due), ..
    } = pull
    else {
        panic!("SETUP: the refused state is due: {pull:?}");
    };
    let anchor = repair_anchor(&rig).await.unwrap();
    assert_eq!(
        (&anchor.root[..], anchor.synced),
        (&whole[..], Some(1)),
        "SETUP: the repair is pinned to the cursor's state"
    );
    assert!(
        !fork_settled(&rig.source, &due, &anchor),
        "SKIPPED_FOR_EVER: a due refusal kept back the repair of a partly pulled tree"
    );
}

/// Past a shard-grid change no frame may be skipped: the repair is to the
/// cursor's own state, not refused for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repair_before_a_grid_change_returns_to_the_cursors_state() {
    use quil_types::proto::global::{
        message_request::Request, MessageBundle, MessageRequest, ShardSplit,
    };
    let rig = Rig::new();
    stopped(&rig).await;
    stored(&rig, 1, 5, Vec::new());
    let split = MessageBundle {
        requests: vec![MessageRequest {
            request: Some(Request::ShardSplit(ShardSplit::default())),
            ..Default::default()
        }],
        ..Default::default()
    };
    stored(&rig, 2, 6, vec![split]);
    stored(&rig, 3, 7, Vec::new());
    let anchor = repair_anchor(&rig).await;
    assert_eq!(
        anchor.map(|anchor| (anchor.root[0], anchor.synced)).ok(),
        Some((5, Some(0))),
        "REPAIR_REFUSED: a grid change above the cursor keeps the hold for ever"
    );
}

/// With atomic finalization a frame is stored as it executes. The frames that
/// arrive while execution waits are stored without it: the repair is pinned
/// by them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finalized_frames_are_stored_while_execution_waits() {
    let rig = Rig::new();
    let first = rig.next_frame(&rig.genesis, Vec::new());
    let second = rig.next_frame(&first, Vec::new());
    let pipeline = rig.pipeline();
    stopped(&rig).await;
    assert!(pipeline.offer(first) && pipeline.offer(second));
    let mut hold = TreeHold::new(rig.clock.clone());
    tokio::task::block_in_place(|| {
        hold.store_records(&rig.source, |next| pipeline.store_unexecuted(next));
    });
    assert_eq!(
        rig.clock.get_latest_frame_number(),
        Some(2),
        "UNRECORDED: no header arrives to pin the repair to"
    );
    assert_eq!(rig.source.last_materialized_frame(), 0, "none executed");
    assert_eq!(repair_anchor(&rig).await.unwrap().synced, Some(1));
}

/// An archive executes a frame while a node pulls from it, before the first
/// phase is installed: the phases no header pins are still of the pinned
/// root's frame, and the repaired archive can serve each of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pull_from_an_archive_that_moves_on_keeps_to_one_frame() {
    for header in [false, true] {
        let rig = Rig::new();
        let (archive, whole) = ahead(&rig, 8, true);
        let target = phases_of(&archive.crdt);
        let mut moving = DyingArchive::alive(&archive.crdt);
        moving.moves_on = Some((archive.crdt.clone(), AtomicU64::new(1)));
        let pins: [&[u8]; 4] = match header {
            true => [&whole, &target[1], &[], &target[3]],
            false => [&whole, &[], &[], &[]],
        };
        let pulled = pull_pinned(&rig.crdt, moving, pins).await;
        let moved = phases_of(&archive.crdt);
        assert!(
            (0..3).all(|phase| moved[phase] != target[phase]),
            "SETUP: the archive executed a frame"
        );
        assert!(
            matches!(pulled, Ok(Some(_))),
            "REFUSED_AHEAD: the archive still holds every phase: {pulled:?}"
        );
        assert_eq!(
            phases_of(&rig.crdt),
            target,
            "MIXED_PULL: phases of two frames, pinned by a header: {header}"
        );
        for (phase, root) in target.into_iter().enumerate() {
            assert!(
                root == [0; 32] || rig.crdt.resolve_root(&GLOBAL, phase, root).is_some(),
                "UNINDEXED: phase {phase} cannot be served as of its frame"
            );
        }
    }
}

/// Commit `frame` in `crdt`, which adds record `i` to its GLOBAL tree and leaves
/// every phase but the first as it is.
fn executes_a_frame_of_one_phase(crdt: &HypergraphCrdt, i: u16, frame: u64) {
    let blob = at(i).data_address[..8].repeat(5);
    crdt.add_vertex(&at(i), &blob).unwrap();
    crdt.commit(frame).unwrap();
}

/// The same with a frame that leaves the other phases alone: they stand at the
/// head as the pinned root's frame left them, with that frame's change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pull_across_a_frame_that_left_a_phase_alone_keeps_its_last_change() {
    for header in [false, true] {
        let rig = Rig::new();
        let (archive, _) = ahead(&rig, 8, true);
        executes_a_frame(&archive.crdt, 1);
        let target = phases_of(&archive.crdt);
        let mut moving = DyingArchive::alive(&archive.crdt);
        moving.moves_on = Some((archive.crdt.clone(), AtomicU64::new(1)));
        moving.moves_one_phase = true;
        let pins: [&[u8]; 4] = match header {
            true => [&target[0], &target[1], &[], &target[3]],
            false => [&target[0], &[], &[], &[]],
        };
        let pulled = pull_pinned(&rig.crdt, moving, pins).await;
        let moved = phases_of(&archive.crdt);
        assert_ne!(moved[0], target[0], "SETUP: the archive executed a frame");
        assert_eq!(moved[1..], target[1..], "SETUP: it left them alone");
        assert!(matches!(pulled, Ok(Some(2))), "REFUSED_AHEAD: {pulled:?}");
        assert_eq!(
            phases_of(&rig.crdt),
            target,
            "MISSES_A_CHANGE: of the pinned frame, pinned by a header: {header}"
        );
    }
}

/// An archive and the network, `rig`'s, which executed the same frames, the
/// last of them with no change to phase 2, and the roots they left.
async fn in_step(rig: &Rig) -> (Rig, Rig, [[u8; 32]; 4]) {
    let (network, whole) = ahead(rig, 8, true);
    let archive = rig.twin();
    // After a whole pull, the next one does not write an equal phase again.
    let pulled = pull(&archive.crdt, DyingArchive::alive(&network.crdt), whole).await;
    assert!(matches!(pulled, Ok(Some(_))), "SETUP: {pulled:?}");
    for crdt in [&network.crdt, &archive.crdt] {
        executes_a_frame(crdt, 1);
        executes_a_frame_of_one_phase(crdt, 300, 3);
    }
    let left = phases_of(&network.crdt);
    assert_eq!(phases_of(&archive.crdt), left, "SETUP: in step");
    (network, archive, left)
}

/// `archive`, which executed another frame 4 than `network`, pulls its tree.
async fn repaired(archive: &Rig, network: &Rig) {
    executes_a_frame_of_one_phase(&archive.crdt, 302, 4);
    let whole = root_of(&network.crdt);
    let pulled = pull(&archive.crdt, DyingArchive::alive(&network.crdt), whole).await;
    assert!(matches!(pulled, Ok(Some(4))), "SETUP: {pulled:?}");
    assert_eq!(phases_of(&archive.crdt), phases_of(&network.crdt), "SETUP");
}

/// An archive repairs itself at a frame that left phases 1 and 2 alone: they
/// stay of the frame that changed them, and it serves the frame before its
/// repair whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repaired_archive_keeps_the_frame_of_an_unchanged_phase() {
    for header in [false, true] {
        let rig = Rig::new();
        let (network, archive, target) = in_step(&rig).await;
        executes_a_frame_of_one_phase(&network.crdt, 301, 4);
        repaired(&archive, &network).await;
        assert_eq!(phases_of(&archive.crdt)[1..], target[1..], "SETUP");
        let pins: [&[u8]; 4] = match header {
            true => [&target[0], &target[1], &[], &target[3]],
            false => [&target[0], &[], &[], &[]],
        };
        let pulled = pull_pinned(&rig.crdt, DyingArchive::alive(&archive.crdt), pins).await;
        assert!(
            matches!(pulled, Ok(Some(3))),
            "REFUSED_REPAIRED: the archive holds every phase: {pulled:?}"
        );
        assert_eq!(
            phases_of(&rig.crdt),
            target,
            "RESTAMPED: a phase misses its last change, pinned by a header: {header}"
        );
    }
}

/// An archive installs the phase its repair changes in two chunks: the tree
/// between them is no frame's, and a pull pinned to the frame before is
/// refused with nothing installed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tree_between_two_chunks_of_a_repair_is_not_pulled() {
    let rig = Rig::new();
    let (network, archive, target) = in_step(&rig).await;
    let version = || archive.crdt.serve_forest_head(&GLOBAL, 2).unwrap().0;
    let stood = version();
    for i in 0..TWO_CHUNKS {
        let edge = at(1000 + i);
        let blob = edge.data_address[..8].repeat(5);
        network.crdt.add_hyperedge(&edge, &blob).unwrap();
    }
    executes_a_frame_of_one_phase(&network.crdt, 301, 4);
    repaired(&archive, &network).await;
    assert_eq!(version(), stood + 2, "SETUP: two chunks");

    let before = phases_of(&rig.crdt);
    let pulled = pull(&rig.crdt, DyingArchive::alive(&archive.crdt), target[0]).await;
    assert!(matches!(pulled, Ok(None)), "PARTIAL_CHUNK: {pulled:?}");
    assert_eq!(phases_of(&rig.crdt), before);
    assert!(!rig.source.prover_tree_unfinished().unwrap());
}

/// A pull nothing pins takes the heads of an archive that executes a frame
/// between two reads of them: it reads them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpinned_pull_reads_the_heads_of_one_frame() {
    let rig = Rig::new();
    let (archive, whole) = ahead(&rig, 8, true);
    let mut moving = DyingArchive::alive(&archive.crdt);
    moving.moves_on_heads = Some((archive.crdt.clone(), AtomicU64::new(1)));
    let pulled = pull_pinned(&rig.crdt, moving, [&[]; 4]).await;
    assert!(matches!(pulled, Ok(Some(0))), "GAVE_UP: {pulled:?}");
    let moved = phases_of(&archive.crdt);
    assert_ne!(moved[0], whole, "SETUP: the archive executed a frame");
    assert_eq!(
        phases_of(&rig.crdt),
        moved,
        "MIXED_HEADS: phases of two frames"
    );
}

/// An archive that executes a frame at every read is given up, and nothing of
/// it is installed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpinned_pull_gives_up_an_archive_that_never_stands() {
    let rig = Rig::new();
    let (archive, _) = ahead(&rig, 8, true);
    let before = phases_of(&rig.crdt);
    let mut moving = DyingArchive::alive(&archive.crdt);
    moving.moves_on_heads = Some((archive.crdt.clone(), AtomicU64::new(7)));
    let pulled = pull_pinned(&rig.crdt, moving, [&[]; 4]).await;
    assert!(matches!(pulled, Ok(None)), "NEVER_STANDS: {pulled:?}");
    assert_eq!(phases_of(&rig.crdt), before);
    assert!(!rig.source.prover_tree_unfinished().unwrap());
}

/// `rig`, its first frame executed, with the state two leaders declare pulled
/// from `archive` and, if `adopt`, adopted, whatever that archive gave for the
/// phases a declaration does not name; then restarted, which forgets the
/// declarations.
async fn restarted_after_a_declared_pull(
    rig: &Rig,
    archive: &Rig,
    adopt: bool,
) -> (
    GlobalFrame,
    Arc<HypergraphCrdt>,
    Arc<quil_engine::frame_materializer::FrameMaterializer>,
) {
    let first = first_frame(rig);
    tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
    let whole = root_of(&archive.crdt);
    let start = std::time::Instant::now();
    declares(rig, 1, whole, start);
    declares(rig, 2, whole, start);
    let target = chosen(rig, start + FORK_TARGET_AGE).expect("SETUP: the state is due");
    let anchor = pinned_to(rig, target).await;
    let pulled = pull(&rig.crdt, DyingArchive::alive(&archive.crdt), whole).await;
    assert!(matches!(pulled, Ok(Some(_))), "SETUP: {pulled:?}");
    if adopt {
        adopt_synced_state(&rig.source, &anchor);
    }
    assert_eq!(rig.source.last_materialized_frame(), 1, "SETUP");
    let (crdt, source) = rig.restarted();
    (first, crdt, source)
}

/// A node restarts between the pull of a declared state and the next header.
/// That header commits other auxiliary phases than the archive gave: the
/// restarted node finds it out before it executes, and pulls, also when it
/// stopped before it adopted the pulled state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_does_not_hide_wrong_auxiliary_phases() {
    for (in_place, adopt) in [(false, true), (true, true), (false, false)] {
        let rig = Rig::new();
        let (network, whole) = ahead(&rig, 8, true);
        let (other, same) = ahead(&rig, 8, false);
        assert_eq!(same, whole, "SETUP: phase 0 tells nothing");
        assert_ne!(phases_of(&other.crdt)[1], phases_of(&network.crdt)[1]);
        let (first, crdt, source) = restarted_after_a_declared_pull(&rig, &other, adopt).await;
        let second = network.next_frame(&first, Vec::new());
        rig.clock.put_global_frame(&second, None).unwrap();
        if in_place {
            let executed = tokio::task::block_in_place(|| source.materialize(&second)).unwrap();
            assert!(
                !executed.prover_root_matched,
                "UNCHECKED_IN_PLACE: the frame passed on phases its header refutes"
            );
            continue;
        }
        assert!(
            tokio::task::block_in_place(|| source.awaits_reconcile(&second)),
            "UNCHECKED: adopted {adopt}: a frame executes on phases its header refutes"
        );
        assert_eq!(
            prover_tree_pull(Some(&source), true),
            ProverTreePull::Pull {
                mismatch_recovery: true,
                fork: None,
            }
        );
        let anchor = repair_anchor_of(&rig, &source).await.unwrap();
        let pulled = pull_pinned(&crdt, DyingArchive::alive(&network.crdt), anchor.pins()).await;
        assert!(matches!(pulled, Ok(Some(_))), "REPAIR_FAILED: {pulled:?}");
        adopt_synced_state(&source, &anchor);
        goes_on(&source, &second);
    }
}

/// `frame` does not wait, and executes on the state its header commits.
fn goes_on(source: &quil_engine::frame_materializer::FrameMaterializer, frame: &GlobalFrame) {
    tokio::task::block_in_place(|| {
        assert!(
            !source.awaits_reconcile(frame),
            "HELD: an honest archive waits for a pull it does not need"
        );
        let executed = source.materialize(frame).unwrap();
        assert!(executed.prover_root_matched);
    });
    assert_eq!(source.last_materialized_frame(), 2);
}

/// The same restart where the archive gave what the header commits, an empty
/// phase named in either form: the node goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_after_an_honest_pull_goes_on() {
    for empty in [[0; 32], quil_forest::subtree_proof::EMPTY_ROOT] {
        let rig = Rig::new();
        let (network, _) = ahead(&rig, 8, true);
        let (first, _, source) = restarted_after_a_declared_pull(&rig, &network, true).await;
        let mut second = network.next_frame(&first, Vec::new());
        let aux = &mut second.header.as_mut().unwrap().prover_tree_aux_roots;
        assert!(crate::forest_sync::is_empty_phase_root(&aux[2]), "SETUP");
        aux[2] = empty.to_vec();
        rig.clock.put_global_frame(&second, None).unwrap();
        goes_on(&source, &second);
    }
}

/// A restarted node whose receipt says that it executed the tree itself does
/// not doubt it for an auxiliary root alone; a receipt of an earlier frame
/// says nothing of the state adopted since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_receipt_of_the_cursor_vouches_for_the_tree() {
    for adopted in [false, true] {
        let rig = Rig::new();
        let first = first_frame(&rig);
        tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
        let mut next = rig.next_frame(&first, Vec::new());
        if adopted {
            let anchor = RegistrySyncAnchor {
                root: root_of(&rig.crdt).to_vec(),
                cursor: None,
                synced: Some(2),
                aux: Vec::new(),
            };
            rig.clock.put_global_frame(&next, None).unwrap();
            adopt_synced_state(&rig.source, &anchor);
            assert_eq!(rig.source.last_materialized_frame(), 2, "SETUP");
            next = rig.next_frame(&next, Vec::new());
        }
        next.header.as_mut().unwrap().prover_tree_aux_roots[0] = vec![7; 32];
        rig.clock.put_global_frame(&next, None).unwrap();
        let (_, source) = rig.restarted();
        assert_eq!(
            tokio::task::block_in_place(|| source.awaits_reconcile(&next)),
            adopted,
            "RECEIPT: the head is adopted: {adopted}"
        );
    }
}

/// The command tells an archive that changed a phase since the frame from one
/// that keeps no record of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_command_tells_a_changed_phase_from_an_unrecorded_one() {
    for (unindexed, answer) in [
        (None, "that changed phase 1"),
        (Some(1), "does not record which frame its phase 1 is of"),
    ] {
        let rig = Rig::new();
        let (archive, whole) = stopped(&rig).await;
        let mut serving = DyingArchive::alive(&archive.crdt);
        let (_, head) =
            quil_rpc::global_service::ForestServer::resolve_root(&serving, &GLOBAL, 0, whole)
                .expect("SETUP: the archive holds the root");
        stored(&rig, head, 7, Vec::new());
        executes_a_frame(&archive.crdt, 1);
        serving.unindexed = unindexed;
        let service = quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames))
            .with_forest_server(Arc::new(serving));
        let refused = crate::adopt_prover_root::tests::adopts(&rig.db, service, whole, true)
            .await
            .expect_err("a phase that may be of a later frame")
            .to_string();
        assert!(refused.contains(answer), "WRONG_REASON: {refused}");
        assert!(refused.contains("once GLOBAL frames finalize"), "{refused}");
    }
}

/// `rig`, its first frame executed, after the pull of the state `forger` alone
/// declares stopped partway; that frame, that state, and when.
async fn listed_by_a_forged_state(
    rig: &Rig,
    forger: &Rig,
) -> (GlobalFrame, ForkTarget, std::time::Instant) {
    let first = first_frame(rig);
    tokio::task::block_in_place(|| rig.source.materialize(&first)).unwrap();
    let forged = root_of(&forger.crdt);
    let start = std::time::Instant::now();
    declares(rig, 1, forged, start);
    let now = start + LONE_FORK_TARGET_AGE;
    let target = chosen(rig, now).expect("SETUP: a lone state is due");
    let anchor = pinned_to(rig, target.clone()).await;
    assert_eq!(anchor.root, forged, "SETUP");
    let dying = DyingArchive::of(&forger.crdt, 1024, 1);
    assert!(pull(&rig.crdt, dying, forged).await.is_err(), "SETUP");
    assert!(rig.source.prover_tree_unfinished().unwrap(), "SETUP");
    (first, target, now)
}

/// The forger serves its state in the end: the wait ends on the forged tree,
/// and the next finalized header refutes it before a frame executes on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_state_served_whole_ends_the_wait_until_the_next_header() {
    let rig = Rig::new();
    let (forger, forged) = ahead(&rig, 3, false);
    let (network, _) = ahead(&rig, 8, true);
    let (first, target, now) = listed_by_a_forged_state(&rig, &forger).await;
    assert_eq!(chosen(&rig, now + FORK_TARGET_AGE), Some(target.clone()));
    let anchor = pinned_to(&rig, target).await;
    let pulled = pull(&rig.crdt, DyingArchive::alive(&forger.crdt), forged).await;
    assert!(matches!(pulled, Ok(Some(_))), "{pulled:?}");
    adopt_synced_state(&rig.source, &anchor);
    assert!(!rig.source.prover_tree_unfinished().unwrap());

    let second = network.next_frame(&first, Vec::new());
    rig.clock.put_global_frame(&second, None).unwrap();
    assert!(
        tokio::task::block_in_place(|| rig.source.awaits_reconcile(&second)),
        "EXECUTED_ON_FORGED: the header commits another state"
    );
    let anchor = repair_anchor(&rig).await.unwrap();
    let pulled = pull_pinned(&rig.crdt, DyingArchive::alive(&network.crdt), anchor.pins()).await;
    assert!(matches!(pulled, Ok(Some(_))), "REPAIR_FAILED: {pulled:?}");
    adopt_synced_state(&rig.source, &anchor);
    goes_on(&rig.source, &second);
}

/// The forger withholds the rest: the tree stays partly pulled and the forged
/// state stays the one pulled, also against one honest leader's word, until
/// two leaders declare another or a finalized header names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_state_withheld_holds_until_more_leaders_or_a_header() {
    for by_header in [false, true] {
        let rig = Rig::new();
        let (forger, forged) = ahead(&rig, 3, false);
        let (network, whole) = ahead(&rig, 8, true);
        let (first, target, now) = listed_by_a_forged_state(&rig, &forger).await;
        declares(&rig, 2, whole, now);
        for wait in [LONE_FORK_TARGET_AGE, CONTESTED_FORK_TARGET_AGE] {
            assert_eq!(
                chosen(&rig, now + wait),
                Some(target.clone()),
                "SETUP: one honest word does not replace it"
            );
            let dying = DyingArchive::of(&forger.crdt, 1024, 1);
            assert!(pull(&rig.crdt, dying, forged).await.is_err());
            assert!(rig.source.prover_tree_unfinished().unwrap());
        }
        let late = now + CONTESTED_FORK_TARGET_AGE + FORK_TARGET_AGE;
        let second = network.next_frame(&first, Vec::new());
        let anchor = if by_header {
            rig.clock.put_global_frame(&second, None).unwrap();
            repair_anchor(&rig).await.unwrap()
        } else {
            declares(&rig, 3, whole, late);
            let target = chosen(&rig, late).expect("NEVER_ENDS: two leaders agree");
            pinned_to(&rig, target).await
        };
        assert_eq!(anchor.root, whole, "NEVER_ENDS: by a header: {by_header}");
        let pulled =
            pull_pinned(&rig.crdt, DyingArchive::alive(&network.crdt), anchor.pins()).await;
        assert!(matches!(pulled, Ok(Some(_))), "REPAIR_FAILED: {pulled:?}");
        adopt_synced_state(&rig.source, &anchor);
        rig.clock.put_global_frame(&second, None).unwrap();
        goes_on(&rig.source, &second);
    }
}
