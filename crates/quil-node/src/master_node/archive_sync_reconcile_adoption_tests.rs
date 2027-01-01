//! A diverged archive from the wait of its next frame, or a refused proposal,
//! through the pull from a peer to the adoption, and what it leaves when a
//! frame executes meanwhile. Every wait is judged at an injected time.
use std::sync::Arc;
use std::time::{Duration, Instant};

use quil_engine::frame_materializer::{
    DeclaredState, DueForkTarget, ForkTarget, CONTESTED_FORK_TARGET_AGE, FIRST_RECONCILE_WAIT,
    FORK_TARGET_AGE, LONE_FORK_TARGET_AGE,
};
use quil_types::proto::global::{FrameHeader, GlobalFrame};

use super::fh_r1_tests::{single, Rig};
use super::reconcile_hold_tests::{
    execute_after_ingest, executed, install_prover_tree, refuse_at, shard_frames, Executed,
};
use super::{
    adopt_synced_state, checked_pull_anchor, log_fork_pull, prover_tree_pull, prover_tree_pull_at,
    pull_anchored, ProverTreePull, ReconcileRefusal, RegistrySyncAnchor,
};

const SECOND: Duration = Duration::from_secs(1);

/// Serve `rig`'s prover tree on the authenticated listener archives dial: its
/// address.
async fn serve_tree(rig: &Rig) -> String {
    use quil_types::proto::global::global_service_server::GlobalServiceServer;
    struct NoFrames;
    impl quil_rpc::FrameLookup for NoFrames {
        fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
            Err("no frames".into())
        }
        fn get_frame(&self, _: u64) -> Result<GlobalFrame, String> {
            Err("no frames".into())
        }
    }
    let key = quil_p2p::generate_falcon_signing_key();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (streams_tx, streams) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            if let Ok(stream) = quil_rpc::pqnoise_channel::pq_server_handshake(tcp, &key).await {
                let _ = streams_tx.send(stream);
            }
        }
    });
    let incoming = futures::stream::unfold(streams, |mut streams| async move {
        let stream = streams.recv().await?;
        Some((Ok::<_, std::io::Error>(stream), streams))
    });
    let service = quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames)).with_forest_server(Arc::new(
        crate::master_node::grpc::CrdtForestServer(rig.crdt.clone()),
    ));
    tokio::spawn(
        quil_rpc::pqnoise_channel::peer_server()
            .add_service(GlobalServiceServer::new(service))
            .serve_with_incoming(incoming),
    );
    addr
}

/// Pull `into`'s prover tree as the pull loop does, from the archive at
/// `addr`; whether it converged.
async fn pull(addr: &str, into: &Rig, anchor: &RegistrySyncAnchor) -> bool {
    let key = quil_p2p::generate_falcon_signing_key();
    let pace = Arc::new(quil_rpc::sync_pace::PeerPace::default());
    let pulled = pull_anchored(addr, &key[..], into.crdt.clone(), anchor, false, pace);
    pulled.await.unwrap().is_some()
}

/// What `rig`'s next pull is pinned to, as the pull loop asks at `now`.
async fn anchor_at(rig: &Rig, now: Instant) -> Result<RegistrySyncAnchor, ReconcileRefusal> {
    let shards = Arc::new(quil_store::RocksShardsStore::new(rig.db.inner()));
    let target = rig.source.due_fork_target(now).map(|due| due.target);
    checked_pull_anchor(&rig.clock, shards, target, Some(&rig.source)).await
}

fn prover_root(rig: &Rig) -> Vec<u8> {
    let root = rig.crdt.current_forest_phase_root(&[0xff; 32], 0);
    root.unwrap().to_vec()
}

/// `rig`'s prover tree becomes one no other archive has, by a prover of `key`.
fn replace_the_tree(rig: &Rig, key: u8) {
    let (cursor, before) = (rig.source.last_materialized_frame(), prover_root(rig));
    let filter = [0x99; 32];
    quil_engine::genesis::seed_active_prover_on_filter(
        &rig.crdt,
        &[key; 897],
        1000,
        cursor,
        &filter,
    )
    .unwrap();
    assert_ne!(prover_root(rig), before, "SETUP: another tree");
}

/// An archive whose prover tree diverged at GLOBAL frame 2, a peer whose tree
/// is right, and what the next two frames carry.
struct Diverged {
    here: Rig,
    peer: Rig,
    second: GlobalFrame,
    moved: [FrameHeader; 2],
}

impl Diverged {
    fn new() -> Self {
        let here = Rig::new();
        let second = here.publish_through(&here.pipeline(), 2);
        let peer = here.twin();
        for number in 1..=2 {
            let frame = here.clock.get_global_frame(number).unwrap();
            peer.clock.put_global_frame(&frame, None).unwrap();
            peer.source.materialize(&frame).unwrap();
        }
        let (first, then) = shard_frames(&here);
        let diverged = Self {
            here,
            peer,
            second,
            moved: [first, then],
        };
        replace_the_tree(&diverged.here, 0x77);
        diverged.here.source.record_current_prover_root();
        diverged
    }

    /// Frame 3 as the peer finalizes it, and what executing it left there.
    fn third(&self) -> (GlobalFrame, Executed) {
        let [first, _] = &self.moved;
        let third = self
            .peer
            .next_frame(&self.second, vec![single(first.clone())]);
        let left = execute_after_ingest(&self.peer, &third, first);
        (third, left)
    }

    /// The same of frame 4, after `third`.
    fn fourth(&self, third: &GlobalFrame) -> (GlobalFrame, Executed) {
        let [_, then] = &self.moved;
        let fourth = self.peer.next_frame(third, vec![single(then.clone())]);
        let left = execute_after_ingest(&self.peer, &fourth, then);
        (fourth, left)
    }

    /// `frame` finalizes here; its successor to execute is not known to wait.
    fn store(&self, frame: &GlobalFrame) {
        self.here.clock.put_global_frame(frame, None).unwrap();
    }

    /// The archive's state is wrong and a header or a proposal said so: the
    /// pull at `now` is adopted, and `next`, which carries `moved`, waits for
    /// it no longer and leaves here what it `left` at the peer.
    async fn reconciles_and_executes(
        &self,
        (next, moved, left): (&GlobalFrame, &FrameHeader, &Executed),
        now: Instant,
    ) {
        let (source, addr) = (&self.here.source, serve_tree(&self.peer).await);
        assert!(
            source.awaits_reconcile_at(next, now),
            "EXECUTES DIVERGED: the frame's header refutes the tree it would execute on"
        );
        assert!(source.take_reconcile_wake(now), "NOT WOKEN: the pull loop");
        assert_eq!(
            prover_tree_pull(Some(source), true),
            ProverTreePull::Pull {
                mismatch_recovery: true,
                fork: None,
            }
        );
        let anchor = anchor_at(&self.here, now).await.unwrap();
        let parent = next.header.as_ref().unwrap().frame_number - 1;
        assert_eq!(anchor.synced, Some(parent), "the waiting frame's parent");
        assert!(pull(&addr, &self.here, &anchor).await, "SETUP: served");
        assert!(
            source.awaits_reconcile_at(next, now + SECOND),
            "EXECUTES UNADOPTED: on a tree whose frame is not recorded"
        );
        adopt_synced_state(source, &anchor);
        self.executes(next, moved, left, now + SECOND);
    }

    /// The archive's tree is right: `next` does not wait at `now`, and leaves
    /// here what it `left` at the peer.
    fn executes(&self, next: &GlobalFrame, moved: &FrameHeader, left: &Executed, now: Instant) {
        let source = &self.here.source;
        assert!(
            !source.awaits_reconcile_at(next, now),
            "WAITS FOR NOTHING: the frame's header commits the tree here"
        );
        assert!(
            !source.prover_root_mismatch_detected(),
            "RECONCILES FOR EVER: a mismatch the next header disproves"
        );
        assert_eq!(&execute_after_ingest(&self.here, next, moved), left);
        assert!(!source.prover_root_mismatch_detected());
    }
}

/// The latest header commits the state before its own frame. The frame waits
/// for the pull of it, which is adopted, and executes on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_waits_for_the_state_its_header_commits_and_executes_on_it() {
    let archive = Diverged::new();
    let (third, left) = archive.third();
    archive.store(&third);
    let next = (&third, &archive.moved[0], &left);
    archive.reconciles_and_executes(next, Instant::now()).await;
}

/// No pull is adopted for a waiting frame. The wait ends at its limit and the
/// frame executes on the diverged tree. A pull of the state below it, in
/// flight or later, is not adopted, clears no mismatch and leaves the live
/// root recorded, never the synced one. The next frame ends that: it waits,
/// and the state its header commits is the cursor's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_state_below_the_cursor_is_not_adopted_and_the_next_frame_reconciles() {
    let archive = Diverged::new();
    let (third, _) = archive.third();
    archive.store(&third);
    let (here, start) = (&archive.here, Instant::now());
    assert!(here.source.awaits_reconcile_at(&third, start), "SETUP");
    let in_flight = anchor_at(here, start).await.unwrap();
    assert!(
        !here
            .source
            .awaits_reconcile_at(&third, start + FIRST_RECONCILE_WAIT),
        "WAITS FOR EVER: no pull was adopted for the frame"
    );
    execute_after_ingest(here, &third, &archive.moved[0]);

    let addr = serve_tree(&archive.peer).await;
    assert!(pull(&addr, here, &in_flight).await, "SETUP: served");
    adopt_synced_state(&here.source, &in_flight);
    assert!(
        here.source.prover_root_mismatch_detected(),
        "MISMATCH CLEARED: by a state that lacks the frame at the cursor"
    );
    assert_eq!(
        (
            here.source.last_materialized_frame(),
            here.crdt.prover_root_at(3)
        ),
        (3, Some(prover_root(here))),
        "the live root is recorded at the cursor"
    );
    assert_eq!(
        anchor_at(here, start).await.err(),
        Some(ReconcileRefusal::Behind { cursor: 3, to: 2 }),
        "PULLS FOR NOTHING: a state it cannot adopt"
    );

    let (fourth, left) = archive.fourth(&third);
    archive.store(&fourth);
    let next = (&fourth, &archive.moved[1], &left);
    let rested = start + FIRST_RECONCILE_WAIT * 2;
    archive.reconciles_and_executes(next, rested).await;
}

/// The tree a pull installed is no longer there when it is to be adopted: a
/// frame executed on it, or something else replaced it. Its frame is not
/// recorded as the synced state's, and the mismatch stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tree_changed_after_its_install_is_not_adopted_as_the_synced_one() {
    let archive = Diverged::new();
    let here = &archive.here;
    let (third, _) = archive.third();
    let (fourth, _) = archive.fourth(&third);
    archive.store(&third);
    archive.store(&fourth);
    here.source.verify_prover_root(3, &[1; 32], &[2; 32], &[]);
    let anchor = anchor_at(here, Instant::now()).await.unwrap();
    assert_eq!(anchor.synced, Some(3), "SETUP: the state after frame 3");
    let addr = serve_tree(&archive.peer).await;
    assert!(pull(&addr, here, &anchor).await, "SETUP: served");

    // Execution was past its wait when the tree came.
    execute_after_ingest(here, &third, &archive.moved[0]);
    replace_the_tree(here, 0x78);
    adopt_synced_state(&here.source, &anchor);
    assert!(
        here.source.prover_root_mismatch_detected(),
        "ADOPTED UNSEEN: the tree is not the one the pull was pinned to"
    );
    assert_eq!(here.source.last_materialized_frame(), 3);
    assert_eq!(here.crdt.prover_root_at(3), Some(prover_root(here)));
}

/// Frame 3 finalizes over a state of its own, and the one peer reached holds
/// the state after it and none older: what frame 3 left, and that peer.
async fn peers_that_moved_on(archive: &Diverged) -> (GlobalFrame, Executed, String) {
    replace_the_tree(&archive.peer, 0x76);
    archive.peer.source.record_current_prover_root();
    let (third, left) = archive.third();
    archive.store(&third);
    let moved_on = archive.here.twin();
    install_prover_tree(&archive.peer, &moved_on);
    let held = prover_root(&moved_on);
    // As a pull leaves it: a peer serves only the roots it has indexed.
    let indexed = moved_on.crdt.index_synced_root(&[0xff; 32], 0, &held, 3);
    indexed.unwrap();
    let addr = serve_tree(&moved_on).await;
    let start = Instant::now();
    assert!(archive.here.source.awaits_reconcile_at(&third, start));
    let anchor = anchor_at(&archive.here, start).await.unwrap();
    assert!(
        !pull(&addr, &archive.here, &anchor).await,
        "SETUP: no peer holds the pinned state"
    );
    (third, left, addr)
}

/// No peer holds the pinned state any more. The next header pins the state
/// they moved on to, and the pull is adopted past the waiting frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_next_header_ends_the_wait_for_a_state_no_peer_holds() {
    let archive = Diverged::new();
    let here = &archive.here;
    let (third, left, addr) = peers_that_moved_on(&archive).await;

    let (fourth, _) = archive.fourth(&third);
    archive.store(&fourth);
    let anchor = anchor_at(here, Instant::now()).await.unwrap();
    assert!(
        pull(&addr, here, &anchor).await,
        "STUCK: the peers hold what the next header commits"
    );
    adopt_synced_state(&here.source, &anchor);
    assert_eq!(executed(here), left);
    assert!(!here.source.prover_root_mismatch_detected());
}

/// The same with no next header: GLOBAL halted at the waiting frame. Its wait
/// ends at the limit, it executes, and the next proposal is refused here. A
/// minute later its state, pinned by its phase 0 root alone, is pulled and
/// adopted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_halt_ends_the_wait_for_a_state_no_peer_holds() {
    let archive = Diverged::new();
    let here = &archive.here;
    let (third, left, addr) = peers_that_moved_on(&archive).await;

    let expired = Instant::now() + FIRST_RECONCILE_WAIT;
    assert!(
        !here.source.awaits_reconcile_at(&third, expired),
        "STUCK: nothing else ends the wait in a halt"
    );
    execute_after_ingest(here, &third, &archive.moved[0]);
    let declared = ForkTarget {
        root: prover_root(&archive.peer),
        frame: 3,
    };
    assert_ne!(prover_root(here), declared.root, "SETUP: diverged");
    refuse_at(&here.source, &declared, expired);
    let due = expired + FORK_TARGET_AGE;
    // A third leader declares another state meanwhile.
    let other = ForkTarget {
        root: vec![0x3c; 32],
        frame: 3,
    };
    let lone = DeclaredState::refused(other.clone(), Some([3; 32]));
    here.source.note_declared_state_at(lone, due);
    let anchor = anchor_at(here, due).await.unwrap();
    assert_eq!(anchor.pins()[1..], [&[] as &[u8]; 3], "phase 0 alone");
    assert!(
        pull(&addr, here, &anchor).await,
        "STUCK: the peers hold the refused proposal's state"
    );
    adopt_synced_state(&here.source, &anchor);
    assert_eq!(executed(here), left);
    assert!(!here.source.prover_root_mismatch_detected());

    // Both are refused again. The adoption ended the age of the state it
    // adopted, not of the other one, which leader 2's word, the adopted state,
    // still contests.
    let again = due + SECOND;
    let refuse = |state: &ForkTarget, leader: u8, at| {
        let state = DeclaredState::refused(state.clone(), Some([leader; 32]));
        here.source.note_declared_state_at(state, at);
    };
    refuse(&declared, 1, again);
    refuse(&other, 3, again);
    let next = here.source.due_fork_target(due + CONTESTED_FORK_TARGET_AGE);
    assert_eq!(
        next.map(|due| due.target),
        Some(other),
        "ADOPTED ROOT KEPT ITS AGE, OR THE OTHER LOST ITS OWN"
    );
}

/// GLOBAL halted after frame 3, which this archive executed right. One faulty
/// leader proposes frame 4 over the state before frame 3, which peers still
/// serve. It is not taken for the state after frame 3 after a minute, nor,
/// once another leader declares the state here, after ten.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_leaders_older_state_is_not_adopted_in_a_halt() {
    let archive = Diverged::new();
    let peer = &archive.peer;
    let older = prover_root(peer);
    let (_, left) = archive.third();
    let right = prover_root(peer);
    assert_ne!(older, right, "SETUP: frame 3 changed the prover tree");
    let start = Instant::now();
    let note = |declared: DeclaredState, now| peer.source.note_declared_state_at(declared, now);
    let state = |root: &Vec<u8>| ForkTarget {
        root: root.clone(),
        frame: 3,
    };
    note(DeclaredState::refused(state(&older), Some([1; 32])), start);
    let pull_at = |now| prover_tree_pull_at(Some(&peer.source), true, now);
    assert_eq!(
        pull_at(start + FORK_TARGET_AGE),
        ProverTreePull::Healthy,
        "ONE LEADER'S WORD: the state before frame 3 is pulled as the one after it"
    );
    // This archive's own proposal is no other leader's word.
    note(DeclaredState::agreed(state(&right), Some([8; 32])), start);
    assert_ne!(
        pull_at(start + LONE_FORK_TARGET_AGE),
        ProverTreePull::Healthy,
        "OWN WORD: it holds back what a lone leader declares"
    );
    note(DeclaredState::agreed(state(&right), Some([2; 32])), start);
    assert_eq!(
        pull_at(start + LONE_FORK_TARGET_AGE),
        ProverTreePull::Healthy,
        "CONTESTED: another leader declares the state here"
    );
    assert_eq!(executed(peer), left);
}

/// A shard split is staged while a frame waits, and the next header's state is
/// past it: the pull is refused for good, and the wait ends on that refusal,
/// long before its limit. A pull refused for a frame not checked yet ends
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shard_grid_change_ends_the_wait_its_pull_is_refused_for() {
    use quil_types::proto::global::{
        message_request::Request, MessageBundle, MessageRequest, ShardSplit,
    };
    let archive = Diverged::new();
    let source = &archive.here.source;
    let (mut third, _) = archive.third();
    let (fourth, _) = archive.fourth(&third);
    archive.store(&fourth);
    let start = Instant::now();
    assert!(source.awaits_reconcile_at(&third, start), "SETUP");
    let refusal = anchor_at(&archive.here, start).await.err().unwrap();
    refusal.end_futile_wait(Some(source));
    assert!(
        source.awaits_reconcile_at(&third, start + SECOND),
        "ENDS EARLY: frame 3 is still to be checked: {refusal:?}"
    );

    third.requests.push(MessageBundle {
        requests: vec![MessageRequest {
            request: Some(Request::ShardSplit(ShardSplit::default())),
            ..Default::default()
        }],
        ..Default::default()
    });
    archive.store(&third);
    let refusal = anchor_at(&archive.here, start).await.err().unwrap();
    assert!(
        matches!(&refusal, ReconcileRefusal::GridChange { change, .. } if change.at == Some(3)),
        "SETUP: {refusal:?}"
    );
    refusal.end_futile_wait(Some(source));
    assert!(
        !source.awaits_reconcile_at(&third, start + SECOND * 2),
        "WAITS FOR NOTHING: no pull is adopted until frame 3 has executed"
    );
    assert!(!source.take_reconcile_wake(start + SECOND * 2));
}

/// When the next frame executes, around the install of a pulled tree.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Executes {
    No,
    Before,
    After,
}

/// A refused proposal's state is held a minute, then pulled. The next frame
/// finalizes meanwhile, and no wait holds it. The pulled state is adopted at
/// its frame, or, below the cursor by then, refused: the frame after
/// reconciles if its header refutes the tree that was left, and executes at
/// once if it does not. What the archive has then is what the peer has.
async fn a_refused_state_meets(executes: Executes) {
    let archive = Diverged::new();
    let here = &archive.here;
    let [first, then] = &archive.moved;
    let refused = Instant::now();
    let declared = ForkTarget {
        root: prover_root(&archive.peer),
        frame: 2,
    };
    refuse_at(&here.source, &declared, refused);
    let pull_at = |now| prover_tree_pull_at(Some(&here.source), true, now);
    assert_eq!(
        pull_at(refused + FORK_TARGET_AGE - SECOND),
        ProverTreePull::Healthy,
        "ONE LEADER'S WORD: pulled before a minute passed"
    );
    let due = refused + FORK_TARGET_AGE;
    assert!(
        matches!(
            pull_at(due),
            ProverTreePull::Pull {
                mismatch_recovery: true,
                fork: Some(_),
            }
        ),
        "NEVER PULLED: the state refused a minute ago"
    );
    let anchor = anchor_at(here, due).await.unwrap();
    assert_eq!(anchor.synced, Some(2));

    let addr = serve_tree(&archive.peer).await;
    let (third, at_third) = archive.third();
    if executes == Executes::Before {
        execute_after_ingest(here, &third, first);
    }
    assert!(pull(&addr, here, &anchor).await, "SETUP: served");
    if executes == Executes::After {
        execute_after_ingest(here, &third, first);
    }
    adopt_synced_state(&here.source, &anchor);
    let recorded = here
        .crdt
        .prover_root_at(here.source.last_materialized_frame());
    assert_eq!(recorded, Some(prover_root(here)), "{executes:?}");

    if executes == Executes::No {
        assert_eq!(here.source.last_materialized_frame(), 2);
        archive.store(&third);
        return archive.executes(&third, first, &at_third, due);
    }
    assert_eq!(
        here.source.last_materialized_frame(),
        3,
        "MOVED BACK: {executes:?}"
    );
    let (fourth, at_fourth) = archive.fourth(&third);
    archive.store(&fourth);
    if executes == Executes::After {
        return archive.executes(&fourth, then, &at_fourth, due);
    }
    assert!(
        here.source.prover_root_mismatch_detected(),
        "MISMATCH CLEARED: the tree lacks the frame at the cursor"
    );
    let next = (&fourth, then, &at_fourth);
    archive.reconciles_and_executes(next, due).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_state_is_adopted_where_no_frame_executes_during_its_pull() {
    a_refused_state_meets(Executes::No).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_state_installed_over_an_executed_frame_is_not_adopted() {
    a_refused_state_meets(Executes::Before).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_state_a_frame_executed_on_is_not_adopted() {
    a_refused_state_meets(Executes::After).await;
}

/// A pull is pinned to every root its anchor commits: a peer whose tree has
/// another phase 1 or phase 3 installs nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_loops_pull_is_pinned_to_every_root_its_anchor_commits() {
    let archive = Diverged::new();
    let (third, _) = archive.third();
    archive.store(&third);
    let addr = serve_tree(&archive.peer).await;
    let before = executed(&archive.here);
    for index in [0, 2] {
        let mut anchor = RegistrySyncAnchor::capture(archive.here.clock.as_ref(), None);
        anchor.aux[index] = vec![0x5a; 32];
        assert!(
            !pull(&addr, &archive.here, &anchor).await,
            "PIN DROPPED: phase {} of the peer is not what the header commits",
            index + 1
        );
        assert_eq!(executed(&archive.here), before, "something was installed");
    }
}

/// The start of a pull toward a refused proposal's state is logged with the
/// proposal's frame, how long ago it was refused and the root. One that
/// follows a header finalized since is not such a pull.
#[test]
fn the_pull_of_a_refused_state_says_what_it_pulls() {
    let anchor = |root: u8| RegistrySyncAnchor {
        root: vec![root; 32],
        cursor: None,
        synced: Some(4),
        aux: Vec::new(),
    };
    let due = DueForkTarget {
        target: ForkTarget {
            root: vec![7; 32],
            frame: 4,
        },
        age: FORK_TARGET_AGE,
        finalized: 4,
        declarers: 2,
    };
    let captured = crate::util::log_capture::Capture::default();
    let _guard = captured.install();
    log_fork_pull(11, &due, &anchor(8));
    log_fork_pull(12, &due, &anchor(7));
    let lines = captured.lines_with("pulling the prover root of a refused GLOBAL proposal");
    assert_eq!(lines.len(), 1, "PULL UNLOGGED OR MISNAMED: {lines:?}");
    for field in [
        "INFO",
        "registry_sync=12",
        "frame=5",
        "age_secs=60",
        "highest_finalized=4",
        "declarers=2",
        &hex::encode([7; 32]),
    ] {
        assert!(lines[0].contains(field), "{field}: {}", lines[0]);
    }
}

/// GLOBAL halted, and two leaders each declare a state of their own. The pull
/// loop takes them in turn: the one it chose last cycle may have no peer that
/// serves it.
#[test]
fn the_pull_loop_takes_the_declared_states_in_turn() {
    let archive = Diverged::new();
    let source = &archive.peer.source;
    let now = Instant::now();
    for (leader, ago) in [(1, SECOND * 2), (2, SECOND)] {
        let state = ForkTarget {
            root: vec![leader; 32],
            frame: 9,
        };
        source.note_declared_state_at(
            DeclaredState::refused(state, Some([leader; 32])),
            now.checked_sub(LONE_FORK_TARGET_AGE + ago).unwrap(),
        );
    }
    let pulls = [(); 3].map(|()| match prover_tree_pull(Some(source), true) {
        ProverTreePull::Pull {
            fork: Some(due), ..
        } => due.target.root[0],
        other => panic!("SETUP: {other:?}"),
    });
    assert_eq!(pulls, [1, 2, 1], "ONE STATE ONLY: the other has no turn");
}

/// The wait for a state one leader alone declares lasts up to an hour. The log
/// says at its start and every five minutes who declares it, whether another
/// leader contradicts it, and how long it still lasts.
#[test]
fn the_wait_for_a_lone_leaders_state_says_for_whom_and_how_long() {
    let archive = Diverged::new();
    let source = &archive.peer.source;
    let start = Instant::now();
    let state = |byte: u8| ForkTarget {
        root: vec![byte; 32],
        frame: 9,
    };
    let captured = crate::util::log_capture::Capture::default();
    let _guard = captured.install();
    let leader = format!("leader=\"{}\"", hex::encode([1; 32]));
    let has = |line: &String, fields: &[&str]| {
        for field in fields {
            assert!(line.contains(field), "{field}: {line}");
        }
    };

    source.note_declared_state_at(DeclaredState::refused(state(7), Some([1; 32])), start);
    let held = captured.lines_with("prover root is held back");
    assert_eq!(held.len(), 1);
    assert!(held[0].contains(&leader), "WHO: at the start: {}", held[0]);
    has(&held[0], &["contested=false", "left_secs=600"]);

    let checks = |secs: std::ops::Range<u32>| {
        for at in secs.step_by(5) {
            source.take_fork_target_wake(start + SECOND * at);
        }
        captured.lines_with("waiting to pull the prover root one leader alone declares")
    };
    assert_eq!(checks(0..60).len(), 0, "a second leader may still come");
    let lines = checks(60..400);
    assert_eq!(lines.len(), 2, "UNBOUNDED OR SILENT: {lines:?}");
    let root = hex::encode([7; 32]);
    has(
        &lines[0],
        &["contested=false", "waited_secs=60", "left_secs=540"],
    );
    has(&lines[0], &["frame=10", &leader, &root]);
    has(&lines[1], &["contested=false", "left_secs=240"]);

    source.note_declared_state_at(
        DeclaredState::agreed(state(3), Some([2; 32])),
        start + SECOND * 400,
    );
    let lines = checks(400..700);
    assert_eq!(lines.len(), 3, "UNBOUNDED OR SILENT: {lines:?}");
    has(&lines[2], &["contested=true", "left_secs=2940", &leader]);
}

/// The wait for the prover tree says how long it lasts at most. One that ends
/// as its pull is refused says what to compare once the refused frames have
/// executed: the prover root, and the shard grid, which can differ under a
/// matching root.
#[test]
fn a_refused_wait_names_the_shard_grid_line_to_compare() {
    let archive = Diverged::new();
    let source = &archive.here.source;
    let (third, _) = archive.third();
    let captured = crate::util::log_capture::Capture::default();
    let _guard = captured.install();
    assert!(source.awaits_reconcile_at(&third, Instant::now()), "SETUP");
    source.end_refused_reconcile_wait(3, "frame 3 stages a split");
    let ended = captured.lines_with("no longer waits for the prover tree: the pull is refused");
    assert_eq!(ended.len(), 1, "SETUP: {ended:?}");
    for field in [
        "prover root still differs",
        "`local shard grid`",
        "quil_digest",
    ] {
        assert!(ended[0].contains(field), "NO GRID: {field}: {}", ended[0]);
    }
    let began = captured.lines_with("GLOBAL execution waits for the prover tree");
    assert_eq!(began.len(), 1);
    let limit = format!("wait_at_most_secs={}", FIRST_RECONCILE_WAIT.as_secs());
    assert!(began[0].contains(&limit), "{}", began[0]);
}
