//! A joining worker's seat prewarm ([`super::seat_prewarm`]) over an archive
//! that serves its predecessor session's frames.

use super::shield_hold_tests::{formed_batch_shield_with, half, rig, Proofs, Rig, REFUTED_PROOF};
use super::*;
use crate::admission_verify::AdmissionQueue;
use quil_execution::token_intrinsic::{constants::MINT_CLAIM_CITATION_LAG, global_commit};
use quil_lattice_ct::confidential::relation::membership::IDENTITY_BYTES;
use quil_types::proto::global::{
    message_request::Request, AppShardFrame, FrameHeader, MessageBundle, MessageRequest,
};

/// The GLOBAL frame from which a batch shield's output owner must be a
/// canonical identity: a frame anchored before it verifies the proof.
const G: u64 = 1_000;
/// The joiner's cursor, the frame of the predecessor's that carries a batch
/// shield, and the predecessor's last frame (as on the devnet).
const CURSOR: u64 = 210;
const SHIELDED: u64 = 234;
const SEALED: u64 = 242;

fn shielded_requests(rig: &Rig) -> Vec<MessageBundle> {
    let shield = formed_batch_shield_with(rig, [0xff; IDENTITY_BYTES], REFUTED_PROOF);
    vec![MessageBundle {
        requests: vec![MessageRequest {
            timestamp: 0,
            request: Some(Request::TokenOperation(
                quil_types::proto::token::TokenOperation {
                    canonical_bytes: shield,
                },
            )),
        }],
        timestamp: 1,
    }]
}

/// An archive holding the predecessor's frames `CURSOR + 1..=SEALED` of the
/// rig's shard, frame `SHIELDED` carrying `requests` anchored at G - 1.
fn archive(rig: &mut Rig, requests: Vec<MessageBundle>) {
    let filter = rig.engine.filter.clone();
    let source: DeliveryFrameSource = Arc::new(move |asked: Vec<u8>, number: u64| {
        let frame =
            (asked == filter && (CURSOR + 1..=SEALED).contains(&number)).then(|| AppShardFrame {
                header: Some(FrameHeader {
                    address: asked.clone(),
                    frame_number: number,
                    global_frame_number: G - 1,
                    ..Default::default()
                }),
                requests: if number == SHIELDED {
                    requests.clone()
                } else {
                    Vec::new()
                },
                ..Default::default()
            });
        Box::pin(async move { frame })
    });
    rig.engine.delivery_frame_source = Some(source);
    rig.engine.last_materialized_frame = CURSOR;
}

/// The start refusal of a worker the closing session `generation`'s
/// successor seats (`seats`), or one it does not.
fn seat(rig: &mut Rig, generation: u64, wait: SessionWait) {
    rig.engine.start_context = StartContext {
        generation: Some(generation),
        members: Some(3),
        not_seated: Some(NotSeated {
            allocations: vec![quil_types::consensus::EffectiveStatus::Active],
            global_frame: G + MINT_CLAIM_CITATION_LAG,
            release: None,
            join_wait: None,
            session_wait: Some(wait),
        }),
        ..StartContext::default()
    };
}

fn sealed(seats: bool) -> SessionWait {
    SessionWait::Seal {
        fence_frame: G + MINT_CLAIM_CITATION_LAG + 8,
        seats,
    }
}

/// A joiner replaying its predecessor session's frames waits for each
/// confidential operation's verdict before it executes the frame carrying it
/// (`defer_for_proof_verification`); one that never received the submission
/// verified it only then, 179 s for one batch shield while its 3-member
/// committee, needing every vote, produced nothing (release-candidate
/// devnet). From the moment its seat shows, the joiner fetches those frames
/// from an archive and verifies their proofs at each frame's own anchor, so
/// the replay finds the verdict cached and waits for nothing.
#[tokio::test]
async fn a_joiner_prewarms_its_predecessors_proofs_before_its_replay_asks() {
    let mut rig = rig(half(false), Proofs::Refuting);
    let exec = rig.engine.execution_engine.clone().unwrap();
    let requests = shielded_requests(&rig);
    archive(&mut rig, requests.clone());
    global_commit::set_canonical_owner_frame_for_thread(Some(G));
    global_commit::set_batch_shield_frame_for_thread(Some(0));
    quil_types::consensus::note_frame_time_head(G + MINT_CLAIM_CITATION_LAG);
    assert!(
        rig.engine
            .defer_for_proof_verification(&exec, &requests, SHIELDED, Some(G - 1))
            .is_some(),
        "setup: the replay of the shielded frame waits for its proof"
    );
    // Verified on this thread, where the owner gate is set.
    let queue = AdmissionQueue::new(256, 64 << 20, false);
    seat(&mut rig, 2, sealed(true));
    rig.engine
        .step_seat_prewarm(false, &queue, std::time::Instant::now());
    rig.engine.seat_prewarm.settle().await;
    let fetched = rig.engine.seat_prewarm.fetched().unwrap_or_default();
    while queue.run_one() {}
    let waits = rig
        .engine
        .defer_for_proof_verification(&exec, &requests, SHIELDED, Some(G - 1));
    global_commit::set_canonical_owner_frame_for_thread(None);
    global_commit::set_batch_shield_frame_for_thread(None);
    assert!(
        waits.is_none(),
        "TAG-REPLAY-WAITS: a joiner seated {} frames behind its predecessor's seal replays a \
         frame waiting for a proof its seat prewarm did not verify (fetched {fetched:?})",
        SEALED - CURSOR
    );
    assert_eq!(
        (fetched.frames, fetched.submissions, fetched.queued),
        (SEALED - CURSOR, 1, 1),
        "the prewarm reads the predecessor's frames past the cursor up to the archive's tip"
    );
}

/// A prewarm begins when the seat shows, goes on while the worker waits for
/// its replay, and ends, dropping what it still queued, once the session
/// starts or the seat goes; a later session's seat begins it afresh.
#[tokio::test]
async fn a_seat_prewarm_ends_when_the_session_starts_or_the_seat_goes() {
    let mut rig = rig(half(false), Proofs::Refuting);
    let requests = shielded_requests(&rig);
    archive(&mut rig, requests);
    let queue = AdmissionQueue::new(256, 64 << 20, false);
    let now = std::time::Instant::now();
    seat(&mut rig, 2, sealed(true));
    rig.engine.step_seat_prewarm(false, &queue, now);
    assert!(
        rig.engine.seat_prewarm.running(),
        "TAG-NOT-BEGUN: a worker whose seat showed began no prewarm"
    );
    rig.engine.seat_prewarm.settle().await;
    assert_eq!(
        queue.proof_load().2,
        1,
        "the shielded frame's bundle is queued"
    );
    rig.engine.start_context = StartContext::default();
    rig.engine.step_seat_prewarm(false, &queue, now);
    assert!(
        rig.engine.seat_prewarm.running(),
        "a worker refused while it replays keeps its prewarm"
    );
    rig.engine.step_seat_prewarm(true, &queue, now);
    assert!(
        !rig.engine.seat_prewarm.running() && queue.proof_load().2 == 0,
        "TAG-NOT-ENDED: a prewarm outlived its session's start or kept its submissions queued"
    );
    seat(&mut rig, 3, sealed(true));
    rig.engine.step_seat_prewarm(false, &queue, now);
    rig.engine.seat_prewarm.settle().await;
    assert!(rig.engine.seat_prewarm.running() && queue.proof_load().2 == 1);
    seat(&mut rig, 3, SessionWait::Boundary { frame: G });
    rig.engine.step_seat_prewarm(false, &queue, now);
    assert!(
        !rig.engine.seat_prewarm.running() && queue.proof_load().2 == 0,
        "TAG-SEAT-GONE-KEPT: a prewarm outlived its seat or kept its submissions queued"
    );
}

/// The numbers of the frames asked of [`archive`]'s source, in order.
fn asked(rig: &mut Rig) -> Arc<std::sync::Mutex<Vec<u64>>> {
    let inner = rig.engine.delivery_frame_source.clone().unwrap();
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let numbers = asked.clone();
    let source: DeliveryFrameSource = Arc::new(move |filter: Vec<u8>, number: u64| {
        numbers.lock().unwrap().push(number);
        inner(filter, number)
    });
    rig.engine.delivery_frame_source = Some(source);
    asked
}

/// Store the shard's genesis frame, as a worker that saw the shard begin.
fn hold_genesis(rig: &Rig) {
    let genesis = AppShardFrame {
        header: Some(FrameHeader {
            address: rig.engine.filter.clone(),
            output: vec![0x10; 32],
            ..Default::default()
        }),
        ..Default::default()
    };
    rig.engine.commit_shard_clock_head(&genesis, 0).unwrap();
}

/// A joiner that holds nothing of the shard, or only a split child's genesis
/// without its state, installs a checkpoint and replays from there. Its
/// prewarm fetched from frame 1 meanwhile, spending its bound on frames never
/// replayed. It fetches nothing before the install, then starts right past
/// the checkpoint, at once.
#[tokio::test]
async fn a_seat_prewarm_before_a_checkpoint_install_starts_past_the_checkpoint() {
    for genesis in [false, true] {
        let mut rig = rig(half(false), Proofs::Refuting);
        archive(&mut rig, Vec::new());
        let asked = asked(&mut rig);
        rig.engine.last_materialized_frame = 0;
        if genesis {
            hold_genesis(&rig);
        }
        let queue = AdmissionQueue::new(256, 64 << 20, false);
        let now = std::time::Instant::now();
        seat(&mut rig, 2, sealed(true));
        rig.engine.step_seat_prewarm(false, &queue, now);
        assert!(rig.engine.seat_prewarm.running());
        rig.engine.seat_prewarm.settle().await;
        assert_eq!(
            asked.lock().unwrap().first(),
            None,
            "TAG-BEFORE-CHECKPOINT: a worker awaiting its checkpoint (holds a genesis: {genesis}) \
             fetched frames its replay never reaches"
        );
        // The recovery installed the checkpoint.
        rig.engine.last_materialized_frame = CURSOR;
        rig.engine.step_seat_prewarm(false, &queue, now);
        rig.engine.seat_prewarm.settle().await;
        assert_eq!(
            asked.lock().unwrap().first(),
            Some(&(CURSOR + 1)),
            "TAG-PAST-CHECKPOINT: the first fetch does not start past the installed checkpoint"
        );
    }
}

/// A worker at cursor 0 that holds the shard's genesis and its state replays
/// from frame 1: its prewarm starts there and waits for no install.
#[tokio::test]
async fn a_seat_prewarm_of_a_worker_replaying_from_genesis_starts_at_frame_one() {
    let mut rig = rig(half(false), Proofs::Refuting);
    archive(&mut rig, Vec::new());
    let asked = asked(&mut rig);
    rig.engine.last_materialized_frame = 0;
    hold_genesis(&rig);
    rig.engine
        .data_ready
        .store(true, std::sync::atomic::Ordering::Release);
    let queue = AdmissionQueue::new(256, 64 << 20, false);
    seat(&mut rig, 2, sealed(true));
    rig.engine
        .step_seat_prewarm(false, &queue, std::time::Instant::now());
    rig.engine.seat_prewarm.settle().await;
    assert_eq!(
        asked.lock().unwrap().first(),
        Some(&1),
        "TAG-GENESIS-HELD: a worker that replays from genesis waits for a checkpoint it never installs"
    );
}

/// This worker's archive recovery waits for the proofs of the frame after
/// the cursor, as `replay_archive_frame_with` logs it (`logged`), or a wait
/// on a frame consensus just finalized (not logged).
fn recovery_waits(rig: &mut Rig, logged: bool) {
    let now = std::time::Instant::now();
    rig.engine.proof_wait = Some(ProofWait {
        frame: rig.engine.last_materialized_frame + 1,
        since: now,
        refused: None,
        logged: logged.then_some((now, ProofWaitPath::Replay)),
    });
}

/// A seated member catching up mid-session (a restarted one: verdicts live
/// in memory) replays its session's frames from an archive one at a time,
/// each queueing its own proofs only when reached, so every confidential
/// frame waits its whole verification in turn. Once its recovery's frame
/// waits for proofs, the frames past it are fetched and their proofs queued,
/// so the replay of a later one finds the verdict cached.
#[tokio::test]
async fn a_member_catching_up_prewarms_the_frames_past_the_one_its_recovery_waits_on() {
    let mut rig = rig(half(false), Proofs::Refuting);
    let exec = rig.engine.execution_engine.clone().unwrap();
    let requests = shielded_requests(&rig);
    archive(&mut rig, requests.clone());
    global_commit::set_canonical_owner_frame_for_thread(Some(G));
    global_commit::set_batch_shield_frame_for_thread(Some(0));
    quil_types::consensus::note_frame_time_head(G + MINT_CLAIM_CITATION_LAG);
    assert!(
        rig.engine
            .defer_for_proof_verification(&exec, &requests, SHIELDED, Some(G - 1))
            .is_some(),
        "setup: the replay of the shielded frame waits for its proof"
    );
    let queue = AdmissionQueue::new(256, 64 << 20, false);
    recovery_waits(&mut rig, true);
    rig.engine
        .step_catch_up_prewarm(&queue, std::time::Instant::now());
    rig.engine.seat_prewarm.settle().await;
    let fetched = rig.engine.seat_prewarm.fetched().unwrap_or_default();
    while queue.run_one() {}
    let waits = rig
        .engine
        .defer_for_proof_verification(&exec, &requests, SHIELDED, Some(G - 1));
    global_commit::set_canonical_owner_frame_for_thread(None);
    global_commit::set_batch_shield_frame_for_thread(None);
    assert!(
        waits.is_none(),
        "TAG-CATCH-UP-WAITS: a member whose recovery waits on frame {} replays frame {SHIELDED} \
         waiting for a proof nothing verified ahead (fetched {fetched:?})",
        CURSOR + 1
    );
    assert_eq!(
        (fetched.frames, fetched.submissions, fetched.queued),
        (SEALED - CURSOR - 1, 1, 1),
        "the prewarm reads the frames past the waiting one up to the archive's tip"
    );
}

/// A catch-up prewarm begins only on a wait an archive recovery logged, goes
/// on across a session start while the cursor trails what it fetched, ends,
/// dropping what it still queued, once the cursor passed it with no frame
/// waiting or past its bound, begins once per waiting frame, and gives way
/// to a seat.
#[tokio::test]
async fn a_catch_up_prewarm_runs_until_the_cursor_passes_what_it_fetched() {
    let mut rig = rig(half(false), Proofs::Refuting);
    let requests = shielded_requests(&rig);
    archive(&mut rig, requests);
    let queue = AdmissionQueue::new(256, 64 << 20, false);
    let now = std::time::Instant::now();
    recovery_waits(&mut rig, false);
    rig.engine.step_catch_up_prewarm(&queue, now);
    assert!(
        !rig.engine.seat_prewarm.running(),
        "TAG-CATCH-UP-LIVE: a wait on a frame consensus just finalized began a catch-up prewarm"
    );
    recovery_waits(&mut rig, true);
    rig.engine.step_catch_up_prewarm(&queue, now);
    assert_eq!(
        rig.engine.seat_prewarm.cause(),
        Some(seat_prewarm::Cause::CatchUp),
        "TAG-CATCH-UP-NOT-BEGUN: a member whose recovery waits for proofs began no catch-up prewarm"
    );
    rig.engine.seat_prewarm.settle().await;
    assert_eq!(
        queue.proof_load().2,
        1,
        "the shielded frame's bundle is queued"
    );
    rig.engine.step_seat_prewarm(true, &queue, now);
    assert!(
        rig.engine.seat_prewarm.running() && queue.proof_load().2 == 1,
        "TAG-CATCH-UP-START-ENDED: a session start ended a catch-up prewarm its replay still needs"
    );
    rig.engine.proof_wait = None;
    rig.engine.last_materialized_frame = SHIELDED - 1;
    rig.engine.step_catch_up_prewarm(&queue, now);
    assert!(
        rig.engine.seat_prewarm.running(),
        "a cursor trailing what the prewarm fetched keeps it"
    );
    rig.engine.last_materialized_frame = SEALED;
    rig.engine.step_catch_up_prewarm(&queue, now);
    assert!(
        !rig.engine.seat_prewarm.running() && queue.proof_load().2 == 0,
        "TAG-CATCH-UP-KEPT: a catch-up prewarm outlived its catch-up or kept its submissions queued"
    );
    rig.engine.last_materialized_frame = CURSOR + 1;
    recovery_waits(&mut rig, true);
    rig.engine.step_catch_up_prewarm(&queue, now);
    rig.engine.seat_prewarm.settle().await;
    rig.engine
        .step_catch_up_prewarm(&queue, now + seat_prewarm::MAX_LIFETIME);
    assert!(
        !rig.engine.seat_prewarm.running(),
        "a catch-up prewarm ends past its bound"
    );
    rig.engine
        .step_catch_up_prewarm(&queue, now + seat_prewarm::MAX_LIFETIME);
    assert!(
        !rig.engine.seat_prewarm.running(),
        "TAG-CATCH-UP-AGAIN: a wait that outlasted its catch-up prewarm began another for the same frame"
    );
    rig.engine.last_materialized_frame = CURSOR + 2;
    recovery_waits(&mut rig, true);
    rig.engine.step_catch_up_prewarm(&queue, now);
    assert!(
        rig.engine.seat_prewarm.running(),
        "a later waiting frame begins one"
    );
    seat(&mut rig, 2, sealed(true));
    rig.engine.step_seat_prewarm(false, &queue, now);
    assert_eq!(
        rig.engine.seat_prewarm.cause(),
        Some(seat_prewarm::Cause::Seat),
        "a seat replaces a catch-up prewarm"
    );
}
