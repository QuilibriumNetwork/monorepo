//! The turns follow a node's replay demand within its archives' shares
//! ([`State::sizing`], [`ArchiveShare`]).

use std::collections::HashMap;
use std::sync::atomic::AtomicU64;

use quil_types::error::Result;
use quil_types::proto::global::AppShardFrame;

use super::*;
use crate::app_handoff::SealedStateMismatch;
use crate::prover_tree_syncer::{
    recover_in_turns, ProverTreeSyncer, ReanchorAttempt, ShardRecoveryProgress, ShardRecoveryTarget,
};

/// A many-seat node: seats whose shards each produce a frame every
/// [`FRAME_EVERY`], [`GAP`] frames behind at first, each archive read of a
/// frame taking [`FETCH`] in the turn and its replay [`LOCAL`] lent out.
const SEATS: u32 = 140;
const GAP: u64 = 30;
const FRAME_EVERY: Duration = Duration::from_secs(11);
const FETCH: Duration = Duration::from_millis(250);
const LOCAL: Duration = Duration::from_millis(125);
const BATCH: u64 = 32;
const ARCHIVES: u64 = 4;

/// How an archive's answers vary from [`FETCH`].
#[derive(Clone, Copy)]
struct Latency {
    /// What a connection costs before its first request, when the seat's
    /// last one to the archive is idle past [`IDLE`].
    dial: Duration,
    /// One read in this many takes [`TAIL`] times as long; 0: none.
    tail_in: u64,
}

const STEADY: Latency = Latency {
    dial: Duration::ZERO,
    tail_in: 0,
};
const IDLE: Duration = Duration::from_secs(60);
const TAIL: u32 = 4;

impl Latency {
    /// The answer time of `seat`'s read of frame `number`.
    fn answer(self, seat: u32, number: u64) -> Duration {
        // SplitMix64's finalizer: the same reads are slow in every run.
        let mut x = (u64::from(seat) << 32 | number).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        if x.is_multiple_of(self.tail_in) {
            FETCH * TAIL
        } else {
            FETCH
        }
    }
}

fn leaked(least: usize) -> &'static RecoveryTurns {
    let turns: &'static RecoveryTurns = Box::leak(Box::new(RecoveryTurns::new(least)));
    // Lent replays as on a 16-core node, whatever runs the test.
    turns.lock().cores = Some(16);
    turns
}

fn shard(seat: u32) -> Vec<u8> {
    let mut filter = vec![0; 32];
    filter[..4].copy_from_slice(&seat.to_be_bytes());
    filter
}

/// `seat`'s frames since `start`, its shard's tip at `now`, staggered over
/// the seats.
fn produced(seat: u32, start: Instant, now: Instant) -> u64 {
    let offset = FRAME_EVERY * seat / SEATS;
    (now.saturating_duration_since(start) + offset).as_millis() as u64
        / FRAME_EVERY.as_millis() as u64
}

fn tip(seat: u32, start: Instant, now: Instant) -> u64 {
    1_000 + produced(seat, start, now)
}

/// When `seat`'s shard next produces a frame after `now`.
fn next_frame(seat: u32, start: Instant, now: Instant) -> Instant {
    let offset = FRAME_EVERY * seat / SEATS;
    let frames = produced(seat, start, now) + 1;
    start + FRAME_EVERY * frames as u32 - offset
}

/// A seat replaying while it trails its shard: a batch of up to [`BATCH`]
/// frames per turn, to the tip seen as the turn began, and queued again in
/// its place while still behind.
async fn replaying(
    turns: &'static RecoveryTurns,
    seat: u32,
    start: Instant,
    materialized: Arc<AtomicU64>,
    latency: Latency,
) {
    let mut used: HashMap<u64, Instant> = HashMap::new();
    let (filter, execution) = (shard(seat), SharedWorkerExecution::default());
    let mut ticket = None;
    loop {
        let mut at = materialized.load(Ordering::Relaxed);
        if at >= tip(seat, start, Instant::now()) {
            tokio::time::sleep_until(next_frame(seat, start, Instant::now())).await;
            continue;
        }
        let turn = turns
            .acquire(Claim {
                core: seat,
                filter: filter.clone(),
                kind: RecoveryKind::Replay,
                execution: execution.clone(),
                ticket,
            })
            .await;
        let (from, archive_tip) = (at, tip(seat, start, Instant::now()));
        let mut fetched = Duration::ZERO;
        while at < archive_tip.min(from + BATCH) {
            let (archive, began) = (at % ARCHIVES, Instant::now());
            let mut read = reading(turns, &format!("archive-{archive}"));
            if used.get(&archive).is_none_or(|last| last.elapsed() >= IDLE) {
                tokio::time::sleep(latency.dial).await;
            }
            read.asked();
            tokio::time::sleep(latency.answer(seat, at)).await;
            read.answered();
            used.insert(archive, Instant::now());
            fetched += began.elapsed();
            lent_during(Some(&turn), tokio::time::sleep(LOCAL)).await;
            at += 1;
            materialized.store(at, Ordering::Relaxed);
        }
        turn.replayed(at - from, fetched, Some(archive_tip));
        ticket = (at < tip(seat, start, Instant::now())).then(|| turn.ticket());
        drop(turn);
    }
}

/// Run the node for an hour, its archives answering as `latency`, and
/// assert that its queue emptied and no seat trails, or fail with `tag`.
async fn drains_within_an_hour(latency: Latency, tag: &str) {
    let turns = leaked(RECOVERY_TURNS);
    let start = Instant::now();
    let seats: Vec<Arc<AtomicU64>> = (0..SEATS)
        .map(|seat| Arc::new(AtomicU64::new(tip(seat, start, start) - GAP)))
        .collect();
    let tasks: Vec<_> = seats
        .iter()
        .zip(0..)
        .map(|(materialized, seat)| {
            tokio::spawn(replaying(turns, seat, start, materialized.clone(), latency))
        })
        .collect();
    let (mut drained, mut most) = (None, 0);
    while start.elapsed() < Duration::from_secs(60 * 60) {
        tokio::time::sleep(Duration::from_secs(1)).await;
        most = most.max(turns.turns_now());
        if drained.is_none() && turns.waiting() == 0 {
            drained = Some(start.elapsed());
        }
    }
    let now = Instant::now();
    let gap = seats
        .iter()
        .zip(0..)
        .map(|(materialized, seat)| {
            tip(seat, start, now).saturating_sub(materialized.load(Ordering::Relaxed))
        })
        .max()
        .unwrap_or_default();
    let (waiting, turns_now) = (turns.waiting(), turns.turns_now());
    for task in tasks {
        task.abort();
    }
    assert!(
        drained.is_some() && gap <= 2,
        "{tag}: after an hour {waiting} of {SEATS} seats wait for {turns_now} turns \
         (most {most}), the queue never emptied (first empty: {drained:?}) and the largest gap is \
         {gap} frames"
    );
    assert!(
        most <= MAX_RECOVERY_TURNS,
        "TAG-PAST-MOST: {most} turns at once"
    );
}

/// 140 seats 30 frames behind, whose shards each produce a frame every
/// 11 s, at 250 ms of archive reads per frame: two turns fetch 8 frames a
/// second of the 12.7 the shards produce, the queue stays full and the
/// gaps grow; turns sized to the seats replaying empty the queue within
/// the hour and keep every seat within a couple of frames of its shard.
#[tokio::test(start_paused = true)]
async fn a_many_seat_node_drains_its_replay_queue_within_an_hour() {
    drains_within_an_hour(STEADY, "TAG-NEVER-DRAINED").await;
}

/// The same with a latency tail, one read in 20 taking four times as long,
/// and a dial of two reads' time once a seat's connection was idle for
/// 60 s, as most are after a wait in the queue: neither is an overloaded
/// archive, so the shares hold and the queue still empties.
#[tokio::test(start_paused = true)]
async fn a_many_seat_node_drains_through_redials_and_a_latency_tail() {
    let latency = Latency {
        dial: FETCH * 2,
        tail_in: 20,
    };
    drains_within_an_hour(latency, "TAG-TAIL-NEVER-DRAINED").await;
}

/// Picks every archive but those it avoids; an address `<archive>/<n>` is
/// pinned to its archive.
#[derive(Default)]
struct Picks(Mutex<Vec<String>>);

impl Picks {
    fn avoids(&self, avoided: &[&str]) {
        *self.0.lock().unwrap() = avoided.iter().map(|addr| addr.to_string()).collect();
    }
}

impl ArchivePicker for Picks {
    fn takes(&self, endpoint: &str) -> bool {
        !self.0.lock().unwrap().iter().any(|addr| addr == endpoint)
    }
    fn archive(&self, endpoint: &str) -> Option<String> {
        endpoint.split_once('/').map(|(archive, _)| archive.into())
    }
}

/// A read of `addr`, picked by `picks`.
fn picked<'a>(turns: &'a RecoveryTurns, addr: &str, picks: &Arc<Picks>) -> ArchiveRead<'a> {
    let picker: Arc<dyn ArchivePicker> = picks.clone();
    turns.archive_read(addr, &picker)
}

fn reading<'a>(turns: &'a RecoveryTurns, addr: &str) -> ArchiveRead<'a> {
    picked(turns, addr, &Arc::default())
}

/// Replay demand for ten turns.
fn demand_ten(turns: &RecoveryTurns) {
    let mut state = turns.lock();
    let now = Instant::now();
    for seat in 0..2 * SEATS {
        state.demand.replaying(seat, now);
    }
    state.demand.rate = Some(1.0 / FRAME_EVERY.as_secs_f64());
    state.demand.fetch = Some(FETCH.as_secs_f64());
}

/// An archive's share at `now`.
fn share(turns: &RecoveryTurns, addr: &str) -> usize {
    let mut state = turns.lock();
    let now = Instant::now();
    state
        .archives
        .get_mut(addr)
        .map_or(ARCHIVE_SHARE, |archive| archive.share(now))
}

/// A read of `addr` answered `took` after its request.
async fn answered_in(turns: &RecoveryTurns, addr: &str, took: Duration) {
    let mut read = reading(turns, addr);
    read.asked();
    tokio::time::sleep(took).await;
    read.answered();
}

const QUICK: Duration = Duration::from_millis(100);
const SLOW: Duration = Duration::from_millis(300);

/// A failed read (a busy answer) halves an archive's share, as do four in a
/// row past twice its mean; the share never falls below one, and grows back
/// after a minute without a cut, up to two.
#[tokio::test(start_paused = true)]
async fn an_archive_that_fails_or_stays_slow_halves_its_share_and_regrows_in_a_clean_minute() {
    let turns = leaked(RECOVERY_TURNS);
    for _ in 0..BASELINE_READS {
        answered_in(turns, "a", QUICK).await;
    }
    assert_eq!(share(turns, "a"), 2, "TAG-CLEAN-READS-CUT");
    reading(turns, "a").failed();
    assert_eq!(share(turns, "a"), 1, "TAG-BUSY-KEPT-SHARE");
    reading(turns, "a").failed();
    assert_eq!(share(turns, "a"), 1, "TAG-BELOW-ONE");
    let picker: Arc<dyn ArchivePicker> = Arc::new(Picks::default());
    assert!(turns.archive_has_room("a", &picker), "TAG-BELOW-ONE");
    tokio::time::sleep(SHARE_REGROWS - Duration::from_secs(1)).await;
    assert_eq!(share(turns, "a"), 1, "TAG-EARLY-REGROWTH");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(share(turns, "a"), ARCHIVE_SHARE, "TAG-NO-REGROWTH");
    for _ in 0..4 {
        answered_in(turns, "a", SLOW).await;
    }
    assert_eq!(share(turns, "a"), 1, "TAG-SLOW-KEPT-SHARE");
}

/// What is no sign of an overloaded archive leaves its share whole: a slow
/// read between quick ones, a dial before the request, and a caller that
/// stops its read.
#[tokio::test(start_paused = true)]
async fn a_lone_slow_read_a_dial_and_a_stopped_caller_cut_no_share() {
    let turns = leaked(RECOVERY_TURNS);
    for _ in 0..BASELINE_READS {
        answered_in(turns, "a", QUICK).await;
    }
    for _ in 0..6 {
        answered_in(turns, "a", SLOW).await;
        answered_in(turns, "a", QUICK).await;
    }
    assert_eq!(share(turns, "a"), 2, "TAG-LONE-SLOW-READ-CUT");
    for _ in 0..6 {
        let mut read = reading(turns, "a");
        tokio::time::sleep(SLOW).await;
        read.asked();
        tokio::time::sleep(QUICK).await;
        read.answered();
    }
    assert_eq!(share(turns, "a"), 2, "TAG-DIAL-CUT");
    for _ in 0..6 {
        let mut read = reading(turns, "a");
        read.asked();
        tokio::time::sleep(QUICK / 2).await;
        read.given_up();
    }
    assert_eq!(share(turns, "a"), 2, "TAG-STOPPED-CALLER-CUT");
}

/// Demand for ten turns takes two per archive answering cleanly, at most
/// eight, and one whose read failed adds its cut share.
#[tokio::test(start_paused = true)]
async fn turns_grow_only_as_far_as_the_archives_shares_allow() {
    let turns = leaked(RECOVERY_TURNS);
    demand_ten(turns);
    let answered = |addr: &str| reading(turns, addr).answered();
    answered("a");
    assert_eq!(turns.turns_now(), 2, "TAG-PAST-SHARES: one archive");
    answered("b");
    answered("c");
    assert_eq!(turns.turns_now(), 6, "TAG-NOT-SCALED: three archives");
    reading(turns, "a").failed();
    assert_eq!(turns.turns_now(), 5, "TAG-PAST-SHARES: its cut share");
    for addr in ["d", "e", "f"] {
        answered(addr);
    }
    assert_eq!(
        turns.turns_now(),
        MAX_RECOVERY_TURNS,
        "TAG-NOT-SCALED: at most {MAX_RECOVERY_TURNS}"
    );
}

/// An archive the picker avoids, whatever for, adds no turns while it does,
/// though no read of it failed: its turns would read from the others. With
/// every archive avoided the least turns stay. One archive on two addresses
/// adds its share once, while either is picked.
#[tokio::test(start_paused = true)]
async fn an_avoided_archive_adds_no_turns() {
    let turns = leaked(RECOVERY_TURNS);
    demand_ten(turns);
    let picks = Arc::default();
    for addr in ["a", "b", "c/4", "c/6"] {
        picked(turns, addr, &picks).answered();
    }
    assert_eq!(turns.turns_now(), 6, "TAG-NOT-SCALED: three archives");
    for (avoided, expected) in [
        (&["b"][..], 4),
        (&["b", "c/4"], 4),
        (&["b", "c/4", "c/6"], 2),
        (&["a", "b", "c/4", "c/6"], 2),
        (&[], 6),
    ] {
        picks.avoids(avoided);
        let now_turns = {
            let mut state = turns.lock();
            state.observe(Instant::now());
            state.queue.turns
        };
        assert_eq!(
            now_turns, expected,
            "TAG-AVOIDED-ARCHIVE-ADDED-TURNS: {avoided:?} avoided"
        );
    }
}

/// A turn counts as one tree sync's however many it starts, until it ends.
#[tokio::test(start_paused = true)]
async fn a_turn_counts_once_for_all_its_tree_syncs() {
    let turns = leaked(RECOVERY_TURNS);
    let claim = Claim {
        core: 1,
        filter: shard(1),
        kind: RecoveryKind::Replay,
        execution: SharedWorkerExecution::default(),
        ticket: None,
    };
    let turn = turns.acquire(claim).await;
    assert!(turn.sync_tree() && turn.sync_tree());
    let counted = turns.lock().queue.tree_syncs;
    assert_eq!(counted, 1, "TAG-TURN-COUNTED-TWICE");
    drop(turn);
    let counted = turns.lock().queue.tree_syncs;
    assert_eq!(counted, 0, "TAG-COUNT-OUTLIVED-ITS-TURN");
}

/// Seats that wait past the demand window, and those holding their turns
/// that long, still count as replaying: the node goes on warning that its
/// turns cannot keep up, and takes more once its archives allow it.
#[tokio::test(start_paused = true)]
async fn seats_waiting_past_the_demand_window_still_count() {
    let turns = leaked(RECOVERY_TURNS);
    {
        let mut state = turns.lock();
        state.demand.rate = Some(1.0 / FRAME_EVERY.as_secs_f64());
        state.demand.fetch = Some(FETCH.as_secs_f64());
    }
    reading(turns, "a").answered();
    let tasks: Vec<_> = (0..SEATS)
        .map(|seat| {
            tokio::spawn(async move {
                let _turn = turns
                    .acquire(Claim {
                        core: seat,
                        filter: shard(seat),
                        kind: RecoveryKind::Replay,
                        execution: SharedWorkerExecution::default(),
                        ticket: None,
                    })
                    .await;
                std::future::pending::<()>().await;
            })
        })
        .collect();
    tokio::time::sleep(DEMAND_WINDOW + Duration::from_secs(5 * 60)).await;
    let (seats, warning) = {
        let mut state = turns.lock();
        (
            state.sizing(Instant::now()).seats,
            state.outgrowth.warned.is_some(),
        )
    };
    for addr in ["b", "c", "d"] {
        reading(turns, addr).answered();
    }
    let turns_now = turns.turns_now();
    for task in tasks {
        task.abort();
    }
    assert!(
        seats == SEATS as usize && warning && turns_now > RECOVERY_TURNS,
        "TAG-WAITERS-LAPSED: {seats} of {SEATS} seats count after 15 minutes' wait, warning \
         {warning}, {turns_now} turns"
    );
}

/// The turns past the least serve replays: of eight, installs hold one, as
/// they do of two while replays wait, even when no replay does. Cut back to
/// two while replays wait, one turn goes on to them.
#[test]
fn installs_take_no_added_turn_and_a_cut_leaves_replays_one() {
    let now = Instant::now();
    let install = Priority::default;
    let replay = || Priority {
        replay: true,
        ..Priority::default()
    };
    let mut queue = TurnQueue::new(RECOVERY_TURNS);
    assert!(queue.resize(MAX_RECOVERY_TURNS, MAX_LENT_TURNS).is_empty());
    for core in 0..8 {
        let _ = queue.take_or_queue(install(), core, now, core);
    }
    let granted = queue.resize(MAX_RECOVERY_TURNS, MAX_LENT_TURNS);
    assert!(
        granted.is_empty() && queue.installs == 1,
        "TAG-INSTALLS-TOOK-ADDED-TURNS: {} installs hold turns",
        queue.installs
    );
    let departing = Priority {
        departing: Arc::new(AtomicBool::new(true)),
        ..replay()
    };
    let _ = queue.take_or_queue(departing, 100, now, 100);
    for core in 8..18 {
        let _ = queue.take_or_queue(replay(), core, now, core);
    }
    let granted: Vec<u32> = queue
        .resize(MAX_RECOVERY_TURNS, MAX_LENT_TURNS)
        .into_iter()
        .map(|(core, _)| core)
        .collect();
    assert_eq!(granted, (8..15).collect::<Vec<_>>(), "TAG-REPLAYS-WAIT");
    assert!(queue.resize(RECOVERY_TURNS, MAX_LENT_TURNS).is_empty());
    let passed: Vec<Option<u32>> = granted.iter().map(|_| queue.pass()).collect();
    assert_eq!(passed[..6], [None; 6], "TAG-CUT-HANDED-ON");
    assert_eq!(passed[6], Some(15), "TAG-CUT-TOOK-THE-LAST-REPLAY-TURN");
}

/// With installs at their cap and only they and a departing seat's replay
/// waiting, the replay takes a free turn rather than leave it idle.
#[test]
fn a_departing_replay_takes_a_turn_capped_installs_may_not() {
    let now = Instant::now();
    let mut queue = TurnQueue::new(RECOVERY_TURNS);
    queue.resize(4, MAX_LENT_TURNS);
    for core in 0..3 {
        let _ = queue.take_or_queue(Priority::default(), core, now, core);
    }
    let departing = Priority {
        departing: Arc::new(AtomicBool::new(true)),
        replay: true,
        ..Priority::default()
    };
    let _ = queue.take_or_queue(departing, 3, now, 3);
    let granted: Vec<u32> = queue
        .resize(4, MAX_LENT_TURNS)
        .into_iter()
        .map(|(core, _)| core)
        .collect();
    assert_eq!(granted, vec![3], "TAG-IDLE-TURN");
    assert_eq!((queue.free, queue.installs), (2, 1), "TAG-IDLE-TURN");
}

/// Turns cut while held: free ones go first, then the next turns to end
/// go to nobody; added turns go to the waiters at once.
#[test]
fn a_cut_takes_free_turns_then_the_turns_that_end() {
    let now = Instant::now();
    let replay = || Priority {
        replay: true,
        ..Priority::default()
    };
    let mut queue = TurnQueue::new(5);
    for core in 0..3 {
        assert!(queue.take_or_queue(replay(), core, now, core).is_ok());
    }
    assert!(queue.resize(2, MAX_LENT_TURNS).is_empty());
    assert_eq!((queue.free, queue.owed), (0, 1), "TAG-CUT-NOT-OWED");
    for core in 3..5 {
        assert!(queue.take_or_queue(replay(), core, now, core).is_err());
    }
    assert_eq!(queue.pass(), None, "TAG-CUT-HANDED-ON");
    assert_eq!(queue.pass(), Some(3), "TAG-TURN-LOST");
    let added = queue.resize(4, MAX_LENT_TURNS);
    assert_eq!(
        added.into_iter().map(|(core, _)| core).collect::<Vec<_>>(),
        vec![4],
        "TAG-ADDED-NOT-GRANTED"
    );
    assert_eq!(queue.free, 1);
}

/// Replaying seats whose shards produce more frames a second than the most
/// turns fetch warn once that lasts a minute, at most every ten minutes,
/// and say when it ends.
#[test]
fn replay_demand_past_the_most_turns_warns_until_it_falls() {
    let turns = leaked(RECOVERY_TURNS);
    let mut state = turns.lock();
    let start = Instant::now();
    state
        .archives
        .insert("a".to_string(), ArchiveShare::new(start));
    for seat in 0..SEATS {
        state.demand.replaying(seat, start);
    }
    state.demand.rate = Some(1.0 / FRAME_EVERY.as_secs_f64());
    state.demand.fetch = Some(FETCH.as_secs_f64());
    assert_eq!(state.observe(start).outgrowth, None, "TAG-WARNED-EARLY");
    let warned = state.observe(start + OUTGROWN_AFTER).outgrowth;
    assert!(
        matches!(warned, Some((OutgrowthLog::Outgrown { .. }, sizing)) if sizing.turns == 2),
        "TAG-NOT-WARNED: {warned:?}"
    );
    assert_eq!(
        state
            .observe(start + OUTGROWN_AFTER + Duration::from_secs(1))
            .outgrowth,
        None,
        "TAG-REPEATED"
    );
    let ended = state.observe(start + DEMAND_WINDOW).outgrowth;
    assert!(
        matches!(ended, Some((OutgrowthLog::Ended { .. }, _))),
        "TAG-NEVER-ENDED: {ended:?}"
    );
}

/// How long each tree sync of [`Syncing`] holds its turn.
const TREE: Duration = Duration::from_secs(5 * 60);

/// What brings a [`Syncing`] worker to a tree sync.
#[derive(Clone, Copy, PartialEq)]
enum Reason {
    /// It owes a re-anchor.
    Reanchor,
    /// It installs its predecessor's sealed state.
    Sealed,
    /// The shard's first frame does not apply to its state.
    PreState,
    /// Its engine asks for an install over its lineage only once queued.
    Lineage,
    /// It holds no lineage, and its re-anchor is no longer owed.
    NotOwed,
}

/// A worker whose recovery syncs its shard's trees at frame 505 for
/// `reason`, and the archive it reads.
struct Syncing {
    filter: Vec<u8>,
    reason: Reason,
    /// How often it was asked whether it installs over its lineage.
    asked: AtomicU64,
    execution: SharedWorkerExecution,
    synced: AtomicBool,
    /// Tree syncs of all the test's workers under way, and the most at once.
    syncs: Arc<Mutex<(usize, usize)>>,
}

impl Syncing {
    fn frame(&self, number: u64) -> AppShardFrame {
        AppShardFrame {
            header: Some(quil_types::proto::global::FrameHeader {
                address: self.filter.clone(),
                frame_number: number,
                state_roots: vec![vec![7; 32]; 4],
                public_key_signature_bls48581: Some(
                    quil_types::proto::keys::Bls48581AggregateSignature {
                        signature: vec![1],
                        ..Default::default()
                    },
                ),
                ..Default::default()
            }),
            ..Default::default()
        }
    }
}

#[async_trait::async_trait]
impl ProverTreeSyncer for Syncing {
    async fn sync_prover_tree(&self, _: &[Vec<u8>]) -> Result<bool> {
        unreachable!()
    }
    async fn get_app_shard_frame(&self, _: &[u8], number: u64) -> Result<Option<AppShardFrame>> {
        Ok(Some(self.frame(if number == 0 { 505 } else { number })))
    }
    async fn sync_shard_tree(&self, _: &[u8], _: &[Vec<u8>]) -> Result<bool> {
        {
            let mut syncs = self.syncs.lock().unwrap();
            syncs.0 += 1;
            syncs.1 = syncs.1.max(syncs.0);
        }
        tokio::time::sleep(TREE).await;
        self.syncs.lock().unwrap().0 -= 1;
        self.synced.store(true, Ordering::Relaxed);
        Ok(true)
    }
}

#[async_trait::async_trait]
impl ShardRecoveryTarget for Syncing {
    fn materialized(&self) -> u64 {
        match self.reason {
            Reason::PreState => 0,
            _ => 505,
        }
    }
    async fn replay(&self, _: AppShardFrame, _: Vec<AppShardFrame>) -> Result<u64> {
        assert!(self.reason == Reason::PreState, "its trees are synced");
        Err(quil_types::error::QuilError::ExecutionUnavailable(
            crate::app_engine::REPLAY_PRE_STATE_MISMATCH.into(),
        ))
    }
    async fn validate(&self, _: AppShardFrame, _: Option<AppShardFrame>) -> Result<bool> {
        Ok(true)
    }
    async fn install(&self, _: AppShardFrame, _: Option<AppShardFrame>) -> Result<()> {
        Ok(())
    }
    fn inherited(&self) {
        unreachable!("its trees are synced pinned")
    }
    async fn committed_tip(&self) -> Option<u64> {
        Some(505)
    }
    async fn reanchor_fence(&self) -> ReanchorAttempt {
        // As the engine does, until an attempt hands its turn back.
        self.execution.set_reanchor_armed(false);
        match self.reason {
            Reason::Reanchor => ReanchorAttempt::Take(505),
            _ => ReanchorAttempt::NotOwed,
        }
    }
    fn reanchor_yielded(&self) {
        self.execution.reanchor_yielded();
    }
    async fn installs_over_lineage(&self) -> Option<&'static str> {
        // Asked twice before a recovery queues, then once its turn is granted.
        let queued = self.asked.fetch_add(1, Ordering::Relaxed) >= 2;
        (self.reason == Reason::Lineage && queued).then_some("the session changed")
    }
    async fn sealed_state_mismatch(&self) -> Option<SealedStateMismatch> {
        (self.reason == Reason::Sealed && !self.synced.load(Ordering::Relaxed)).then_some(
            SealedStateMismatch {
                generation: 12,
                frame: 505,
                local_roots: [[1; 32]; 4],
                sealed_roots: [[7; 32]; 4],
            },
        )
    }
}

/// Six workers that sync their trees for `reason` on a node with
/// eight turns of which a checkpoint install holds one throughout: at most
/// two trees are synced at once, the install's included, replays get the
/// other turns at once, and the install keeps none of the six from its turn.
async fn tree_syncs_leave_the_added_turns_to_replays(
    reason: Reason,
    [over, idle, starved]: [&str; 3],
) {
    const WORKERS: u32 = 6;
    let turns = leaked(RECOVERY_TURNS);
    demand_ten(turns);
    for addr in ["a", "b", "c", "d"] {
        reading(turns, addr).answered();
    }
    let claim = |core, kind| Claim {
        core,
        filter: shard(core),
        kind,
        execution: SharedWorkerExecution::default(),
        ticket: None,
    };
    let install = turns.acquire(claim(100, RecoveryKind::Install)).await;
    let syncs = Arc::new(Mutex::new((0, 0)));
    let workers: Vec<_> = (0..WORKERS)
        .map(|core| {
            let syncs = syncs.clone();
            tokio::spawn(async move {
                let execution = SharedWorkerExecution::default();
                let armed = matches!(reason, Reason::Reanchor | Reason::NotOwed);
                execution.set_reanchor_armed(armed);
                let worker = Syncing {
                    filter: shard(core),
                    reason,
                    asked: AtomicU64::new(0),
                    execution: execution.clone(),
                    synced: AtomicBool::new(false),
                    syncs,
                };
                let local = (reason != Reason::NotOwed).then(|| worker.frame(505));
                recover_in_turns(
                    turns,
                    &worker,
                    &worker.filter,
                    core,
                    &worker,
                    &execution,
                    || Ok(local.clone()),
                    |_| false,
                )
                .await
            })
        })
        .collect();
    tokio::time::sleep(QUICK).await;
    let most = syncs.lock().unwrap().1;
    assert!(most <= 1, "{over}: {most} trees synced beside an install");
    let mut replays = Vec::new();
    for core in 200..205 {
        let replay = turns.acquire(claim(core, RecoveryKind::Replay));
        let Ok(turn) = tokio::time::timeout(QUICK, replay).await else {
            panic!("{idle}: {} of 5 replays got a turn", replays.len());
        };
        replays.push(turn);
    }
    drop(replays);
    // Those that come back as installs wait behind it, as installs do.
    let install = (!matches!(reason, Reason::Lineage | Reason::NotOwed)).then_some(install);
    let done = async {
        for worker in workers {
            let outcome = worker.await.unwrap().unwrap();
            assert!(
                matches!(
                    outcome,
                    ShardRecoveryProgress::Anchored { frame: 505 }
                        | ShardRecoveryProgress::SealedStateInstalled { frame: 505 }
                ),
                "{starved}: {outcome:?}"
            );
        }
    };
    assert!(
        tokio::time::timeout(TREE * (WORKERS + 1), done)
            .await
            .is_ok(),
        "{starved}: waiting for a tree sync"
    );
    let most = syncs.lock().unwrap().1 + usize::from(install.is_some());
    assert!(
        most <= 2,
        "{over}: {most} trees synced or installed at once"
    );
    drop(install);
}

/// An owed re-anchor is ranked first, past installs, but holds its turn as
/// long as one: however many a fence leaves at once, they take no turn added
/// for replays.
#[tokio::test(start_paused = true)]
async fn reanchors_take_no_added_turn_and_wait_behind_no_install() {
    let tags = [
        "TAG-REANCHORS-TOOK-ADDED-TURNS",
        "TAG-REPLAYS-WAIT",
        "TAG-REANCHOR-STARVED",
    ];
    tree_syncs_leave_the_added_turns_to_replays(Reason::Reanchor, tags).await;
}

/// A worker that holds frames of its shard claims a replay's turn, and may
/// find its predecessor's sealed state to install with it.
#[tokio::test(start_paused = true)]
async fn sealed_state_installs_take_no_added_turn_and_wait_behind_no_install() {
    let tags = [
        "TAG-SEALED-TOOK-ADDED-TURNS",
        "TAG-REPLAYS-WAIT",
        "TAG-SEALED-STARVED",
    ];
    tree_syncs_leave_the_added_turns_to_replays(Reason::Sealed, tags).await;
}

/// A replay may find that the shard's first frame does not apply to its
/// worker's state, and syncs the checkpoint with the turn it holds.
#[tokio::test(start_paused = true)]
async fn a_replay_turned_checkpoint_sync_takes_no_added_turn() {
    let tags = [
        "TAG-PRE-STATE-TOOK-ADDED-TURNS",
        "TAG-REPLAYS-WAIT",
        "TAG-PRE-STATE-STARVED",
    ];
    tree_syncs_leave_the_added_turns_to_replays(Reason::PreState, tags).await;
}

/// An engine may ask for an install over its lineage while its claim of a
/// replay's turn is queued.
#[tokio::test(start_paused = true)]
async fn an_install_asked_for_while_queued_takes_no_added_turn() {
    let tags = [
        "TAG-LINEAGE-TOOK-ADDED-TURNS",
        "TAG-REPLAYS-WAIT",
        "TAG-LINEAGE-STARVED",
    ];
    tree_syncs_leave_the_added_turns_to_replays(Reason::Lineage, tags).await;
}

/// A turn granted for a re-anchor is no install's; with the re-anchor no
/// longer owed, its worker installs the checkpoint with it.
#[tokio::test(start_paused = true)]
async fn a_reanchor_no_longer_owed_takes_no_added_turn() {
    let tags = [
        "TAG-NOT-OWED-TOOK-ADDED-TURNS",
        "TAG-REPLAYS-WAIT",
        "TAG-NOT-OWED-STARVED",
    ];
    tree_syncs_leave_the_added_turns_to_replays(Reason::NotOwed, tags).await;
}
