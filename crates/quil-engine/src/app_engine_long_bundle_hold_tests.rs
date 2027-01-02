//! When a leader carries a long confidential bundle, one whose proof takes a
//! node minutes to verify. A member that has not verified it materializes no
//! frame past the one carrying it, so a bundle carried as soon as its leader
//! verified it stops the shard until a quorum did too.
//!
//! The first part uses only interfaces of the release base, so it shows the
//! early carry there.
use super::shield_hold_tests::{bundle, formed_batch_shield_with, half, rig, turn, Proofs, Rig};
use super::*;
use crate::admission_verify::{AdmissionJob, AdmissionQueue};
use quil_execution::manager::PreverifyCounts;
use quil_execution::token_intrinsic::global_commit::set_batch_shield_frame_for_thread;
use quil_lattice_ct::confidential::relation::membership::IDENTITY_BYTES;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// How long a leader holds a long bundle its committee is verifying, when
/// the committee can miss a member.
const HOLD: u64 = 150;
/// The same when every member's vote is needed.
const HOLD_NO_MARGIN: u64 = 300;
/// The age no verified long bundle is held past.
const BOUND: u64 = 600;
/// What separates two long bundles that arrived together.
const SPACING: u64 = 60;

/// A committee of `size` members on every shard of `rig`.
fn committee(rig: &Rig, size: u8) {
    let member = |n: u8| quil_types::consensus::ProverInfo {
        public_key: vec![n; 57],
        address: vec![n; 32],
        status: quil_types::consensus::ProverStatus::Active,
        kick_frame_number: 0,
        allocations: vec![],
        available_storage: 0,
        seniority: 0,
        delegate_address: vec![],
    };
    rig.registry.set_provers((1..=size).map(member).collect());
}

/// The key of submission `data` in the arrival clock and the queue.
fn key(data: &[u8]) -> [u8; 32] {
    crate::admission_verify::digest(&canonical_app_message(data))
}

/// Submit `data` to `rig`'s shard.
fn submit(rig: &mut Rig, data: &[u8]) {
    let before = rig.collector.total_pending();
    rig.engine.handle_prover_message(data);
    assert_eq!(
        rig.collector.total_pending(),
        before + 1,
        "setup: the bundle is collected"
    );
}

/// Set `data`'s arrival to `secs` seconds ago.
fn aged(rig: &Rig, data: &[u8], secs: u64) {
    rig.leader
        .routing_seen
        .lock()
        .unwrap()
        .get_mut(&key(data))
        .expect("setup: the arrival is stamped")
        .arrived = Instant::now()
        .checked_sub(Duration::from_secs(secs))
        .unwrap();
}

/// The submissions `rig`'s leader carries in its proposal at `rank`.
fn carried_at(rig: &Rig, rank: u64) -> Vec<[u8; 32]> {
    rig.leader.frame_requests.lock().unwrap().clear();
    turn(&rig.leader, rank);
    let proposed = rig.leader.frame_requests.lock().unwrap();
    assert_eq!(proposed.len(), 1, "setup: the leader proposed a frame");
    proposed
        .values()
        .flatten()
        .map(|bundle| {
            crate::admission_verify::digest(
                &crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).unwrap(),
            )
        })
        .collect()
}

/// A batch shield, told apart by `tail`, submitted to `rig`.
fn long_shield(rig: &mut Rig, tail: &[u8]) -> Vec<u8> {
    let data = bundle(vec![formed_batch_shield_with(
        rig,
        [5; IDENTITY_BYTES],
        tail,
    )]);
    submit(rig, &data);
    data
}

/// Verify `data` on this node, as its admission queue would.
fn verify(rig: &Rig, data: &[u8]) {
    let exec = rig.engine.execution_engine.as_ref().unwrap();
    let application = quil_execution::domains::QUIL_TOKEN.to_vec();
    let pair = vec![(application.clone(), data.to_vec())];
    exec.preverify_bundles(&pair);
    assert!(
        exec.verified_to_execute(&application, data),
        "setup: the bundle verified here"
    );
}

/// A leader that verified a long bundle 12 s after it arrived does not carry
/// it: its committee is still verifying it. It carries it once the bundle is
/// old enough for the committee to have verified it, and later when the
/// committee needs every vote.
#[tokio::test]
async fn a_long_bundle_waits_for_its_committee_not_only_its_leader() {
    set_batch_shield_frame_for_thread(Some(0));
    for (size, hold) in [(19, HOLD), (3, HOLD_NO_MARGIN)] {
        let mut rig = rig(half(false), Proofs::Accepting);
        committee(&rig, size);
        let data = long_shield(&mut rig, &[b'A', size]);
        verify(&rig, &data);
        aged(&rig, &data, 12);
        assert!(
            carried_at(&rig, 1).is_empty(),
            "EARLY CARRY: a long bundle was carried 12 s after it arrived, as soon as its leader \
             verified it: {size} members"
        );
        aged(&rig, &data, hold - 5);
        assert!(
            carried_at(&rig, 2).is_empty(),
            "EARLY CARRY: carried before {hold} s of age: {size} members"
        );
        aged(&rig, &data, hold + 1);
        assert_eq!(
            carried_at(&rig, 3),
            vec![key(&data)],
            "a verified long bundle was not carried at {hold} s of age: {size} members"
        );
    }
    set_batch_shield_frame_for_thread(None);
}

/// A long bundle the full verification queue refuses is held, never carried
/// unverified; from the age it could be carried at, it is offered ahead of
/// the arrivals, which a full queue still takes, and it stays collected.
#[tokio::test]
async fn a_long_bundle_the_queue_refuses_is_held_and_asked_for_first() {
    set_batch_shield_frame_for_thread(Some(0));
    let queue = crate::admission_verify::global();
    // Frames wait on every place of the queue and more, and none ends.
    let shut: AdmissionJob = Arc::new(|| -> PreverifyCounts {
        loop {
            std::thread::park();
        }
    });
    for n in 0..2 * crate::admission_verify::MAX_BUNDLES as u64 {
        let mut digest = [0xee; 32];
        digest[..8].copy_from_slice(&n.to_be_bytes());
        queue.offer(digest, 1, 1, shut.clone(), true);
    }
    let mut rig = rig(half(false), Proofs::Busy);
    committee(&rig, 19);
    let data = long_shield(&mut rig, b"REFUSED");
    assert!(
        !queue.pending(&key(&data)),
        "setup: the queue refused the arrival"
    );
    let mut rank = 0;
    for age in [12, HOLD - 5, HOLD + 1, BOUND - 5, BOUND + 1, 3 * BOUND] {
        rank += 1;
        aged(&rig, &data, age);
        assert!(
            carried_at(&rig, rank).is_empty(),
            "UNVERIFIED CARRY: a long bundle the verification queue refused was carried \
             unverified at {age} s of age"
        );
        assert_eq!(rig.collector.total_pending(), 1, "left out at {age} s");
        assert_eq!(
            queue.pending(&key(&data)),
            age > HOLD,
            "asked for ahead of the arrivals from {HOLD} s of age; now {age} s"
        );
    }
    set_batch_shield_frame_for_thread(None);
}

/// On a node of ten worker slots a proposal's budget covers a small batch
/// shield's least verification time, which one slot's budget does not: the
/// leader holds it for its committee, so it also offers it to the queue, and
/// carries it once it verified.
#[tokio::test]
async fn a_long_bundle_is_offered_whatever_the_worker_slots() {
    set_batch_shield_frame_for_thread(Some(0));
    let rig = rig(half(false), Proofs::AcceptingTen);
    committee(&rig, 19);
    let shield = |tail: &[u8]| {
        bundle(vec![formed_batch_shield_with(
            &rig,
            [5; IDENTITY_BYTES],
            tail,
        )])
    };
    // One of its size verified here, and quickly.
    verify(&rig, &shield(b"MEASURED"));
    let data = shield(b"COLLECTED");
    let manager = rig.engine.execution_engine.as_ref().unwrap();
    let application = quil_execution::domains::QUIL_TOKEN.to_vec();
    let pair = [(application, data.clone())];
    let floor = manager.unverified_confidential_operations(&pair)[0].floor_secs;
    let slot = quil_execution::ExecutionEngineManager::frame_verification_budget_secs();
    let budget = manager.token_verification_budget().unwrap();
    assert!(
        slot < floor && floor <= budget,
        "setup: {floor} s lies between one slot's {slot} s and the proposal's {budget} s"
    );
    // Every thread of the queue is taken, so what it is offered stays there.
    let queue = crate::admission_verify::global();
    let taken: AdmissionJob = Arc::new(|| -> PreverifyCounts {
        loop {
            std::thread::park();
        }
    });
    for n in 0..64u8 {
        assert!(queue.offer([n; 32], 1, 1, taken.clone(), true));
    }
    // Collected without its arrival being offered, as before a restart.
    stamp_arrival(&rig.leader.routing_seen, &data, Instant::now(), &|_| false);
    assert!(rig.collector.add_message(0, data.clone()));
    assert!(!queue.pending(&key(&data)), "setup: not offered yet");
    aged(&rig, &data, 12);
    assert!(carried_at(&rig, 1).is_empty(), "EARLY CARRY");
    assert!(
        queue.pending(&key(&data)),
        "NEVER OFFERED: a long bundle is held, and nothing verifies it"
    );
    verify(&rig, &data);
    aged(&rig, &data, HOLD + 1);
    assert_eq!(
        carried_at(&rig, 2),
        vec![key(&data)],
        "verified, never carried"
    );
    set_batch_shield_frame_for_thread(None);
}

/// A transfer of `n` too large to verify quickly.
fn long_transfer(n: u64) -> Vec<u8> {
    let tp = quil_execution::token_engine::TYPE_LATTICE_TRANSACTION;
    let network = quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(0).network;
    let mut inner = tp.to_be_bytes().to_vec();
    inner.extend_from_slice(b"QCT3TX\0\x02");
    inner.extend_from_slice(&network);
    inner.extend_from_slice(&quil_execution::domains::QUIL_TOKEN);
    inner.extend_from_slice(&n.to_be_bytes());
    let long = quil_execution::token_intrinsic::dispatch::BACKGROUND_VERIFY_BYTES;
    inner.resize(inner.len() + long, 0x55);
    bundle(vec![inner])
}

/// A leader without a proof worker cannot tell whether a long bundle
/// verifies, but its size and type show it is long: it carries it only once
/// every member had the longest hold to verify it.
#[tokio::test]
async fn a_leader_without_a_worker_carries_a_long_bundle_at_the_bound() {
    let mut rig = rig(half(false), Proofs::Unconfigured);
    committee(&rig, 19);
    let data = long_transfer(1);
    submit(&mut rig, &data);
    for (rank, age) in [(1, 12), (2, HOLD_NO_MARGIN + 1), (3, BOUND - 5)] {
        aged(&rig, &data, age);
        assert!(
            carried_at(&rig, rank).is_empty(),
            "EARLY CARRY: a leader without a proof worker carried a long bundle at {age} s of age"
        );
    }
    aged(&rig, &data, BOUND + 1);
    assert_eq!(carried_at(&rig, 4), vec![key(&data)], "never carried");
}

/// A long bundle's hold counts from its arrival during a halt, when members
/// verify it as at any other time: the first proposal after recovery carries
/// one held long enough, not one that arrived just before.
#[tokio::test]
async fn a_long_bundle_held_through_a_halt_is_carried_at_recovery() {
    use super::halted_intake_tests::halt;
    let mut rig = rig(half(false), Proofs::Unconfigured);
    committee(&rig, 19);
    halt(&rig, true);
    let [old, new] = [long_transfer(1), long_transfer(2)];
    submit(&mut rig, &old);
    submit(&mut rig, &new);
    aged(&rig, &old, BOUND + 1);
    aged(&rig, &new, 12);
    halt(&rig, false);
    assert_eq!(
        carried_at(&rig, 1),
        vec![key(&old)],
        "HELD AGAIN AT RECOVERY: a long bundle that waited out its hold during a halt"
    );
}

/// Three verified long bundles that arrived together are not carried by one
/// frame, which would wait for all three in turn on every member: one more
/// each minute, all of them by the bound.
#[tokio::test]
async fn long_bundles_that_arrive_together_are_carried_apart() {
    set_batch_shield_frame_for_thread(Some(0));
    let mut rig = rig(half(false), Proofs::Accepting);
    committee(&rig, 19);
    let all: Vec<Vec<u8>> = [&b"ONE"[..], b"TWO", b"THREE"]
        .iter()
        .map(|tail| long_shield(&mut rig, tail))
        .collect();
    for data in &all {
        verify(&rig, data);
    }
    // One arrival for all three.
    let at = |age: u64, rank: u64| {
        let arrived = Instant::now()
            .checked_sub(Duration::from_secs(age))
            .unwrap();
        let mut seen = rig.leader.routing_seen.lock().unwrap();
        for data in &all {
            seen.get_mut(&key(data)).unwrap().arrived = arrived;
        }
        drop(seen);
        carried_at(&rig, rank)
    };
    let first = at(HOLD + 5, 1);
    assert_eq!(first.len(), 1, "CARRIED TOGETHER at {} s", HOLD + 5);
    // One carried before pauses, so each frame carries the next alone.
    let second = at(HOLD + SPACING + 5, 2);
    assert_eq!(second.len(), 1, "the second, a minute later");
    let third = at(HOLD + 2 * SPACING + 5, 3);
    assert_eq!(third.len(), 1, "all within the bound");
    let carried: std::collections::HashSet<[u8; 32]> =
        first.into_iter().chain(second).chain(third).collect();
    assert_eq!(carried, all.iter().map(|data| key(data)).collect());
    set_batch_shield_frame_for_thread(None);
}

/// A long bundle without a shield is designated to one shard, and another
/// may help each `ROUTED_FALLBACK` it waits. What both do: each holds it
/// from its own turn, so the helper still leaves the designated shard its
/// head start instead of both carrying it, and verifying it, at one age.
#[tokio::test]
async fn a_held_long_bundle_keeps_its_designated_shards_head_start() {
    let shards = [half(false), half(true)];
    let summaries = || {
        shards
            .iter()
            .map(|filter| quil_types::consensus::ProverShardSummary {
                filter: filter.clone(),
                status_counts: [(quil_types::consensus::ProverStatus::Active, 1)].into(),
                total_size: 0,
            })
            .collect::<Vec<_>>()
    };
    let listed = live_app_shards(&quil_execution::domains::QUIL_TOKEN, &summaries());
    let data = (0..64)
        .map(long_transfer)
        .find(|data| routing_offset(&shards[0], &listed, &key(data)) == Some(0))
        .expect("setup: one of 64 bundles is designated to the first shard");
    let fallback = ROUTED_FALLBACK.as_secs();
    for (shard, turn_at) in [(&shards[0], 0), (&shards[1], fallback)] {
        let mut rig = rig(shard.clone(), Proofs::Unconfigured);
        committee(&rig, 19);
        rig.registry.set_summaries(summaries());
        submit(&mut rig, &data);
        aged(&rig, &data, turn_at + BOUND - 5);
        assert!(
            carried_at(&rig, 1).is_empty(),
            "EARLY CARRY: the shard whose turn is at {turn_at} s carried it before its hold ended"
        );
        aged(&rig, &data, turn_at + BOUND + 1);
        assert_eq!(
            carried_at(&rig, 2),
            vec![key(&data)],
            "the shard whose turn is at {turn_at} s never carried it"
        );
    }
}

/// Opened once: until then a slow member's verification does not end.
#[derive(Default)]
struct Gate(Mutex<bool>, Condvar);

impl Gate {
    fn open(&self) {
        *self.0.lock().unwrap() = true;
        self.1.notify_all();
    }

    fn wait(&self) {
        let open = self.0.lock().unwrap();
        drop(self.1.wait_while(open, |open| !*open).unwrap());
    }
}

/// One member: the queue its node verifies in, on a thread of its own.
struct Member {
    queue: Arc<AdmissionQueue>,
    thread: std::thread::JoinHandle<bool>,
}

/// A long bundle reaches a committee of 19 of which 3, the leader among
/// them, have its verdict at once and 16 only later. The real leader
/// proposes every 10 s; a frame finalizes when a quorum materialized the one
/// before it, which a member can only once it verified all it carries. The
/// shard keeps finalizing while the 16 verify, and then carries the bundle.
#[tokio::test]
async fn a_shard_keeps_finalizing_while_its_committee_verifies_a_long_bundle() {
    const MEMBERS: usize = 19;
    const FAST: usize = 3;
    const QUORUM: usize = MEMBERS - (MEMBERS - 1) / 3;
    const FRAME_SECS: u64 = 10;
    set_batch_shield_frame_for_thread(Some(0));
    let mut rig = rig(half(false), Proofs::Accepting);
    committee(&rig, MEMBERS as u8);
    let data = long_shield(&mut rig, b"COMMITTEE");
    verify(&rig, &data);
    let digest = key(&data);
    let gate = Arc::new(Gate::default());
    let members: Vec<Member> = (0..MEMBERS)
        .map(|n| {
            let queue = AdmissionQueue::new(8, 1 << 20, false);
            let slow = (n >= FAST).then(|| gate.clone());
            let job: AdmissionJob = Arc::new(move || {
                if let Some(gate) = &slow {
                    gate.wait();
                }
                PreverifyCounts {
                    operations: 1,
                    verified: 1,
                    ..Default::default()
                }
            });
            assert!(queue.offer(digest, data.len(), 1, job, false));
            let verifying = queue.clone();
            let thread = std::thread::spawn(move || verifying.run_one());
            Member { queue, thread }
        })
        .collect();
    let verified = || {
        members
            .iter()
            .filter(|member| !member.queue.pending(&digest))
            .count()
    };
    while verified() < FAST {
        std::thread::yield_now();
    }
    // Whether the frame before the next one carries the bundle.
    let mut carrying = false;
    let mut finalized = 0;
    let mut proposed = 0;
    let mut age = FRAME_SECS;
    while age < HOLD {
        aged(&rig, &data, age);
        proposed += 1;
        // Members past the frame before this one vote on it.
        let voters = if carrying { verified() } else { MEMBERS };
        if voters >= QUORUM {
            finalized += 1;
            carrying |= carried_at(&rig, proposed).contains(&digest);
        }
        age += FRAME_SECS;
    }
    assert_eq!(verified(), FAST, "setup: the slow members still verify");
    assert_eq!(
        finalized,
        proposed,
        "SHARD STOPPED: {finalized} of {proposed} frames finalized while {} of {MEMBERS} members \
         verified a long bundle a frame already carried",
        MEMBERS - FAST
    );
    gate.open();
    let queues: Vec<Arc<AdmissionQueue>> = members
        .into_iter()
        .map(|member| {
            assert!(member.thread.join().unwrap());
            member.queue
        })
        .collect();
    assert!(queues.iter().all(|queue| !queue.pending(&digest)));
    aged(&rig, &data, HOLD + 1);
    assert_eq!(
        carried_at(&rig, proposed + 1),
        vec![digest],
        "every member verified it, and no frame carries it"
    );
    set_batch_shield_frame_for_thread(None);
}

/// Move the start of `data`'s hold on `rig`'s shard to `secs` seconds ago.
fn held_for(rig: &Rig, data: &[u8], secs: u64) {
    LONG_HOLDS
        .lock()
        .unwrap()
        .held
        .get_mut(&(rig.leader.filter.clone(), key(data)))
        .expect("setup: the bundle is held")
        .arrived = Instant::now()
        .checked_sub(Duration::from_secs(secs))
        .unwrap();
}

/// The arrival clock may drop the stamp of a bundle still held: its hold
/// keeps its own start, so it ends when it would have. A verified bundle
/// nothing says the arrival of is carried at once.
#[tokio::test]
async fn a_held_long_bundle_keeps_its_age_when_its_arrival_stamp_is_dropped() {
    set_batch_shield_frame_for_thread(Some(0));
    let mut rig = rig(half(false), Proofs::Accepting);
    committee(&rig, 19);
    let data = long_shield(&mut rig, b"PRUNED");
    verify(&rig, &data);
    aged(&rig, &data, 12);
    assert!(carried_at(&rig, 1).is_empty(), "setup: held");
    held_for(&rig, &data, HOLD - 5);
    rig.leader.routing_seen.lock().unwrap().clear();
    assert!(
        carried_at(&rig, 2).is_empty(),
        "carried before its hold ended"
    );
    held_for(&rig, &data, HOLD + 1);
    rig.leader.routing_seen.lock().unwrap().clear();
    assert_eq!(
        carried_at(&rig, 3),
        vec![key(&data)],
        "HOLD RESTARTED: a verified long bundle is held past its age once its stamp is dropped"
    );
    let unknown = long_shield(&mut rig, b"UNKNOWN");
    verify(&rig, &unknown);
    rig.leader.routing_seen.lock().unwrap().clear();
    assert!(
        carried_at(&rig, 4).contains(&key(&unknown)),
        "a verified long bundle of unknown arrival is held"
    );
    set_batch_shield_frame_for_thread(None);
}

/// A bundle whose verification took this node 400 s takes its committee
/// longer than most: it is carried from 1.25 times that, within the bound.
#[tokio::test]
async fn a_long_bundle_slow_to_verify_here_is_held_longer() {
    set_batch_shield_frame_for_thread(Some(0));
    let mut rig = rig(half(false), Proofs::Accepting);
    committee(&rig, 19);
    let data = long_shield(&mut rig, b"SLOW");
    verify(&rig, &data);
    crate::admission_verify::global().note_check_took(key(&data), Duration::from_secs(400));
    for (rank, age) in [(1, HOLD + 1), (2, 495)] {
        aged(&rig, &data, age);
        assert!(
            carried_at(&rig, rank).is_empty(),
            "EARLY CARRY: carried at {age} s of age, verified here in 400 s"
        );
    }
    aged(&rig, &data, BOUND);
    assert_eq!(carried_at(&rig, 3), vec![key(&data)], "held past the bound");
    set_batch_shield_frame_for_thread(None);
}

/// The one line logged since the last call that holds every one of `texts`.
fn line(lines: &Mutex<Vec<u8>>, texts: &[&str]) -> String {
    let lines = String::from_utf8(std::mem::take(&mut *lines.lock().unwrap())).unwrap();
    let found: Vec<&str> = lines
        .lines()
        .filter(|line| texts.iter().all(|text| line.contains(text)))
        .collect();
    assert_eq!(found.len(), 1, "NO LINE: one with {texts:?} in {lines}");
    found[0].to_string()
}

/// A leader reports each long bundle it carries, with its age and what it
/// knew of the proofs.
#[tokio::test]
async fn a_carried_long_bundle_is_reported_with_its_age_and_verdict() {
    const CARRIED: &str = "confidential bundle carried";
    set_batch_shield_frame_for_thread(Some(0));
    let lines = super::tests::capture_lines(tracing::Level::INFO);
    let named = |data: &[u8]| format!("bundle={}", hex::encode(&key(data)[..4]));
    let reports = |of: &str, age: u64, hold: u64, carries: Option<u32>, verdict: &str| {
        for field in [
            "turn_secs=0 ".into(),
            format!("hold_secs={hold} "),
            "shards=".into(),
        ] {
            assert!(of.contains(&field), "CARRIED LINE WITHOUT {field}: {of}");
        }
        let counted = carries.map(|carries| format!("carries={carries} "));
        assert_eq!(
            of.contains("carries="),
            counted.is_some(),
            "counted with a proof worker only: {of}"
        );
        assert!(counted.is_none_or(|counted| of.contains(&counted)), "{of}");
        assert!(of.contains(&format!("verdict=\"{verdict}\"")), "{of}");
        let secs = |secs: u64| of.contains(&format!("age_secs={secs} "));
        assert!((age..age + 10).any(secs), "{of}");
    };
    let mut verified = rig(half(false), Proofs::Accepting);
    committee(&verified, 19);
    for (rank, tail, age, verdict) in [
        (1, &b"ENDED"[..], BOUND + 20, "hold_ended"),
        (2, b"CACHED", HOLD + 20, "cached"),
    ] {
        let data = long_shield(&mut verified, tail);
        verify(&verified, &data);
        aged(&verified, &data, age);
        lines.lock().unwrap().clear();
        assert!(carried_at(&verified, rank).contains(&key(&data)));
        let of = line(&lines, &[CARRIED, &named(&data)]);
        reports(&of, age, HOLD, Some(1), verdict);
    }
    let mut unverified = rig(half(true), Proofs::Unconfigured);
    committee(&unverified, 19);
    let data = long_transfer(9);
    submit(&mut unverified, &data);
    aged(&unverified, &data, BOUND + 20);
    lines.lock().unwrap().clear();
    assert_eq!(carried_at(&unverified, 1), vec![key(&data)]);
    let of = line(&lines, &[CARRIED]);
    reports(&of, BOUND + 20, BOUND, None, "no_worker");
    // No proposal carries one it could have verified and did not; the line
    // would say so.
    let (choices, _) = LongHolds::default().turn(
        &[1],
        &[LongBundle {
            digest: [7; 32],
            arrived: Some(Instant::now()),
            turn: Duration::ZERO,
            standing: LongStanding::Unverified,
            took: None,
        }],
        COMMITTEE_HOLD,
        Instant::now(),
    );
    let carried = LongCarried {
        age: None,
        verdict: choices[0].verdict,
        shards: 1,
        counted: false,
    };
    note_long_carried(&[1], 5, &[7; 32], &carried);
    let of = line(&lines, &[CARRIED, "verdict=\"not_queued\""]);
    assert!(!of.contains("age_secs"), "an unknown age is left out: {of}");
    set_batch_shield_frame_for_thread(None);
}

/// A frame waiting for its proof verification is reported with its prover
/// and how long after the bundle arrived here that prover carried it.
#[tokio::test]
async fn a_waiting_frame_is_reported_with_its_prover_and_the_age_it_carried_at() {
    const NUMBER: u64 = 9;
    set_batch_shield_frame_for_thread(Some(0));
    let lines = super::tests::capture_lines(tracing::Level::INFO);
    let mut rig = rig(half(false), Proofs::Absent);
    let data = long_shield(&mut rig, b"WAITS");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let requests = vec![
        crate::consensus_wire::decode_app_message_bundle(&canonical_app_message(&data)).unwrap(),
    ];
    let header = quil_types::proto::global::FrameHeader {
        address: rig.engine.filter.clone(),
        frame_number: NUMBER,
        rank: NUMBER,
        timestamp: now_ms + 70_500,
        output: vec![9; 516],
        prover: vec![0xab; 32],
        ..Default::default()
    };
    let selector = quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap();
    let frame = quil_types::proto::global::AppShardFrame {
        header: Some(header),
        requests: requests.clone(),
        ..Default::default()
    };
    let clock = rig.engine.clock_store.clone();
    let txn = clock.new_transaction(false).unwrap();
    clock
        .stage_shard_clock_frame(&selector, &frame, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    let txn = clock.new_transaction(false).unwrap();
    clock
        .commit_shard_clock_frame(&rig.engine.filter, NUMBER, &selector, txn.as_ref(), false)
        .unwrap();
    txn.commit().unwrap();
    let exec = rig.engine.execution_engine.clone().unwrap();
    lines.lock().unwrap().clear();
    assert!(
        rig.engine
            .defer_for_proof_verification(&exec, &requests, NUMBER, Some(1))
            .is_some(),
        "setup: the frame waits for its proof"
    );
    let of = line(
        &lines,
        &["materialization waits for its proof verification"],
    );
    assert!(
        of.contains("prover=\"abababababababab\""),
        "NO PROVER: {of}"
    );
    let age = |secs: u64| of.contains(&format!("prover_age_secs={secs} "));
    assert!((69..90).any(age), "NO PROVER AGE: {of}");
    set_batch_shield_frame_for_thread(None);
}

/// A bundle some members may still verify is proposed again a minute after it
/// was first, then after twice as long each time, at most the longest hold.
/// Seen again in a proposal meanwhile, by whoever, it waits no longer. A shard
/// remembers a bounded number of them, the oldest leaving first.
#[test]
fn a_proposed_long_bundle_pauses_longer_each_time() {
    let start = Instant::now();
    let at = |secs: u64| start + Duration::from_secs(secs);
    let shard = [1u8; 4];
    let mut holds = LongHolds::default();
    let mut from = 0;
    for length in [60, 120, 240, 480, 600, 600] {
        assert!(!holds.paused(&shard, &[1; 32], at(from)));
        holds.pause(&shard, [1; 32], at(from));
        // Carried again by others while it pauses.
        for seen in (from + 1..from + length).step_by(7) {
            holds.pause(&shard, [1; 32], at(seen));
        }
        assert!(
            holds.paused(&shard, &[1; 32], at(from + length - 1)),
            "NO PAUSE: proposed at {from} s, free before {length} s passed"
        );
        assert!(
            !holds.paused(&shard, &[1; 32], at(from + length)),
            "PAUSE EXTENDED: proposed at {from} s, held past {length} s"
        );
        from += length + 5;
    }
    assert!(
        !holds.paused(&[2; 4], &[1; 32], at(1)),
        "another shard's proposals are its own"
    );
    let mut holds = LongHolds::default();
    holds.pause(&[2; 4], [0; 32], at(0));
    for n in 0..=PAUSES_PER_SHARD as u64 {
        let mut digest = [0; 32];
        digest[..8].copy_from_slice(&n.to_be_bytes());
        holds.pause(&shard, digest, at(n / 8));
    }
    let of_shard = |shard: &[u8]| holds.paused.keys().filter(|(of, _)| of == shard).count();
    assert_eq!(of_shard(&shard), PAUSES_PER_SHARD, "PAUSES UNBOUNDED");
    assert_eq!(of_shard(&[2; 4]), 1);
    assert!(
        !holds.paused(&shard, &[0; 32], at(9)),
        "the oldest leaves first"
    );
}

/// A later proposal of a long bundle counts once, however often it is
/// checked, and tells how long ago the first was. A shard remembers a bounded
/// number of bundles.
#[test]
fn a_proposal_of_a_long_bundle_is_counted_once() {
    let start = Instant::now();
    let at = |secs: u64| start + Duration::from_secs(secs);
    let mut holds = LongHolds::default();
    let mut count = |rank: u64, secs: u64| {
        let proposed = holds.note_proposed(&[1; 4], [1; 32], rank, at(secs));
        proposed.map(|seen| (seen.count, at(secs).duration_since(seen.first).as_secs()))
    };
    assert_eq!(count(5, 0), Some((1, 0)));
    assert_eq!(count(5, 3), None, "the same proposal, checked again");
    assert_eq!(count(9, 70), Some((2, 70)));
    assert_eq!(count(7, 71), None, "an earlier proposal, checked late");
    assert_eq!(count(12, 300), Some((3, 300)));
    for n in 0..=PAUSES_PER_SHARD as u64 {
        let mut digest = [2; 32];
        digest[..8].copy_from_slice(&n.to_be_bytes());
        assert!(holds.note_proposed(&[1; 4], digest, 20, at(301)).is_some());
    }
    assert_eq!(holds.proposed.len(), PAUSES_PER_SHARD, "UNBOUNDED");
}

/// A member that does not lead counts what it sees proposed: one node's log
/// tells the first proposals seen and how many of them failed, and a repeated
/// one has one line with the age of the first.
#[tokio::test]
async fn a_member_that_does_not_lead_reports_a_long_bundle_proposed_again() {
    const AGAIN: &str = "a proposal carries long confidential bundles proposed before";
    set_batch_shield_frame_for_thread(Some(0));
    let lines = super::tests::capture_lines(tracing::Level::INFO);
    let mut rig = rig(half(false), Proofs::Busy);
    committee(&rig, 19);
    let data = long_shield(&mut rig, b"AGAIN");
    let ready = build_readiness_check(
        rig.engine.execution_engine.clone().unwrap(),
        rig.leader.app_address.clone(),
        rig.leader.filter.clone(),
        Some(rig.collector.clone()),
    );
    let proposed = |rank: u64| {
        let mut frame = frame_of(&rig, std::slice::from_ref(&data));
        frame.header.as_mut().unwrap().rank = rank;
        assert!(ready(&frame).is_err(), "setup: it has no verdict");
        let stats = crate::admission_verify::global().stats();
        (stats.first_carries, stats.first_carries_failed)
    };
    let said = || String::from_utf8(lines.lock().unwrap().clone()).unwrap();
    assert_eq!(proposed(4), (1, 0), "FIRST CARRY NOT COUNTED");
    assert_eq!(proposed(4), (1, 0), "a proposal checked again");
    assert!(!said().contains(AGAIN), "nothing was repeated");
    assert_eq!(
        proposed(5),
        (1, 1),
        "REPEAT NOT COUNTED: on a member that does not lead"
    );
    let of = line(&lines, &[AGAIN]);
    let bundle = format!(
        "bundles=\"{} proposal 2, first ",
        hex::encode(&key(&data)[..4])
    );
    for field in [
        "rank=5",
        "repeated=1",
        "first_failed=1",
        "first_age_secs=",
        &bundle,
    ] {
        assert!(of.contains(field), "REPEAT LINE WITHOUT {field}: {of}");
    }
    assert_eq!(proposed(6), (1, 1), "only its first proposal is a first");
    set_batch_shield_frame_for_thread(None);
}

/// A long bundle that arrives on a shard is reported when its check here
/// ends, and its refusals by the proof worker are counted from the worker to
/// the queue.
#[tokio::test]
async fn an_arriving_long_bundles_check_is_followed_to_its_end() {
    const ENDED: &str = "the check of a long confidential bundle that arrived here ended";
    set_batch_shield_frame_for_thread(Some(0));
    let lines = super::tests::capture_lines(tracing::Level::INFO);
    let queue = crate::admission_verify::global();
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(120);
        while !done() {
            assert!(Instant::now() < deadline, "NEVER: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let mut busy = rig(half(false), Proofs::Busy);
    let refused = key(&long_shield(&mut busy, b"REFUSED"));
    until("a refusal of its check counted", &|| {
        queue
            .long_spent(&refused)
            .is_some_and(|spent| spent.refused_shared_slot > 0)
    });
    let mut accepting = rig(half(false), Proofs::Accepting);
    let data = long_shield(&mut accepting, b"ARRIVES");
    let named = format!("bundle={}", hex::encode(&key(&data)[..4]));
    let found = || {
        let all = String::from_utf8(lines.lock().unwrap().clone()).unwrap();
        let mut ended = all.lines().filter(|line| line.contains(ENDED));
        ended.find(|line| line.contains(&named)).map(str::to_owned)
    };
    until("a line of its check", &|| found().is_some());
    let of = found().unwrap();
    let filter = format!("filter={}", hex::encode(&accepting.leader.filter));
    for field in [filter.as_str(), "refused=0", "outcome=\"checked\""] {
        assert!(of.contains(field), "ARRIVAL LINE WITHOUT {field}: {of}");
    }
    set_batch_shield_frame_for_thread(None);
}

/// An arrival the worker refused is charged to the arrival budget once: not
/// for its tries here, nor when another shard of this node collects it while
/// it waits for one.
#[tokio::test]
async fn a_refused_arrival_is_charged_once() {
    use crate::admission_verify::{offer_arrival, AdmissionQueue, ArrivalVerdict};
    set_batch_shield_frame_for_thread(Some(0));
    let mut rig = rig(half(false), Proofs::Busy);
    let data = long_shield(&mut rig, b"CHARGED");
    let exec = rig.engine.execution_engine.clone().unwrap();
    let queue = AdmissionQueue::new(8, 64 << 20, false);
    let application = rig.leader.app_address.clone();
    let canonical = canonical_app_message(&data);
    let sizes = [canonical.len()];
    let now = Instant::now();
    let arrives = |designated: bool| {
        let arrival = (sizes.as_slice(), designated, None);
        let verdict = offer_arrival(&queue, &exec, &application, &canonical, arrival, now);
        assert_eq!(verdict, ArrivalVerdict::Queued);
        queue.arrival_credit()
    };
    let charged = arrives(false);
    queue.hold_here(key(&data));
    while queue.run_one() {}
    assert_eq!(queue.refused_waiting(), [key(&data)], "setup: it waits");
    assert_eq!(arrives(true), charged, "CHARGED AGAIN: as it arrived again");
    queue.age_refused(Duration::from_secs(15));
    assert!(queue.run_one(), "its turn");
    assert_eq!(queue.arrival_credit(), charged, "CHARGED AGAIN: for a try");
    set_batch_shield_frame_for_thread(None);
}

/// A bundle proposed several times pauses longer than one proposed once. When
/// the shard's pauses are full, one that ended makes room, not the longer one
/// that started before it and still runs.
#[test]
fn a_running_pause_outlives_the_ended_ones() {
    let start = Instant::now();
    let at = |secs: u64| start + Duration::from_secs(secs);
    let shard = [1u8; 4];
    let mut holds = LongHolds::default();
    holds.pause(&shard, [255; 32], at(0));
    // Its second pause runs from 60 s to 180 s.
    holds.pause(&shard, [255; 32], at(60));
    for n in 1..PAUSES_PER_SHARD as u8 {
        holds.pause(&shard, [n; 32], at(61));
    }
    assert_eq!(holds.paused.len(), PAUSES_PER_SHARD, "SETUP: full");
    assert!(holds.paused(&shard, &[255; 32], at(130)), "SETUP: runs");
    assert!(!holds.paused(&shard, &[1; 32], at(130)), "SETUP: ended");
    holds.pause(&shard, [0; 32], at(130));
    assert_eq!(holds.paused.len(), PAUSES_PER_SHARD, "PAUSES UNBOUNDED");
    assert!(
        holds.paused(&shard, &[255; 32], at(130)),
        "RUNNING PAUSE EVICTED: ended pauses were kept instead"
    );
    assert!(holds.paused(&shard, &[0; 32], at(130)));
}

/// A long bundle the worker rejected waits for nothing and no other waits for
/// it: the valid one beside it is carried at its own time.
#[test]
fn a_rejected_long_bundle_neither_waits_nor_delays_a_valid_one() {
    let start = Instant::now();
    let at = |secs: u64| start + Duration::from_secs(secs);
    let bundle = |n: u8, arrived: u64, standing| LongBundle {
        digest: [n; 32],
        arrived: Some(at(arrived)),
        turn: Duration::ZERO,
        standing,
        took: None,
    };
    let mut holds = LongHolds::default();
    let both = [
        bundle(1, 0, LongStanding::Rejected),
        bundle(2, 10, LongStanding::Cached),
    ];
    let base = Duration::from_secs(HOLD);
    let mut turn = |age: u64| {
        let (choices, _) = holds.turn(&[1; 4], &both, base, at(age));
        (choices[0].carry, choices[1].carry)
    };
    assert_eq!(turn(12), (true, false), "REJECTED HELD at 12 s");
    assert_eq!(turn(HOLD + 9), (true, false));
    assert_eq!(
        turn(HOLD + 10),
        (true, true),
        "BEHIND THE REJECTED: a valid long bundle is not carried at its own time"
    );
}

/// The same from the worker's verdict to the proposal.
#[tokio::test]
async fn a_leader_does_not_hold_a_long_bundle_its_worker_rejected() {
    set_batch_shield_frame_for_thread(Some(0));
    let mut rig = rig(half(false), Proofs::Refuting);
    committee(&rig, 19);
    let data = long_shield(&mut rig, super::shield_hold_tests::REFUTED_PROOF);
    let exec = rig.engine.execution_engine.clone().unwrap();
    let application = quil_execution::domains::QUIL_TOKEN.to_vec();
    exec.preverify_bundles(&[(application.clone(), data.clone())]);
    assert_eq!(
        exec.long_standing(&application, &canonical_app_message(&data)),
        LongStanding::Rejected,
        "REJECTED COUNTS AS VERIFIED"
    );
    set_batch_shield_frame_for_thread(None);
}

/// A shard frame of `rig` carrying `bundles`.
fn frame_of(rig: &Rig, bundles: &[Vec<u8>]) -> quil_types::proto::global::AppShardFrame {
    quil_types::proto::global::AppShardFrame {
        header: Some(quil_types::proto::global::FrameHeader {
            address: rig.leader.filter.clone(),
            frame_number: 1,
            global_frame_number: 1,
            ..Default::default()
        }),
        requests: bundles
            .iter()
            .map(|data| crate::consensus_wire::decode_app_message_bundle(data).unwrap())
            .collect(),
        ..Default::default()
    }
}

/// Another leader's proposal pauses here the long bundle this node holds
/// too, and only that: however many others it carries, none takes the place of
/// one this node paused, and none is remembered.
#[tokio::test]
async fn a_proposal_pauses_only_the_long_bundles_this_node_holds() {
    set_batch_shield_frame_for_thread(Some(0));
    let mut rig = rig(half(false), Proofs::Busy);
    committee(&rig, 19);
    let held = long_shield(&mut rig, b"HELD");
    let ready = build_readiness_check(
        rig.engine.execution_engine.clone().unwrap(),
        rig.leader.app_address.clone(),
        rig.leader.filter.clone(),
        Some(rig.collector.clone()),
    );
    assert!(
        ready(&frame_of(&rig, std::slice::from_ref(&held))).is_err(),
        "setup: it has no verdict"
    );
    let paused = |data: &[u8]| {
        let holds = LONG_HOLDS.lock().unwrap_or_else(|e| e.into_inner());
        holds.paused(&rig.leader.filter, &key(data), Instant::now())
    };
    assert!(paused(&held), "NOT PAUSED: carried by another leader");
    let others: Vec<Vec<u8>> = (0..=PAUSES_PER_SHARD as u32)
        .map(|n| {
            bundle(vec![formed_batch_shield_with(
                &rig,
                [5; IDENTITY_BYTES],
                &n.to_be_bytes(),
            )])
        })
        .collect();
    assert!(ready(&frame_of(&rig, &others)).is_err());
    assert!(paused(&held), "PAUSE DISPLACED: by bundles not held here");
    assert!(
        !others.iter().any(|data| paused(data)),
        "PAUSE DISPLACED: a proposal made this node remember a bundle it does not hold"
    );
    set_batch_shield_frame_for_thread(None);
}

/// This node's leader does not propose a long bundle again while it pauses,
/// and does once the pause ended.
#[tokio::test]
async fn a_leader_leaves_a_paused_long_bundle_out_until_its_pause_ends() {
    set_batch_shield_frame_for_thread(Some(0));
    let lines = super::tests::capture_lines(tracing::Level::INFO);
    let mut rig = rig(half(false), Proofs::Accepting);
    committee(&rig, 19);
    let data = long_shield(&mut rig, b"PAUSED");
    verify(&rig, &data);
    aged(&rig, &data, HOLD + 1);
    assert_eq!(carried_at(&rig, 1), vec![key(&data)], "setup: carried");
    assert!(
        carried_at(&rig, 2).is_empty(),
        "NO PAUSE: a long bundle was proposed again at once"
    );
    assert_eq!(rig.collector.total_pending(), 1, "it stays collected");
    {
        let mut holds = LONG_HOLDS.lock().unwrap_or_else(|e| e.into_inner());
        let pause = holds
            .paused
            .get_mut(&(rig.leader.filter.clone(), key(&data)))
            .unwrap();
        pause.from = Instant::now().checked_sub(pause.length).unwrap();
    }
    lines.lock().unwrap().clear();
    assert_eq!(carried_at(&rig, 3), vec![key(&data)], "never again");
    let of = line(&lines, &["confidential bundle carried"]);
    assert!(of.contains("carries=2 "), "its second proposal: {of}");
    set_batch_shield_frame_for_thread(None);
}
