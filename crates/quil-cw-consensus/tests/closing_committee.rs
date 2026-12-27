//! What a closing session's committee finalizes, and when: the production
//! proposer, adapters, Falcon scheme and app timeouts over the consensus
//! library's simulated network and deterministic runtime, so no test waits in
//! real time.
//!
//! One turn is one session: a data frame finalizes, the closing request is
//! there, and the next leader proposes the seal. The seal's certificate names
//! the data frame's own view; a repeated seal, built above a seal that was
//! notarized and not finalized, names the first seal's view instead. Members
//! that wait keep a repeated seal back until GLOBAL executed the data frame.
//!
//! A split and a merge close a session the same way: the seal carries the
//! request's id and nothing of its kind, so a turn stands for either.
//!
//! Not modelled: a proposal's body is never later than its vote, unless the
//! plan keeps the first seal's from a member, and checking one takes no time.

use std::collections::{HashMap, HashSet};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, UNIX_EPOCH};

use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{
    simplex::types::{Nullify, Vote},
    types::{Epoch, Round, View},
    Viewable as _,
};
use commonware_cryptography::{sha256::Digest, Hasher as _, Sha256, Signer as _};
use commonware_math::algebra::Random;
use commonware_p2p::{
    simulated::{Config as NetConfig, Link, Network, SplitOrigin},
    Recipients, Sender as _,
};
use commonware_runtime::{deterministic, Clock as _, IoBuf, Quota, Spawner as _, Supervisor as _};
use commonware_utils::{
    channel::{fallible::FallibleExt as _, mpsc},
    ordered::Set,
    NZUsize,
};
use quil_cw_consensus::{
    adapters::{BlockStore, FrameFinalizer, FrameSink, GlobalProposer, ProposalContext},
    engine_host::{build_global_engine, round_robin_leader, GlobalEngineParams},
    falcon_base::{FalconPrivateKey, FalconPublicKey},
    falcon_simplex::SimplexFalconScheme,
    handoff::{
        automaton::{AuthorizedParent, HandoffProposer, ParentReader},
        reseal_wait::{EndedWait, ResealWait, ResealWaits, Uncarried, WaitEnd, RESEAL_WAIT_CAP},
        verify_seal, Checkpoint, Seal, Session,
    },
};
use quil_types::error::QuilError;

/// Turns per cell of a small committee.
const TURNS: u64 = 20;
/// The session's closing request.
const REQUEST: [u8; 32] = [8; 32];
/// The view after the first data frame's, whose leader proposes the seal.
const SEAL_VIEW: u64 = 2;
/// The app shards' leader timeout.
const LEADER_TIMEOUT_SECS: u64 = 30;
/// Simulated time after which a turn counts as stalled.
const STALLED: Duration = Duration::from_secs(1800);
/// One-way delay of the links.
const DELAY: Duration = Duration::from_millis(100);
/// The time between GLOBAL frames, in milliseconds.
const GLOBAL_FRAME_MS: u64 = 16_300;
/// GLOBAL frames after a header's anchor at which a header held for its proofs
/// rides, and from which it no longer can.
const RIDES_AFTER: u64 = 11;
const EXPIRES_AFTER: u64 = 14;
/// How long after its wait ended a live committee may take to finalize: the
/// rest of one leader's turn and the next one's.
const SETTLES: Duration = Duration::from_secs(2 * LEADER_TIMEOUT_SECS);

/// When the faulty member of a plan with `bodiless` members goes offline:
/// after the first seal's notarization, well before any wait ends.
const OFFLINE_AT: Duration = Duration::from_secs(60);

/// How a turn departs from an honest committee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    None,
    /// The leader of [`SEAL_VIEW`] proposes the seal, then sends its nullify
    /// of that view half the link delay later and never its finalize vote. It
    /// is honest otherwise.
    Nullifies,
}

/// Who waits before it repeats a seal, and on what GLOBAL shows them.
#[derive(Clone, Copy, Debug)]
struct Plan {
    size: usize,
    turns: u64,
    fault: Fault,
    /// Members that wait; the others run without it.
    waiting: usize,
    /// Of these, members whose GLOBAL view never moves.
    frozen: usize,
    /// Whether GLOBAL executes the data frame's header.
    carried: bool,
    restart: Option<Restart>,
    /// Members that never receive the first seal's body, whose turns come
    /// last. If there are any, each member keeps its own bodies, and the
    /// faulty one, which counts in the seal's quorum, goes offline at
    /// [`OFFLINE_AT`].
    bodiless: usize,
}

/// Every member stops at `at` and starts again from its journal.
#[derive(Clone, Copy, Debug)]
struct Restart {
    at: Duration,
    /// Whether the members' processes went on, and with them their waits.
    same_process: bool,
}

impl Plan {
    const fn of(size: usize) -> Self {
        Self {
            size,
            turns: TURNS,
            fault: Fault::Nullifies,
            waiting: size,
            frozen: 0,
            carried: true,
            restart: None,
            bodiless: 0,
        }
    }

    fn quorum(&self) -> usize {
        self.size - (self.size - 1) / 3
    }
}

/// Simulated time, for readers outside the runtime.
#[derive(Clone, Default)]
struct Time(Arc<AtomicU64>);

impl Time {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::Relaxed))
    }

    /// GLOBAL frames since the turn began.
    fn global(&self) -> u64 {
        self.0.load(Ordering::Relaxed) / GLOBAL_FRAME_MS
    }
}

/// When GLOBAL reaches its `frames`th frame after the turn began.
fn global_at(frames: u64) -> Duration {
    Duration::from_millis(frames * GLOBAL_FRAME_MS)
}

/// What stays of a member when its host starts again.
#[derive(Clone)]
struct Kept {
    tip: Arc<Mutex<Checkpoint>>,
    waits: Arc<ResealWaits>,
    ended: Arc<Mutex<Vec<EndedWait>>>,
}

impl Kept {
    fn waits_by(time: &Time) -> Arc<ResealWaits> {
        let time = time.clone();
        Arc::new(ResealWaits::with_clock(move || time.now()))
    }

    /// The wait of a member whose GLOBAL view moves unless `frozen`.
    fn wait(&self, plan: Plan, session: &Session, time: &Time, frozen: bool) -> ResealWait {
        let (base, time, ended) = (session.base_frame, time.clone(), self.ended.clone());
        ResealWait {
            uncarried: Arc::new(move |_, _| {
                let global = if frozen { 0 } else { time.global() };
                (!plan.carried || global < RIDES_AFTER).then_some(Uncarried {
                    requested: base + 1,
                    executed: base,
                    global,
                    expires: EXPIRES_AFTER,
                })
            }),
            waits: self.waits.clone(),
            report: Arc::new(move |end| ended.lock().unwrap().push(*end)),
        }
    }
}

fn frame_of(frame: u64, view: u64, digest: Digest) -> Checkpoint {
    Checkpoint {
        frame,
        view,
        digest: digest.0,
        state_roots: [[frame as u8; 32]; 4],
        history_root: [6; 32],
    }
}

/// The data frames of one turn, by digest.
struct Frames {
    known: Mutex<HashMap<Digest, Checkpoint>>,
}

impl Frames {
    fn new(session: &Session) -> Arc<Self> {
        let genesis = Digest(session.genesis);
        let base = frame_of(session.base_frame, 0, genesis);
        Arc::new(Self {
            known: Mutex::new(HashMap::from([(genesis, base)])),
        })
    }

    fn get(&self, digest: &Digest) -> Option<Checkpoint> {
        self.known.lock().unwrap().get(digest).cloned()
    }

    /// Whether `seal` was built on the data frame it closes, not on a seal.
    fn is_first(&self, seal: &Seal) -> bool {
        self.get(&Digest(seal.checkpoint.digest))
            .is_some_and(|data| data.view == seal.checkpoint.view)
    }
}

impl GlobalProposer for Frames {
    fn propose(&self, view: u64, parent: Digest) -> Option<(Digest, Vec<u8>)> {
        let above = self.get(&parent)?;
        let mut bytes = b"DATA".to_vec();
        bytes.extend_from_slice(&view.to_be_bytes());
        bytes.extend_from_slice(&parent.0);
        let digest = Sha256::hash(&bytes);
        self.known
            .lock()
            .unwrap()
            .insert(digest, frame_of(above.frame + 1, view, digest));
        Some((digest, bytes))
    }

    fn verify(&self, view: u64, parent: Digest, digest: Digest, bytes: Option<Vec<u8>>) -> bool {
        self.propose(view, parent)
            .is_some_and(|(own, body)| own == digest && Some(body) == bytes)
    }
}

enum Event {
    Finalized(usize, Box<Seal>),
    TimeUp,
}

/// One member's executed tip, its waits and what it reports.
struct Member {
    node: usize,
    session: Session,
    frames: Arc<Frames>,
    tip: Arc<Mutex<Checkpoint>>,
    waits: Arc<ResealWaits>,
    events: mpsc::UnboundedSender<Event>,
}

impl Member {
    /// The closing request is there once the first data frame finalized.
    fn authorized(session: &Session, tip: &Checkpoint, parent: Checkpoint) -> AuthorizedParent {
        AuthorizedParent {
            checkpoint: parent,
            closing_request: (tip.frame > session.base_frame).then_some(REQUEST),
        }
    }

    /// The parent as this member committed it.
    fn committed(&self) -> ParentReader {
        let (session, tip) = (self.session.clone(), self.tip.clone());
        Arc::new(move |_: ProposalContext| {
            let tip = tip.lock().unwrap().clone();
            Ok(Self::authorized(&session, &tip, tip.clone()))
        })
    }

    /// A notarized parent this member has not committed.
    fn private(&self) -> ParentReader {
        let (session, tip, frames) = (self.session.clone(), self.tip.clone(), self.frames.clone());
        Arc::new(move |context: ProposalContext| {
            let tip = tip.lock().unwrap().clone();
            let parent = frames
                .get(&context.parent)
                .ok_or_else(|| QuilError::ExecutionUnavailable("not a data frame".into()))?;
            Ok(Self::authorized(&session, &tip, parent))
        })
    }
}

impl FrameFinalizer for Member {
    fn on_notarized(&self, view: u64, digest: Digest, bytes: Option<Vec<u8>>) {
        let session = self.session.id().unwrap();
        self.waits
            .seal_notarized(session, view, &digest, bytes.as_deref());
    }

    fn on_finalized(
        &self,
        _: u64,
        digest: Digest,
        bytes: Option<Vec<u8>>,
        certificate: Option<Vec<u8>>,
        _: bool,
    ) {
        let bytes = bytes.expect("a finalized body reached every member");
        if Seal::is_encoding(&bytes) {
            let seal = Seal::decode(&bytes).unwrap();
            let certificate = certificate.expect("a finalization has its certificate");
            assert!(verify_seal(&self.session, &REQUEST, &seal, &certificate).is_some());
            let event = Event::Finalized(self.node, Box::new(seal));
            let _ = self.events.send_lossy(event);
        } else {
            let data = self.frames.get(&digest).expect("a frame of this turn");
            let mut tip = self.tip.lock().unwrap();
            if data.frame > tip.frame {
                *tip = data;
            }
        }
    }
}

/// Brings its member's bodies to the others, and tells when the member
/// proposed its first seal, and the seal's view.
struct Watched {
    proposed: Mutex<Option<mpsc::UnboundedSender<u64>>>,
    frames: Arc<Frames>,
    sender: FalconPublicKey,
    /// Each member's bodies, and whether it receives the first seal's.
    stores: Vec<(BlockStore, bool)>,
}

impl FrameSink for Watched {
    fn broadcast(&self, digest: Digest, bytes: Vec<u8>, _: Recipients<FalconPublicKey>) {
        let seal = Seal::decode(&bytes).ok();
        let first = seal.as_ref().is_some_and(|seal| self.frames.is_first(seal));
        for (store, receives) in &self.stores {
            if *receives || !first {
                store.put_from(digest, bytes.clone(), self.sender.as_ref());
            }
        }
        if let Some(seal) = seal {
            if let Some(proposed) = self.proposed.lock().unwrap().take() {
                let _ = proposed.send_lossy(seal.view);
            }
        }
    }
}

struct Committee {
    session: Session,
    peers: Vec<FalconPublicKey>,
    schemes: Vec<SimplexFalconScheme>,
}

impl Committee {
    fn of(size: usize) -> Self {
        let mut keys: Vec<_> = (0..size)
            .map(|_| FalconPrivateKey::random(commonware_utils::test_rng()))
            .collect();
        keys.sort_by_key(|key| key.public_key());
        let peers: Vec<_> = keys.iter().map(|key| key.public_key()).collect();
        let session = Session {
            chain_id: [1; 32],
            filter: vec![2; 32],
            generation: 7,
            genesis: [3; 32],
            base_frame: 20,
            authorization: [4; 32],
            members: peers.iter().map(|peer| peer.as_ref().to_vec()).collect(),
        };
        let set: Set<_> = peers.clone().try_into().unwrap();
        let namespace = session.namespace().unwrap();
        let schemes = keys
            .into_iter()
            .map(|key| SimplexFalconScheme::signer(&namespace, set.clone(), key).unwrap())
            .collect();
        Self {
            session,
            peers,
            schemes,
        }
    }
}

/// What one turn's committee made.
#[derive(Default, Debug)]
struct Turn {
    /// The faulty member led the seal's view and proposed it.
    nullified: bool,
    /// A member holds a certificate that finalizes a first seal.
    first: bool,
    /// When a member first held one that finalizes a repeated seal.
    again: Option<Duration>,
    /// When every member had finalized a seal.
    closed: Option<Duration>,
    /// Members that finalized a seal.
    finalized: HashSet<usize>,
    /// The waits each member ended with the data frame still to come.
    ended: Vec<Vec<EndedWait>>,
}

/// What one turn's runs of the committee share.
struct Shared {
    frames: Arc<Frames>,
    /// Each member's bodies: one store for all unless the plan has `bodiless`.
    stores: Vec<BlockStore>,
    time: Time,
    kept: Vec<Kept>,
    nullified: Arc<Mutex<Option<u64>>>,
}

fn turn(committee: &Committee, plan: Plan, seed: u64) -> Turn {
    let runner = deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(seed)
            .with_timeout(Some(STALLED * 2)),
    );
    let frames = Frames::new(&committee.session);
    let time = Time::default();
    let base = frames
        .get(&Digest(committee.session.genesis))
        .expect("the base");
    let kept = (0..plan.size).map(|_| Kept {
        tip: Arc::new(Mutex::new(base.clone())),
        waits: Kept::waits_by(&time),
        ended: Arc::default(),
    });
    let mut shared = Shared {
        kept: kept.collect(),
        frames,
        stores: if plan.bodiless == 0 {
            vec![BlockStore::new(); plan.size]
        } else {
            (0..plan.size).map(|_| BlockStore::new()).collect()
        },
        time,
        nullified: Arc::default(),
    };
    let mut turn = Turn::default();
    let runner = match plan.restart {
        None => runner,
        Some(restart) => {
            let (before, checkpoint) =
                run(runner, committee, plan, &shared, seed, restart.at, turn);
            turn = before;
            assert_eq!(
                turn.closed, None,
                "setup: the restart comes during the wait"
            );
            if !restart.same_process {
                for kept in &mut shared.kept {
                    kept.waits = Kept::waits_by(&shared.time);
                }
            }
            deterministic::Runner::from(checkpoint)
        }
    };
    let (mut turn, _) = run(runner, committee, plan, &shared, seed, STALLED, turn);
    turn.nullified = shared.nullified.lock().unwrap().is_some();
    turn.ended = shared
        .kept
        .iter()
        .map(|kept| kept.ended.lock().unwrap().clone())
        .collect();
    turn
}

/// Run the committee until every online member finalized a seal, or until `until`.
fn run(
    runner: deterministic::Runner,
    committee: &Committee,
    plan: Plan,
    shared: &Shared,
    seed: u64,
    until: Duration,
    mut turn: Turn,
) -> (Turn, deterministic::Checkpoint) {
    let session = committee.session.clone();
    let peers = committee.peers.clone();
    let schemes = committee.schemes.clone();
    let (frames, stores) = (shared.frames.clone(), shared.stores.clone());
    let (time, kept) = (shared.time.clone(), shared.kept.clone());
    let nullified = shared.nullified.clone();
    runner.start_and_recover(move |ctx| async move {
        let (network, oracle) = Network::new_with_peers(
            ctx.child("network"),
            NetConfig {
                max_size: 1024 * 1024,
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            peers.clone(),
        )
        .await;
        network.start();
        let mut channels = Vec::new();
        for peer in &peers {
            let control = oracle.control(peer.clone());
            let quota = Quota::per_second(std::num::NonZeroU32::MAX);
            channels.push((
                control.register(0, quota).await.unwrap(),
                control.register(1, quota).await.unwrap(),
                control.register(2, quota).await.unwrap(),
            ));
        }
        for from in &peers {
            for to in peers.iter().filter(|to| *to != from) {
                let link = Link {
                    latency: DELAY,
                    jitter: DELAY / 10,
                    success_rate: 1.0,
                };
                oracle
                    .add_link(from.clone(), to.clone(), link)
                    .await
                    .unwrap();
            }
        }

        let ticks = time.clone();
        ctx.child("time").spawn(move |ctx| async move {
            loop {
                let now = ctx.current().duration_since(UNIX_EPOCH).unwrap();
                ticks.0.store(now.as_millis() as u64, Ordering::Relaxed);
                ctx.sleep(Duration::from_millis(500)).await;
            }
        });
        let faulty = (plan.fault == Fault::Nullifies).then(|| {
            round_robin_leader(session.generation, SEAL_VIEW, peers.len()).unwrap() as usize
        });
        let offline = faulty.filter(|_| plan.bodiless > 0);
        // The seal's leader has the first turn, and those without its body
        // the last ones of the round.
        let receives: Vec<_> = (0..peers.len())
            .map(|node| {
                let leader = faulty.unwrap_or(0);
                (node + peers.len() - leader) % peers.len() < peers.len() - plan.bodiless
            })
            .collect();
        let (events, mut reported) = mpsc::unbounded_channel();
        for (node, (vote, certificate, resolver)) in channels.into_iter().enumerate() {
            let store = stores[node].clone();
            let member = Arc::new(Member {
                node,
                session: session.clone(),
                frames: frames.clone(),
                tip: kept[node].tip.clone(),
                waits: kept[node].waits.clone(),
                events: events.clone(),
            });
            // Which members wait turns with the seed.
            let place = (node + seed as usize) % plan.size;
            let wait = (place < plan.waiting)
                .then(|| kept[node].wait(plan, &session, &time, place < plan.frozen));
            let proposer = Arc::new(
                HandoffProposer::new(frames.clone(), session.clone(), member.committed())
                    .unwrap()
                    .with_private_reader(Some(member.private()))
                    .with_seal_parents(store.clone(), member.committed())
                    .with_reseal_wait(wait),
            );
            // The faulty member's own engine must not finalize the view.
            let withheld = nullified.clone();
            let is_faulty = faulty == Some(node);
            let (vote_sender, mut own_sender) = vote.0.split_with(
                move |origin: SplitOrigin,
                      recipients: &Recipients<FalconPublicKey>,
                      message: &IoBuf| {
                    if is_faulty && matches!(origin, SplitOrigin::Primary) {
                        let vote =
                            Vote::<SimplexFalconScheme, Digest>::decode(message.clone()).unwrap();
                        if matches!(vote, Vote::Finalize(_))
                            && *withheld.lock().unwrap() == Some(vote.view().get())
                        {
                            return None;
                        }
                    }
                    Some(recipients.clone())
                },
            );
            let mut watched = None;
            if is_faulty && nullified.lock().unwrap().is_none() {
                let (proposed, mut seals) = mpsc::unbounded_channel();
                watched = Some(proposed);
                let (scheme, nullified) = (schemes[node].clone(), nullified.clone());
                let epoch = Epoch::new(session.generation);
                ctx.child("nullifies").spawn(move |ctx| async move {
                    let Some(view) = seals.recv().await else {
                        return;
                    };
                    *nullified.lock().unwrap() = Some(view);
                    ctx.sleep(DELAY / 2).await;
                    let round = Round::new(epoch, View::new(view));
                    let vote = Nullify::sign::<Digest>(&scheme, round).unwrap();
                    let vote = Vote::<SimplexFalconScheme, Digest>::Nullify(vote).encode();
                    own_sender.send(Recipients::All, vote, true);
                });
            }
            let params = GlobalEngineParams::new(
                format!("closing-{node}"),
                session.generation,
                Digest(session.genesis),
            )
            .with_leader_timeout_secs(LEADER_TIMEOUT_SECS)
            .with_relaying_transport();
            let sink = Watched {
                proposed: Mutex::new(watched),
                frames: frames.clone(),
                sender: peers[node].clone(),
                stores: stores.iter().cloned().zip(receives.clone()).collect(),
            };
            let engine = build_global_engine(
                ctx.child("validator").with_attribute("node", node),
                schemes[node].clone(),
                oracle.control(peers[node].clone()),
                proposer,
                Arc::new(sink),
                member,
                store,
                params,
            )
            .start((vote_sender, vote.1), certificate, resolver);
            if offline == Some(node) {
                ctx.child("offline").spawn(move |ctx| async move {
                    ctx.sleep_until(UNIX_EPOCH + OFFLINE_AT).await;
                    engine.abort();
                });
            }
        }

        let time_up = events.clone();
        ctx.child("time_up").spawn(move |ctx| async move {
            ctx.sleep_until(UNIX_EPOCH + until).await;
            let _ = time_up.send_lossy(Event::TimeUp);
        });
        let online = peers.len() - usize::from(offline.is_some());
        while turn.finalized.len() < online {
            let event = reported.recv().await.expect("members run");
            let now = ctx.current().duration_since(UNIX_EPOCH).unwrap();
            let Event::Finalized(node, seal) = event else {
                return turn;
            };
            if frames.is_first(&seal) {
                turn.first = true;
            } else {
                turn.again.get_or_insert(now);
            }
            turn.finalized.insert(node);
            if turn.finalized.len() == online {
                turn.closed = Some(now);
            }
        }
        turn
    })
}

/// The turns of `plan` in which only a repeated seal closed the session, each
/// with its time and the waits its members ended. Every turn closes.
fn repeated(plan: Plan) -> Vec<(Duration, Vec<EndedWait>)> {
    let committee = Committee::of(plan.size);
    let turns: Vec<_> = (0..plan.turns)
        .map(|seed| turn(&committee, plan, seed))
        .collect();
    for (seed, turn) in turns.iter().enumerate() {
        assert!(
            turn.closed.is_some(),
            "a closing committee finalized no seal: {plan:?} seed {seed}: {turn:?}"
        );
        assert_eq!(turn.nullified, plan.fault == Fault::Nullifies);
        assert!(
            turn.ended.iter().all(|ended| ended.len() <= 1) || plan.restart.is_some(),
            "a member reports one wait once: {turn:?}"
        );
    }
    let repeated: Vec<_> = turns
        .into_iter()
        .filter(|turn| !turn.first)
        .map(|turn| (turn.again.unwrap(), turn.ended.concat()))
        .collect();
    let times = repeated.iter().map(|(at, _)| at.as_secs());
    println!(
        "MEASURE {plan:?} repeated={} first_s={:?} last_s={:?}",
        repeated.len(),
        times.clone().min(),
        times.max(),
    );
    repeated
}

/// [`repeated`] of a plan whose leader makes the committee repeat its seal.
fn mostly_repeated(plan: Plan) -> Vec<(Duration, Vec<EndedWait>)> {
    let repeated = repeated(plan);
    assert!(
        repeated.len() as u64 * 2 > plan.turns,
        "setup: most turns end in a repeated seal, not {}",
        repeated.len()
    );
    repeated
}

/// The wait ends when GLOBAL executed the data frame: no repeated seal
/// overtakes it, and the committee closes soon after.
fn closes_once_carried(plan: Plan) {
    let end = global_at(RIDES_AFTER);
    for (at, ended) in mostly_repeated(plan) {
        assert!(
            at >= end,
            "a repeated seal overtook the data frame at {at:?}"
        );
        assert!(at <= end + SETTLES, "closed only at {at:?}");
        assert_eq!(ended, [], "GLOBAL executed the frame: nothing to report");
    }
}

/// An honest committee finalizes the first seal it proposes, which waits for
/// nothing.
#[test]
fn a_first_seal_does_not_wait() {
    for size in [4, 7] {
        let plan = Plan {
            fault: Fault::None,
            carried: false,
            ..Plan::of(size)
        };
        assert_eq!(repeated(plan), [], "an honest committee repeated its seal");
        let committee = Committee::of(size);
        let closed = turn(&committee, plan, 0).closed.unwrap();
        assert!(closed < global_at(1), "a first seal took {closed:?}");
    }
}

/// Without the wait the repeated seal comes before the data frame's header.
#[test]
fn without_the_wait_a_repeated_seal_overtakes() {
    for size in [4, 7] {
        let plan = Plan {
            waiting: 0,
            ..Plan::of(size)
        };
        for (at, _) in mostly_repeated(plan) {
            assert!(at < global_at(RIDES_AFTER), "closed at {at:?}");
        }
    }
}

#[test]
fn four_members_repeat_their_seal_once_the_frame_is_carried() {
    closes_once_carried(Plan::of(4));
}

#[test]
fn seven_members_repeat_their_seal_once_the_frame_is_carried() {
    closes_once_carried(Plan::of(7));
}

/// A header that never rides: the wait ends with its window, and each member
/// that ends one says so.
#[test]
fn the_wait_ends_with_the_header_s_window() {
    let end = global_at(EXPIRES_AFTER);
    for size in [4, 7] {
        let plan = Plan {
            carried: false,
            ..Plan::of(size)
        };
        for (at, ended) in mostly_repeated(plan) {
            assert!(at >= end && at <= end + SETTLES, "closed at {at:?}");
            assert!(ended.len() >= plan.quorum(), "each voter ends its wait");
            assert!(ended.iter().all(|wait| wait.end == WaitEnd::Expired));
        }
    }
}

/// Members without the wait beside members with it. While the members without
/// it are no quorum of their own, a repeated seal needs one that waits.
fn mixed(size: usize, waiting: usize) {
    let plan = Plan {
        waiting,
        ..Plan::of(size)
    };
    if size - waiting < plan.quorum() {
        closes_once_carried(plan);
    } else {
        for (at, _) in mostly_repeated(plan) {
            assert!(at <= global_at(RIDES_AFTER) + SETTLES, "closed at {at:?}");
        }
    }
}

#[test]
fn a_third_and_less_without_the_wait() {
    for (size, without) in [(4, 1), (6, 1), (6, 2), (7, 2)] {
        mixed(size, size - without);
    }
}

#[test]
fn more_than_a_third_without_the_wait() {
    for (size, without) in [(4, 2), (6, 3), (7, 3), (7, 4)] {
        mixed(size, size - without);
    }
}

#[test]
fn a_third_and_less_with_the_wait() {
    for (size, waiting) in [(4, 1), (6, 1), (6, 2), (7, 2)] {
        mixed(size, waiting);
    }
}

/// When a committee of any size whose members see no GLOBAL frame has closed:
/// each counts its cap from the first seal's notarization, in the turn's first
/// seconds, so all of them end together.
const ALL_CAPPED: Duration = RESEAL_WAIT_CAP.saturating_add(SETTLES);

/// More than a third of the members never see GLOBAL move: they block a
/// quorum, and the committee closes when their waits reach the cap.
#[test]
fn members_whose_global_view_never_moves_stop_waiting() {
    for (size, frozen) in [(4, 2), (4, 4), (7, 3), (7, 7)] {
        closes_once_capped(Plan {
            frozen,
            ..Plan::of(size)
        });
    }
}

fn closes_once_capped(plan: Plan) {
    for (at, ended) in mostly_repeated(plan) {
        assert!(at >= RESEAL_WAIT_CAP, "closed before the cap, at {at:?}");
        assert!(at <= ALL_CAPPED, "closed only at {at:?}");
        assert!(!ended.is_empty());
        for wait in ended {
            assert_eq!(wait.end, WaitEnd::Capped);
            assert!(wait.waited >= RESEAL_WAIT_CAP);
        }
    }
}

/// The cap does not grow with the committee: most members of this one have no
/// turn to propose before it ends, and none sees GLOBAL move.
#[test]
fn a_large_committee_stops_waiting_as_soon_as_a_small_one() {
    let size = 34;
    closes_once_capped(Plan {
        turns: 3,
        frozen: size,
        ..Plan::of(size)
    });
}

/// Nor does it grow when members that never held the first seal's body are
/// needed for the quorum: they learn of the notarization as the others do.
/// Here as few members as can notarize the seal hold it, one of them goes
/// offline, and the rest have no turn before the cap.
#[test]
fn members_without_the_seal_s_body_stop_waiting_with_the_others() {
    let plan = Plan::of(34);
    closes_once_capped(Plan {
        turns: 3,
        frozen: plan.size,
        bodiless: plan.size - plan.quorum(),
        ..plan
    });
}

/// A third or less of the members with such a view delay nothing.
#[test]
fn a_few_members_whose_global_view_never_moves_delay_nothing() {
    for (size, frozen) in [(4, 1), (7, 2)] {
        let plan = Plan {
            frozen,
            ..Plan::of(size)
        };
        for (at, _) in mostly_repeated(plan) {
            assert!(at >= global_at(RIDES_AFTER), "overtaken at {at:?}");
            // Two members with such a view may lead one after the other.
            assert!(at <= global_at(RIDES_AFTER) + SETTLES * 2, "{at:?}");
        }
    }
}

/// Members that restart while they wait, and see no GLOBAL frame: a host
/// started again in its process resumes its wait, a new process waits at most
/// one cap more.
#[test]
fn a_restart_does_not_make_a_wait_endless() {
    let at = Duration::from_secs(400);
    for same_process in [true, false] {
        let plan = Plan {
            frozen: 4,
            restart: Some(Restart { at, same_process }),
            ..Plan::of(4)
        };
        let more = if same_process { Duration::ZERO } else { at };
        for (closed, _) in mostly_repeated(plan) {
            assert!(closed >= RESEAL_WAIT_CAP + more, "closed at {closed:?}");
            assert!(closed <= ALL_CAPPED + more, "closed only at {closed:?}");
        }
    }
}

/// Members that restart while they wait still see when the frame is carried.
#[test]
fn a_restart_does_not_end_a_wait() {
    for same_process in [true, false] {
        let at = Duration::from_secs(60);
        closes_once_carried(Plan {
            restart: Some(Restart { at, same_process }),
            ..Plan::of(4)
        });
    }
}
