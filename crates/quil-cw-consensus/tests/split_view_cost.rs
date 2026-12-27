//! What one view costs a committee of 19 when some of its members refuse the
//! proposal, on the application engine's own timeouts. The deterministic
//! runtime measures it in virtual time, so the figures do not depend on the
//! host.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use commonware_consensus::simplex::{
    elector::RoundRobin, mocks, types::Context, Config, Engine, Floor, ForwardingPolicy,
};
use commonware_consensus::types::{Epoch, Round, View, ViewDelta};
use commonware_consensus::{Automaton, CertifiableAutomaton, Relay};
use commonware_cryptography::{sha256::Digest, Sha256, Signer as _};
use commonware_math::algebra::Random;
use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
use commonware_parallel::Sequential;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_runtime::{deterministic, Clock as _, Quota, Runner, Spawner as _, Supervisor as _};
use commonware_utils::channel::oneshot;
use commonware_utils::{ordered::Set, NZUsize, NZU16};
use quil_cw_consensus::engine_host::GlobalEngineParams;
use quil_cw_consensus::falcon_base::{FalconPrivateKey, FalconPublicKey};
use quil_cw_consensus::falcon_simplex::SimplexFalconScheme;

const TEST_QUOTA: Quota = Quota::per_second(std::num::NonZeroU32::MAX);
const MEMBERS: usize = 19;
/// The votes that notarize, nullify or finalize a view.
const QUORUM: usize = MEMBERS - (MEMBERS - 1) / 3;
/// The view whose proposal some members refuse.
const REFUSED: View = View::new(4);
/// How often the test reads what the committee certified.
const LOOK: Duration = Duration::from_millis(50);

type App = mocks::application::Mailbox<Digest, FalconPublicKey>;

/// A member's application. The `refusing` members after the leader of
/// [`REFUSED`] refuse its proposal, `after` they were asked; everyone accepts
/// every other one.
#[derive(Clone)]
struct Member {
    app: App,
    clock: Arc<deterministic::Context>,
    after: Duration,
    index: usize,
    committee: Arc<Vec<FalconPublicKey>>,
    refusing: usize,
}

impl Member {
    fn refuses(&self, context: &Context<Digest, FalconPublicKey>) -> bool {
        let leader = self.committee.iter().position(|m| *m == context.leader);
        let leader = leader.expect("the leader is a member");
        let after_leader = (self.index + MEMBERS - leader - 1) % MEMBERS;
        context.round.view() == REFUSED && after_leader < self.refusing
    }
}

impl Automaton for Member {
    type Context = Context<Digest, FalconPublicKey>;
    type Digest = Digest;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Digest> {
        self.app.propose(context).await
    }

    async fn verify(&mut self, context: Self::Context, payload: Digest) -> oneshot::Receiver<bool> {
        if self.refuses(&context) {
            let (vote, answer) = oneshot::channel();
            let after = self.after;
            self.clock.child("refusal").spawn(move |clock| async move {
                clock.sleep(after).await;
                let _ = vote.send(false);
            });
            return answer;
        }
        self.app.verify(context, payload).await
    }
}

impl CertifiableAutomaton for Member {
    async fn certify(&mut self, round: Round, payload: Digest) -> oneshot::Receiver<bool> {
        self.app.certify(round, payload).await
    }
}

impl Relay for Member {
    type Digest = Digest;
    type PublicKey = FalconPublicKey;
    type Plan = <App as Relay>::Plan;

    fn broadcast(&mut self, payload: Digest, plan: Self::Plan) -> commonware_actor::Feedback {
        self.app.broadcast(payload, plan)
    }
}

/// How the refused view ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    Finalized,
    Nullified,
}

/// How [`REFUSED`] ended when `refusing` members refused its proposal `after`
/// they were asked, and how long after the view before it finalized. The next
/// view finalized too.
fn refused_view(refusing: usize, after: Duration) -> (End, Duration) {
    let keys: Vec<FalconPrivateKey> = (0..MEMBERS)
        .map(|_| FalconPrivateKey::random(commonware_utils::test_rng()))
        .collect();
    let participants: Vec<FalconPublicKey> = keys.iter().map(|key| key.public_key()).collect();
    let set: Set<FalconPublicKey> = participants.clone().try_into().unwrap();
    let schemes: Vec<SimplexFalconScheme> = keys
        .into_iter()
        .map(|key| SimplexFalconScheme::signer(b"app", set.clone(), key).unwrap())
        .collect();
    let committee = Arc::new(participants.clone());
    let epoch = Epoch::new(1);
    // An application shard's engine runs on these.
    let production = GlobalEngineParams::new("timeouts", 1, Digest([0; 32]));

    deterministic::Runner::timed(Duration::from_secs(600)).start(|context| async move {
        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            NetConfig {
                max_size: 1024 * 1024,
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            participants.clone(),
        )
        .await;
        network.start();
        let mut channels = HashMap::new();
        for member in &participants {
            let control = oracle.control(member.clone());
            channels.insert(
                member.clone(),
                (
                    control.register(0, TEST_QUOTA).await.unwrap(),
                    control.register(1, TEST_QUOTA).await.unwrap(),
                    control.register(2, TEST_QUOTA).await.unwrap(),
                ),
            );
        }
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: 1.0,
        };
        for from in &participants {
            for to in participants.iter().filter(|to| *to != from) {
                oracle
                    .add_link(from.clone(), to.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }

        let elector = RoundRobin::<Sha256>::default();
        let relay = Arc::new(mocks::relay::Relay::new());
        let mut engines = Vec::new();
        let mut reporters = Vec::new();
        for (index, member) in participants.iter().enumerate() {
            let vctx = context.child("validator").with_attribute("pk", member);
            let reporter = mocks::reporter::Reporter::new(
                vctx.child("reporter"),
                mocks::reporter::Config {
                    participants: set.clone(),
                    scheme: schemes[index].clone(),
                    elector: elector.clone(),
                },
            );
            reporters.push(reporter.clone());
            let (actor, app) = mocks::application::Application::new(
                vctx.child("app"),
                mocks::application::Config {
                    hasher: Sha256::default(),
                    relay: relay.clone(),
                    me: member.clone(),
                    propose_latency: (10.0, 5.0),
                    verify_latency: (10.0, 5.0),
                    certify_latency: (10.0, 5.0),
                    should_certify: mocks::application::Certifier::Always,
                },
            );
            actor.start();
            let application = Member {
                app,
                clock: Arc::new(vctx.child("clock")),
                after,
                index,
                committee: committee.clone(),
                refusing,
            };
            let engine = Engine::new(
                vctx.child("engine"),
                Config {
                    scheme: schemes[index].clone(),
                    elector: elector.clone(),
                    blocker: oracle.control(member.clone()),
                    automaton: application.clone(),
                    relay: application,
                    reporter,
                    strategy: Sequential,
                    partition: format!("split-{index}"),
                    mailbox_size: NZUsize!(1024),
                    epoch,
                    floor: Floor::Genesis(mocks::application::genesis::<Sha256>(epoch)),
                    leader_timeout: production.leader_timeout,
                    certification_timeout: production.certification_timeout,
                    timeout_retry: production.timeout_retry,
                    fetch_timeout: production.fetch_timeout,
                    activity_timeout: ViewDelta::new(production.activity_timeout),
                    skip_timeout: ViewDelta::new(production.skip_timeout),
                    fetch_concurrent: NZUsize!(4),
                    replay_buffer: NZUsize!(1024 * 1024),
                    write_buffer: NZUsize!(1024 * 1024),
                    page_cache: CacheRef::from_pooler(&vctx, NZU16!(1024), NZUsize!(10)),
                    forwarding: ForwardingPolicy::Disabled,
                    certificate_fanout: None,
                },
            );
            let (vote, certificate, resolver) = channels.remove(member).unwrap();
            engines.push(engine.start(vote, certificate, resolver));
        }

        let seen = &reporters[0];
        let before = REFUSED.previous().unwrap();
        let mut entered: Option<SystemTime> = None;
        let mut ended: Option<(End, Duration)> = None;
        // The runner's own limit ends a committee that stops.
        loop {
            context.sleep(LOOK).await;
            let finalized = |view: View| seen.finalizations.lock().contains_key(&view);
            let now = context.current();
            if entered.is_none() && finalized(before) {
                entered = Some(now);
            }
            if let (Some(entered), None) = (entered, &ended) {
                let cost = now.duration_since(entered).unwrap();
                if finalized(REFUSED) {
                    ended = Some((End::Finalized, cost));
                } else if seen.nullifications.lock().contains_key(&REFUSED) {
                    ended = Some((End::Nullified, cost));
                }
            }
            if finalized(REFUSED.next()) {
                if let Some(ended) = ended.take() {
                    break ended;
                }
            }
        }
    })
}

/// A view that neither side has a quorum in lasts the certification timeout:
/// the members that voted for the proposal nullify only then. With a quorum
/// either way it ends at once.
#[test]
fn a_view_without_a_quorum_either_way_lasts_the_certification_timeout() {
    let timeout = GlobalEngineParams::new("timeouts", 1, Digest([0; 32])).certification_timeout;
    let at_once = Duration::from_secs(2);
    let mut figures = Vec::new();
    for refusing in [0, 6, 7, 8, 9, 10, 11, 12, 13, 18] {
        let (end, cost) = refused_view(refusing, Duration::ZERO);
        println!("measured: {refusing} of {MEMBERS} refuse: {end:?} after {cost:?}");
        figures.push((refusing, end, cost));
    }
    for (refusing, end, cost) in figures {
        if MEMBERS - refusing >= QUORUM {
            assert_eq!(end, End::Finalized, "{refusing} refuse");
            assert!(
                cost < at_once,
                "{refusing} refuse: finalized after {cost:?}"
            );
        } else if refusing >= QUORUM {
            assert_eq!(end, End::Nullified, "{refusing} refuse");
            assert!(
                cost < at_once,
                "SLOW REFUSAL: {refusing} refuse: nullified after {cost:?}"
            );
        } else {
            assert_eq!(end, End::Nullified, "{refusing} refuse");
            assert!(
                cost + at_once > timeout && cost < timeout + at_once,
                "SPLIT VIEW: {refusing} refuse: nullified after {cost:?}, not at the \
                 certification timeout {timeout:?}"
            );
        }
    }
}

/// The same view when the refusals come only once the voters' patience ran
/// out: a quorum of them ends it then, and a split one still lasts no longer
/// than the certification timeout, which runs from its start.
#[test]
fn a_view_whose_refusals_wait_lasts_no_longer_than_the_certification_timeout() {
    let patience = quil_cw_consensus::adapters::VERIFY_PATIENCE;
    let (at_once, timeout) = (Duration::from_secs(2), Duration::from_secs(35));
    let mut figures = Vec::new();
    for refusing in [0, 1, 6, 7, 9, 12, 13, 18] {
        let (end, cost) = refused_view(refusing, patience);
        println!(
            "measured: {refusing} of {MEMBERS} refuse {patience:?} late: {end:?} after {cost:?}"
        );
        figures.push((refusing, end, cost));
    }
    for (refusing, end, cost) in figures {
        let (expected, from) = if MEMBERS - refusing >= QUORUM {
            (End::Finalized, Duration::ZERO)
        } else if refusing >= QUORUM {
            (End::Nullified, patience)
        } else {
            (End::Nullified, timeout - at_once)
        };
        assert_eq!(end, expected, "{refusing} refuse late");
        let to = match expected {
            End::Nullified if refusing < QUORUM => timeout + at_once,
            _ => from + at_once,
        };
        assert!(
            cost >= from && cost < to,
            "SPLIT VIEW: {refusing} refuse late: {end:?} after {cost:?}, not within {from:?} to {to:?}"
        );
    }
}
