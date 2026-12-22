//! The cold-start window runs on the monotonic clock alone: a runtime clock
//! that runs ahead (a wall clock set forward; here the deterministic
//! runtime, whose clock jumps to each next timer) does not end it early, and
//! one that stands or was set back does not hold it past the window.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use commonware_codec::Encode as _;
use commonware_consensus::simplex::types::{Certificate, Notarization, Notarize, Proposal};
use commonware_consensus::simplex::{
    elector::RoundRobin, mocks, ColdStart, Config, Engine, Floor, ForwardingPolicy,
};
use commonware_consensus::types::{Epoch, Round, View, ViewDelta};
use commonware_cryptography::{sha256::Digest, Sha256, Signer as _};
use commonware_p2p::simulated::{Config as NetConfig, Link, Network, Oracle};
use commonware_p2p::{Recipients, Sender as _};
use commonware_parallel::Sequential;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_runtime::{deterministic, Clock as _, Handle, Quota, Runner, Supervisor as _};
use commonware_utils::{ordered::Set, NZUsize, NZU16};

use commonware_math::algebra::Random;
use quil_cw_consensus::falcon_base::{FalconPrivateKey, FalconPublicKey};
use quil_cw_consensus::falcon_simplex::SimplexFalconScheme;

const TEST_QUOTA: Quota = Quota::per_second(std::num::NonZeroU32::MAX);
const MEMBERS: usize = 4;

type Reporter = mocks::reporter::Reporter<
    deterministic::Context,
    SimplexFalconScheme,
    RoundRobin<Sha256>,
    Digest,
>;

/// A committee of four whose member 0 runs a cold seat.
struct Committee {
    namespace: Vec<u8>,
    keys: Vec<FalconPrivateKey>,
    participants: Vec<FalconPublicKey>,
    epoch: Epoch,
}

impl Committee {
    fn new() -> Self {
        let keys: Vec<FalconPrivateKey> = (0..MEMBERS)
            .map(|_| FalconPrivateKey::random(commonware_utils::test_rng()))
            .collect();
        let participants = keys.iter().map(|key| key.public_key()).collect();
        Self {
            namespace: b"global".to_vec(),
            keys,
            participants,
            epoch: Epoch::new(333),
        }
    }

    fn set(&self) -> Set<FalconPublicKey> {
        self.participants.clone().try_into().unwrap()
    }

    fn scheme(&self, member: usize) -> SimplexFalconScheme {
        SimplexFalconScheme::signer(&self.namespace, self.set(), self.keys[member].clone()).unwrap()
    }

    /// Members 1 to 3's notarization of a proposal in `view`, encoded.
    fn notarization(&self, view: u64) -> Vec<u8> {
        let round = Round::new(self.epoch, View::new(view));
        let proposal = Proposal::new(round, View::new(view - 1), Digest([1; 32]));
        let votes: Vec<_> = (1..MEMBERS)
            .map(|member| Notarize::sign(&self.scheme(member), proposal.clone()).unwrap())
            .collect();
        let notarization = Notarization::from_notarizes(&self.scheme(0), &votes, &Sequential)
            .expect("a quorum of notarizes");
        Certificate::Notarization(notarization).encode().to_vec()
    }

    /// Starts member 0's engine through a cold gate of `window` that sets
    /// `released` when it releases.
    async fn start_cold_seat(
        &self,
        context: &deterministic::Context,
        oracle: &Oracle<FalconPublicKey, deterministic::Context>,
        window: Duration,
        released: Arc<AtomicBool>,
    ) -> (Reporter, Handle<()>) {
        let scheme = self.scheme(0);
        let me = self.participants[0].clone();
        let control = oracle.control(me.clone());
        let vote = control.register(0, TEST_QUOTA).await.unwrap();
        let cert = control.register(1, TEST_QUOTA).await.unwrap();
        let resolver = control.register(2, TEST_QUOTA).await.unwrap();

        let elector = RoundRobin::<Sha256>::default();
        let relay = Arc::new(mocks::relay::Relay::new());
        let vctx = context.child("validator");
        let reporter = mocks::reporter::Reporter::new(
            vctx.child("reporter"),
            mocks::reporter::Config {
                participants: self.set(),
                scheme: scheme.clone(),
                elector: elector.clone(),
            },
        );
        let (actor, application) = mocks::application::Application::new(
            vctx.child("app"),
            mocks::application::Config {
                hasher: Sha256::default(),
                relay,
                me: me.clone(),
                propose_latency: (10.0, 5.0),
                verify_latency: (10.0, 5.0),
                certify_latency: (10.0, 5.0),
                should_certify: mocks::application::Certifier::Always,
            },
        );
        actor.start();
        let cfg = Config {
            scheme,
            elector,
            blocker: oracle.control(me.clone()),
            automaton: application.clone(),
            relay: application.clone(),
            reporter: reporter.clone(),
            strategy: Sequential,
            partition: "cold-window".to_string(),
            mailbox_size: NZUsize!(1024),
            epoch: self.epoch,
            floor: Floor::Genesis(mocks::application::genesis::<Sha256>(self.epoch)),
            leader_timeout: Duration::from_secs(1),
            certification_timeout: Duration::from_secs(2),
            timeout_retry: Duration::from_secs(10),
            fetch_timeout: Duration::from_secs(1),
            activity_timeout: ViewDelta::new(10),
            skip_timeout: ViewDelta::new(5),
            fetch_concurrent: NZUsize!(4),
            replay_buffer: NZUsize!(1024 * 1024),
            write_buffer: NZUsize!(1024 * 1024),
            page_cache: CacheRef::from_pooler(&vctx, NZU16!(1024), NZUsize!(10)),
            forwarding: ForwardingPolicy::Disabled,
            certificate_fanout: None,
        };
        let on_release: commonware_consensus::simplex::OnColdRelease =
            Arc::new(move |_| released.store(true, Ordering::Release));
        let engine = Engine::new(vctx.child("engine"), cfg).with_cold_start(ColdStart {
            window,
            on_release: Some(on_release),
            on_settle: None,
        });
        (reporter, engine.start(vote, cert, resolver))
    }
}

/// A cold seat alone in its committee hears no member above it, so its gate
/// releases as soon as the window has passed. The runtime clock passes six
/// windows while the monotonic clock passes a fraction of one: the gate
/// stays closed.
#[test]
fn a_cold_window_outlasts_a_runtime_clock_that_runs_ahead() {
    const WINDOW: Duration = Duration::from_secs(600);
    const AHEAD: Duration = Duration::from_secs(3_600);
    let committee = Committee::new();
    let released = Arc::new(AtomicBool::new(false));
    let started = Instant::now();

    let executor = deterministic::Runner::timed(AHEAD * 2);
    let seen = released.clone();
    executor.start(|context| async move {
        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            NetConfig {
                max_size: 1024 * 1024,
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            committee.participants.clone(),
        )
        .await;
        network.start();
        let _seat = committee
            .start_cold_seat(&context, &oracle, WINDOW, seen)
            .await;
        context.sleep(AHEAD).await;
    });

    let real = started.elapsed();
    assert!(
        real < WINDOW,
        "inconclusive: the monotonic clock passed the {WINDOW:?} window too ({real:?})"
    );
    println!("measured: runtime clock {AHEAD:?} ahead, monotonic {real:?}");
    assert!(
        !released.load(Ordering::Acquire),
        "the cold gate released after {real:?} of its {WINDOW:?} window: it ran on the \
         runtime clock, which ran {AHEAD:?} ahead"
    );
}

/// The monotonic clock passes the window while the runtime's wall clock
/// stands still (the deterministic runtime's stands while the test blocks
/// its thread, as a wall clock set back by that long would read). A
/// notarization then makes the seat check its gate: it releases, before
/// the runtime clock passed half the window. A gate that also waited on the
/// wall clock would hold a seat whose clock was set back by D for D plus
/// the window.
#[test]
fn a_cold_window_ends_on_the_monotonic_clock_while_the_wall_clock_stands() {
    const WINDOW: Duration = Duration::from_secs(3);
    let committee = Committee::new();
    let released = Arc::new(AtomicBool::new(false));

    let executor = deterministic::Runner::timed(WINDOW * 20);
    let seen = released.clone();
    executor.start(|context| async move {
        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            NetConfig {
                max_size: 1024 * 1024,
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            committee.participants.clone(),
        )
        .await;
        network.start();
        let me = committee.participants[0].clone();
        let other = committee.participants[1].clone();
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: 1.0,
        };
        oracle
            .add_link(other.clone(), me.clone(), link)
            .await
            .unwrap();
        let (mut certificates, _) = oracle.control(other).register(1, TEST_QUOTA).await.unwrap();
        let start = context.current();
        let (reporter, _handle) = committee
            .start_cold_seat(&context, &oracle, WINDOW, seen)
            .await;
        // The seat replays and arms its gate.
        context.sleep(Duration::from_millis(50)).await;

        let blocked = Instant::now();
        std::thread::sleep(WINDOW + Duration::from_millis(500));
        let real = blocked.elapsed();
        certificates.send(Recipients::One(me), committee.notarization(1), true);
        let checked = loop {
            let held = reporter.notarizations.lock().contains_key(&View::new(1));
            let runtime = context.current().duration_since(start).unwrap();
            if held && released.load(Ordering::Acquire) {
                break runtime;
            }
            assert!(
                runtime < WINDOW / 2,
                "the cold gate held (notarization taken: {held}) when the monotonic clock \
                 passed its {WINDOW:?} window ({real:?}) while the runtime's wall clock stood \
                 at {runtime:?} into it"
            );
            context.sleep(Duration::from_millis(10)).await;
        };
        println!(
            "measured: released with monotonic {real:?} past the gate's start, runtime \
             {checked:?}"
        );
    });
}
