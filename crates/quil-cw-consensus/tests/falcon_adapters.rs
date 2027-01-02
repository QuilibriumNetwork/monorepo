//! End-to-end: a real simplex Engine finalizing while driven by OUR
//! `FalconAutomaton` / `FalconRelay` / `FalconReporter` adapters (not
//! commonware's mocks), over trivial in-memory seam impls. This proves the
//! production adapter GLUE — propose → digest → verify → notarize/finalize
//! report — wires correctly into the Engine.
//!
//! Simplification vs the real node: all nodes share ONE `BlockStore`, so a
//! proposed frame is visible to every verifier without a real transport (the
//! `FrameSink` is a no-op here). The transport is exercised separately by the
//! mock-relay round in `falcon_finalize.rs`; here we validate the adapters.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use commonware_consensus::simplex::mocks;
use commonware_consensus::simplex::types::{Proposal, Subject};
use commonware_consensus::types::{Epoch, Round, View};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_cryptography::{certificate::Scheme as _, Hasher as _, Sha256, Signer as _};
use commonware_math::algebra::Random;
use commonware_p2p::simulated::{Config as NetConfig, Link, Network, Oracle, Receiver, Sender};
use commonware_p2p::Recipients;
use commonware_parallel::Sequential;
use commonware_runtime::{deterministic, Quota, Runner, Supervisor as _};
use commonware_utils::channel::fallible::FallibleExt as _;
use commonware_utils::channel::mpsc;
use commonware_utils::{ordered::Set, N3f1, NZUsize};

use quil_cw_consensus::adapters::{BlockStore, FrameFinalizer, FrameSink, GlobalProposer};
use quil_cw_consensus::engine_host::{build_global_engine, GlobalEngineParams};
use quil_cw_consensus::falcon_base::{FalconPrivateKey, FalconPublicKey};
use quil_cw_consensus::falcon_simplex::SimplexFalconScheme;

type Chan = (
    Sender<FalconPublicKey, deterministic::Context>,
    Receiver<FalconPublicKey>,
);
const TEST_QUOTA: Quota = Quota::per_second(std::num::NonZeroU32::MAX);

// --- in-memory seam impls -------------------------------------------------

/// Builds a deterministic frame digest per (view, parent); "bytes" = the digest.
struct TestProposer {
    certified_floor: Option<u64>,
}
impl GlobalProposer for TestProposer {
    fn propose(&self, view: u64, parent: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        if let Some(floor) = self.certified_floor {
            assert!(
                view > floor,
                "the host must resume above the certified view"
            );
        }
        let mut h = Sha256::default();
        h.update(&view.to_be_bytes());
        h.update(parent.as_ref());
        let digest = h.finalize();
        Some((digest, digest.as_ref().to_vec()))
    }
    fn verify(
        &self,
        view: u64,
        parent: Sha256Digest,
        digest: Sha256Digest,
        bytes: Option<Vec<u8>>,
    ) -> bool {
        let mut h = Sha256::default();
        h.update(&view.to_be_bytes());
        h.update(parent.as_ref());
        h.finalize() == digest && bytes.as_deref() == Some(digest.as_ref())
    }
}

struct NoopSink;
impl FrameSink for NoopSink {
    fn broadcast(&self, _d: Sha256Digest, _b: Vec<u8>, _r: Recipients<FalconPublicKey>) {}
}

/// Signals every finalized view onto a channel so the test can await progress.
struct SignalFinalizer {
    tx: mpsc::UnboundedSender<u64>,
}
impl FrameFinalizer for SignalFinalizer {
    fn on_notarized(&self, _v: u64, _d: Sha256Digest, _b: Option<Vec<u8>>) {}
    fn on_finalized(
        &self,
        view: u64,
        _d: Sha256Digest,
        _b: Option<Vec<u8>>,
        _c: Option<Vec<u8>>,
        _lv: bool,
    ) {
        let _ = self.tx.send_lossy(view);
    }
}

async fn register_one(
    oracle: &mut Oracle<FalconPublicKey, deterministic::Context>,
    v: FalconPublicKey,
) -> (Chan, Chan, Chan) {
    let control = oracle.control(v);
    let vote = control.register(0, TEST_QUOTA).await.unwrap();
    let cert = control.register(1, TEST_QUOTA).await.unwrap();
    let resolver = control.register(2, TEST_QUOTA).await.unwrap();
    (vote, cert, resolver)
}

#[test]
fn falcon_adapters_finalize() {
    run_adapters(None);
}

#[test]
fn falcon_adapters_resume_certified_view_despite_different_local_genesis() {
    run_adapters(Some(50));
}

fn run_adapters(certified_view: Option<u64>) {
    let n: usize = 4;
    let namespace = b"global".to_vec();

    let sks: Vec<FalconPrivateKey> = (0..n)
        .map(|_| FalconPrivateKey::random(commonware_utils::test_rng()))
        .collect();
    let participants: Vec<FalconPublicKey> = sks.iter().map(|s| s.public_key()).collect();
    let part_set: Set<FalconPublicKey> = participants.clone().try_into().unwrap();
    let schemes: Vec<SimplexFalconScheme> = sks
        .into_iter()
        .map(|sk| SimplexFalconScheme::signer(&namespace, part_set.clone(), sk).unwrap())
        .collect();

    let target_view = certified_view.unwrap_or(0) + 10;
    let epoch = Epoch::new(333);
    let checkpoint = certified_view.map(|view| {
        let proposal = Proposal::new(
            Round::new(epoch, View::new(view)),
            View::new(view - 1),
            Sha256Digest([0xCC; 32]),
        );
        let attestations: Vec<_> = schemes[..3]
            .iter()
            .map(|scheme| {
                scheme
                    .sign(Subject::Finalize {
                        proposal: &proposal,
                    })
                    .unwrap()
            })
            .collect();
        quil_cw_consensus::app_cert::AppFinalization {
            proposal,
            certificate: schemes[0]
                .assemble::<_, N3f1>(attestations, &Sequential)
                .unwrap(),
        }
    });

    let executor = deterministic::Runner::timed(Duration::from_secs(300));
    executor.start(|context| async move {
        let (network, mut oracle) = Network::new_with_peers(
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

        let mut regs: HashMap<FalconPublicKey, (Chan, Chan, Chan)> = HashMap::new();
        for v in participants.iter() {
            regs.insert(v.clone(), register_one(&mut oracle, v.clone()).await);
        }
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: 1.0,
        };
        for v1 in participants.iter() {
            for v2 in participants.iter() {
                if v1 != v2 {
                    oracle
                        .add_link(v1.clone(), v2.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        // Shared seams across all nodes.
        let store = BlockStore::new();
        let proposer = Arc::new(TestProposer {
            certified_floor: certified_view,
        });
        let (fin_tx, mut fin_rx) = mpsc::unbounded_channel::<u64>();
        let finalizer = Arc::new(SignalFinalizer { tx: fin_tx });

        // Genesis payload digest (shared across nodes).
        let genesis = mocks::application::genesis::<Sha256>(epoch);
        let mut handlers = Vec::new();
        for (idx, v) in participants.iter().enumerate() {
            let vctx = context.child("validator").with_attribute("pk", v);
            let params = if let Some(checkpoint) = &checkpoint {
                GlobalEngineParams::new(
                    format!("adapters-{idx}"),
                    333,
                    Sha256Digest([idx as u8; 32]),
                )
                .with_finalized_floor(checkpoint.clone())
                .unwrap()
            } else {
                GlobalEngineParams::new(format!("adapters-{idx}"), 333, genesis)
            };

            // Build the whole engine through the production host wrapper.
            let engine = build_global_engine(
                vctx,
                schemes[idx].clone(),
                oracle.control(v.clone()),
                proposer.clone(),
                Arc::new(NoopSink),
                finalizer.clone(),
                store.clone(),
                params,
            );
            let (vote, cert, resolver) = regs.remove(v).expect("registered");
            handlers.push(engine.start(vote, cert, resolver));
        }

        // Wait until our FalconReporter observes the target view finalize.
        let mut max_seen = 0u64;
        while max_seen < target_view {
            let v = fin_rx.recv().await.expect("finalization signal");
            if v > max_seen {
                max_seen = v;
            }
        }
        assert!(max_seen >= target_view, "reached finalized view {max_seen}");
    });
}

/// Declines its first turns the way a production-paced leader does.
struct PacedProposer {
    declines: std::sync::atomic::AtomicU32,
    retry: bool,
}
impl GlobalProposer for PacedProposer {
    fn propose(&self, _view: u64, _parent: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        use std::sync::atomic::Ordering;
        if self.declines.load(Ordering::Acquire) > 0 {
            self.declines.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some((Sha256Digest([7; 32]), vec![7]))
    }
    fn verify(&self, _: u64, _: Sha256Digest, _: Sha256Digest, _: Option<Vec<u8>>) -> bool {
        false
    }
    fn propose_retry(&self) -> Option<Duration> {
        self.retry.then_some(Duration::from_millis(250))
    }
}

fn paced_propose(retry: bool) -> Option<Sha256Digest> {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
        let proposer = Arc::new(PacedProposer {
            declines: 3.into(),
            retry,
        });
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            proposer,
            BlockStore::new(),
        );
        let round = Round::new(Epoch::new(1), View::new(5));
        let pending = automaton
            .propose(Context {
                round,
                leader,
                parent: (View::new(4), Sha256Digest([1; 32])),
            })
            .await;
        pending.await.ok()
    })
}

#[test]
fn pacing_leader_holds_its_turn_and_others_give_it_up() {
    assert_eq!(paced_propose(true), Some(Sha256Digest([7; 32])));
    assert_eq!(
        paced_propose(false),
        None,
        "a declined turn without a retry nullifies the view"
    );
}

/// Votes only for the leader's body.
struct LeaderOnlyVerifier;
impl GlobalProposer for LeaderOnlyVerifier {
    fn propose(&self, _view: u64, _parent: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        None
    }
    fn verify(&self, _: u64, _: Sha256Digest, _: Sha256Digest, bytes: Option<Vec<u8>>) -> bool {
        bytes.as_deref() == Some(&b"leader body"[..])
    }
}

/// One committee member's bodies under a proposal's digest, however many
/// arrive first, hold one place: the leader's body arriving after them is
/// still held, voted for and sealed.
#[test]
fn one_member_cannot_crowd_out_the_leaders_body() {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
        let store = BlockStore::new();
        let payload = Sha256Digest([11; 32]);
        for n in 0..8u8 {
            store.put_from(payload, vec![n; 16], b"member");
        }
        store.put_from(payload, b"leader body".to_vec(), b"leader");
        assert_eq!(store.candidates(&payload).len(), 2);
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            Arc::new(LeaderOnlyVerifier),
            store.clone(),
        );
        let round = Round::new(Epoch::new(1), View::new(5));
        let pending = automaton
            .verify(
                Context {
                    round,
                    leader,
                    parent: (View::new(4), Sha256Digest([1; 32])),
                },
                payload,
            )
            .await;
        assert_eq!(pending.await.ok(), Some(true));
        assert_eq!(
            store.get_with_verification(&payload),
            Some((b"leader body".to_vec(), true))
        );
    });
}

/// A vote that ends without its proposal's body marks it: the body that
/// comes later is told to be late, once; one no vote waited for is not, and a
/// held one has arrived already.
#[test]
fn a_body_after_a_vote_gave_up_on_it_is_told_late_once() {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
        let store = BlockStore::new();
        let payload = Sha256Digest([11; 32]);
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            Arc::new(LeaderOnlyVerifier),
            store.clone(),
        );
        let pending = automaton
            .verify(
                Context {
                    round: Round::new(Epoch::new(1), View::new(5)),
                    leader,
                    parent: (View::new(4), Sha256Digest([1; 32])),
                },
                payload,
            )
            .await;
        assert_eq!(pending.await.ok(), Some(false));
        assert_eq!(store.first_arrival(&Sha256Digest([12; 32])), Some(false));
        assert_eq!(
            store.first_arrival(&payload),
            Some(true),
            "a vote gave up on this body"
        );
        assert_eq!(store.first_arrival(&payload), Some(false));
        store.put(payload, b"leader body".to_vec());
        assert_eq!(store.first_arrival(&payload), None);
    });
}

/// Builds at once when asked, but paces itself first.
struct PacingProposer {
    calls: std::sync::atomic::AtomicU32,
}
impl GlobalProposer for PacingProposer {
    fn propose(&self, _view: u64, _parent: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Some((Sha256Digest([8; 32]), vec![8]))
    }
    fn verify(&self, _: u64, _: Sha256Digest, _: Sha256Digest, _: Option<Vec<u8>>) -> bool {
        false
    }
    fn proposal_pacing(
        &self,
        _context: quil_cw_consensus::adapters::ProposalContext,
    ) -> Option<Duration> {
        Some(Duration::from_secs(5))
    }
}

/// The pacing is waited out before the proposer is asked to build, so a
/// proposal holds nothing (a selected-parent execution lease) through it.
#[test]
fn a_pacing_leader_is_asked_to_build_only_after_its_wait() {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    use commonware_runtime::Clock as _;
    use std::sync::atomic::Ordering;
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
        let proposer = Arc::new(PacingProposer { calls: 0.into() });
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            proposer.clone(),
            BlockStore::new(),
        );
        let started = context.current();
        let round = Round::new(Epoch::new(1), View::new(5));
        let pending = automaton
            .propose(Context {
                round,
                leader,
                parent: (View::new(4), Sha256Digest([1; 32])),
            })
            .await;
        context.sleep(Duration::from_secs(4)).await;
        assert_eq!(
            proposer.calls.load(Ordering::Acquire),
            0,
            "nothing is built while pacing"
        );
        assert_eq!(pending.await.ok(), Some(Sha256Digest([8; 32])));
        assert!(context.current().duration_since(started).unwrap() >= Duration::from_secs(5));
        assert_eq!(proposer.calls.load(Ordering::Acquire), 1);
    });
}

/// Cannot tell its pacing until its first attempt has declined, the way a
/// GLOBAL leader cannot while its parent's height is not known here, then
/// paces `pacing` once; with `declines_always` it never builds.
struct LatePacingProposer {
    attempts: std::sync::atomic::AtomicU32,
    paced: std::sync::atomic::AtomicU32,
    pacing: Duration,
    declines_always: bool,
}
impl LatePacingProposer {
    fn new(pacing: Duration, declines_always: bool) -> Arc<Self> {
        Arc::new(Self {
            attempts: 0.into(),
            paced: 0.into(),
            pacing,
            declines_always,
        })
    }
}
impl GlobalProposer for LatePacingProposer {
    fn propose(&self, _view: u64, _parent: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        use std::sync::atomic::Ordering;
        let attempt = self.attempts.fetch_add(1, Ordering::AcqRel) + 1;
        (attempt > 1 && !self.declines_always).then(|| (Sha256Digest([9; 32]), vec![9]))
    }
    fn verify(&self, _: u64, _: Sha256Digest, _: Sha256Digest, _: Option<Vec<u8>>) -> bool {
        false
    }
    fn propose_retry(&self) -> Option<Duration> {
        Some(Duration::from_secs(1))
    }
    fn proposal_pacing(
        &self,
        _context: quil_cw_consensus::adapters::ProposalContext,
    ) -> Option<Duration> {
        use std::sync::atomic::Ordering;
        if self.attempts.load(Ordering::Acquire) == 0 {
            return None;
        }
        if self.declines_always {
            self.paced.fetch_add(1, Ordering::AcqRel);
            return Some(self.pacing);
        }
        (self.paced.fetch_add(1, Ordering::AcqRel) == 0).then_some(self.pacing)
    }
}

/// Ask `proposer` for view 5's proposal; `Some((digest, seconds))` once it
/// built, `None` if the turn was given up.
fn late_paced_propose(proposer: Arc<LatePacingProposer>) -> Option<(Sha256Digest, u64)> {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    use commonware_runtime::Clock as _;
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    deterministic::Runner::timed(Duration::from_secs(300)).start(|context| async move {
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            proposer,
            BlockStore::new(),
        );
        let started = context.current();
        let pending = automaton
            .propose(Context {
                round: Round::new(Epoch::new(1), View::new(5)),
                leader,
                parent: (View::new(4), Sha256Digest([1; 32])),
            })
            .await;
        let digest = pending.await.ok()?;
        let elapsed = context.current().duration_since(started).unwrap();
        Some((digest, elapsed.as_secs()))
    })
}

/// A leader that learns its pacing only while it retries waits it out before
/// it builds again, instead of building at its next retry and pacing inside
/// the build on inputs copied too early (2026-11-04: one archive's GLOBAL
/// proposals carried about 10 shard headers, the others' about 95).
#[test]
fn a_leader_paces_when_it_learns_its_pacing_after_the_view_started() {
    use std::sync::atomic::Ordering;
    let proposer = LatePacingProposer::new(Duration::from_secs(5), false);
    let built = late_paced_propose(proposer.clone());
    // Declined at 0 s, retried after 1 s, then paced 5 s: built at 6 s.
    assert_eq!(
        built,
        Some((Sha256Digest([9; 32]), 6)),
        "the pacing learned at the retry is waited out before the second attempt"
    );
    assert_eq!(proposer.attempts.load(Ordering::Acquire), 2);
}

/// Pacing asked before every attempt cannot hold a turn without end: a
/// leader that paces and declines every time gives the view up once its
/// retries reach the propose patience.
#[test]
fn a_leader_that_paces_and_declines_every_attempt_gives_its_turn_up() {
    use std::sync::atomic::Ordering;
    let proposer = LatePacingProposer::new(Duration::from_secs(1), true);
    assert_eq!(late_paced_propose(proposer.clone()), None);
    let attempts = proposer.attempts.load(Ordering::Acquire);
    // 20 s of 1 s retries after the first attempt.
    assert_eq!(attempts, 21, "attempts until the patience ran out");
    assert_eq!(proposer.paced.load(Ordering::Acquire), attempts - 1);
}

/// Busy the way a voter publishing the previous frame is: it defers a number
/// of checks, then answers.
struct BusyVerifier {
    busy_for: std::sync::atomic::AtomicU32,
    answer: bool,
    asked: std::sync::atomic::AtomicU32,
    /// What [`GlobalProposer::verify_patience_ran_out`] was told, per call.
    ran_out: std::sync::Mutex<Vec<Duration>>,
}
impl GlobalProposer for BusyVerifier {
    fn propose(&self, _view: u64, _parent: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        None
    }
    fn verify(&self, _: u64, _: Sha256Digest, _: Sha256Digest, _: Option<Vec<u8>>) -> bool {
        unreachable!("the adapter checks through verify_or_defer")
    }
    fn verify_or_defer(
        &self,
        _: quil_cw_consensus::adapters::ProposalContext,
        _: Sha256Digest,
        bytes: Option<Vec<u8>>,
    ) -> Result<bool, quil_cw_consensus::adapters::Deferral> {
        use std::sync::atomic::Ordering;
        assert_eq!(
            bytes.as_deref(),
            Some(&[9u8][..]),
            "every attempt sees the delivered body"
        );
        self.asked.fetch_add(1, Ordering::AcqRel);
        if self.busy_for.load(Ordering::Acquire) > 0 {
            self.busy_for.fetch_sub(1, Ordering::AcqRel);
            return Err(Duration::from_millis(200).into());
        }
        Ok(self.answer)
    }
    fn verify_patience_ran_out(
        &self,
        context: quil_cw_consensus::adapters::ProposalContext,
        waited: Duration,
    ) {
        assert_eq!(context.view, 5);
        self.ran_out.lock().unwrap().push(waited);
    }
}

/// The verdict, how often the verifier was asked, and what each
/// [`GlobalProposer::verify_patience_ran_out`] call was told.
fn busy_verify(busy_for: u32, answer: bool) -> (Option<bool>, u32, Vec<Duration>) {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        let verifier = Arc::new(BusyVerifier {
            busy_for: busy_for.into(),
            answer,
            asked: 0.into(),
            ran_out: Default::default(),
        });
        let store = BlockStore::new();
        let payload = Sha256Digest([9; 32]);
        store.put(payload, vec![9]);
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            verifier.clone(),
            store,
        );
        let round = Round::new(Epoch::new(1), View::new(5));
        let pending = automaton
            .verify(
                Context {
                    round,
                    leader,
                    parent: (View::new(4), Sha256Digest([1; 32])),
                },
                payload,
            )
            .await;
        let verdict = pending.await.ok();
        let ran_out = verifier.ran_out.lock().unwrap().clone();
        (
            verdict,
            verifier.asked.load(std::sync::atomic::Ordering::Acquire),
            ran_out,
        )
    })
}

#[test]
fn a_busy_voter_answers_once_free_instead_of_nullifying() {
    assert_eq!(
        busy_verify(5, true),
        (Some(true), 6, vec![]),
        "deferred checks are asked again"
    );
    assert_eq!(
        busy_verify(0, false),
        (Some(false), 1, vec![]),
        "a rejection is final"
    );
    assert_eq!(busy_verify(3, false), (Some(false), 4, vec![]));
    let (verdict, asked, ran_out) = busy_verify(u32::MAX, true);
    assert_eq!(
        verdict,
        Some(false),
        "a voter busy past its patience declines"
    );
    assert!(
        asked > 50 && asked < 200,
        "bounded by patience, asked {asked} times"
    );
    assert_eq!(
        ran_out,
        vec![quil_cw_consensus::adapters::VERIFY_PATIENCE],
        "told once, not per deferral, how long it waited"
    );
}

/// Waits for a proof verification the way an application voter does: asked
/// every two seconds, it has the verdict after `verdict_after`, or never. It
/// waits for the parent's execution before, for `parent_waits` asks.
struct VerifyingVoter {
    asked: std::sync::atomic::AtomicU32,
    parent_waits: u32,
    verdict_after: Option<Duration>,
}
impl VerifyingVoter {
    const DEFER: Duration = Duration::from_secs(2);
}
impl GlobalProposer for VerifyingVoter {
    fn propose(&self, _view: u64, _parent: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        None
    }
    fn verify(&self, _: u64, _: Sha256Digest, _: Sha256Digest, _: Option<Vec<u8>>) -> bool {
        unreachable!("the adapter checks through verify_or_defer")
    }
    fn verify_or_defer(
        &self,
        _: quil_cw_consensus::adapters::ProposalContext,
        _: Sha256Digest,
        _: Option<Vec<u8>>,
    ) -> Result<bool, quil_cw_consensus::adapters::Deferral> {
        let asked = self.asked.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let Some(asked) = asked.checked_sub(self.parent_waits) else {
            return Err(quil_cw_consensus::adapters::Deferral::busy(
                "the parent executes",
            ));
        };
        match self.verdict_after {
            Some(after) if Self::DEFER * asked >= after => Ok(true),
            _ => Err(Self::DEFER.into()),
        }
    }
}

/// What a voter answers a proposal that came `late` after the view began,
/// and how long after it came; no answer when the view ended first. The
/// verification starts once the parent executed, `parent` after it came.
fn verifying_vote(
    late: Duration,
    parent: Duration,
    verdict_after: Option<Duration>,
) -> (Option<bool>, Duration) {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    use commonware_runtime::Clock as _;
    use quil_cw_consensus::engine_host::GlobalEngineParams;
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    let view_lasts =
        GlobalEngineParams::new("timeouts", 1, Sha256Digest([0; 32])).certification_timeout;
    let poll = quil_cw_consensus::adapters::Deferral::busy("").delay;
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        let voter = Arc::new(VerifyingVoter {
            asked: 0.into(),
            parent_waits: (parent.as_millis() / poll.as_millis()) as u32,
            verdict_after,
        });
        let store = BlockStore::new();
        let payload = Sha256Digest([9; 32]);
        store.put(payload, vec![9]);
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            voter,
            store,
        );
        let pending = automaton
            .verify(
                Context {
                    round: Round::new(Epoch::new(1), View::new(5)),
                    leader,
                    parent: (View::new(4), Sha256Digest([1; 32])),
                },
                payload,
            )
            .await;
        let came = context.current();
        let vote = tokio::select! {
            vote = pending => vote.ok(),
            _ = context.sleep(view_lasts - late) => None,
        };
        (vote, context.current().duration_since(came).unwrap())
    })
}

/// A voter whose verification ends within its patience votes for the
/// proposal, one whose does not declines it then, and a proposal that came
/// late in its view leaves it only what the view still lasts.
#[test]
fn a_voter_waits_for_its_verification_within_its_patience_and_its_view() {
    let secs = Duration::from_secs;
    for (late, verdict_after, vote, answered) in [
        (secs(0), Some(secs(10)), Some(true), secs(10)),
        (secs(0), None, Some(false), secs(20)),
        (secs(14), Some(secs(18)), Some(true), secs(18)),
        // The view ends 35 s after it began.
        (secs(18), None, None, secs(17)),
        (secs(20), Some(secs(18)), None, secs(15)),
        (secs(20), None, None, secs(15)),
    ] {
        let (got, after) = verifying_vote(late, Duration::ZERO, verdict_after);
        println!("measured: {late:?} late, verdict after {verdict_after:?}: {got:?} at {after:?}");
        assert_eq!(
            got, vote,
            "WRONG ANSWER: a proposal {late:?} late whose verdict takes {verdict_after:?}"
        );
        assert!(
            after >= answered && after < answered + secs(1),
            "WRONG TIME: a proposal {late:?} late whose verdict takes {verdict_after:?} was \
             answered after {after:?}"
        );
    }
}

/// A vote deferred for its parent and then for a proof: only the second wait
/// counts toward the vote's patience, so a parent that took long costs no
/// vote whose verdict comes while the view lasts. Without a verdict the vote
/// is a no before the view's timeout, unless the parent took so long that the
/// patience outlasts the view, whose timeout then ends it.
#[test]
fn a_vote_deferred_for_its_parent_and_then_for_a_proof_ends_with_its_view() {
    let secs = Duration::from_secs;
    for (parent, verdict_after, vote, answered) in [
        (secs(5), Some(secs(10)), Some(true), secs(15)),
        (secs(5), None, Some(false), secs(25)),
        (secs(14), None, Some(false), secs(34)),
        (secs(20), Some(secs(10)), Some(true), secs(30)),
        // The view ends 35 s after it began.
        (secs(20), None, None, secs(35)),
    ] {
        let (got, after) = verifying_vote(secs(0), parent, verdict_after);
        println!("measured: parent {parent:?}, verdict {verdict_after:?}: {got:?} at {after:?}");
        assert_eq!(
            got, vote,
            "WRONG ANSWER: a parent of {parent:?}, then a verdict after {verdict_after:?}"
        );
        assert!(
            after >= answered && after < answered + secs(1),
            "WRONG TIME: a parent of {parent:?}, then a verdict after {verdict_after:?}, was \
             answered after {after:?}"
        );
    }
}

/// Paces its first ask, declines its first attempt to wait for its parent,
/// then finds itself behind (a GLOBAL state sync installing) and gives the
/// turn up.
struct BehindAfterOneWait {
    liveness: Arc<quil_cw_consensus::adapters::Liveness>,
    attempts: std::sync::atomic::AtomicU32,
    paced: std::sync::atomic::AtomicBool,
}
impl GlobalProposer for BehindAfterOneWait {
    fn propose(&self, _: u64, _: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        None
    }
    fn verify(&self, _: u64, _: Sha256Digest, _: Sha256Digest, _: Option<Vec<u8>>) -> bool {
        false
    }
    fn proposal_pacing(
        &self,
        _context: quil_cw_consensus::adapters::ProposalContext,
    ) -> Option<Duration> {
        (!self.paced.swap(true, std::sync::atomic::Ordering::SeqCst))
            .then_some(Duration::from_secs(2))
    }
    fn propose_with_context(
        &self,
        context: quil_cw_consensus::adapters::ProposalContext,
    ) -> Option<(Sha256Digest, Vec<u8>)> {
        let before = self
            .attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if before >= 1 {
            self.liveness.note_behind(
                context.view,
                "parent unavailable",
                "global state sync in progress",
            );
        }
        None
    }
    fn propose_retry(&self) -> Option<Duration> {
        (self.attempts.load(std::sync::atomic::Ordering::SeqCst) < 2)
            .then_some(Duration::from_millis(250))
    }
}

/// A turn given up while behind is timed from the ask, and its wait split
/// into the pacing slept, the waits between its attempts and the rest.
#[test]
fn a_behind_give_up_says_where_its_wait_went() {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    use quil_cw_consensus::adapters::{Liveness, TurnWait};
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    let liveness = Arc::new(Liveness::default());
    let proposer = Arc::new(BehindAfterOneWait {
        liveness: liveness.clone(),
        attempts: 0.into(),
        paced: false.into(),
    });
    let given = deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            proposer,
            BlockStore::new(),
        )
        .with_liveness(Some(liveness.clone()));
        let pending = automaton
            .propose(Context {
                round: Round::new(Epoch::new(1), View::new(5)),
                leader,
                parent: (View::new(4), Sha256Digest([1; 32])),
            })
            .await;
        assert!(pending.await.is_err(), "the turn was given up");
        liveness.take_behind_give_ups()
    });
    assert_eq!(given.turns, 1);
    assert_eq!(
        given.longest,
        TurnWait {
            total: given.longest.total,
            pacing: Duration::from_secs(2),
            retries: Duration::from_millis(250),
            attempts: 2,
        },
        "the give-up says where its wait went"
    );
    // The rest is the attempts themselves: each runs as a task of its own,
    // which the test's clock counts in milliseconds.
    let rest = given
        .longest
        .total
        .checked_sub(Duration::from_millis(2_250));
    assert!(
        rest.is_some_and(|rest| rest < Duration::from_millis(50)),
        "the give-up is timed from the ask: {:?}",
        given.longest
    );
}

/// Reads, from inside each of its calls, the calls that hold a slot 40 s
/// after `started`.
struct CallWatcher {
    liveness: Arc<quil_cw_consensus::adapters::Liveness>,
    started: std::time::SystemTime,
    seen: std::sync::Mutex<Vec<quil_cw_consensus::adapters::HeldCalls>>,
}
impl CallWatcher {
    fn look(&self) {
        let held = self
            .liveness
            .take_held_calls(self.started + Duration::from_secs(40));
        self.seen.lock().unwrap().push(held);
    }
}
impl GlobalProposer for CallWatcher {
    fn propose(&self, _: u64, _: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        self.look();
        Some((Sha256Digest([7; 32]), vec![7]))
    }
    fn verify(&self, _: u64, _: Sha256Digest, _: Sha256Digest, _: Option<Vec<u8>>) -> bool {
        self.look();
        true
    }
}

/// A member's builds and checks count as holding their slot from inside the
/// call on, each under its own step and view.
#[test]
fn a_members_running_calls_count_under_their_step_and_view() {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    use commonware_runtime::Clock as _;
    use quil_cw_consensus::adapters::{Liveness, Step};
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
        let liveness = Arc::new(Liveness::default());
        let watcher = Arc::new(CallWatcher {
            liveness: liveness.clone(),
            started: context.current(),
            seen: Default::default(),
        });
        let store = BlockStore::new();
        let digest = Sha256Digest([7; 32]);
        store.put(digest, vec![7]);
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            watcher.clone(),
            store,
        )
        .with_liveness(Some(liveness.clone()));
        let at = |view: u64| Context {
            round: Round::new(Epoch::new(1), View::new(view)),
            leader: leader.clone(),
            parent: (View::new(view - 1), Sha256Digest([1; 32])),
        };
        let built = automaton.propose(at(5)).await;
        assert_eq!(built.await.ok(), Some(digest));
        let checked = automaton.verify(at(6), digest).await;
        assert_eq!(checked.await.ok(), Some(true));
        let seen = watcher.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        for (held, step, view) in [(seen[0], Step::Propose, 5), (seen[1], Step::Verify, 6)] {
            let longest = held.longest.expect("a call runs");
            assert_eq!(
                (longest.step, longest.view, longest.running),
                (step, view, true)
            );
            assert!(
                (39_000..=40_000).contains(&longest.held_ms),
                "timed from its slot: {longest:?}"
            );
            assert_eq!(held.outlived, 0, "its view still runs");
        }
        let rest = liveness.take_held_calls(context.current());
        assert_eq!((rest.calls, rest.outlived), (1, 0), "the check returned");
        assert!(!rest.longest.unwrap().running);
    });
}

/// Accepts only the leader's body, counting the bodies it is asked about.
struct LeaderBodyVerifier {
    asked: std::sync::atomic::AtomicU32,
}
impl GlobalProposer for LeaderBodyVerifier {
    fn propose(&self, _view: u64, _parent: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        None
    }
    fn verify(&self, _: u64, _: Sha256Digest, _: Sha256Digest, bytes: Option<Vec<u8>>) -> bool {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        bytes.as_deref() == Some(&b"leader body"[..])
    }
}

/// A voter's verdict on a proposal whose digest these bodies arrived under,
/// in this order, and the body it then holds, with whether it is sealed.
fn verify_with_bodies(bodies: &[&[u8]]) -> (Option<bool>, Option<(Vec<u8>, bool)>) {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    let bodies: Vec<Vec<u8>> = bodies.iter().map(|body| body.to_vec()).collect();
    deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
        let store = BlockStore::new();
        let payload = Sha256Digest([10; 32]);
        for body in bodies {
            store.put(payload, body);
        }
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            Arc::new(LeaderBodyVerifier { asked: 0.into() }),
            store.clone(),
        );
        let round = Round::new(Epoch::new(1), View::new(5));
        let pending = automaton
            .verify(
                Context {
                    round,
                    leader,
                    parent: (View::new(4), Sha256Digest([1; 32])),
                },
                payload,
            )
            .await;
        let verdict = pending.await.ok();
        (verdict, store.get_with_verification(&payload))
    })
}

/// The digest of a proposal names its header's output, not its body: a body
/// another peer sends under it after the leader's must not make a voter
/// refuse the leader's proposal, and the voter seals the body it accepted.
#[test]
fn reproduces_substituted_body_refuses_honest_proposal() {
    let (verdict, held) = verify_with_bodies(&[b"leader body", b"substituted body"]);
    assert_eq!(
        verdict,
        Some(true),
        "honest proposal refused: a later delivery under its digest replaced the leader's \
         body (voter holds {:?})",
        held.as_ref()
            .map(|(bytes, _)| String::from_utf8_lossy(bytes).into_owned())
    );
    assert_eq!(held, Some((b"leader body".to_vec(), true)));
    let (verdict, held) = verify_with_bodies(&[b"substituted body", b"leader body"]);
    assert_eq!(verdict, Some(true), "the leader's body arrived second");
    assert_eq!(held, Some((b"leader body".to_vec(), true)));
    let (verdict, held) = verify_with_bodies(&[b"substituted body"]);
    assert_eq!(verdict, Some(false), "no body passes");
    assert_eq!(held, Some((b"substituted body".to_vec(), false)));
}

/// Stands for the view leader's committee key in [`verify_from`].
const LEADER: &[u8] = b"the view's leader";

/// A body and the committee member that sent it.
type Delivery<'a> = (&'a [u8], &'a [u8]);

/// A voter's verdict, how many bodies it checked, and the body it holds
/// with whether it is sealed.
type Checked = (Option<bool>, u32, Option<(Vec<u8>, bool)>);

/// A voter's verdict on a proposal, given the bodies delivered under its
/// digest with their senders ([`LEADER`] for the view's leader): `early`
/// ones before the voter starts, `late` ones `after` it started. Also how
/// many bodies it checked, and the body it then holds, with whether it is
/// sealed.
fn verify_from(early: &[Delivery<'_>], late: &[Delivery<'_>], after: Duration) -> Checked {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    use commonware_runtime::Clock as _;
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    let named = |deliveries: &[Delivery<'_>]| -> Vec<(Vec<u8>, Vec<u8>)> {
        deliveries
            .iter()
            .map(|(body, sender)| {
                let sender: &[u8] = if *sender == LEADER {
                    AsRef::<[u8]>::as_ref(&leader)
                } else {
                    sender
                };
                (body.to_vec(), sender.to_vec())
            })
            .collect()
    };
    let (early, late) = (named(early), named(late));
    deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
        let store = BlockStore::new();
        let payload = Sha256Digest([12; 32]);
        for (body, sender) in early {
            store.put_from(payload, body, &sender);
        }
        let verifier = Arc::new(LeaderBodyVerifier { asked: 0.into() });
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            verifier.clone(),
            store.clone(),
        );
        let round = Round::new(Epoch::new(1), View::new(5));
        let pending = automaton
            .verify(
                Context {
                    round,
                    leader,
                    parent: (View::new(4), Sha256Digest([1; 32])),
                },
                payload,
            )
            .await;
        context.sleep(after).await;
        for (body, sender) in late {
            store.put_from(payload, body, &sender);
        }
        let verdict = pending.await.ok();
        (
            verdict,
            verifier.asked.load(std::sync::atomic::Ordering::Acquire),
            store.get_with_verification(&payload),
        )
    })
}

/// A member hears the leader's body a hop early and can send another body
/// under its digest ahead of it: a voter that checked that body while the
/// leader's was on its way still waits for the leader's, checks it and
/// votes for it.
#[test]
fn a_leaders_body_arriving_after_a_members_is_still_checked() {
    let (verdict, asked, held) = verify_from(
        &[(b"substituted body", b"member")],
        &[(b"leader body", LEADER)],
        Duration::from_millis(300),
    );
    assert_eq!(
        verdict,
        Some(true),
        "honest proposal refused: the voter checked a member's body that arrived first and \
         never the leader's, delivered 300 ms later (checked {asked} bodies, holds {:?})",
        held.as_ref()
            .map(|(bytes, _)| String::from_utf8_lossy(bytes).into_owned())
    );
    assert_eq!(asked, 2);
    assert_eq!(held, Some((b"leader body".to_vec(), true)));
}

/// The leader's body is checked first, whatever arrived before it, and a
/// body that fails it is refused without checking the others.
#[test]
fn the_leaders_body_is_checked_first() {
    let members: [Delivery<'_>; 3] = [
        (b"substituted body", b"member"),
        (b"another body", b"other member"),
        (b"leader body", LEADER),
    ];
    let (verdict, asked, held) = verify_from(&members, &[], Duration::ZERO);
    assert_eq!(
        (verdict, asked),
        (Some(true), 1),
        "the leader's body was not the first checked"
    );
    assert_eq!(held, Some((b"leader body".to_vec(), true)));
    let (verdict, asked, _) = verify_from(
        &[
            (b"substituted body", b"member"),
            (b"invalid body", LEADER),
            (b"leader body", b"other member"),
        ],
        &[],
        Duration::ZERO,
    );
    assert_eq!(
        (verdict, asked),
        (Some(false), 1),
        "the leader's own body failed: the proposal is refused"
    );
}

/// Defers a body as the app proposer defers one whose anchored GLOBAL frame
/// is just ahead of this node's latest ([`GlobalProposer::verify_delay`]),
/// before checking anything else of it; accepts only the leader's body.
struct AnchorAheadVerifier {
    asked: std::sync::atomic::AtomicU32,
}
impl GlobalProposer for AnchorAheadVerifier {
    fn propose(&self, _view: u64, _parent: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        None
    }
    fn verify(&self, _: u64, _: Sha256Digest, _: Sha256Digest, bytes: Option<Vec<u8>>) -> bool {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        bytes.as_deref() == Some(&b"leader body"[..])
    }
    fn verify_delay(
        &self,
        _: quil_cw_consensus::adapters::ProposalContext,
        bytes: &[u8],
    ) -> Option<Duration> {
        (bytes == b"anchor ahead body").then_some(Duration::from_millis(250))
    }
}

/// A member's body under the leader's digest, which does not cover the body,
/// can name a GLOBAL anchor up to two frames ahead of a voter's latest, and
/// the voter defers on that before checking the body. The leader's body,
/// arriving 300 ms later, must still be checked and voted for, not left
/// unchecked while the voter waits out its patience on the member's.
#[test]
fn a_members_body_deferred_on_its_anchor_does_not_keep_the_leaders_unchecked() {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    use commonware_runtime::Clock as _;
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    let (verdict, asked, held) =
        deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
            let store = BlockStore::new();
            let payload = Sha256Digest([13; 32]);
            store.put_from(payload, b"anchor ahead body".to_vec(), b"member");
            let verifier = Arc::new(AnchorAheadVerifier { asked: 0.into() });
            let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
                context.child("automaton"),
                verifier.clone(),
                store.clone(),
            );
            let round = Round::new(Epoch::new(1), View::new(5));
            let pending = automaton
                .verify(
                    Context {
                        round,
                        leader: leader.clone(),
                        parent: (View::new(4), Sha256Digest([1; 32])),
                    },
                    payload,
                )
                .await;
            context.sleep(Duration::from_millis(300)).await;
            store.put_from(
                payload,
                b"leader body".to_vec(),
                AsRef::<[u8]>::as_ref(&leader),
            );
            let verdict = pending.await.ok();
            (
                verdict,
                verifier.asked.load(std::sync::atomic::Ordering::Acquire),
                store.get_with_verification(&payload),
            )
        });
    assert_eq!(
        verdict,
        Some(true),
        "VULNERABLE: honest proposal refused: the voter deferred on a member's body naming an \
         anchor ahead until its patience ran out and never checked the leader's body (checked \
         {asked} bodies, holds {:?})",
        held.as_ref()
            .map(|(bytes, _)| String::from_utf8_lossy(bytes).into_owned())
    );
    assert_eq!(held, Some((b"leader body".to_vec(), true)));
}

/// Defers every check while another private execution runs, by the virtual
/// clock; accepts only the leader's body.
struct BehindExecutions {
    clock: deterministic::Context,
    began: std::time::SystemTime,
    /// When each execution ends, from `began`. A check finding one ended
    /// finds the next, if any, already running.
    ends: Vec<Duration>,
    running: std::sync::atomic::AtomicUsize,
    /// The bodies checked, in order.
    checked: std::sync::Mutex<Vec<String>>,
    ran_out: std::sync::atomic::AtomicU32,
}
impl BehindExecutions {
    fn new(clock: deterministic::Context, ends: &[u64]) -> Arc<Self> {
        use commonware_runtime::Clock as _;
        Arc::new(Self {
            began: clock.current(),
            clock,
            ends: ends.iter().map(|s| Duration::from_secs(*s)).collect(),
            running: 0.into(),
            checked: Default::default(),
            ran_out: 0.into(),
        })
    }
    fn executing(&self) -> bool {
        use commonware_runtime::Clock as _;
        let now = self.clock.current().duration_since(self.began).unwrap();
        now < self.ends[self.running.load(std::sync::atomic::Ordering::SeqCst)]
    }
}
impl GlobalProposer for BehindExecutions {
    fn propose(&self, _view: u64, _parent: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        None
    }
    fn verify(&self, _: u64, _: Sha256Digest, _: Sha256Digest, _: Option<Vec<u8>>) -> bool {
        unreachable!("the adapter checks through verify_or_defer")
    }
    fn verify_or_defer(
        &self,
        _: quil_cw_consensus::adapters::ProposalContext,
        _: Sha256Digest,
        bytes: Option<Vec<u8>>,
    ) -> Result<bool, quil_cw_consensus::adapters::Deferral> {
        use std::sync::atomic::Ordering;
        let body = String::from_utf8(bytes.unwrap()).unwrap();
        let accepted = body == "leader body";
        self.checked.lock().unwrap().push(body);
        if !self.executing() && self.running.load(Ordering::SeqCst) + 1 < self.ends.len() {
            self.running.fetch_add(1, Ordering::SeqCst);
        }
        if self.executing() {
            return Err(quil_cw_consensus::adapters::Deferral::busy("frame 7"));
        }
        Ok(accepted)
    }
    fn still_deferred(&self, _: quil_cw_consensus::adapters::ProposalContext) -> bool {
        self.executing()
    }
    fn verify_patience_ran_out(
        &self,
        _: quil_cw_consensus::adapters::ProposalContext,
        _: Duration,
    ) {
        self.ran_out
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// One vote while private executions end at `ends` seconds. A member's body
/// is held from the start when `member`, and the leader's comes 300 ms later;
/// otherwise the leader's is held from the start. Returns the verdict, the
/// bodies checked, and how often the vote's patience ran out.
fn vote_behind_executions(ends: &[u64], member: bool) -> (Option<bool>, Vec<String>, u32) {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    use commonware_runtime::Clock as _;
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        let store = BlockStore::new();
        let payload = Sha256Digest([15; 32]);
        let deliver = {
            let (store, leader) = (store.clone(), leader.clone());
            move || {
                store.put_from(
                    payload,
                    b"leader body".to_vec(),
                    AsRef::<[u8]>::as_ref(&leader),
                )
            }
        };
        if member {
            store.put_from(payload, b"member body".to_vec(), b"member");
        } else {
            deliver();
        }
        let proposer = BehindExecutions::new(context.child("clock"), ends);
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            proposer.clone(),
            store,
        );
        let pending = automaton
            .verify(
                Context {
                    round: Round::new(Epoch::new(1), View::new(5)),
                    leader,
                    parent: (View::new(4), Sha256Digest([1; 32])),
                },
                payload,
            )
            .await;
        if member {
            context.sleep(Duration::from_millis(300)).await;
            deliver();
        }
        let verdict = pending.await.ok();
        let checked = proposer.checked.lock().unwrap().clone();
        let ran_out = proposer.ran_out.load(std::sync::atomic::Ordering::SeqCst);
        (verdict, checked, ran_out)
    })
}

/// A vote waiting for other private executions outlasts its patience, and is
/// asked again only when one of them ended: two executions over 25 s cost
/// three checks, each a thread, not one every poll.
#[test]
fn a_vote_behind_private_executions_is_checked_once_per_execution() {
    let (verdict, checked, ran_out) = vote_behind_executions(&[10, 25], false);
    assert_eq!(
        checked.len(),
        3,
        "checks while two private executions ran and ended"
    );
    assert_eq!((verdict, ran_out), (Some(true), 0));
}

/// A member's body waiting for a private execution leaves its place to the
/// leader's as soon as that arrives, not once the execution ended.
#[test]
fn a_members_body_behind_a_private_execution_yields_to_the_leaders() {
    let (verdict, checked, ran_out) = vote_behind_executions(&[25], true);
    assert_eq!(
        checked,
        ["member body", "leader body", "leader body"],
        "the leader's body was not the next checked"
    );
    assert_eq!((verdict, ran_out), (Some(true), 0));
}

/// Another member relaying the leader's exact body before the leader's own
/// delivery arrives must not hide that the leader delivered it: with a
/// member's deferred body first under the digest, the voter still leaves it
/// for the leader's once the leader's copy arrives, and votes for it.
#[test]
fn a_relayed_copy_of_the_leaders_body_still_counts_as_the_leaders() {
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    use commonware_runtime::Clock as _;
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    let (verdict, asked, held) =
        deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
            let store = BlockStore::new();
            let payload = Sha256Digest([14; 32]);
            store.put_from(payload, b"anchor ahead body".to_vec(), b"member");
            store.put_from(payload, b"leader body".to_vec(), b"relaying member");
            let verifier = Arc::new(AnchorAheadVerifier { asked: 0.into() });
            let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
                context.child("automaton"),
                verifier.clone(),
                store.clone(),
            );
            let round = Round::new(Epoch::new(1), View::new(5));
            let pending = automaton
                .verify(
                    Context {
                        round,
                        leader: leader.clone(),
                        parent: (View::new(4), Sha256Digest([1; 32])),
                    },
                    payload,
                )
                .await;
            context.sleep(Duration::from_millis(300)).await;
            store.put_from(
                payload,
                b"leader body".to_vec(),
                AsRef::<[u8]>::as_ref(&leader),
            );
            let verdict = pending.await.ok();
            (
                verdict,
                verifier.asked.load(std::sync::atomic::Ordering::Acquire),
                store.get_with_verification(&payload),
            )
        });
    assert_eq!(
        verdict,
        Some(true),
        "VULNERABLE: honest proposal refused: the leader's copy of a body another member \
         relayed first was not counted as the leader's, and the voter waited out its patience \
         on a member's deferred body (checked {asked} bodies, holds {:?})",
        held.as_ref()
            .map(|(bytes, _)| String::from_utf8_lossy(bytes).into_owned())
    );
    assert_eq!(held, Some((b"leader body".to_vec(), true)));
}

/// Declines every turn, asked again a second later, and refuses every
/// proposal; notes `why` when it has a reason, and says when it was asked.
struct NeverReady {
    liveness: Arc<quil_cw_consensus::adapters::Liveness>,
    why: Option<&'static str>,
    asked: tokio::sync::mpsc::UnboundedSender<()>,
}
impl NeverReady {
    fn refuse(&self, step: quil_cw_consensus::adapters::Step, view: u64) {
        if let Some(why) = self.why {
            self.liveness.note(step, view, why, "");
        }
        let _ = self.asked.send(());
    }
}
impl GlobalProposer for NeverReady {
    fn propose(&self, view: u64, _: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        self.refuse(quil_cw_consensus::adapters::Step::Propose, view);
        None
    }
    fn propose_retry(&self) -> Option<Duration> {
        Some(Duration::from_secs(1))
    }
    fn verify(&self, view: u64, _: Sha256Digest, _: Sha256Digest, _: Option<Vec<u8>>) -> bool {
        self.refuse(quil_cw_consensus::adapters::Step::Verify, view);
        false
    }
}

/// Why a turn and a vote were lost that end once the proposer was asked
/// `asks` times, and 0.1 s later unless it was not asked at all. The vote has
/// its block when `body`.
async fn lost<E>(
    context: E,
    why: Option<&'static str>,
    asks: usize,
    body: bool,
) -> (&'static str, &'static str)
where
    E: commonware_runtime::Spawner + commonware_runtime::Clock + Send + 'static,
{
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    let liveness = Arc::new(quil_cw_consensus::adapters::Liveness::default());
    let store = BlockStore::new();
    let digest = Sha256Digest([7; 32]);
    if body {
        store.put(digest, vec![7]);
    }
    let (asked, mut was_asked) = tokio::sync::mpsc::unbounded_channel();
    let proposer = NeverReady {
        liveness: liveness.clone(),
        why,
        asked,
    };
    let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
        context.child("automaton"),
        Arc::new(proposer),
        store,
    )
    .with_liveness(Some(liveness.clone()));
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    let at = |view: u64| Context {
        round: Round::new(Epoch::new(1), View::new(view)),
        leader: leader.clone(),
        parent: (View::new(view - 1), Sha256Digest([1; 32])),
    };
    let turn = automaton.propose(at(5)).await;
    let vote = automaton.verify(at(6), digest).await;
    if asks > 0 {
        for _ in 0..asks {
            was_asked.recv().await;
        }
        context.sleep(Duration::from_millis(100)).await;
    }
    drop((turn, vote));
    reasons(&context, &liveness).await
}

/// The reasons the first lost turn and the first lost vote are counted under,
/// once both are.
async fn reasons(
    context: &impl commonware_runtime::Clock,
    liveness: &quil_cw_consensus::adapters::Liveness,
) -> (&'static str, &'static str) {
    loop {
        let decisions = liveness.decisions();
        let mut declined = decisions.declined.into_keys();
        let mut refused = decisions.refused.into_keys();
        if let (Some(declined), Some(refused)) = (declined.next(), refused.next()) {
            return (declined, refused);
        }
        context.sleep(Duration::from_millis(10)).await;
    }
}

/// Defers each step's first ask when it has a reason `why`, which it notes.
/// Any other ask says that it runs, then blocks until released.
struct BlocksWhenAsked {
    liveness: Arc<quil_cw_consensus::adapters::Liveness>,
    why: Option<&'static str>,
    deferred: std::sync::Mutex<Vec<quil_cw_consensus::adapters::Step>>,
    runs: tokio::sync::mpsc::UnboundedSender<()>,
    released: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}
impl BlocksWhenAsked {
    fn ask(
        &self,
        step: quil_cw_consensus::adapters::Step,
        view: u64,
    ) -> Result<(), quil_cw_consensus::adapters::Deferral> {
        if let Some(why) = self.why {
            let mut deferred = self.deferred.lock().unwrap();
            if !deferred.contains(&step) {
                deferred.push(step);
                self.liveness.note(step, view, why, "");
                return Err(Duration::from_millis(100).into());
            }
        }
        let _ = self.runs.send(());
        let _ = self.released.lock().unwrap().recv();
        Ok(())
    }
}
impl GlobalProposer for BlocksWhenAsked {
    fn propose(&self, _: u64, _: Sha256Digest) -> Option<(Sha256Digest, Vec<u8>)> {
        None
    }
    fn verify(&self, _: u64, _: Sha256Digest, _: Sha256Digest, _: Option<Vec<u8>>) -> bool {
        false
    }
    fn propose_or_defer(
        &self,
        context: quil_cw_consensus::adapters::ProposalContext,
    ) -> Result<Option<(Sha256Digest, Vec<u8>)>, quil_cw_consensus::adapters::Deferral> {
        self.ask(quil_cw_consensus::adapters::Step::Propose, context.view)
            .map(|()| None)
    }
    fn verify_or_defer(
        &self,
        context: quil_cw_consensus::adapters::ProposalContext,
        _: Sha256Digest,
        _: Option<Vec<u8>>,
    ) -> Result<bool, quil_cw_consensus::adapters::Deferral> {
        self.ask(quil_cw_consensus::adapters::Step::Verify, context.view)
            .map(|()| false)
    }
}

/// Why a turn and a vote were lost whose views end as soon as a call of theirs
/// blocks: their second, where the first was deferred for `why`, else their
/// first, the vote's after its block came late.
async fn lost_in_a_call<E>(context: E, why: Option<&'static str>) -> (&'static str, &'static str)
where
    E: commonware_runtime::Spawner + commonware_runtime::Clock + Send + 'static,
{
    use commonware_consensus::{simplex::types::Context, Automaton as _};
    let liveness = Arc::new(quil_cw_consensus::adapters::Liveness::default());
    let store = BlockStore::new();
    let digest = Sha256Digest([7; 32]);
    let (runs, mut running) = tokio::sync::mpsc::unbounded_channel();
    let (release, released) = std::sync::mpsc::channel();
    let proposer = BlocksWhenAsked {
        liveness: liveness.clone(),
        why,
        deferred: Default::default(),
        runs,
        released: std::sync::Mutex::new(released),
    };
    let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
        context.child("automaton"),
        Arc::new(proposer),
        store.clone(),
    )
    .with_liveness(Some(liveness.clone()));
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    let at = |view: u64| Context {
        round: Round::new(Epoch::new(1), View::new(view)),
        leader: leader.clone(),
        parent: (View::new(view - 1), Sha256Digest([1; 32])),
    };
    let turn = automaton.propose(at(5)).await;
    running.recv().await.expect("the turn's call blocks");
    drop(turn);
    if why.is_some() {
        store.put(digest, vec![7]);
    }
    let vote = automaton.verify(at(6), digest).await;
    if why.is_none() {
        context.sleep(Duration::from_millis(300)).await;
        store.put(digest, vec![7]);
    }
    running.recv().await.expect("the vote's call blocks");
    drop(vote);
    let lost = reasons(&context, &liveness).await;
    // A call's thread that outlived the runtime would panic dropping it: both
    // calls return, which drops the last proposer, and their threads end.
    drop((release, automaton));
    while running.recv().await.is_some() {}
    context.sleep(Duration::from_millis(100)).await;
    lost
}

/// A turn or vote whose view was over when this node came to it says so; one
/// whose view ended during an earlier wait, or just after it while a call
/// still blocked, names that wait, and keeps the reason an earlier try gave.
/// Controls: `QUIL_MUTATION_EVERY_END_IS_LATE`, `QUIL_MUTATION_BRIEF_CALL_HIDES_WAIT`,
/// `QUIL_MUTATION_BRIEF_TURN_END_HIDES_TRY`.
#[test]
fn a_lost_view_names_what_it_waited_for() {
    use commonware_runtime::tokio as cw_tokio;
    use quil_cw_consensus::adapters::{BLOCK_AFTER_VIEW, BRIEF_CALL, REACHED_TOO_LATE};
    // Nothing runs before the views end.
    let at_once = deterministic::Runner::timed(Duration::from_secs(60))
        .start(|context| lost(context, None, 0, true));
    assert_eq!(at_once, (REACHED_TOO_LATE, REACHED_TOO_LATE));
    // The turn waited for nothing before its call; the vote did.
    let called = cw_tokio::Runner::default().start(|context| lost_in_a_call(context, None));
    assert_eq!(
        called,
        (BRIEF_CALL, BLOCK_AFTER_VIEW),
        "brief_call_hides_body_wait"
    );
    let deferred = Some("parent executing here");
    let called = cw_tokio::Runner::default().start(|context| lost_in_a_call(context, deferred));
    assert_eq!(
        called,
        ("parent executing here", "parent executing here"),
        "brief_call_hides_deferral"
    );
    let waited = cw_tokio::Runner::default().start(|context| lost(context, None, 1, false));
    assert_eq!(
        waited,
        (
            "view ended before the next try was answered",
            BLOCK_AFTER_VIEW
        ),
        "wait_named_as_late_arrival"
    );
    let noted = Some("parent unavailable");
    let tried = cw_tokio::Runner::default().start(|context| lost(context, noted, 2, true));
    assert_eq!(
        tried,
        ("parent unavailable", "parent unavailable"),
        "earlier_reason_replaced"
    );
}
