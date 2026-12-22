//! A proposer's build and check are synchronous calls that can take long (a
//! prove, a private execution). These hold such calls on the runner a
//! consensus host really uses, and check that the host still speaks for its
//! member and that the calls it runs at once stay bounded.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use commonware_codec::DecodeExt as _;
use commonware_consensus::simplex::types::{Context, Vote};
use commonware_consensus::types::{Epoch, Round, View};
use commonware_consensus::{Automaton as _, Viewable as _};
use commonware_cryptography::{sha256::Digest, Hasher as _, Sha256, Signer as _};
use commonware_math::algebra::Random;
use commonware_p2p::Recipients;
use commonware_runtime::{tokio as cw_tokio, Runner as _, Supervisor as _};
use commonware_utils::ordered::Set;
use quil_cw_consensus::adapters::{
    BlockStore, FalconAutomaton, FrameFinalizer, FrameSink, GlobalProposer,
};
use quil_cw_consensus::engine_host::{
    spawn_global_host, GlobalEngineParams, GlobalHostHandle, TEST_HANG,
};
use quil_cw_consensus::falcon_base::{FalconPrivateKey, FalconPublicKey};
use quil_cw_consensus::falcon_simplex::SimplexFalconScheme;
use quil_cw_consensus::p2p_bridge::inbound_message;

const NAMESPACE: &[u8] = b"blocked-calls";
/// Leader timeout of the committee. Certification times out 5 s later and a
/// nullify is retried every 5 s (`with_leader_timeout_secs`), so an isolated
/// member whose runner is free sends its nullify within 7 s.
const LEADER_TIMEOUT_SECS: u64 = 2;
/// How long a nullify is awaited: over four times those 7 s.
const NULLIFY_WINDOW: Duration = Duration::from_secs(30);
/// Calls one host runs at once, and the worker threads of its runner.
const CALLS_AT_ONCE: usize = 2;

struct Directory(std::path::PathBuf);
impl Directory {
    fn new() -> Self {
        let suffix = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "quil-blocked-calls-{}-{suffix}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn frame(view: u64, parent: Digest) -> (Digest, Vec<u8>) {
    let mut hash = Sha256::default();
    hash.update(&view.to_be_bytes());
    hash.update(parent.as_ref());
    let digest = hash.finalize();
    (digest, digest.as_ref().to_vec())
}

/// Holds every call that enters until opened.
#[derive(Default)]
struct Gate {
    state: Mutex<GateState>,
    changed: Condvar,
}
#[derive(Default)]
struct GateState {
    inside: usize,
    /// The most calls inside at once.
    peak: usize,
    open: bool,
}
impl Gate {
    fn pass(&self) {
        let mut state = self.state.lock().unwrap();
        state.inside += 1;
        state.peak = state.peak.max(state.inside);
        self.changed.notify_all();
        while !state.open {
            state = self.changed.wait(state).unwrap();
        }
        state.inside -= 1;
    }
    fn open(&self) {
        self.state.lock().unwrap().open = true;
        self.changed.notify_all();
    }
    fn peak(&self) -> usize {
        self.state.lock().unwrap().peak
    }
    /// Waits until `count` calls are held, at most `limit`.
    fn wait_held(&self, count: usize, limit: Duration) -> bool {
        let state = self.state.lock().unwrap();
        let (state, _) = self
            .changed
            .wait_timeout_while(state, limit, |state| state.inside < count)
            .unwrap();
        state.inside >= count
    }
}
/// Opens the gate however the test ends, so no thread stays held.
struct OpenOnDrop(Arc<Gate>);
impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// Builds at once; checks through the gate, when it has one.
struct Proposer {
    gate: Option<Arc<Gate>>,
}
impl GlobalProposer for Proposer {
    fn propose(&self, view: u64, parent: Digest) -> Option<(Digest, Vec<u8>)> {
        Some(frame(view, parent))
    }

    fn verify(&self, view: u64, parent: Digest, digest: Digest, bytes: Option<Vec<u8>>) -> bool {
        if let Some(gate) = &self.gate {
            gate.pass();
        }
        let (expected, body) = frame(view, parent);
        digest == expected && bytes.as_deref() == Some(body.as_slice())
    }
}

struct Sink;
impl FrameSink for Sink {
    fn broadcast(&self, _: Digest, _: Vec<u8>, _: Recipients<FalconPublicKey>) {}
}

struct Finalizer;
impl FrameFinalizer for Finalizer {
    fn on_notarized(&self, _: u64, _: Digest, _: Option<Vec<u8>>) {}
    fn on_finalized(&self, _: u64, _: Digest, _: Option<Vec<u8>>, _: Option<Vec<u8>>, _: bool) {}
}

/// A member with as many checks blocked as its host runs at once, and then cut
/// off from the committee so its view can end only by its timeout, still sends
/// its nullify.
#[test]
fn a_member_whose_checks_all_block_still_sends_its_nullify() {
    let directory = Directory::new();
    let keys: Vec<_> = (0..4)
        .map(|_| FalconPrivateKey::random(commonware_utils::test_rng()))
        .collect();
    let peers: Vec<_> = keys.iter().map(|key| key.public_key()).collect();
    let set: Set<_> = peers.clone().try_into().unwrap();
    let schemes: Vec<_> = keys
        .into_iter()
        .map(|key| SimplexFalconScheme::signer(NAMESPACE, set.clone(), key).unwrap())
        .collect();
    let peers: Arc<[FalconPublicKey]> = peers.into();
    let store = BlockStore::new();
    let gate = Arc::new(Gate::default());
    let _open = OpenOnDrop(gate.clone());
    let cut = Arc::new(AtomicBool::new(false));
    // When member 0 sent each of its nullifies.
    let nullifies: Arc<Mutex<Vec<Instant>>> = Arc::default();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut inbound = HashMap::new();
        let mut outbound = Vec::new();
        let mut threads = Vec::new();
        for (member, scheme) in schemes.iter().enumerate() {
            let GlobalHostHandle {
                inbound: inputs,
                outbound: outputs,
                thread,
            } = spawn_global_host(
                scheme.clone(),
                peers.clone(),
                Arc::new(Proposer {
                    gate: (member == 0).then(|| gate.clone()),
                }),
                Arc::new(Sink),
                Arc::new(Finalizer),
                store.clone(),
                GlobalEngineParams::new("journal", 17, Digest([0; 32]))
                    .without_vote_ledger()
                    .with_leader_timeout_secs(LEADER_TIMEOUT_SECS),
                Some(directory.0.join(member.to_string())),
                Some(shutdown.clone()),
            );
            inbound.insert(peers[member].clone(), inputs);
            outbound.push((member, peers[member].clone(), outputs));
            threads.push(thread);
        }
        let held = peers[0].clone();
        let inbound = Arc::new(inbound);
        let routers: Vec<_> = outbound
            .into_iter()
            .map(|(member, sender, mut rx)| {
                let inbound = inbound.clone();
                let cut = cut.clone();
                let nullifies = nullifies.clone();
                let held = held.clone();
                tokio::spawn(async move {
                    while let Some(message) = rx.recv().await {
                        if member == 0 && message.channel == 0 {
                            if let Ok(Vote::Nullify(vote)) =
                                Vote::<SimplexFalconScheme, Digest>::decode(
                                    message.bytes.as_slice(),
                                )
                            {
                                println!("member 0 nullified view {}", vote.view());
                                nullifies.lock().unwrap().push(Instant::now());
                            }
                        }
                        let isolated = cut.load(Ordering::Acquire);
                        for recipient in message.recipients {
                            if recipient == sender
                                || (isolated && (member == 0 || recipient == held))
                            {
                                continue;
                            }
                            if let Some(inputs) = inbound.get(&recipient) {
                                let _ = inputs[message.channel as usize]
                                    .send(inbound_message(sender.clone(), message.bytes.clone()));
                            }
                        }
                    }
                })
            })
            .collect();

        // Progress of the other three members brings member 0 one proposal
        // per view it does not lead.
        let reached = tokio::task::spawn_blocking({
            let gate = gate.clone();
            move || gate.wait_held(CALLS_AT_ONCE, TEST_HANG)
        })
        .await
        .unwrap();
        assert!(reached, "the fixture never blocked every check of member 0");
        // Let its runner settle into whatever it does next.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let isolated_at = Instant::now();
        cut.store(true, Ordering::Release);
        let spoke = || {
            nullifies
                .lock()
                .unwrap()
                .iter()
                .any(|at| *at >= isolated_at)
        };
        while !spoke() && isolated_at.elapsed() < NULLIFY_WINDOW {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let nullified = spoke();
        gate.open();

        shutdown.store(true, Ordering::Release);
        let deadline = Instant::now() + TEST_HANG;
        while threads.iter().any(|thread| !thread.is_finished()) {
            assert!(Instant::now() < deadline, "a host did not stop");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for thread in threads {
            thread.join().unwrap();
        }
        for router in routers {
            router.await.unwrap();
        }
        assert!(
            nullified,
            "VULNERABLE: a member whose checks all blocked sent no nullify"
        );
    });
}

/// Calls beyond the host's bound wait without a thread, however many clones of
/// the automaton ask, and all are answered once the running ones end.
#[test]
fn a_host_runs_a_bounded_number_of_calls_at_once() {
    const CALLS: u64 = 10;
    const CLONES: usize = 3;
    let gate = Arc::new(Gate::default());
    let _open = OpenOnDrop(gate.clone());
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    let parent = Digest([1; 32]);
    let verdicts = cw_tokio::Runner::new(cw_tokio::Config::new()).start(|context| {
        let gate = gate.clone();
        async move {
            let store = BlockStore::new();
            let automaton = FalconAutomaton::new(
                context.child("automaton"),
                Arc::new(Proposer {
                    gate: Some(gate.clone()),
                }),
                store.clone(),
            );
            let mut clones: Vec<_> = (0..CLONES).map(|_| automaton.clone()).collect();
            let mut pending = Vec::new();
            for view in 2..2 + CALLS {
                let (digest, body) = frame(view, parent);
                store.put(digest, body);
                pending.push(
                    clones[view as usize % CLONES]
                        .verify(
                            Context {
                                round: Round::new(Epoch::new(1), View::new(view)),
                                leader: leader.clone(),
                                parent: (View::new(1), parent),
                            },
                            digest,
                        )
                        .await,
                );
            }
            // This future runs on the runner's own thread, not a worker.
            assert!(
                gate.wait_held(CALLS_AT_ONCE, TEST_HANG),
                "the fixture never blocked the first calls"
            );
            // A call past the bound would enter within this.
            std::thread::sleep(Duration::from_secs(1));
            gate.open();
            let mut verdicts = Vec::new();
            for verdict in pending {
                verdicts.push(verdict.await.ok());
            }
            verdicts
        }
    });
    assert_eq!(verdicts, vec![Some(true); CALLS as usize]);
    assert_eq!(
        gate.peak(),
        CALLS_AT_ONCE,
        "calls that one host ran at once"
    );
}
