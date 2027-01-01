//! Real Falcon/Simplex terminal sealing through the production adapters.
//! Storage/authorization is supplied by a controlled parent reader here; this
//! does not certify runtime state recovery or the live application transport.

use std::collections::{HashMap, HashSet};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

use commonware_cryptography::{sha256::Digest, Hasher as _, Sha256, Signer as _};
use commonware_math::algebra::Random;
use commonware_p2p::{
    simulated::{Config as NetConfig, Link, Network},
    Recipients,
};
use commonware_runtime::{deterministic, Clock as _, Quota, Runner, Supervisor as _};
use commonware_utils::{
    channel::{fallible::FallibleExt as _, mpsc},
    ordered::Set,
    NZUsize,
};
use quil_cw_consensus::{
    adapters::{
        BlockStore, Deferral, FrameFinalizer, FrameSink, GlobalProposer, Liveness, ProposalContext,
        Step, VERIFY_PATIENCE,
    },
    engine_host::{build_global_engine, GlobalEngineParams},
    falcon_base::{FalconPrivateKey, FalconPublicKey},
    falcon_simplex::SimplexFalconScheme,
    handoff::{
        automaton::{
            AuthorizedParent, BehindProbe, ClosingAbsence, ClosingProbe, HandoffProposer,
            ParentReader, CHECKPOINT_PROOF_WORKER_FAILED, CLOSING_REQUEST_WAIT,
            PARENT_EXECUTION_LIMITED, PARENT_FAILS_CHECKS, PARENT_PROOF_WORKER_FAILED,
            PARENT_STORE_FAULT,
        },
        reseal_wait::{ResealWait, Uncarried, RESEAL_WAIT_POLL},
        verify_seal, Checkpoint, Seal, Session,
    },
};
use quil_types::error::QuilError;

fn session() -> (Session, Vec<FalconPrivateKey>) {
    let keys: Vec<_> = (0..4)
        .map(|_| FalconPrivateKey::random(commonware_utils::test_rng()))
        .collect();
    let mut members: Vec<Vec<u8>> = keys
        .iter()
        .map(|k| k.public_key().as_ref().to_vec())
        .collect();
    members.sort();
    (
        Session {
            chain_id: [1; 32],
            filter: vec![2; 32],
            generation: 7,
            genesis: [3; 32],
            base_frame: 20,
            authorization: [4; 32],
            members,
        },
        keys,
    )
}

fn genesis(session: &Session) -> AuthorizedParent {
    AuthorizedParent {
        checkpoint: Checkpoint {
            frame: session.base_frame,
            view: 0,
            digest: session.genesis,
            state_roots: [[5; 32]; 4],
            history_root: [6; 32],
        },
        closing_request: None,
    }
}

fn context(session: &Session, parent: &AuthorizedParent, view: u64) -> ProposalContext {
    ProposalContext {
        epoch: session.generation,
        view,
        parent_view: parent.checkpoint.view,
        parent: Digest(parent.checkpoint.digest),
        leader: None,
    }
}

struct DataProposer;
impl GlobalProposer for DataProposer {
    fn propose(&self, view: u64, parent: Digest) -> Option<(Digest, Vec<u8>)> {
        let mut bytes = b"DATA".to_vec();
        bytes.extend_from_slice(&view.to_be_bytes());
        bytes.extend_from_slice(&parent.0);
        Some((Sha256::hash(&bytes), bytes))
    }
    fn verify(&self, view: u64, parent: Digest, digest: Digest, bytes: Option<Vec<u8>>) -> bool {
        self.propose(view, parent)
            .map(|(d, b)| d == digest && Some(b) == bytes)
            .unwrap()
    }
}

fn reader(state: Arc<Mutex<Option<AuthorizedParent>>>) -> ParentReader {
    Arc::new(move |_| {
        state
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| QuilError::ExecutionUnavailable("parent state/history not ready".into()))
    })
}

/// [`DataProposer`] whose proposals wait for something on its way (a GLOBAL
/// anchor) while `waiting`.
struct AnchoredProposer {
    waiting: std::sync::atomic::AtomicBool,
}

const ANCHOR_WAIT: Duration = Duration::from_millis(250);

impl GlobalProposer for AnchoredProposer {
    fn propose(&self, view: u64, parent: Digest) -> Option<(Digest, Vec<u8>)> {
        DataProposer.propose(view, parent)
    }
    fn verify(&self, view: u64, parent: Digest, digest: Digest, bytes: Option<Vec<u8>>) -> bool {
        DataProposer.verify(view, parent, digest, bytes)
    }
    fn verify_delay(&self, _: ProposalContext, _: &[u8]) -> Option<Duration> {
        self.waiting.load(Ordering::SeqCst).then_some(ANCHOR_WAIT)
    }
}

/// A session member that cannot take its turn or vote for a proposal says
/// why, once per view; and a data proposal waits for what its data proposer
/// waits for, where the session once refused it outright. A seal is checked
/// at once.
#[test]
fn session_refusals_are_named_and_data_proposals_wait_for_their_anchor() {
    let (session, _) = session();
    let parent = genesis(&session);
    let state = Arc::new(Mutex::new(None));
    let liveness = Arc::new(Liveness::default());
    let inner = Arc::new(AnchoredProposer {
        waiting: true.into(),
    });
    let proposer = HandoffProposer::new(inner.clone(), session.clone(), reader(state.clone()))
        .unwrap()
        .with_liveness(Some(liveness.clone()));

    // No authorized parent yet: the turn is declined and the vote refused.
    let first = context(&session, &parent, 1);
    assert!(proposer.propose_with_context(first).is_none());
    liveness.settle(Step::Propose, 1, false);
    let (digest, bytes) = DataProposer.propose(1, first.parent).unwrap();
    assert!(!proposer.verify_with_context(first, digest, Some(bytes)));
    liveness.settle(Step::Verify, 1, false);
    // A block that never arrived.
    *state.lock().unwrap() = Some(parent.clone());
    let second = context(&session, &parent, 2);
    assert!(!proposer.verify_with_context(second, digest, None));
    liveness.settle(Step::Verify, 2, false);
    // Another epoch's coordinates.
    let other_epoch = ProposalContext {
        epoch: session.generation + 1,
        ..context(&session, &parent, 3)
    };
    assert!(!proposer.verify_with_context(other_epoch, digest, Some(vec![1])));
    liveness.settle(Step::Verify, 3, false);
    let decided = liveness.decisions();
    assert_eq!(decided.declined.get("parent unavailable"), Some(&1));
    assert!(decided
        .last_declined
        .unwrap()
        .detail
        .contains("parent state/history not ready"));
    assert_eq!(decided.refused.get("parent unavailable"), Some(&1));
    assert_eq!(decided.refused.get("block not delivered"), Some(&1));
    assert_eq!(
        decided.refused.get("epoch is not the session's generation"),
        Some(&1)
    );

    // A data proposal waits while its anchor is on its way, then is checked.
    let fourth = context(&session, &parent, 4);
    let (digest, bytes) = DataProposer.propose(4, fourth.parent).unwrap();
    assert_eq!(
        proposer.verify_or_defer(fourth, digest, Some(bytes.clone())),
        Err(ANCHOR_WAIT.into())
    );
    inner.waiting.store(false, Ordering::SeqCst);
    assert_eq!(
        proposer.verify_or_defer(fourth, digest, Some(bytes)),
        Ok(true)
    );
    // A seal is checked at once (refused here: nothing is closing).
    inner.waiting.store(true, Ordering::SeqCst);
    let seal = Seal {
        request: [8; 32],
        session: session.id().unwrap(),
        view: 4,
        checkpoint: parent.checkpoint.clone(),
    };
    assert_eq!(
        proposer.verify_or_defer(fourth, Digest(seal.digest()), Some(seal.encode())),
        Ok(false)
    );
    liveness.settle(Step::Verify, 4, false);
    assert_eq!(
        liveness
            .decisions()
            .refused
            .get("seal while no closing request"),
        Some(&1)
    );
}

/// A seal of this session whose closing request this member's committed
/// GLOBAL view lacks waits while that view is being refreshed and is accepted
/// once the request arrives; with a current view, or for another session, it
/// is refused at once, naming what this member's view lacked.
#[test]
fn a_seal_waits_for_a_refreshing_view_to_bring_its_closing_request() {
    let (session, _) = session();
    let mut parent = genesis(&session);
    parent.checkpoint.frame += 1;
    parent.checkpoint.view = 11;
    parent.checkpoint.digest = [9; 32];
    let state = Arc::new(Mutex::new(Some(parent.clone())));
    let liveness = Arc::new(Liveness::default());
    let absence = Arc::new(Mutex::new(ClosingAbsence {
        detail: "no closing request in the committed GLOBAL view at frame 40, GLOBAL head 45"
            .into(),
        refreshing: true,
    }));
    let (probe, asked) = (absence.clone(), Arc::new(AtomicUsize::new(0)));
    let probe_asked = asked.clone();
    let proposer = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(state.clone()),
    )
    .unwrap()
    .with_liveness(Some(liveness.clone()))
    .with_closing_probe(Some(Arc::new(move || {
        probe_asked.fetch_add(1, Ordering::SeqCst);
        probe.lock().unwrap().clone()
    })));
    let ctx = context(&session, &parent, 18);
    let seal = Seal {
        request: [8; 32],
        session: session.id().unwrap(),
        view: 18,
        checkpoint: parent.checkpoint.clone(),
    };
    let (digest, bytes) = (Digest(seal.digest()), seal.encode());

    // Behind and refreshing: checked again later, not refused.
    assert_eq!(
        proposer.verify_or_defer(ctx, digest, Some(bytes.clone())),
        Err(CLOSING_REQUEST_WAIT.into())
    );
    // Another session's seal is not waited for, and asks nothing of the view.
    let foreign = Seal {
        session: [0; 32],
        ..seal.clone()
    };
    let before = asked.load(Ordering::SeqCst);
    assert_eq!(
        proposer.verify_or_defer(ctx, Digest(foreign.digest()), Some(foreign.encode())),
        Ok(false)
    );
    assert_eq!(asked.load(Ordering::SeqCst), before);
    // The refresh brings the request: the same seal is accepted.
    state.lock().unwrap().as_mut().unwrap().closing_request = Some([8; 32]);
    assert_eq!(proposer.verify_or_defer(ctx, digest, Some(bytes)), Ok(true));
    liveness.settle(Step::Verify, 18, true);

    // A current view refuses at once and names the input it lacked.
    state.lock().unwrap().as_mut().unwrap().closing_request = None;
    absence.lock().unwrap().refreshing = false;
    let next = context(&session, &parent, 19);
    let current = Seal { view: 19, ..seal };
    assert_eq!(
        proposer.verify_or_defer(next, Digest(current.digest()), Some(current.encode())),
        Ok(false)
    );
    liveness.settle(Step::Verify, 19, false);
    let decided = liveness.decisions();
    assert_eq!(decided.accepted, 1);
    assert_eq!(
        decided.refused.get("seal while no closing request"),
        Some(&1)
    );
    let last = decided.last_refused.unwrap();
    assert_eq!(
        (last.view, last.detail.as_str()),
        (
            19,
            "no closing request in the committed GLOBAL view at frame 40, GLOBAL head 45"
        )
    );
}

/// One vote through the adapter's verify loop on a seal whose closing request
/// this member's refreshing view lacks; the request arrives with the probe's
/// `lands_at` check, if ever. Returns the verdict, whether it took the voter's
/// whole patience, and the refusals noted under the missing request.
fn vote_on_waiting_seal(lands_at: Option<usize>) -> (Option<bool>, bool, Option<u64>) {
    use commonware_consensus::{
        simplex::types::Context,
        types::{Epoch, Round, View},
        Automaton as _,
    };
    let (session, _) = session();
    let mut parent = genesis(&session);
    parent.checkpoint.frame += 1;
    parent.checkpoint.view = 11;
    parent.checkpoint.digest = [9; 32];
    let state = Arc::new(Mutex::new(Some(parent.clone())));
    let (landing, checks) = (state.clone(), Arc::new(AtomicUsize::new(0)));
    let probe: ClosingProbe = Arc::new(move || {
        if lands_at.is_some_and(|at| checks.fetch_add(1, Ordering::SeqCst) + 1 >= at) {
            landing.lock().unwrap().as_mut().unwrap().closing_request = Some([8; 32]);
        }
        ClosingAbsence {
            detail: "no closing request in the committed GLOBAL view at frame 40, GLOBAL head 45"
                .into(),
            refreshing: true,
        }
    });
    let liveness = Arc::new(Liveness::default());
    let proposer = Arc::new(
        HandoffProposer::new(Arc::new(DataProposer), session.clone(), reader(state))
            .unwrap()
            .with_liveness(Some(liveness.clone()))
            .with_closing_probe(Some(probe)),
    );
    let seal = Seal {
        request: [8; 32],
        session: session.id().unwrap(),
        view: 18,
        checkpoint: parent.checkpoint.clone(),
    };
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    let generation = session.generation;
    let counted = liveness.clone();
    let (verdict, whole_patience) =
        deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
            let store = BlockStore::new();
            let payload = Digest(seal.digest());
            store.put(payload, seal.encode());
            let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
                context.child("automaton"),
                proposer,
                store,
            )
            .with_liveness(Some(counted));
            let started = context.current();
            let round = Round::new(Epoch::new(generation), View::new(18));
            let pending = automaton
                .verify(
                    Context {
                        round,
                        leader,
                        parent: (View::new(11), Digest([9; 32])),
                    },
                    payload,
                )
                .await;
            let verdict = pending.await.ok();
            (
                verdict,
                context.current().duration_since(started).unwrap() >= Duration::from_secs(20),
            )
        });
    (
        verdict,
        whole_patience,
        liveness
            .decisions()
            .refused
            .get("seal while no closing request")
            .copied(),
    )
}

/// A waiting seal is accepted once the refresh brings its closing request,
/// and refused, never accepted, when its patience runs out without it.
#[test]
fn a_waiting_seal_is_refused_when_its_closing_request_never_arrives() {
    assert_eq!(vote_on_waiting_seal(Some(3)), (Some(true), false, None));
    assert_eq!(vote_on_waiting_seal(None), (Some(false), true, Some(1)));
}

#[test]
fn seal_votes_bind_every_checkpoint_field_and_consensus_coordinate() {
    let (session, _) = session();
    let mut parent = genesis(&session);
    parent.checkpoint.frame += 1;
    parent.checkpoint.view = 11;
    parent.checkpoint.digest = [9; 32];
    parent.closing_request = Some([8; 32]);
    let state = Arc::new(Mutex::new(Some(parent.clone())));
    let proposer =
        HandoffProposer::new(Arc::new(DataProposer), session.clone(), reader(state)).unwrap();
    let ctx = context(&session, &parent, 18);
    let (digest, bytes) = proposer.propose_with_context(ctx).unwrap();
    let seal = Seal::decode(&bytes).unwrap();
    assert_eq!(seal.checkpoint, parent.checkpoint);
    assert!(proposer.verify_with_context(ctx, digest, Some(bytes.clone())));
    for field in 0..11 {
        let mut changed = seal.clone();
        match field {
            0 => changed.request[0] ^= 1,
            1 => changed.session[0] ^= 1,
            2 => changed.view += 1,
            3 => changed.checkpoint.frame += 1,
            4 => changed.checkpoint.view += 1,
            5 => changed.checkpoint.digest[0] ^= 1,
            6..=9 => changed.checkpoint.state_roots[field - 6][0] ^= 1,
            _ => changed.checkpoint.history_root[0] ^= 1,
        }
        // Even its correctly recomputed digest cannot authorize changed state.
        assert!(!proposer.verify_with_context(
            ctx,
            Digest(changed.digest()),
            Some(changed.encode())
        ));
    }
    for changed in [
        ProposalContext {
            epoch: ctx.epoch + 1,
            ..ctx
        },
        ProposalContext {
            view: ctx.parent_view,
            ..ctx
        },
        ProposalContext {
            parent_view: ctx.parent_view + 1,
            ..ctx
        },
        ProposalContext {
            parent: Digest([99; 32]),
            ..ctx
        },
    ] {
        assert!(proposer.propose_with_context(changed).is_none());
        assert!(!proposer.verify_with_context(changed, digest, Some(bytes.clone())));
    }
    assert!(!proposer.verify_with_context(
        ProposalContext {
            view: ctx.view + 1,
            ..ctx
        },
        digest,
        Some(bytes.clone())
    ));
    assert!(!proposer.verify_with_context(ctx, Digest([99; 32]), Some(bytes)));
    assert!(!proposer.verify_with_context(ctx, digest, None));
    assert!(proposer.propose(ctx.view, ctx.parent).is_none());
    assert!(!proposer.verify(ctx.view, ctx.parent, digest, None));
}

#[test]
fn closing_keeps_inflight_data_valid_but_read_failure_and_seal_descendants_abstain() {
    let (session, _) = session();
    let parent = genesis(&session);
    let state = Arc::new(Mutex::new(Some(parent.clone())));
    let proposer = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(state.clone()),
    )
    .unwrap();
    let ctx = context(&session, &parent, 4);
    let (data_digest, data_bytes) = proposer.propose_with_context(ctx).unwrap();
    assert!(proposer.verify_with_context(ctx, data_digest, Some(data_bytes.clone())));
    state.lock().unwrap().as_mut().unwrap().closing_request = Some([8; 32]);
    assert!(proposer.verify_with_context(ctx, data_digest, Some(data_bytes.clone())));
    let (seal_digest, seal_bytes) = proposer.propose_with_context(ctx).unwrap();
    assert!(Seal::decode(&seal_bytes).is_ok());
    let child = ProposalContext {
        view: 9,
        parent_view: ctx.view,
        parent: seal_digest,
        ..ctx
    };
    let (child_digest, child_bytes) = DataProposer.propose(child.view, child.parent).unwrap();
    // A fresh guard has never seen the seal. It still refuses all descendants.
    let restarted =
        HandoffProposer::new(Arc::new(DataProposer), session, reader(state.clone())).unwrap();
    assert!(restarted.propose_with_context(child).is_none());
    assert!(!restarted.verify_with_context(child, child_digest, Some(child_bytes)));
    state.lock().unwrap().as_mut().unwrap().closing_request = None;
    assert!(!proposer.verify_with_context(ctx, seal_digest, Some(seal_bytes.clone())));
    *state.lock().unwrap() = None;
    assert!(proposer.propose_with_context(ctx).is_none());
    assert!(!proposer.verify_with_context(ctx, data_digest, Some(data_bytes)));
    assert!(!proposer.verify_with_context(ctx, seal_digest, Some(seal_bytes)));
}

/// A repeated seal waits, as proposal and as vote, while frames with requests
/// are above GLOBAL's executed tip; the first seal does not, and a seal this
/// member would refuse anyway is refused at once.
#[test]
fn only_a_valid_repeated_seal_waits() {
    let (session, _) = session();
    let mut tip = genesis(&session);
    tip.checkpoint.frame += 3;
    tip.checkpoint.view = 11;
    tip.checkpoint.digest = [9; 32];
    tip.closing_request = Some([8; 32]);
    let state = Arc::new(Mutex::new(Some(tip.clone())));
    let store = BlockStore::new();
    let left = Arc::new(AtomicBool::new(true));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let (still, checkpoints) = (left.clone(), asked.clone());
    let proposer = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(state.clone()),
    )
    .unwrap()
    .with_seal_parents(store.clone(), reader(state))
    .with_reseal_wait(Some(ResealWait {
        uncarried: Arc::new(move |_, checkpoint: &Checkpoint| {
            checkpoints.lock().unwrap().push(checkpoint.frame);
            still.load(Ordering::Relaxed).then_some(Uncarried {
                requested: 21,
                executed: 20,
                global: 5,
                expires: 6,
            })
        }),
        waits: Arc::default(),
        report: Arc::new(|ended| panic!("no wait ended: {ended:?}")),
    }));
    let first = context(&session, &tip, 13);
    let (digest, bytes) = proposer.propose_or_defer(first).unwrap().unwrap();
    assert_eq!(
        proposer.verify_or_defer(first, digest, Some(bytes.clone())),
        Ok(true)
    );
    assert!(
        asked.lock().unwrap().is_empty(),
        "a first seal asks nothing"
    );
    store.seal(digest, bytes);
    let above = ProposalContext {
        view: 20,
        parent_view: 13,
        parent: digest,
        ..first
    };
    let waits = Err(Deferral::from(RESEAL_WAIT_POLL));
    assert_eq!(proposer.propose_or_defer(above), waits, "the leader waits");
    left.store(false, Ordering::Relaxed);
    let (digest, bytes) = proposer.propose_or_defer(above).unwrap().unwrap();
    left.store(true, Ordering::Relaxed);
    assert_eq!(
        proposer.verify_or_defer(above, digest, Some(bytes.clone())),
        Err(Deferral::from(RESEAL_WAIT_POLL)),
        "the voter waits"
    );
    let mut other = Seal::decode(&bytes).unwrap();
    other.checkpoint.state_roots[1][0] ^= 1;
    let before = asked.lock().unwrap().len();
    assert_eq!(
        proposer.verify_or_defer(above, Digest(other.digest()), Some(other.encode())),
        Ok(false),
        "another seal is refused without a wait"
    );
    assert_eq!(asked.lock().unwrap().len(), before);
    left.store(false, Ordering::Relaxed);
    assert_eq!(
        proposer.verify_or_defer(above, digest, Some(bytes)),
        Ok(true)
    );
    let base = session.base_frame;
    assert!(asked.lock().unwrap().iter().all(|frame| *frame == base + 3));
}

/// A seal notarized without a finalization stays the parent of every later
/// view; nothing could extend it, so every view was nullified until GLOBAL
/// fenced the session. Its re-seal (same request, session and checkpoint, at
/// its own view, `checkpoint.view` naming the seal's view) extends it and is
/// the only proposal voters accept there; a re-seal extends a re-seal alike.
#[test]
fn a_notarized_seal_is_extended_only_by_its_re_seal() {
    let (session, _) = session();
    let mut tip = genesis(&session);
    tip.checkpoint.frame += 3;
    tip.checkpoint.view = 11;
    tip.checkpoint.digest = [9; 32];
    tip.closing_request = Some([8; 32]);
    let state = Arc::new(Mutex::new(Some(tip.clone())));
    let store = BlockStore::new();
    let liveness = Arc::new(Liveness::default());
    let proposer = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(state.clone()),
    )
    .unwrap()
    .with_seal_parents(store.clone(), reader(state.clone()))
    .with_liveness(Some(liveness.clone()));
    let ctx = context(&session, &tip, 13);
    let (seal_digest, seal_bytes) = proposer.propose_with_context(ctx).unwrap();
    let seal = Seal::decode(&seal_bytes).unwrap();
    // Notarized at view 13: every member that voted for it holds its body.
    store.seal(seal_digest, seal_bytes);
    let above = ProposalContext {
        view: 20,
        parent_view: 13,
        parent: seal_digest,
        ..ctx
    };
    let (digest, bytes) = proposer.propose_with_context(above).unwrap();
    let reseal = Seal::decode(&bytes).unwrap();
    assert_eq!(
        reseal,
        Seal {
            view: 20,
            checkpoint: Checkpoint {
                view: 13,
                ..tip.checkpoint.clone()
            },
            ..seal.clone()
        }
    );
    assert_eq!(digest.0, reseal.digest());
    assert!(proposer.verify_with_context(above, digest, Some(bytes.clone())));

    // A re-seal that was itself only notarized is extended the same way.
    store.seal(digest, bytes.clone());
    let next = ProposalContext {
        view: 24,
        parent_view: 20,
        parent: digest,
        ..ctx
    };
    let (next_digest, next_bytes) = proposer.propose_with_context(next).unwrap();
    assert_eq!(
        Seal::decode(&next_bytes).unwrap().checkpoint,
        Checkpoint {
            view: 20,
            ..tip.checkpoint.clone()
        }
    );
    assert!(proposer.verify_with_context(next, next_digest, Some(next_bytes.clone())));

    // A member that never held the seal's body (it did not vote for it)
    // recognises the seal of its own tip by its certified digest; a re-seal
    // above a re-seal it holds no body of, it cannot.
    let other = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(state.clone()),
    )
    .unwrap()
    .with_seal_parents(BlockStore::new(), reader(state.clone()));
    assert!(other.verify_with_context(above, digest, Some(bytes.clone())));
    assert_eq!(
        other.propose_with_context(above),
        Some((digest, bytes.clone()))
    );
    assert!(!other.verify_with_context(next, next_digest, Some(next_bytes)));

    // Data never continues a seal; nor does a re-seal naming anything else.
    let (data_digest, data_bytes) = DataProposer.propose(above.view, above.parent).unwrap();
    assert!(!proposer.verify_with_context(above, data_digest, Some(data_bytes)));
    liveness.settle(Step::Verify, above.view, false);
    for field in 0..9 {
        let mut changed = reseal.clone();
        match field {
            0 => changed.request[0] ^= 1,
            1 => changed.view += 1,
            2 => changed.checkpoint.view = tip.checkpoint.view,
            3 => changed.checkpoint.frame += 1,
            4 => changed.checkpoint.digest[0] ^= 1,
            5 => changed.checkpoint.state_roots[1][0] ^= 1,
            6 => changed.checkpoint.history_root[0] ^= 1,
            7 => changed.session[0] ^= 1,
            _ => changed = seal.clone(),
        }
        assert!(
            !proposer.verify_with_context(above, Digest(changed.digest()), Some(changed.encode())),
            "field {field}"
        );
    }
    assert!(!proposer.verify_with_context(
        ProposalContext {
            parent_view: 12,
            ..above
        },
        digest,
        Some(bytes.clone())
    ));
    liveness.settle(Step::Verify, above.view, false);
    let refused = liveness.decisions().refused;
    assert!(
        refused.contains_key("data frame above a terminal seal"),
        "{refused:?}"
    );
    assert!(
        refused.contains_key("seal parent differs from the authorized checkpoint"),
        "{refused:?}"
    );

    // A member without the seal's body, or whose tip is not the sealed
    // checkpoint, or which no longer sees the request, neither proposes nor
    // accepts one.
    let blind = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(state.clone()),
    )
    .unwrap();
    assert!(blind.propose_with_context(above).is_none());
    assert!(!blind.verify_with_context(above, digest, Some(bytes.clone())));
    state
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .checkpoint
        .history_root[0] ^= 1;
    assert!(proposer.propose_with_context(above).is_none());
    assert!(!proposer.verify_with_context(above, digest, Some(bytes.clone())));
    *state.lock().unwrap() = Some(AuthorizedParent {
        closing_request: None,
        ..tip.clone()
    });
    assert!(!proposer.verify_with_context(above, digest, Some(bytes.clone())));
    *state.lock().unwrap() = Some(AuthorizedParent {
        closing_request: Some([7; 32]),
        ..tip.clone()
    });
    assert!(!proposer.verify_with_context(above, digest, Some(bytes)));

    // A seal at the session base names the genesis at view zero; its re-seal
    // names the genesis at that seal's view, and GLOBAL accepts it from its
    // seal recovery frame. Members that never held the base seal recognise it.
    let base = AuthorizedParent {
        closing_request: Some([8; 32]),
        ..genesis(&session)
    };
    *state.lock().unwrap() = Some(base.clone());
    let (base_digest, base_bytes) = proposer
        .propose_with_context(context(&session, &base, 3))
        .unwrap();
    store.seal(base_digest, base_bytes);
    let above_base = ProposalContext {
        view: 6,
        parent_view: 3,
        parent: base_digest,
        ..ctx
    };
    let (reseal_digest, reseal_bytes) = proposer.propose_with_context(above_base).unwrap();
    let base_reseal = Seal::decode(&reseal_bytes).unwrap();
    assert_eq!(
        base_reseal.checkpoint,
        Checkpoint {
            view: 3,
            ..base.checkpoint.clone()
        }
    );
    assert!(other.verify_with_context(above_base, reseal_digest, Some(reseal_bytes)));
    assert!(base_reseal.validate(&session, &[8; 32]).is_err());
    assert!(base_reseal.validate_with(&session, &[8; 32], true).is_ok());
}

/// At a session base a member sees only seals: each one it verifies says
/// whether it shares the member's state roots. Seals differing in anything
/// else, or closing another request, say nothing about its state.
#[test]
fn verified_seals_report_whether_they_share_this_members_state_roots() {
    let (session, _) = session();
    let tip = AuthorizedParent {
        closing_request: Some([8; 32]),
        ..genesis(&session)
    };
    let state = Arc::new(Mutex::new(Some(tip.clone())));
    let votes = Arc::new(Mutex::new(Vec::new()));
    let record = votes.clone();
    let proposer = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(state.clone()),
    )
    .unwrap()
    .with_checkpoint_votes(Some(Arc::new(move |agreed| {
        record.lock().unwrap().push(agreed)
    })));
    let ctx = context(&session, &tip, 4);
    let seal = Seal {
        request: [8; 32],
        session: session.id().unwrap(),
        view: 4,
        checkpoint: tip.checkpoint.clone(),
    };
    let verify =
        |seal: &Seal| proposer.verify_with_context(ctx, Digest(seal.digest()), Some(seal.encode()));
    assert!(verify(&seal));
    let mut other_roots = seal.clone();
    other_roots.checkpoint.state_roots[2][0] ^= 1;
    assert!(!verify(&other_roots));
    let mut other_history = seal.clone();
    other_history.checkpoint.history_root[0] ^= 1;
    assert!(!verify(&other_history));
    let other_request = Seal {
        request: [7; 32],
        ..other_roots.clone()
    };
    assert!(!verify(&other_request));
    assert_eq!(*votes.lock().unwrap(), vec![true, false]);
}

/// An empty phase as a member that dropped the other shards' leaves may read
/// it, and as one that holds them may.
const EMPTY_FORMS: [[u8; 32]; 2] = [[0; 32], quil_forest::subtree_proof::EMPTY_ROOT];

/// [`session`] of a part of an application, whose empty phases have two forms.
fn part_session() -> (Session, Vec<FalconPrivateKey>) {
    let (mut session, keys) = session();
    session.filter = quil_forest::encode_shard_bit_path(&[2; 32], &[false, true, false]);
    (session, keys)
}

/// The closing checkpoint above `session`'s base, as a member reads it whose
/// second phase has the root `second`.
fn closing_tip(session: &Session, second: [u8; 32]) -> AuthorizedParent {
    let mut tip = genesis(session);
    tip.checkpoint.frame += 3;
    tip.checkpoint.view = 11;
    tip.checkpoint.digest = [9; 32];
    tip.checkpoint.state_roots[1] = second;
    tip.closing_request = Some([8; 32]);
    tip
}

/// A member of `session` at [`closing_tip`], the seal bodies it holds, and
/// whether each seal it verified shares its state roots.
struct Sealer {
    proposer: HandoffProposer,
    bodies: BlockStore,
    votes: Arc<Mutex<Vec<bool>>>,
}

impl Sealer {
    fn new(session: &Session, second: [u8; 32]) -> Self {
        let state = Arc::new(Mutex::new(Some(closing_tip(session, second))));
        let bodies = BlockStore::new();
        let votes = Arc::new(Mutex::new(Vec::new()));
        let record = votes.clone();
        let proposer = HandoffProposer::new(
            Arc::new(DataProposer),
            session.clone(),
            reader(state.clone()),
        )
        .unwrap()
        .with_seal_parents(bodies.clone(), reader(state))
        .with_checkpoint_votes(Some(Arc::new(move |agreed| {
            record.lock().unwrap().push(agreed)
        })));
        Self {
            proposer,
            bodies,
            votes,
        }
    }

    fn proposes(&self, context: ProposalContext) -> Option<Seal> {
        let (digest, bytes) = self.proposer.propose_with_context(context)?;
        let seal = Seal::decode(&bytes).unwrap();
        assert_eq!(seal.digest(), digest.0);
        Some(seal)
    }

    fn signs(&self, context: ProposalContext, seal: &Seal) -> bool {
        self.proposer
            .verify_with_context(context, Digest(seal.digest()), Some(seal.encode()))
    }

    fn holds(&self, seal: &Seal) {
        self.bodies.seal(Digest(seal.digest()), seal.encode());
    }
}

/// View `view` above the notarized `seal`.
fn child(session: &Session, seal: &Seal, view: u64) -> ProposalContext {
    ProposalContext {
        epoch: session.generation,
        view,
        parent_view: seal.view,
        parent: Digest(seal.digest()),
        leader: None,
    }
}

/// Members that hold one checkpoint read an empty phase of it in the form
/// their siblings give. Each signs the seal its leader built, in the leader's
/// bytes, and counts it as sharing its state.
#[test]
fn a_seal_is_signed_in_the_empty_form_of_its_leader() {
    let (session, _) = part_session();
    for (leads, votes) in [(0, 1), (1, 0)] {
        let (leads, votes) = (EMPTY_FORMS[leads], EMPTY_FORMS[votes]);
        let ctx = context(&session, &closing_tip(&session, leads), 13);
        let voter = Sealer::new(&session, votes);
        let seal = Sealer::new(&session, leads).proposes(ctx).unwrap();
        assert_eq!(seal.checkpoint.state_roots[1], leads);
        assert!(
            voter.signs(ctx, &seal),
            "VALID-SEAL-REFUSED: the leader's empty phase is {leads:?}"
        );
        assert_eq!(
            *voter.votes.lock().unwrap(),
            vec![true],
            "SHARED-STATE-MISCOUNTED: the leader's empty phase is {leads:?}"
        );
        // Never the voter's own form under the leader's bytes.
        let own = voter.proposes(ctx).unwrap();
        assert_ne!(own.digest(), seal.digest());
        assert!(!voter.proposer.verify_with_context(
            ctx,
            Digest(own.digest()),
            Some(seal.encode())
        ));
    }
}

/// A re-seal repeats the notarized seal's own bytes whichever form its leader
/// and voters read, so every later one still ends at that seal. A member that
/// never held the seal's body recognises it in either form.
#[test]
fn a_re_seal_keeps_the_empty_form_of_the_notarized_seal() {
    let (session, _) = part_session();
    for (first, other) in [(0, 1), (1, 0)] {
        let (first, other) = (EMPTY_FORMS[first], EMPTY_FORMS[other]);
        let ctx = context(&session, &closing_tip(&session, first), 13);
        let sealed = Sealer::new(&session, first);
        let seal = sealed.proposes(ctx).unwrap();
        sealed.holds(&seal);
        let leader = Sealer::new(&session, other);
        leader.holds(&seal);

        let next = child(&session, &seal, 20);
        let reseal = leader.proposes(next);
        assert!(reseal.is_some(), "NO-RE-SEAL: its empty phase is {first:?}");
        let reseal = reseal.unwrap();
        let expected = Seal {
            view: 20,
            checkpoint: Checkpoint {
                view: 13,
                ..seal.checkpoint.clone()
            },
            ..seal.clone()
        };
        assert_eq!(reseal, expected, "RE-SEAL-FORM-CHANGED: over {first:?}");
        assert!(sealed.signs(next, &reseal), "the seal's own leader signs");
        assert!(leader.signs(next, &reseal));
        assert_eq!(*leader.votes.lock().unwrap(), vec![true]);

        // Without the seal's body.
        let unheld = Sealer::new(&session, other);
        assert!(
            unheld.signs(next, &reseal),
            "SEAL-NOT-RECOGNISED: its empty phase is {first:?}"
        );
        assert_eq!(unheld.proposes(next), Some(reseal.clone()));

        // A re-seal in the member's own form is not the notarized seal's.
        let mut changed = reseal.clone();
        changed.checkpoint.state_roots[1] = other;
        assert!(!leader.signs(next, &changed));

        // A re-seal of the re-seal.
        sealed.holds(&reseal);
        leader.holds(&reseal);
        let last = child(&session, &reseal, 24);
        let again = sealed.proposes(last).unwrap();
        assert_eq!(again.checkpoint.state_roots, seal.checkpoint.state_roots);
        assert!(leader.signs(last, &again));
    }
}

/// A phase that holds leaves never passes for an empty one, nor an empty one
/// for it, in a seal, a re-seal or a seal known by its digest alone; and an
/// empty form in one phase excuses no other difference.
#[test]
fn a_seal_never_takes_a_phase_with_leaves_for_an_empty_one() {
    let (session, _) = part_session();
    let leaves = [5; 32];
    for empty in EMPTY_FORMS {
        for (sealed, held) in [(empty, leaves), (leaves, empty)] {
            let ctx = context(&session, &closing_tip(&session, sealed), 13);
            let leader = Sealer::new(&session, sealed);
            let seal = leader.proposes(ctx).unwrap();
            let voter = Sealer::new(&session, held);
            assert!(
                !voter.signs(ctx, &seal),
                "LEAVES-TAKEN-FOR-EMPTY: sealed {sealed:?}, held {held:?}"
            );
            assert_eq!(*voter.votes.lock().unwrap(), vec![false]);

            leader.holds(&seal);
            let next = child(&session, &seal, 20);
            let reseal = leader.proposes(next).unwrap();
            let unheld = Sealer::new(&session, held);
            voter.holds(&seal);
            for member in [&voter, &unheld] {
                assert!(
                    !member.signs(next, &reseal),
                    "LEAVES-TAKEN-FOR-EMPTY: re-seal of {sealed:?}, held {held:?}"
                );
                assert_eq!(member.proposes(next), None);
            }
        }
    }

    let ctx = context(&session, &closing_tip(&session, EMPTY_FORMS[0]), 13);
    let seal = Sealer::new(&session, EMPTY_FORMS[0]).proposes(ctx).unwrap();
    for field in 0..5 {
        let mut changed = seal.clone();
        match field {
            0 => changed.checkpoint.frame += 1,
            1 => changed.checkpoint.view += 1,
            2 => changed.checkpoint.digest[0] ^= 1,
            3 => changed.checkpoint.history_root[0] ^= 1,
            _ => changed.checkpoint.state_roots[2] = EMPTY_FORMS[1],
        }
        let voter = Sealer::new(&session, EMPTY_FORMS[1]);
        assert!(!voter.signs(ctx, &changed), "field {field}");
    }
}

/// A whole application has no siblings: zeros there mean a phase never
/// committed, which an emptied one is not.
#[test]
fn a_seal_keeps_an_emptied_application_apart_from_one_never_committed() {
    let (session, _) = session();
    let [never, emptied] = EMPTY_FORMS;
    for (sealed, held, signs) in [(never, emptied, false), (emptied, never, true)] {
        let ctx = context(&session, &closing_tip(&session, sealed), 13);
        let leader = Sealer::new(&session, sealed);
        let seal = leader.proposes(ctx).unwrap();
        leader.holds(&seal);
        let voter = Sealer::new(&session, held);
        assert_eq!(
            voter.signs(ctx, &seal),
            signs,
            "WHOLE-FORM-MISJUDGED: sealed {sealed:?}, held {held:?}"
        );
        let next = child(&session, &seal, 20);
        let reseal = leader.proposes(next).unwrap();
        assert_eq!(voter.signs(next, &reseal), signs, "without its body");
        voter.holds(&seal);
        assert_eq!(voter.signs(next, &reseal), signs, "with its body");
    }
}

#[test]
fn unauthorized_genesis_and_malformed_seals_cannot_be_proposed_or_voted() {
    let (session, _) = session();
    let mut parent = genesis(&session);
    parent.closing_request = Some([8; 32]);
    let state = Arc::new(Mutex::new(Some(parent.clone())));
    let proposer = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(state.clone()),
    )
    .unwrap();
    let ctx = context(&session, &parent, 4);
    let (_, bytes) = proposer.propose_with_context(ctx).unwrap();
    for bad in [
        bytes[..bytes.len() - 1].to_vec(),
        [bytes.clone(), vec![0]].concat(),
        b"QHSL\x02".to_vec(),
    ] {
        assert!(!proposer.verify_with_context(ctx, Sha256::hash(&bad), Some(bad)));
    }
    for bad in [
        Checkpoint {
            frame: session.base_frame - 1,
            ..parent.checkpoint.clone()
        },
        Checkpoint {
            frame: session.base_frame + 1,
            ..parent.checkpoint.clone()
        },
        Checkpoint {
            view: 2,
            ..parent.checkpoint.clone()
        },
        Checkpoint {
            digest: [99; 32],
            ..parent.checkpoint.clone()
        },
    ] {
        let bad_parent = AuthorizedParent {
            checkpoint: bad,
            closing_request: parent.closing_request,
        };
        let bad_ctx = context(&session, &bad_parent, 4);
        *state.lock().unwrap() = Some(bad_parent);
        assert!(proposer.propose_with_context(bad_ctx).is_none());
    }
}

struct NoopSink;
impl FrameSink for NoopSink {
    fn broadcast(&self, _: Digest, _: Vec<u8>, _: Recipients<FalconPublicKey>) {}
}

struct Finalizer {
    node: usize,
    session: Session,
    /// The roots this member reads for the frame it finalized.
    roots: [[u8; 32]; 4],
    state: Arc<Mutex<Option<AuthorizedParent>>>,
    tx: mpsc::UnboundedSender<(usize, Seal, Vec<u8>)>,
}
impl FrameFinalizer for Finalizer {
    fn on_notarized(&self, _: u64, _: Digest, _: Option<Vec<u8>>) {}
    fn on_finalized(
        &self,
        view: u64,
        digest: Digest,
        bytes: Option<Vec<u8>>,
        cert: Option<Vec<u8>>,
        _: bool,
    ) {
        let bytes = bytes.unwrap();
        if Seal::is_encoding(&bytes) {
            let seal = Seal::decode(&bytes).unwrap();
            let certificate = cert.unwrap();
            assert_eq!(seal.view, view);
            assert_eq!(seal.digest(), digest.0);
            assert!(verify_seal(&self.session, &[8; 32], &seal, &certificate).is_some());
            let _ = self.tx.send_lossy((self.node, seal, certificate));
        } else {
            let mut state = self.state.lock().unwrap();
            let parent = state.as_mut().unwrap();
            assert_eq!(
                parent.checkpoint.frame, self.session.base_frame,
                "only one data frame may finalize"
            );
            parent.checkpoint = Checkpoint {
                frame: self.session.base_frame + 1,
                view,
                digest: digest.0,
                state_roots: self.roots,
                history_root: [11; 32],
            };
            parent.closing_request = Some([8; 32]);
        }
    }
}

#[test]
fn four_member_simplex_finalizes_a_terminal_seal_after_nullified_views() {
    finalizes_one_terminal_seal(session(), [[[10; 32]; 4]; 2]);
}

/// Half the committee reads an empty phase of the sealed frame as zeros, half
/// as the placeholder. Neither half is a quorum, so the one certificate holds
/// votes of both over the leader's bytes, and GLOBAL's check (`verify_seal`,
/// in [`Finalizer`]) takes those.
#[test]
fn a_committee_split_over_an_empty_form_finalizes_one_seal() {
    let roots = EMPTY_FORMS.map(|empty| [[10; 32], empty, [10; 32], empty]);
    finalizes_one_terminal_seal(part_session(), roots);
}

/// A committee whose members read the sealed frame's roots as `roots` in turn
/// finalizes one seal of it, which nothing extends.
fn finalizes_one_terminal_seal(
    (session, keys): (Session, Vec<FalconPrivateKey>),
    roots: [[[u8; 32]; 4]; 2],
) {
    let participants: Vec<_> = keys.iter().map(|k| k.public_key()).collect();
    let set: Set<_> = participants.clone().try_into().unwrap();
    let schemes: Vec<_> = keys
        .into_iter()
        .map(|key| {
            SimplexFalconScheme::signer(&session.namespace().unwrap(), set.clone(), key).unwrap()
        })
        .collect();
    deterministic::Runner::timed(Duration::from_secs(120)).start(|ctx| async move {
        let (network, oracle) = Network::new_with_peers(
            ctx.child("network"),
            NetConfig {
                max_size: 1024 * 1024,
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            participants.clone(),
        )
        .await;
        network.start();
        let mut regs = HashMap::new();
        for peer in &participants {
            let control = oracle.control(peer.clone());
            let quota = Quota::per_second(std::num::NonZeroU32::MAX);
            regs.insert(
                peer.clone(),
                (
                    control.register(0, quota).await.unwrap(),
                    control.register(1, quota).await.unwrap(),
                    control.register(2, quota).await.unwrap(),
                ),
            );
        }
        for a in &participants {
            for b in &participants {
                if a != b {
                    oracle
                        .add_link(
                            a.clone(),
                            b.clone(),
                            Link {
                                latency: Duration::from_millis(10),
                                jitter: Duration::from_millis(1),
                                success_rate: 1.0,
                            },
                        )
                        .await
                        .unwrap();
                }
            }
        }
        // The real vote/certificate/resolver channels are simulated. Payload
        // bytes share a store, as in the existing production-adapter tests.
        let store = BlockStore::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let rejected_descendants = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for (node, peer) in participants.iter().enumerate() {
            let state = Arc::new(Mutex::new(Some(genesis(&session))));
            let parent_state = state.clone();
            let rejected = rejected_descendants.clone();
            let read: ParentReader = Arc::new(move |context| {
                let parent = parent_state.lock().unwrap().clone().unwrap();
                if context.parent.0 != parent.checkpoint.digest && parent.closing_request.is_some()
                {
                    rejected.fetch_add(1, Ordering::SeqCst);
                }
                // Exercise a genuine gap between the data parent and the seal.
                if context.parent_view > 0 && context.view < 5 {
                    return Err(QuilError::ExecutionUnavailable(
                        "checkpoint not ready yet".into(),
                    ));
                }
                Ok(parent)
            });
            let proposer = Arc::new(
                HandoffProposer::new(Arc::new(DataProposer), session.clone(), read).unwrap(),
            );
            let finalizer = Arc::new(Finalizer {
                node,
                session: session.clone(),
                roots: roots[node % 2],
                state,
                tx: tx.clone(),
            });
            let params = GlobalEngineParams::new(
                format!("handoff-{node}"),
                session.generation,
                Digest(session.genesis),
            )
            .with_leader_timeout_secs(1);
            let engine = build_global_engine(
                ctx.child("validator").with_attribute("node", node),
                schemes[node].clone(),
                oracle.control(peer.clone()),
                proposer,
                Arc::new(NoopSink),
                finalizer,
                store.clone(),
                params,
            );
            let (vote, cert, resolver) = regs.remove(peer).unwrap();
            handles.push(engine.start(vote, cert, resolver));
        }
        let mut seen = HashSet::new();
        let mut expected = None;
        while seen.len() < participants.len() {
            let (node, seal, _) = rx.recv().await.unwrap();
            assert!(seal.view >= 5 && seal.view > seal.checkpoint.view + 1);
            assert_eq!(seal.checkpoint.frame, session.base_frame + 1);
            if let Some(prior) = &expected {
                assert_eq!(&seal, prior);
            }
            expected = Some(seal);
            seen.insert(node);
        }
        ctx.sleep(Duration::from_secs(12)).await;
        assert!(
            rejected_descendants.load(Ordering::SeqCst) > 0,
            "live host attempted to extend the seal and abstained"
        );
    });
}

#[test]
fn leader_waits_briefly_for_a_parent_it_has_not_materialized() {
    let (session, _) = session();
    let parent = genesis(&session);
    let ctx = context(&session, &parent, 1);
    let state = Arc::new(Mutex::new(None));
    let proposer =
        HandoffProposer::new(Arc::new(DataProposer), session, reader(state.clone())).unwrap();

    assert!(proposer.propose_with_context(ctx).is_none());
    assert!(
        proposer.propose_retry().is_some(),
        "the parent is about to be finalized locally"
    );
    *state.lock().unwrap() = Some(parent);
    assert!(proposer.propose_with_context(ctx).is_some());
    assert!(
        proposer.propose_retry().is_none(),
        "a built proposal leaves nothing to wait for"
    );

    // A member that stays behind gives the view up after a bounded wait.
    *state.lock().unwrap() = None;
    let mut asked = 0;
    while proposer.propose_with_context(ctx).is_none() && proposer.propose_retry().is_some() {
        asked += 1;
        assert!(asked < 100, "the wait is bounded");
    }
    assert!(asked >= 4);
    // The next view starts its own count.
    let next = ProposalContext { view: 2, ..ctx };
    assert!(proposer.propose_with_context(next).is_none());
    assert!(proposer.propose_retry().is_some());
}

/// A data proposer that declines every turn and asks to be asked again.
struct PacedProposer;
impl GlobalProposer for PacedProposer {
    fn propose(&self, _: u64, _: Digest) -> Option<(Digest, Vec<u8>)> {
        None
    }
    fn verify(&self, _: u64, _: Digest, _: Digest, _: Option<Vec<u8>>) -> bool {
        false
    }
    fn propose_retry(&self) -> Option<Duration> {
        Some(Duration::from_millis(250))
    }
}

/// A turn whose data proposer waits for something other than the parent (the
/// next GLOBAL frame) keeps that wait, however long the session waited for
/// the parent before: the parent's bound ends only a wait for the parent.
#[test]
fn a_paced_data_turn_is_not_ended_by_the_parent_waits() {
    let (session, _) = session();
    let parent = genesis(&session);
    let ctx = context(&session, &parent, 1);
    let state = Arc::new(Mutex::new(None));
    let proposer =
        HandoffProposer::new(Arc::new(PacedProposer), session, reader(state.clone())).unwrap();
    for _ in 0..12 {
        assert!(proposer.propose_with_context(ctx).is_none());
        assert!(proposer.propose_retry().is_some());
    }
    *state.lock().unwrap() = Some(parent);
    for asked in 0..40 {
        assert!(proposer.propose_with_context(ctx).is_none());
        assert!(
            proposer.propose_retry().is_some(),
            "PACED TURN LOST after {asked} asks"
        );
    }
}

/// A data proposer that declines every turn, asks to be asked again, and
/// counts how often it was.
#[derive(Default)]
struct CountedPaced(AtomicUsize);
impl GlobalProposer for CountedPaced {
    fn propose(&self, _: u64, _: Digest) -> Option<(Digest, Vec<u8>)> {
        self.0.fetch_add(1, Ordering::SeqCst);
        None
    }
    fn verify(&self, _: u64, _: Digest, _: Digest, _: Option<Vec<u8>>) -> bool {
        false
    }
    fn propose_retry(&self) -> Option<Duration> {
        Some(Duration::from_millis(250))
    }
}

/// A turn over a parent only a private execution reads waits for the
/// committed one once. After that every ask reaches the data proposer, which
/// would otherwise learn seconds late that what it waits for has come. The
/// next view waits for its own parent again.
#[test]
fn a_turn_waits_for_the_committed_parent_once() {
    let (session, _) = session();
    let parent = genesis(&session);
    let ctx = context(&session, &parent, 1);
    let paced = Arc::new(CountedPaced::default());
    let proposer = HandoffProposer::new(paced.clone(), session, reader(Arc::new(Mutex::new(None))))
        .unwrap()
        .with_private_reader(Some(reader(Arc::new(Mutex::new(Some(parent))))));
    for view in [1, 2] {
        let turn = ProposalContext { view, ..ctx };
        let before = paced.0.load(Ordering::SeqCst);
        let ask = || {
            assert!(proposer.propose_with_context(turn).is_none());
            assert!(proposer.propose_retry().is_some(), "PACED TURN LOST");
            paced.0.load(Ordering::SeqCst) - before
        };
        for _ in 0..12 {
            assert_eq!(ask(), 0, "NOT WAITED: view {view}");
        }
        for asked in 1..=20 {
            assert_eq!(ask(), asked, "WAITED AGAIN: view {view}");
        }
    }
}

/// A leader behind for longer than its parent waits (its committed GLOBAL
/// view withheld while a state sync installs) gives its turn up at the
/// first ask; one that is not behind waits for its parent as before, and
/// one that reads its parent never asks.
#[test]
fn only_a_behind_leader_gives_its_turn_up_at_once() {
    let (session, _) = session();
    let parent = genesis(&session);
    let ctx = context(&session, &parent, 1);
    let state = Arc::new(Mutex::new(None));
    let behind = Arc::new(Mutex::new(Some("GLOBAL state sync installing".to_string())));
    let asked = Arc::new(AtomicUsize::new(0));
    let probe: BehindProbe = {
        let (behind, asked) = (behind.clone(), asked.clone());
        Arc::new(move || {
            asked.fetch_add(1, Ordering::SeqCst);
            behind.lock().unwrap().clone()
        })
    };
    let private_reads = Arc::new(AtomicUsize::new(0));
    let private: ParentReader = {
        let reads = private_reads.clone();
        Arc::new(move |_| {
            reads.fetch_add(1, Ordering::SeqCst);
            Err(QuilError::ExecutionUnavailable(
                "global state sync in progress".into(),
            ))
        })
    };
    let liveness = Arc::new(Liveness::default());
    let proposer = HandoffProposer::new(Arc::new(DataProposer), session, reader(state.clone()))
        .unwrap()
        .with_private_reader(Some(private))
        .with_behind_probe(Some(probe))
        .with_liveness(Some(liveness.clone()));

    assert!(proposer.propose_with_context(ctx).is_none());
    assert!(
        proposer.propose_retry().is_none(),
        "a behind leader gave its turn up only after its parent waits"
    );
    assert_eq!(private_reads.load(Ordering::SeqCst), 0);
    liveness.settle_turn(1, false, Duration::from_millis(7).into());

    *behind.lock().unwrap() = None;
    let next = ProposalContext { view: 2, ..ctx };
    assert!(proposer.propose_with_context(next).is_none());
    assert!(
        proposer.propose_retry().is_some(),
        "a leader that is not behind waits for its parent as before"
    );
    liveness.settle_turn(2, false, Duration::from_millis(3_000).into());
    let gave_up = liveness.take_behind_give_ups();
    assert_eq!(
        (gave_up.turns, gave_up.max_ms),
        (1, 7),
        "only the behind leader's turn counts as given up while behind"
    );
    *state.lock().unwrap() = Some(parent);
    let before = asked.load(Ordering::SeqCst);
    assert!(proposer.propose_with_context(next).is_some());
    assert_eq!(asked.load(Ordering::SeqCst), before);
}

/// A vote whose parent read a GLOBAL state sync withholds (11-27 s every
/// 5 min on a regular node) waits for the sync to install, then is checked
/// in full: refused at once, it cost the member the view's certificate
/// signatures. A parent unreadable without a sync, and any other refusal
/// during one, are answered at once; a sync that outlasts the vote's
/// patience is refused as before, naming the sync.
#[test]
fn a_vote_waits_for_a_global_state_sync_then_is_checked() {
    let (session, _) = session();
    let parent = genesis(&session);
    let syncing = Arc::new(AtomicBool::new(true));
    let probe: BehindProbe = {
        let syncing = syncing.clone();
        Arc::new(move || {
            syncing
                .load(Ordering::SeqCst)
                .then(|| "execution unavailable: global state sync in progress".to_string())
        })
    };
    let liveness = Arc::new(Liveness::default());
    let proposer = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        selected_parent(&session, Some(syncing.clone())),
    )
    .unwrap()
    .with_behind_probe(Some(probe))
    .with_liveness(Some(liveness.clone()));

    // While the sync installs, the vote waits; once it landed, it is checked.
    let first = context(&session, &parent, 1);
    let (digest, bytes) = DataProposer.propose(1, first.parent).unwrap();
    for _ in 0..3 {
        assert!(
            proposer
                .verify_or_defer(first, digest, Some(bytes.clone()))
                .is_err(),
            "a vote whose parent a GLOBAL state sync withholds was refused at once"
        );
    }
    syncing.store(false, Ordering::SeqCst);
    assert_eq!(
        proposer.verify_or_defer(first, digest, Some(bytes.clone())),
        Ok(true)
    );
    liveness.settle(Step::Verify, 1, true);

    // Another refusal during a sync is answered at once.
    syncing.store(true, Ordering::SeqCst);
    let other_epoch = ProposalContext {
        epoch: session.generation + 1,
        ..context(&session, &parent, 2)
    };
    assert_eq!(
        proposer.verify_or_defer(other_epoch, digest, Some(bytes.clone())),
        Ok(false),
        "another refusal waited for the sync"
    );
    liveness.settle(Step::Verify, 2, false);

    // A sync that outlasts the vote's patience: refused, naming the sync.
    let third = context(&session, &parent, 3);
    let (digest, bytes) = DataProposer.propose(3, third.parent).unwrap();
    assert!(proposer
        .verify_or_defer(third, digest, Some(bytes.clone()))
        .is_err());
    proposer.verify_patience_ran_out(third, VERIFY_PATIENCE);
    liveness.settle(Step::Verify, 3, false);
    let decided = liveness.decisions();
    assert_eq!(decided.accepted, 1);
    assert_eq!(decided.refused.get("parent unavailable"), Some(&1));
    let last = decided.last_refused.unwrap();
    assert_eq!(last.view, 3);
    assert!(
        last.detail.contains("global state sync in progress") && last.detail.contains("waited"),
        "the refusal names the sync and its wait: {}",
        last.detail
    );

    // Without a sync, an unreadable parent is refused at once, as before.
    let quiet = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(Arc::new(Mutex::new(None))),
    )
    .unwrap()
    .with_behind_probe(Some(Arc::new(|| None)));
    assert_eq!(
        quiet.verify_or_defer(first, digest, Some(bytes)),
        Ok(false),
        "a vote waited without a sync"
    );
}

/// [`DataProposer`] counting the proposals it builds.
struct CountingProposer(Arc<AtomicUsize>);
impl GlobalProposer for CountingProposer {
    fn propose(&self, view: u64, parent: Digest) -> Option<(Digest, Vec<u8>)> {
        self.0.fetch_add(1, Ordering::SeqCst);
        DataProposer.propose(view, parent)
    }
    fn verify(&self, view: u64, parent: Digest, digest: Digest, bytes: Option<Vec<u8>>) -> bool {
        DataProposer.verify(view, parent, digest, bytes)
    }
}

struct CountingFinalizer(Arc<AtomicUsize>);
impl FrameFinalizer for CountingFinalizer {
    fn on_notarized(&self, _: u64, _: Digest, _: Option<Vec<u8>>) {}
    fn on_finalized(&self, _: u64, _: Digest, _: Option<Vec<u8>>, _: Option<Vec<u8>>, _: bool) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Authorizes whatever parent consensus selects; while `behind`, fails as a
/// node whose committed GLOBAL view is withheld does.
fn selected_parent(session: &Session, behind: Option<Arc<AtomicBool>>) -> ParentReader {
    let session = session.clone();
    Arc::new(move |context: ProposalContext| {
        if behind.as_ref().is_some_and(|b| b.load(Ordering::SeqCst)) {
            return Err(QuilError::ExecutionUnavailable(
                "global state sync in progress".into(),
            ));
        }
        let mut parent = genesis(&session);
        if context.parent.0 != session.genesis {
            parent.checkpoint.frame = session.base_frame + 1;
            parent.checkpoint.view = context.parent_view;
            parent.checkpoint.digest = context.parent.0;
        }
        Ok(parent)
    })
}

/// Four members at production timeouts, one behind (as a regular node is
/// while a GLOBAL state sync installs, for 11-27 s every 5 min). Its turns
/// end at once, so the other three finalize 40 frames within 10 s; holding
/// each turn through its parent waits (about 3 s) took over 40 s. Once
/// caught up, it proposes again and the committee keeps finalizing.
#[test]
fn a_committee_moves_past_a_behind_leader_and_it_proposes_again_once_caught_up() {
    let (session, keys) = session();
    let participants: Vec<_> = keys.iter().map(|k| k.public_key()).collect();
    let set: Set<_> = participants.clone().try_into().unwrap();
    let schemes: Vec<_> = keys
        .into_iter()
        .map(|key| {
            SimplexFalconScheme::signer(&session.namespace().unwrap(), set.clone(), key).unwrap()
        })
        .collect();
    deterministic::Runner::timed(Duration::from_secs(300)).start(|ctx| async move {
        let (network, oracle) = Network::new_with_peers(
            ctx.child("network"),
            NetConfig {
                max_size: 1024 * 1024,
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            participants.clone(),
        )
        .await;
        network.start();
        let mut regs = HashMap::new();
        for peer in &participants {
            let control = oracle.control(peer.clone());
            let quota = Quota::per_second(std::num::NonZeroU32::MAX);
            regs.insert(
                peer.clone(),
                (
                    control.register(0, quota).await.unwrap(),
                    control.register(1, quota).await.unwrap(),
                    control.register(2, quota).await.unwrap(),
                ),
            );
        }
        for a in &participants {
            for b in &participants {
                if a != b {
                    let link = Link {
                        latency: Duration::from_millis(10),
                        jitter: Duration::from_millis(1),
                        success_rate: 1.0,
                    };
                    oracle.add_link(a.clone(), b.clone(), link).await.unwrap();
                }
            }
        }
        let store = BlockStore::new();
        let behind = Arc::new(AtomicBool::new(true));
        let behind_liveness = Arc::new(Liveness::default());
        let built: Vec<_> = (0..4).map(|_| Arc::new(AtomicUsize::new(0))).collect();
        let finalized: Vec<_> = (0..4).map(|_| Arc::new(AtomicUsize::new(0))).collect();
        let mut handles = Vec::new();
        for (node, peer) in participants.iter().enumerate() {
            let lagging = (node == 0).then(|| behind.clone());
            let mut proposer = HandoffProposer::new(
                Arc::new(CountingProposer(built[node].clone())),
                session.clone(),
                selected_parent(&session, lagging.clone()),
            )
            .unwrap();
            let mut params = GlobalEngineParams::new(
                format!("behind-{node}"),
                session.generation,
                Digest(session.genesis),
            );
            if let Some(flag) = lagging {
                proposer = proposer
                    .with_behind_probe(Some(Arc::new(move || {
                        flag.load(Ordering::SeqCst)
                            .then(|| "GLOBAL state sync installing".to_string())
                    })))
                    .with_liveness(Some(behind_liveness.clone()));
                params.liveness = Some(behind_liveness.clone());
            }
            let engine = build_global_engine(
                ctx.child("validator").with_attribute("node", node),
                schemes[node].clone(),
                oracle.control(peer.clone()),
                Arc::new(proposer),
                Arc::new(NoopSink),
                Arc::new(CountingFinalizer(finalized[node].clone())),
                store.clone(),
                params,
            );
            let (vote, cert, resolver) = regs.remove(peer).unwrap();
            handles.push(engine.start(vote, cert, resolver));
        }
        let started = ctx.current();
        while finalized[1].load(Ordering::SeqCst) < 40 {
            ctx.sleep(Duration::from_millis(100)).await;
            assert!(
                ctx.current() < started + Duration::from_secs(10),
                "the committee waited out a behind leader's turns: {} frames finalized in 10 s",
                finalized[1].load(Ordering::SeqCst)
            );
        }
        assert_eq!(
            built[0].load(Ordering::SeqCst),
            0,
            "a behind member never builds"
        );
        let gave_up = behind_liveness.take_behind_give_ups();
        assert!(
            gave_up.turns > 0,
            "its turns given up while behind are counted"
        );
        assert!(
            gave_up.max_ms < 250,
            "each turn ends before one parent wait: {gave_up:?}"
        );

        behind.store(false, Ordering::SeqCst);
        let resumed = (ctx.current(), finalized[1].load(Ordering::SeqCst));
        while built[0].load(Ordering::SeqCst) == 0
            || finalized[1].load(Ordering::SeqCst) < resumed.1 + 8
        {
            ctx.sleep(Duration::from_millis(100)).await;
            assert!(
                ctx.current() < resumed.0 + Duration::from_secs(60),
                "caught up, the member proposes again and the committee finalizes"
            );
        }
    });
}

#[test]
fn an_unmaterialized_parent_is_read_privately_after_the_leader_waits_and_at_once_for_votes() {
    let (session, _) = session();
    let parent = genesis(&session);
    let ctx = context(&session, &parent, 1);
    let committed = Arc::new(Mutex::new(None));
    let private_reads = Arc::new(AtomicUsize::new(0));
    let private: ParentReader = {
        let parent = parent.clone();
        let reads = private_reads.clone();
        Arc::new(move |_| {
            reads.fetch_add(1, Ordering::SeqCst);
            Ok(parent.clone())
        })
    };
    let proposer = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(committed.clone()),
    )
    .unwrap()
    .with_private_reader(Some(private.clone()));
    // The leader first waits for its own materialization, as before.
    let mut asked = 0;
    let built = loop {
        match proposer.propose_with_context(ctx) {
            Some(built) => break built,
            None => {
                assert!(
                    proposer.propose_retry().is_some(),
                    "still waiting for the parent"
                );
                assert_eq!(
                    private_reads.load(Ordering::SeqCst),
                    0,
                    "no private execution while waiting"
                );
                asked += 1;
                assert!(asked < 100);
            }
        }
    };
    assert!(asked >= 4, "waited before executing privately");
    assert_eq!(private_reads.load(Ordering::SeqCst), 1);
    // A voter reads the private parent at once rather than refusing its vote.
    let (digest, bytes) = DataProposer
        .propose(1, Digest(parent.checkpoint.digest))
        .unwrap();
    assert_eq!(built.0, digest);
    let voter = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(committed.clone()),
    )
    .unwrap()
    .with_private_reader(Some(private));
    assert!(voter.verify_with_context(ctx, digest, Some(bytes.clone())));
    assert_eq!(private_reads.load(Ordering::SeqCst), 2);
    // Without one, an unmaterialized parent still refuses the vote.
    let plain = HandoffProposer::new(Arc::new(DataProposer), session, reader(committed)).unwrap();
    assert!(!plain.verify_with_context(ctx, digest, Some(bytes)));
}

/// A seal finalizes a notarized checkpoint with no certificate of its own,
/// which GLOBAL could then never execute (eight sessions refused until the
/// fence, 2026-10-15). A closing session's leader extends such a parent with
/// data; a voter waits for the checkpoint to finalize before voting for its
/// seal, and seals of a finalized one go through as before.
#[test]
fn a_closing_session_seals_only_a_checkpoint_that_finalized() {
    let (session, _) = session();
    let mut data = genesis(&session);
    data.closing_request = Some([8; 32]);
    data.checkpoint.frame += 1;
    data.checkpoint.view = 5;
    data.checkpoint.digest = [9; 32];
    let committed = Arc::new(Mutex::new(None));
    let private = Arc::new(Mutex::new(Some(data.clone())));
    let member = || {
        HandoffProposer::new(
            Arc::new(DataProposer),
            session.clone(),
            reader(committed.clone()),
        )
        .unwrap()
        .with_private_reader(Some(reader(private.clone())))
    };
    let (leader, voter) = (member(), member());
    let ctx = context(&session, &data, 6);
    let seal = Seal {
        request: [8; 32],
        session: session.id().unwrap(),
        view: 6,
        checkpoint: data.checkpoint.clone(),
    };
    let (seal_digest, seal_bytes) = (Digest(seal.digest()), seal.encode());

    let mut built = None;
    for _ in 0..20 {
        built = leader.propose_with_context(ctx);
        if built.is_some() {
            break;
        }
    }
    let (digest, bytes) = built.expect("the leader proposes after its waits");
    assert!(
        !Seal::is_encoding(&bytes),
        "data, not a seal of an unfinalized checkpoint"
    );
    assert!(
        voter.verify_with_context(ctx, digest, Some(bytes)),
        "the data extending it is voted for"
    );
    assert!(
        voter
            .verify_or_defer(ctx, seal_digest, Some(seal_bytes.clone()))
            .is_err(),
        "the voter waits"
    );
    assert!(!voter.verify_with_context(ctx, seal_digest, Some(seal_bytes.clone())));

    *committed.lock().unwrap() = Some(data);
    let (digest, bytes) = leader
        .propose_with_context(ctx)
        .expect("a finalized checkpoint is sealed at once");
    assert_eq!((digest, bytes.clone()), (seal_digest, seal_bytes));
    assert_eq!(voter.verify_or_defer(ctx, digest, Some(bytes)), Ok(true));
}

#[test]
fn a_generation_zero_session_extends_its_certified_legacy_tip() {
    let (mut session, _) = session();
    session.generation = 0;
    // The registered tip: a certified legacy frame at its own view.
    let tip = AuthorizedParent {
        checkpoint: Checkpoint {
            view: 41,
            ..genesis(&session).checkpoint
        },
        closing_request: None,
    };
    let state = Arc::new(Mutex::new(Some(tip.clone())));
    let proposer = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(state.clone()),
    )
    .unwrap();
    let ctx = context(&session, &tip, 44);
    let (digest, bytes) = proposer.propose_with_context(ctx).unwrap();
    assert!(proposer.verify_with_context(ctx, digest, Some(bytes)));

    // Any other frame at the base is not the registered tip.
    let other = AuthorizedParent {
        checkpoint: Checkpoint {
            digest: [99; 32],
            ..tip.checkpoint.clone()
        },
        closing_request: None,
    };
    *state.lock().unwrap() = Some(other.clone());
    assert!(proposer
        .propose_with_context(context(&session, &other, 44))
        .is_none());

    // A positive generation still requires its virtual genesis at view zero.
    let mut later = session.clone();
    later.generation = 1;
    *state.lock().unwrap() = Some(tip.clone());
    let strict =
        HandoffProposer::new(Arc::new(DataProposer), later.clone(), reader(state)).unwrap();
    assert!(strict
        .propose_with_context(ProposalContext { epoch: 1, ..ctx })
        .is_none());
}

/// How long another private execution runs in the tests below: past the 20 s
/// patience of a turn and of a vote.
const OTHER_EXECUTION: Duration = Duration::from_secs(25);

/// Whether that execution still runs.
type Running = Arc<dyn Fn() -> bool + Send + Sync>;

/// [`DataProposer`] of a member whose private executor is taken while
/// `running`; its own checks need the executor when `executes`.
struct SharedExecutor {
    running: Running,
    executes: bool,
}
impl GlobalProposer for SharedExecutor {
    fn propose(&self, view: u64, parent: Digest) -> Option<(Digest, Vec<u8>)> {
        DataProposer.propose(view, parent)
    }
    fn verify(&self, view: u64, parent: Digest, digest: Digest, bytes: Option<Vec<u8>>) -> bool {
        !(self.executes && (self.running)()) && DataProposer.verify(view, parent, digest, bytes)
    }
    fn verify_or_defer(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> Result<bool, Deferral> {
        if self.executes && (self.running)() {
            return Err(Deferral::busy("frame 7 of another parent"));
        }
        Ok(self.verify(context.view, context.parent, digest, bytes))
    }
    fn still_deferred(&self, _: ProposalContext) -> bool {
        (self.running)()
    }
}

/// Refuses while `running`, then reads `parent`.
fn read_once_free(running: Running, parent: AuthorizedParent) -> ParentReader {
    read_after(running, QuilError::PrivateExecutionBusy, parent)
}

/// Fails with `error` while `running`, then reads `parent`.
fn read_after(
    running: Running,
    error: fn(String) -> QuilError,
    parent: AuthorizedParent,
) -> ParentReader {
    Arc::new(move |_| {
        if running() {
            return Err(error("frame 7 of another parent".into()));
        }
        Ok(parent.clone())
    })
}

/// What a step above `parent` at `view` came to, through the adapter's loops.
struct Stepped {
    /// The digest proposed, or the digest voted for.
    accepted: Option<Digest>,
    waited: Duration,
    liveness: Arc<Liveness>,
}

/// One turn (`vote` is `None`), or one vote on `vote`, of the proposer that
/// `build` makes, while another private execution runs for
/// [`OTHER_EXECUTION`].
fn step_behind_an_execution(
    view: u64,
    parent: (u64, Digest),
    vote: Option<(Digest, Vec<u8>)>,
    build: impl FnOnce(Running) -> HandoffProposer,
) -> Stepped {
    use commonware_consensus::{
        simplex::types::Context,
        types::{Epoch, Round, View},
        Automaton as _,
    };
    let leader = FalconPrivateKey::random(commonware_utils::test_rng()).public_key();
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        let clock = context.child("clock");
        let started = clock.current();
        let running: Running =
            Arc::new(move || clock.current().duration_since(started).unwrap() < OTHER_EXECUTION);
        let liveness = Arc::new(Liveness::default());
        let proposer = Arc::new(build(running).with_liveness(Some(liveness.clone())));
        let store = BlockStore::new();
        let mut automaton = quil_cw_consensus::adapters::FalconAutomaton::new(
            context.child("automaton"),
            proposer,
            store.clone(),
        )
        .with_liveness(Some(liveness.clone()));
        let step = Context {
            round: Round::new(Epoch::new(session().0.generation), View::new(view)),
            leader,
            parent: (View::new(parent.0), parent.1),
        };
        let accepted = match vote {
            Some((digest, bytes)) => {
                store.put(digest, bytes);
                let verdict = automaton.verify(step, digest).await.await;
                (verdict == Ok(true)).then_some(digest)
            }
            None => automaton.propose(step).await.await.ok(),
        };
        Stepped {
            accepted,
            waited: context.current().duration_since(started).unwrap(),
            liveness,
        }
    })
}

/// A private checkpoint one frame above the committed tip of a closing
/// session, and the seal of it that a view selected as its parent.
fn sealed_private_checkpoint(session: &Session) -> (AuthorizedParent, AuthorizedParent, Seal) {
    let mut tip = genesis(session);
    tip.closing_request = Some([8; 32]);
    let mut data = tip.clone();
    data.checkpoint.frame += 1;
    data.checkpoint.view = 5;
    data.checkpoint.digest = [9; 32];
    data.checkpoint.state_roots = [[10; 32]; 4];
    let seal = Seal {
        request: [8; 32],
        session: session.id().unwrap(),
        view: 6,
        checkpoint: data.checkpoint.clone(),
    };
    (tip, data, seal)
}

/// The proposer of a member asked to extend `seal`, whose checkpoint it reads
/// privately once the executor is free.
fn above_the_seal(
    session: &Session,
    running: Running,
    (tip, data, seal): (AuthorizedParent, AuthorizedParent, Seal),
) -> HandoffProposer {
    let blocks = BlockStore::new();
    blocks.seal(Digest(seal.digest()), seal.encode());
    let committed = Arc::new(Mutex::new(Some(tip)));
    let checkpoint = read_once_free(running.clone(), data);
    HandoffProposer::new(
        Arc::new(SharedExecutor {
            running,
            executes: false,
        }),
        session.clone(),
        reader(committed.clone()),
    )
    .unwrap()
    .with_seal_parents(blocks, reader(committed))
    .with_private_checkpoint_reader(Some(Arc::new(move |context, _| checkpoint(context))))
}

/// The re-seal of `seal` at `view`.
fn re_seal(seal: &Seal, view: u64) -> (Digest, Vec<u8>) {
    let again = Seal {
        view,
        checkpoint: Checkpoint {
            view: seal.view,
            ..seal.checkpoint.clone()
        },
        ..seal.clone()
    };
    (Digest(again.digest()), again.encode())
}

/// Assert that a vote waited for the other execution and was then given, with
/// nothing counted as refused.
fn assert_voted_once_free(vote: Stepped, digest: Digest) {
    assert_eq!(
        vote.accepted,
        Some(digest),
        "a vote behind another private execution was refused after {:?}",
        vote.waited
    );
    assert!(vote.waited >= OTHER_EXECUTION);
    let decided = vote.liveness.decisions();
    assert_eq!(decided.accepted, 1);
    assert!(decided.refused.is_empty());
}

/// A vote on a re-seal whose private checkpoint waits for another private
/// execution is given once that ended, however long it took.
#[test]
fn a_re_seal_vote_waits_for_another_private_execution() {
    let (session, _) = session();
    let parts = sealed_private_checkpoint(&session);
    let (digest, bytes) = re_seal(&parts.2, 8);
    let parent = (6, Digest(parts.2.digest()));
    let vote = step_behind_an_execution(8, parent, Some((digest, bytes)), |running| {
        above_the_seal(&session, running, parts)
    });
    assert_voted_once_free(vote, digest);
}

/// [`above_the_seal`] of a member whose tip read fails while `tip_fails` and
/// whose checkpoint read while `checkpoint_fails`; its probe names a GLOBAL
/// state sync while `syncing`.
fn above_the_seal_in_a_sync(
    session: &Session,
    [tip_fails, checkpoint_fails, syncing]: [Running; 3],
    (tip, data, seal): (AuthorizedParent, AuthorizedParent, Seal),
) -> HandoffProposer {
    let blocks = BlockStore::new();
    blocks.seal(Digest(seal.digest()), seal.encode());
    let tip = read_after(tip_fails, QuilError::ExecutionUnavailable, tip);
    let checkpoint = read_after(checkpoint_fails, QuilError::ExecutionUnavailable, data);
    HandoffProposer::new(Arc::new(DataProposer), session.clone(), tip.clone())
        .unwrap()
        .with_seal_parents(blocks, tip)
        .with_private_checkpoint_reader(Some(Arc::new(move |context, _| checkpoint(context))))
        .with_behind_probe(Some(Arc::new(move || {
            syncing().then(|| "global state sync in progress".to_string())
        })))
}

/// The view after the one that sealed.
fn above(session: &Session, seal: &Seal) -> ProposalContext {
    ProposalContext {
        epoch: session.generation,
        view: 8,
        parent_view: 6,
        parent: Digest(seal.digest()),
        leader: None,
    }
}

fn always(value: bool) -> Running {
    Arc::new(move || value)
}

/// A vote on a re-seal waits for a GLOBAL state sync that withholds the tip,
/// as any other vote does, and is checked in full once it landed.
#[test]
fn a_re_seal_vote_waits_for_a_global_state_sync_then_is_checked() {
    let (session, _) = session();
    let parts = sealed_private_checkpoint(&session);
    let (digest, bytes) = re_seal(&parts.2, 8);
    let above = above(&session, &parts.2);
    let on = Arc::new(AtomicBool::new(true));
    let syncing: Running = {
        let on = on.clone();
        Arc::new(move || on.load(Ordering::SeqCst))
    };
    let runs = [syncing.clone(), always(false), syncing];
    let member = above_the_seal_in_a_sync(&session, runs, parts);
    let ask = |context, digest, bytes: &[u8]| {
        member.verify_or_defer(context, digest, Some(bytes.to_vec()))
    };
    for _ in 0..3 {
        assert!(
            ask(above, digest, &bytes).is_err(),
            "a re-seal withheld by a GLOBAL state sync was refused at once"
        );
    }
    // Another refusal is not waited for.
    let other_epoch = ProposalContext {
        epoch: session.generation + 1,
        ..above
    };
    assert_eq!(ask(other_epoch, digest, &bytes), Ok(false));
    on.store(false, Ordering::SeqCst);
    assert_eq!(ask(above, digest, &bytes), Ok(true));
    let (data, body) = DataProposer.propose(8, above.parent).unwrap();
    assert_eq!(ask(above, data, &body), Ok(false), "checked in full");
}

/// A sync that outlasts the vote's patience ends it without a yes.
#[test]
fn a_re_seal_vote_ends_with_its_patience_for_a_global_state_sync() {
    let (session, _) = session();
    let parts = sealed_private_checkpoint(&session);
    let (digest, bytes) = re_seal(&parts.2, 8);
    let parent = (6, Digest(parts.2.digest()));
    let vote = step_behind_an_execution(8, parent, Some((digest, bytes)), |syncing| {
        above_the_seal_in_a_sync(&session, [syncing.clone(), always(false), syncing], parts)
    });
    assert_eq!(vote.accepted, None, "voted during the sync");
    assert!(
        (VERIFY_PATIENCE..OTHER_EXECUTION).contains(&vote.waited),
        "waited {:?}",
        vote.waited
    );
    let decided = vote.liveness.decisions();
    assert_eq!(decided.refused.get("parent unavailable"), Some(&1));
}

/// A tip that cannot be read without a sync refuses the re-seal at once; so
/// does a checkpoint that cannot be executed, a sync or not.
#[test]
fn a_re_seal_vote_is_refused_when_a_sync_withholds_nothing() {
    let (session, _) = session();
    for (tip_fails, checkpoint_fails, syncing) in [(true, false, false), (false, true, true)] {
        let parts = sealed_private_checkpoint(&session);
        let (digest, bytes) = re_seal(&parts.2, 8);
        let above = above(&session, &parts.2);
        let runs = [tip_fails, checkpoint_fails, syncing].map(always);
        let member = above_the_seal_in_a_sync(&session, runs, parts);
        assert_eq!(
            member.verify_or_defer(above, digest, Some(bytes)),
            Ok(false),
            "waited for a sync that withholds nothing; syncing: {syncing}"
        );
    }
}

/// The kind of error a read fails with.
type ReadError = fn(String) -> QuilError;

/// Why `member` counts a refused re-seal at `above`, asked once.
fn re_seal_refusal(
    member: HandoffProposer,
    above: ProposalContext,
    (digest, bytes): (Digest, Vec<u8>),
) -> (std::result::Result<bool, Deferral>, Vec<&'static str>) {
    let liveness = Arc::new(Liveness::default());
    let member = member.with_liveness(Some(liveness.clone()));
    let vote = member.verify_or_defer(above, digest, Some(bytes));
    liveness.settle(Step::Verify, above.view, false);
    (vote, liveness.decisions().refused.into_keys().collect())
}

/// A tip withheld by a lasting fault is answered as any unreadable tip is, a
/// GLOBAL state sync waited for included, and named for what it is. Controls:
/// `QUIL_MUTATION_FAULT_ENDS_SYNC_WAIT`, `QUIL_MUTATION_SYNC_HIDES_FAULT`.
#[test]
fn a_re_seal_vote_names_the_lasting_fault_that_withholds_the_tip() {
    let (session, _) = session();
    let faults: [(ReadError, &str); 4] = [
        (QuilError::ProofWorkerFailed, PARENT_PROOF_WORKER_FAILED),
        (QuilError::Store, PARENT_STORE_FAULT),
        (QuilError::ExecutionLimited, PARENT_EXECUTION_LIMITED),
        (QuilError::SelectedParentInvalid, PARENT_FAILS_CHECKS),
    ];
    for (error, reason) in faults {
        for syncing in [false, true] {
            let (tip, data, seal) = sealed_private_checkpoint(&session);
            let proposal = re_seal(&seal, 8);
            let above = above(&session, &seal);
            let blocks = BlockStore::new();
            blocks.seal(Digest(seal.digest()), seal.encode());
            let tip = read_after(always(true), error, tip);
            let member = HandoffProposer::new(Arc::new(DataProposer), session.clone(), tip.clone())
                .unwrap()
                .with_seal_parents(blocks, tip)
                .with_private_checkpoint_reader(Some(Arc::new(move |_, _| Ok(data.clone()))))
                .with_behind_probe(Some(Arc::new(move || {
                    syncing.then(|| "global state sync in progress".to_string())
                })));
            let (vote, reasons) = re_seal_refusal(member, above, proposal);
            if syncing {
                assert!(vote.is_err(), "{reason}: the vote waited for no sync");
            } else {
                assert_eq!(vote, Ok(false), "{reason}");
            }
            assert_eq!(reasons, [reason], "syncing: {syncing}");
        }
    }
}

/// A crash on the checkpoint of a re-seal refuses it at once, a sync or not,
/// and is named; another failed checkpoint keeps its reason. Control:
/// `QUIL_MUTATION_CHECKPOINT_CRASH_UNNAMED`.
#[test]
fn a_re_seal_vote_names_the_proof_worker_that_crashed_on_its_checkpoint() {
    let (session, _) = session();
    let failures: [(ReadError, &str); 2] = [
        (QuilError::ProofWorkerFailed, CHECKPOINT_PROOF_WORKER_FAILED),
        (
            QuilError::ExecutionUnavailable,
            "seal checkpoint unavailable",
        ),
    ];
    for (error, reason) in failures {
        let (tip, data, seal) = sealed_private_checkpoint(&session);
        let proposal = re_seal(&seal, 8);
        let above = above(&session, &seal);
        let blocks = BlockStore::new();
        blocks.seal(Digest(seal.digest()), seal.encode());
        let tip = read_after(always(false), QuilError::ExecutionUnavailable, tip);
        let checkpoint = read_after(always(true), error, data);
        let member = HandoffProposer::new(Arc::new(DataProposer), session.clone(), tip.clone())
            .unwrap()
            .with_seal_parents(blocks, tip)
            .with_private_checkpoint_reader(Some(Arc::new(move |context, _| checkpoint(context))))
            .with_behind_probe(Some(Arc::new(|| {
                Some("global state sync in progress".to_string())
            })));
        let (vote, reasons) = re_seal_refusal(member, above, proposal);
        assert_eq!(vote, Ok(false), "{reason}");
        assert_eq!(reasons, [reason]);
    }
}

/// So is a vote on data whose parent is executed privately.
#[test]
fn a_vote_whose_private_parent_waits_for_another_execution_is_given() {
    let (session, _) = session();
    let parent = genesis(&session);
    let above = (0, Digest(parent.checkpoint.digest));
    let (digest, bytes) = DataProposer.propose(1, above.1).unwrap();
    let vote = step_behind_an_execution(1, above, Some((digest, bytes)), |running| {
        HandoffProposer::new(
            Arc::new(SharedExecutor {
                running: running.clone(),
                executes: false,
            }),
            session.clone(),
            reader(Arc::new(Mutex::new(None))),
        )
        .unwrap()
        .with_private_reader(Some(read_once_free(running, parent)))
    });
    assert_voted_once_free(vote, digest);
}

/// So is one whose parent's private execution was stopped: that says nothing
/// about the parent.
#[test]
fn a_vote_whose_parents_execution_was_stopped_is_not_refused() {
    let (session, _) = session();
    let parent = genesis(&session);
    let above = (0, Digest(parent.checkpoint.digest));
    let (digest, bytes) = DataProposer.propose(1, above.1).unwrap();
    let vote = step_behind_an_execution(1, above, Some((digest, bytes)), |running| {
        HandoffProposer::new(
            Arc::new(SharedExecutor {
                running: running.clone(),
                executes: false,
            }),
            session.clone(),
            reader(Arc::new(Mutex::new(None))),
        )
        .unwrap()
        .with_private_reader(Some(read_after(
            running,
            QuilError::StorageWorkStopped,
            parent,
        )))
    });
    assert_voted_once_free(vote, digest);
}

/// So is a vote whose parent is committed and whose data proposer waits.
#[test]
fn a_vote_whose_data_check_waits_for_another_execution_is_given() {
    let (session, _) = session();
    let parent = genesis(&session);
    let above = (0, Digest(parent.checkpoint.digest));
    let (digest, bytes) = DataProposer.propose(1, above.1).unwrap();
    let vote = step_behind_an_execution(1, above, Some((digest, bytes)), |running| {
        HandoffProposer::new(
            Arc::new(SharedExecutor {
                running,
                executes: true,
            }),
            session.clone(),
            reader(Arc::new(Mutex::new(Some(parent)))),
        )
        .unwrap()
    });
    assert_voted_once_free(vote, digest);
}

/// A leader whose private parent waits for another private execution keeps its
/// turn, uncounted toward its parent waits and never given up as behind, and
/// proposes once that ended: data above data, and a re-seal above a seal.
#[test]
fn a_leader_waits_for_another_private_execution_and_then_proposes() {
    let (session, _) = session();
    let parent = genesis(&session);
    let above = (0, Digest(parent.checkpoint.digest));
    let data = step_behind_an_execution(1, above, None, |running| {
        // Behind from the private read on: the parent waits come first.
        let asked = Arc::new(AtomicBool::new(false));
        let private = read_once_free(running.clone(), parent);
        let private: ParentReader = {
            let asked = asked.clone();
            Arc::new(move |context| {
                asked.store(true, Ordering::SeqCst);
                private(context)
            })
        };
        let probe: BehindProbe =
            Arc::new(move || asked.load(Ordering::SeqCst).then(|| "behind".to_string()));
        HandoffProposer::new(
            Arc::new(SharedExecutor {
                running,
                executes: false,
            }),
            session.clone(),
            reader(Arc::new(Mutex::new(None))),
        )
        .unwrap()
        .with_private_reader(Some(private))
        .with_behind_probe(Some(probe))
    });
    let parts = sealed_private_checkpoint(&session);
    let (re_sealed, _) = re_seal(&parts.2, 8);
    let parent = (6, Digest(parts.2.digest()));
    let seal = step_behind_an_execution(8, parent, None, |running| {
        above_the_seal(&session, running, parts)
    });
    let built = DataProposer.propose(1, above.1).unwrap().0;
    for (turn, digest) in [(data, built), (seal, re_sealed)] {
        assert_eq!(
            turn.accepted,
            Some(digest),
            "a leader behind another private execution lost its turn after {:?}",
            turn.waited
        );
        assert!(turn.waited >= OTHER_EXECUTION);
        assert_eq!(turn.liveness.take_behind_give_ups().turns, 0);
        assert!(turn.liveness.decisions().declined.is_empty());
    }
}

#[test]
fn a_seal_of_private_data_can_be_resealed_without_materializing_its_checkpoint() {
    let (session, _) = session();
    let mut tip = genesis(&session);
    tip.closing_request = Some([8; 32]);
    let committed = Arc::new(Mutex::new(Some(tip.clone())));
    let mut data = tip.clone();
    data.checkpoint.frame += 1;
    data.checkpoint.view = 5;
    data.checkpoint.digest = [9; 32];
    data.checkpoint.state_roots = [[10; 32]; 4];
    data.checkpoint.history_root = [11; 32];
    let private = Arc::new(Mutex::new(Some(data.clone())));
    let blocks = BlockStore::new();
    let reads = Arc::new(AtomicUsize::new(0));
    let proposer = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(committed.clone()),
    )
    .unwrap()
    .with_private_reader(Some(reader(private.clone())))
    .with_seal_parents(blocks.clone(), reader(committed.clone()))
    .with_private_checkpoint_reader(Some({
        let private = private.clone();
        let reads = reads.clone();
        Arc::new(move |_, _| {
            reads.fetch_add(1, Ordering::SeqCst);
            private.lock().unwrap().clone().ok_or_else(|| {
                QuilError::ExecutionUnavailable("checkpoint body unavailable".into())
            })
        })
    }));
    let ctx = context(&session, &data, 6);
    let mut built = None;
    for _ in 0..20 {
        built = proposer.propose_with_context(ctx);
        if built.is_some() {
            break;
        }
    }
    // This leader extends private data with data, not a seal (decided
    // 2026-10-16); an older leader sealed it, and that seal must still be
    // re-sealable.
    let (_, bytes) = built.expect("the private-parent path proposes");
    assert!(
        !Seal::is_encoding(&bytes),
        "no seal of an unfinalized checkpoint"
    );
    let older = Seal {
        request: [8; 32],
        session: session.id().unwrap(),
        view: 6,
        checkpoint: data.checkpoint.clone(),
    };
    let (digest, bytes) = (Digest(older.digest()), older.encode());
    blocks.seal(digest, bytes);
    let above = ProposalContext {
        view: 8,
        parent_view: 6,
        parent: digest,
        ..ctx
    };
    let (digest, bytes) = proposer
        .propose_with_context(above)
        .expect("a seal of private data must have a valid successor");
    assert!(proposer.verify_with_context(above, digest, Some(bytes.clone())));
    blocks.seal(digest, bytes);
    let again = ProposalContext {
        view: 11,
        parent_view: 8,
        parent: digest,
        ..ctx
    };
    let (digest, bytes) = proposer
        .propose_with_context(again)
        .expect("re-seal of a re-seal");
    assert!(proposer.verify_with_context(again, digest, Some(bytes.clone())));
    assert_eq!(Seal::decode(&bytes).unwrap().checkpoint.view, 8);
    assert_eq!(
        committed.lock().unwrap().as_ref().unwrap().checkpoint,
        tip.checkpoint
    );

    // Independently derived state/history, exact frame/digest and the current
    // authorized request still have to match the selected seal.
    for field in 0..6 {
        let mut changed = data.clone();
        match field {
            0 => changed.checkpoint.frame += 1,
            1 => changed.checkpoint.digest[0] ^= 1,
            2 => changed.checkpoint.state_roots[0][0] ^= 1,
            3 => changed.checkpoint.history_root[0] ^= 1,
            4 => changed.closing_request = Some([7; 32]),
            _ => changed.closing_request = None,
        }
        *private.lock().unwrap() = Some(changed);
        assert!(
            proposer.propose_with_context(again).is_none(),
            "field {field}"
        );
        assert!(
            !proposer.verify_with_context(again, digest, Some(bytes.clone())),
            "field {field}"
        );
    }
    *private.lock().unwrap() = None;
    assert!(proposer.propose_with_context(again).is_none());
    assert!(!proposer.verify_with_context(again, digest, Some(bytes.clone())));

    // A same-height disagreement is never repaired using a private overlay.
    let mut divergent = data.clone();
    divergent.checkpoint.state_roots[0][0] ^= 1;
    *committed.lock().unwrap() = Some(divergent);
    *private.lock().unwrap() = Some(data);
    let count = reads.load(Ordering::SeqCst);
    assert!(proposer.propose_with_context(again).is_none());
    assert!(!proposer.verify_with_context(again, digest, Some(bytes)));
    assert_eq!(reads.load(Ordering::SeqCst), count);
}

/// A declined turn says whether the parent's body is here; the session's
/// genesis has none. A refused vote keeps its reason, which the stall and
/// body-delivery reports read.
#[test]
fn a_declined_session_turn_tells_an_unheld_parent_from_an_unusable_one() {
    let (session, _) = session();
    let mut parent = genesis(&session);
    let unread = Arc::new(Mutex::new(None));
    let blocks = BlockStore::new();
    let liveness = Arc::new(Liveness::default());
    let proposer = HandoffProposer::new(
        Arc::new(DataProposer),
        session.clone(),
        reader(unread.clone()),
    )
    .unwrap()
    .with_seal_parents(blocks.clone(), reader(unread))
    .with_liveness(Some(liveness.clone()));
    let declined = |context: ProposalContext| {
        assert!(proposer.propose_with_context(context).is_none());
        liveness.settle(Step::Propose, context.view, false);
        liveness.decisions().last_declined.unwrap().reason
    };
    assert_eq!(
        declined(context(&session, &parent, 1)),
        "parent unavailable"
    );
    parent.checkpoint.frame += 1;
    parent.checkpoint.view = 1;
    parent.checkpoint.digest = [9; 32];
    assert_eq!(
        declined(context(&session, &parent, 2)),
        "parent body not held"
    );
    blocks.put(Digest([9; 32]), b"DATA".to_vec());
    let last = context(&session, &parent, 3);
    assert_eq!(declined(last), "parent body held but not usable");
    assert!(!proposer.verify_with_context(last, Digest([10; 32]), Some(b"DATA".to_vec())));
    liveness.settle(Step::Verify, last.view, false);
    assert_eq!(
        liveness.decisions().refused.get("parent unavailable"),
        Some(&1)
    );
}
