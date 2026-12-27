//! A closing session's seal overtakes the ordinary header of its last frames.
//!
//! A GLOBAL leader keeps a shard's header back while its proofs settle, past
//! its frame budget, and while it lacks a body; it does not keep the seal of
//! that shard's session back with it. The seal's drain then takes GLOBAL's
//! executed tip past the header, and archives move a shard only through
//! ordinary headers GLOBAL executed. These tests drive that order through the
//! leader's own selection, sequenced execution and the archive's ingest, and
//! state what the archive is left with. They describe the present behaviour:
//! each passes while the seal can overtake, and names what to change once it
//! cannot. Each case runs with the follow executed tip frame unscheduled, as
//! on mainnet, and from the first frame, and with both seals a committee can
//! finalize: after a first seal the header still brings the archive up, after
//! a repeated one it is refused and the archive stays behind. Only the VDF, the proof verifier's duration and, for the budget,
//! the count of frames behind are stand-ins.

use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use quil_engine::{
    archive_preverify::{OperationCost, ProofPrewarm},
    leader_provider::{
        GlobalLeaderProvider, ShardBodyAvailability, ShardBodyNeed, ShardProofSettlement,
    },
};
use quil_execution::{
    manager::{PreverifyCounts, PreverifyPacing},
    message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest},
    token_intrinsic::{
        coin_blocks,
        delivery::{self, CoinDelivery, Delivered},
        dispatch::TokenPolicy,
        global_commit::{self, SpendEntry},
        roots,
        state::coin_identity,
    },
};
use quil_types::{
    crypto::Signer as _,
    execution::{FrameExecutionContext, ShardPath, Venue},
    proto::global::{message_request::Request, GlobalFrameHeader},
};

use super::*;

/// A shard on which nothing but a longer queue of frames is of interest.
const OTHER: [u8; 32] = [0x69; 32];

/// [`StubFrameProver`] that also proves GLOBAL frames, for a leader.
struct ProposingProver;
impl quil_types::crypto::FrameProver for ProposingProver {
    fn prove_frame_header(
        &self,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &[Vec<u8>],
        _: &[u8],
        _: i64,
        _: u32,
        _: u64,
        _: u64,
        _: &[u8],
        _: u64,
    ) -> quil_types::error::Result<FrameHeader> {
        unreachable!("a GLOBAL leader proves GLOBAL frames only")
    }
    fn prove_global_frame_header(
        &self,
        parent: &GlobalFrameHeader,
        commitments: &[Vec<u8>],
        root: &[u8],
        auxiliary: &[Vec<u8>],
        requests: &[u8],
        size: u64,
        _: &dyn quil_types::crypto::Signer,
        timestamp: i64,
        difficulty: u32,
        _: u8,
    ) -> quil_types::error::Result<GlobalFrameHeader> {
        Ok(GlobalFrameHeader {
            frame_number: parent.frame_number + 1,
            output: vec![0x5a; 516],
            parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&parent.output)?.to_vec(),
            timestamp,
            difficulty,
            prover_tree_commitment: root.to_vec(),
            prover_tree_aux_roots: auxiliary.to_vec(),
            global_commitments: commitments.to_vec(),
            requests_root: requests.to_vec(),
            world_state_size: size,
            ..Default::default()
        })
    }
    fn verify_global_frame_header(
        &self,
        header: &GlobalFrameHeader,
    ) -> quil_types::error::Result<Vec<u8>> {
        StubFrameProver.verify_global_frame_header(header)
    }
    fn calculate_multi_proof(
        &self,
        _: &[u8; 32],
        _: u32,
        _: &[&[u8]],
        _: u32,
    ) -> quil_types::error::Result<Vec<u8>> {
        Ok(Vec::new())
    }
    fn verify_multi_proof(
        &self,
        _: &[u8; 32],
        _: u32,
        _: &[&[u8]],
        _: &[&[u8]],
    ) -> quil_types::error::Result<bool> {
        Ok(true)
    }
}

/// How a leader's mempool holds a message: to be judged by the proposal, or
/// verified on admission, as an archive's is, and not judged again.
#[derive(Clone, Copy)]
enum Admission {
    Unchecked,
    Verified,
}

/// What this archive's leader puts in the next GLOBAL frame, with `pool` in
/// its mempool.
fn proposed(
    archive: &Archive,
    pool: &[&MessageBundle],
    bodies: ShardBodyAvailability,
    settlement: Option<ShardProofSettlement>,
    admission: Admission,
) -> Vec<MessageBundle> {
    let rig = &archive.rig;
    let collector = Arc::new(quil_engine::message_collector::MessageCollector::new());
    collector.set_certificate_committees(quil_engine::message_collector::session_committees(
        rig.crdt.clone(),
    ));
    let leader = GlobalLeaderProvider::new(
        rig.registry.clone(),
        Arc::new(ProposingProver),
        Arc::new(quil_engine::AsertDifficultyAdjuster::new(0, 0, 100)),
        rig.clock.clone(),
        collector.clone(),
        quil_crypto::poseidon::hash_bytes_to_32(rig.signer.public_key())
            .unwrap()
            .to_vec(),
        rig.signer.public_key().to_vec(),
        rig.signer.clone(),
        Arc::new(quil_tries::ShaInclusionProver),
        Some(rig.manager.clone()),
        Some(rig.crdt.clone()),
    )
    .with_body_availability(Some(bodies))
    .with_proof_settlement(settlement);
    let parent = archive.parent.header.as_ref().unwrap();
    let rank = parent.rank + 41;
    for bundle in pool {
        let bytes =
            quil_engine::consensus_wire::proto_message_bundle_to_canonical_bytes(bundle).unwrap();
        let taken = match admission {
            Admission::Unchecked => collector.add_message(rank, bytes),
            Admission::Verified => collector.add_verified_message(rank, bytes),
        };
        assert!(taken, "setup: the mempool must take the message");
    }
    let identity = quil_crypto::poseidon::hash_bytes_to_32(&parent.output)
        .unwrap()
        .to_vec();
    let proposal = leader
        .prove_next_state(rank, &[], parent.frame_number, &identity)
        .unwrap_or_else(|error| panic!("setup: the leader must propose: {error}"));
    assert_eq!(proposal.state.frame_number, parent.frame_number + 1);
    proposal.state.messages.clone()
}

/// The shard headers `messages` carry, as (shard, frame), and whether they
/// carry a seal, in the order carried: `None` stands for the seal.
fn order(messages: &[MessageBundle]) -> Vec<Option<(Vec<u8>, u64)>> {
    messages
        .iter()
        .flat_map(|bundle| &bundle.requests)
        .map(|request| match request.request.as_ref().unwrap() {
            Request::CommitteeHandoff(_) => None,
            Request::Shard(header) => Some((header.address.clone(), header.frame_number)),
            other => panic!("setup: nothing else was in the mempool: {other:?}"),
        })
        .collect()
}

/// The node's own answer to which bodies it holds.
fn held_bodies(rig: &Rig) -> ShardBodyAvailability {
    super::super::shard_body_availability(rig.ingest.clone(), 1)
}

/// An archive's proof queue with one frame whose verification lasts until
/// [`Self::settle`], as an expensive proof's does.
struct Settling {
    gate: Arc<(Mutex<bool>, Condvar)>,
    prewarm: ProofPrewarm,
}

impl Settling {
    fn of(filter: &[u8], requests: &[MessageBundle]) -> Self {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let waited = gate.clone();
        let prewarm = ProofPrewarm::new(Arc::new(
            move |pairs: &[(Vec<u8>, Vec<u8>)], _: &PreverifyPacing<'_>| {
                let (open, opened) = &*waited;
                let mut open = open.lock().unwrap();
                while !*open {
                    open = opened.wait(open).unwrap();
                }
                PreverifyCounts {
                    operations: pairs.len(),
                    verified: pairs.len(),
                    ..Default::default()
                }
            },
        ))
        .with_classifier(Arc::new(|pairs: &[(Vec<u8>, Vec<u8>)]| OperationCost {
            operations: pairs.len(),
            expensive: pairs.len(),
        }));
        prewarm.offer(filter, 1, Some(2), requests);
        Self { gate, prewarm }
    }

    /// The check a proposal makes, over the real hold rule.
    fn check(&self) -> ShardProofSettlement {
        let settlement = self.prewarm.settlement();
        Arc::new(move |address: &[u8], cursor, through| {
            settlement.check(address, cursor, through).holds()
        })
    }

    fn open(&self) {
        *self.gate.0.lock().unwrap() = true;
        self.gate.1.notify_all();
    }

    /// Finish the verification and wait until nothing is held for it.
    fn settle(&self, filter: &[u8]) {
        self.open();
        let check = self.check();
        let deadline = Instant::now() + Duration::from_secs(60);
        while check(filter, 0, 3) {
            assert!(Instant::now() < deadline, "setup: the hold must end");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Settling {
    fn drop(&mut self) {
        self.open();
    }
}

fn roots_of(rig: &Rig) -> [[u8; 32]; 4] {
    rig.crdt
        .capture_committed_shard(&rig.session.filter)
        .unwrap()
        .roots
}

/// The two seals a committee finalizes for one checkpoint.
#[derive(Clone, Copy, Debug)]
enum Shape {
    /// Proposed over the last data frame, whose view it names.
    First,
    /// Proposed again over a notarized seal that did not finalize, whose
    /// later view it names: the last data frame is below that view.
    Again,
}

/// How archives move a shard through the headers GLOBAL carries.
#[derive(Clone, Copy)]
enum Mode {
    /// The follow executed tip frame is not scheduled, as on mainnet
    /// (`MAINNET_FOLLOW_EXECUTED_TIP_FRAME`): a header moves its shard before
    /// the GLOBAL frame that carries it executes.
    Unscheduled,
    /// Scheduled from the first frame: one GLOBAL frame after.
    Following,
}

impl Mode {
    /// Set on this thread until dropped.
    fn start(self) -> FollowTip {
        match self {
            Self::Unscheduled => {
                set_frame(None);
                FollowTip
            }
            Self::Following => FollowTip::from(0),
        }
    }
}

/// The archive's copy of the shard: the frame it reached, and whether its
/// roots are the sealed ones. If not they are those before frame 1.
type Reached = (u64, bool);

const BEHIND: Reached = (0, false);
const CAUGHT_UP: Reached = (3, true);

/// What became of a seal that took effect.
#[derive(Debug, PartialEq)]
struct After {
    /// The copy one GLOBAL frame after the seal's.
    seal: Reached,
    /// Whether a leader then carries the header it held, when it judges it.
    judged: bool,
    /// The same when its mempool verified the header before the seal.
    verified: bool,
    /// The copy once a GLOBAL frame carried that header, whatever a leader
    /// would do.
    header: Reached,
    /// The copy once one carried the header of the frame below as well.
    lower: Reached,
}

/// The GLOBAL frame [`claiming`] anchors a session's frame 1 to.
const FIRST_ANCHOR: u64 = 2;

/// A shard closing for a split whose frame 1 changes state and whose frames 2
/// and 3 are empty, at GLOBAL frame 2 on two archives of one network.
struct Closing {
    /// Given the header as its GLOBAL leader decides.
    archive: Archive,
    /// Given the header first: what the committee holds, and the control.
    control: Archive,
    children: Vec<Vec<u8>>,
    body: MessageBundle,
    /// Frame 1's own header.
    first: MessageBundle,
    /// The header that brings frames 1 to 3, and the one that brings 1 and 2.
    header: MessageBundle,
    lower: MessageBundle,
    /// The seal and its drain of frames 1 to 3, over the control's roots.
    seal: MessageBundle,
    sealed: [[u8; 32]; 4],
    before: [[u8; 32]; 4],
}

impl Closing {
    /// `prepare` writes to GLOBAL's genesis; `claim` then gives frame 1's body.
    /// `withheld`: `archive` lacks that body.
    fn on(
        filter: Vec<u8>,
        prepare: impl Fn(&Rig, &HypergraphState),
        claim: impl Fn(&Rig) -> Claim,
        withheld: bool,
        shape: Shape,
    ) -> Self {
        Self::anchored(filter, prepare, claim, withheld, shape, 0)
    }

    /// The same with frames 2 and 3 anchored `later` GLOBAL frames after
    /// frame 1, which is anchored to GLOBAL frame [`FIRST_ANCHOR`].
    fn anchored(
        filter: Vec<u8>,
        prepare: impl Fn(&Rig, &HypergraphState),
        claim: impl Fn(&Rig) -> Claim,
        withheld: bool,
        shape: Shape,
        later: u64,
    ) -> Self {
        Self::requested(
            filter,
            |rig, state| {
                prepare(rig, state);
                closing(state, rig, 1, true)
            },
            claim,
            withheld,
            shape,
            later,
        )
    }

    /// The same closing for what `request` asks.
    fn requested(
        filter: Vec<u8>,
        request: impl Fn(&Rig, &HypergraphState) -> handoff::Request,
        claim: impl Fn(&Rig) -> Claim,
        withheld: bool,
        shape: Shape,
        later: u64,
    ) -> Self {
        let rig = Rig::on(filter);
        let twin = rig.twin();
        let request = [&rig, &twin].map(|rig| committed(rig, 0, |state| request(rig, state)));
        assert_eq!(
            request[0].id().unwrap(),
            request[1].id().unwrap(),
            "setup: both archives hold one request"
        );
        let [request, _] = request;
        let claim = claim(&rig);
        let mut archive = Archive::citing(rig, &claim);
        let mut control = Archive::citing(twin, &claim);
        for _ in 0..later {
            archive.publish(&[]);
            control.publish(&[]);
        }
        let anchor = FIRST_ANCHOR + later;
        let first = claiming(&archive.rig, &claim, |_| {});
        let second = archive
            .rig
            .certified_over(2, anchor, named(&first).to_vec());
        let third = archive
            .rig
            .certified_over(3, anchor, named(&second).to_vec());
        for (rig, withheld) in [(&archive.rig, withheld), (&control.rig, false)] {
            if !withheld {
                rig.admit_body_of(&first, vec![claim.body.clone()]);
            }
            rig.admit_body(&second);
            rig.admit_body(&third);
        }
        let before = roots_of(&archive.rig);
        assert_eq!(before, roots_of(&control.rig), "setup: one state");

        control.publish(std::slice::from_ref(&third));
        control.publish(&[]);
        assert_eq!(control.rig.height(), 3, "setup: the header moves the shard");
        let sealed = roots_of(&control.rig);
        assert_ne!(sealed, before, "setup: frame 1 must change state");

        let rig = &archive.rig;
        let parent_view = match shape {
            Shape::First => third.rank,
            Shape::Again => third.rank + 3,
        };
        let seal = Seal {
            request: request.id().unwrap(),
            session: rig.session.id().unwrap(),
            view: parent_view + 3,
            checkpoint: Checkpoint {
                frame: 3,
                view: parent_view,
                digest: named(&third),
                state_roots: sealed,
                history_root: [0; 32],
            },
        };
        let certificate = rig.certify_seal(&seal);
        let seal = seal_bundle(
            CertificateSubmission { seal, certificate },
            &[&first, &second, &third],
        );
        let first = single(first);
        let children = request
            .targets
            .iter()
            .map(|target| target.committee.filter.clone())
            .collect();
        Self {
            archive,
            control,
            children,
            body: claim.body,
            first,
            header: single(third),
            lower: single(second),
            seal,
            sealed,
            before,
        }
    }

    /// The same with a settlement's claim in frame 1.
    fn claiming(withheld: bool, shape: Shape) -> Self {
        Self::on(
            hypergraph_base_domain().to_vec(),
            |_, _| {},
            |_| claim(),
            withheld,
            shape,
        )
    }

    fn header_alone(&self) -> Vec<Option<(Vec<u8>, u64)>> {
        vec![Some((self.archive.rig.session.filter.clone(), 3))]
    }

    fn copy(&self) -> Reached {
        let rig = &self.archive.rig;
        let roots = roots_of(rig);
        assert!(
            roots == self.sealed || roots == self.before,
            "the archive's roots are neither the sealed ones nor those before frame 1"
        );
        (rig.height(), roots == self.sealed)
    }

    /// Whether a leader carries the header now, with nothing to hold it.
    fn offered(&self, admission: Admission) -> bool {
        let bodies = held_bodies(&self.archive.rig);
        let taken = order(&proposed(
            &self.archive,
            &[&self.header],
            bodies,
            None,
            admission,
        ));
        assert!(taken.is_empty() || taken == self.header_alone());
        !taken.is_empty()
    }

    /// What follows once GLOBAL has executed the seal.
    fn after(&mut self) -> After {
        assert!(self.archive.ready(), "nothing is waited for");
        self.archive.publish(&[]);
        let seal = self.copy();
        let judged = self.offered(Admission::Unchecked);
        let verified = self.offered(Admission::Verified);
        let (header, lower) = (self.header.clone(), self.lower.clone());
        let mut carried = |bundle: MessageBundle| {
            let frame = self.archive.carrying(vec![bundle]);
            self.archive.execute(&frame);
            self.archive.publish(&[]);
            self.copy()
        };
        let header = carried(header);
        let lower = carried(lower);
        let rig = &self.archive.rig;
        assert_eq!(executed_tip(rig), Some(3), "GLOBAL's executed tip");
        for child in &self.children {
            assert_eq!(
                quil_engine::app_handoff::origin_anchors(&rig.crdt, child).unwrap(),
                [(rig.session.filter.clone(), self.sealed)],
                "a child starts from the sealed roots"
            );
        }
        After {
            seal,
            judged,
            verified,
            header,
            lower,
        }
    }

    /// The control after the same seal: nothing left to fetch.
    fn assert_control_matches(&mut self) {
        let submission = self.control.carrying(vec![self.seal.clone()]);
        self.control.execute(&submission);
        self.control.publish(&[]);
        assert_eq!(executed_tip(&self.control.rig), Some(3));
        assert_eq!(
            roots_of(&self.control.rig),
            self.sealed,
            "control: with the header first the archive holds what was sealed"
        );
        for child in &self.children {
            assert_eq!(
                quil_engine::app_handoff::origin_anchors(&self.control.rig.crdt, child).unwrap(),
                [(self.control.rig.session.filter.clone(), self.sealed)],
                "control: the seal must take effect"
            );
        }
    }
}

/// [`After`] of `run` with each [`Shape`] of seal, in `mode`.
fn each<T>(mode: Mode, run: impl Fn(Shape) -> T) -> Vec<T> {
    let _recording = Recording::start();
    let _mode = mode.start();
    [Shape::First, Shape::Again].map(run).into()
}

/// The settlement check holds the last header; the seal rides alone.
fn held_for_settlement(shape: Shape) -> After {
    let mut case = Closing::claiming(false, shape);
    let filter = case.archive.rig.session.filter.clone();
    let settling = Settling::of(&filter, std::slice::from_ref(&case.body));
    let bodies = held_bodies(&case.archive.rig);
    let propose = |case: &Closing, pool: &[&MessageBundle], held: bool| {
        let settlement = held.then(|| settling.check());
        proposed(
            &case.archive,
            pool,
            bodies.clone(),
            settlement,
            Admission::Unchecked,
        )
    };
    assert_eq!(
        order(&propose(&case, &[&case.header], false)),
        case.header_alone(),
        "setup: only the settlement check holds the header"
    );
    assert_eq!(
        order(&propose(&case, &[&case.header], true)),
        [],
        "the settlement check must hold the header"
    );
    let taken = propose(&case, &[&case.header, &case.seal], true);
    assert_eq!(order(&taken), [None], "the seal rides without the header");
    let next = case.archive.carrying(taken);
    case.archive.execute(&next);
    settling.settle(&filter);
    let after = case.after();
    case.assert_control_matches();
    after
}

/// The leader lacks one body, which comes after the seal.
fn body_missing(shape: Shape) -> After {
    let mut case = Closing::claiming(true, shape);
    let bodies = held_bodies(&case.archive.rig);
    let pool = [&case.header, &case.seal];
    let taken = proposed(&case.archive, &pool, bodies, None, Admission::Unchecked);
    assert_eq!(order(&taken), [None], "the seal rides without the header");
    let next = case.archive.carrying(taken);
    case.archive.execute(&next);
    let claim = claim();
    let first = claiming(&case.archive.rig, &claim, |_| {});
    case.archive.rig.admit_body_of(&first, vec![claim.body]);
    case.after()
}

/// Another shard is further behind, and the one header past the frame budget
/// a proposal carries is that shard's.
fn past_the_budget(shape: Shape) -> After {
    let other = |rig: &Rig| Session {
        filter: OTHER.to_vec(),
        ..rig.session.clone()
    };
    let mut case = Closing::on(
        hypergraph_base_domain().to_vec(),
        |rig, state| handoff::initialize(state, 0, &other(rig)).unwrap(),
        |_| claim(),
        false,
        shape,
    );
    let rival = other(&case.archive.rig);
    let ours = std::mem::replace(&mut case.archive.rig.session, rival);
    let rival = case.archive.rig.certified(1, 2);
    case.archive.rig.admit_body(&rival);
    case.archive.rig.session = ours;
    let rival = single(rival);
    let counts: ShardBodyAvailability = Arc::new(|needs: &[ShardBodyNeed]| {
        needs
            .iter()
            .map(|need| Some(if need.address == OTHER { 400 } else { 300 }))
            .collect()
    });
    let pool = [&case.header, &rival, &case.seal];
    let taken = proposed(&case.archive, &pool, counts, None, Admission::Unchecked);
    assert_eq!(
        order(&taken),
        [None, Some((OTHER.to_vec(), 1))],
        "the seal rides without its shard's header"
    );
    let next = case.archive.carrying(taken);
    case.archive.execute(&next);
    case.after()
}

/// Nothing delays the header: it rides in the seal's own proposal, behind the
/// seal that drains it.
fn beside_the_seal(shape: Shape) -> After {
    let mut case = Closing::claiming(false, shape);
    let bodies = held_bodies(&case.archive.rig);
    let pool = [&case.header, &case.seal];
    let taken = proposed(&case.archive, &pool, bodies, None, Admission::Unchecked);
    assert_eq!(
        order(&taken),
        [None, case.header_alone().remove(0)],
        "the leader puts the seal first"
    );
    let next = case.archive.carrying(taken);
    case.archive.execute(&next);
    case.after()
}

/// After a seal that names the data frame's own view, the header still counts.
const RECOVERS: After = After {
    seal: BEHIND,
    judged: true,
    verified: true,
    header: CAUGHT_UP,
    lower: CAUGHT_UP,
};

/// After one that names a later view it does not. The header below it does
/// where headers move shards before their GLOBAL frame executes.
const LEFT_BEHIND: After = After {
    seal: BEHIND,
    judged: false,
    verified: true,
    header: BEHIND,
    lower: BEHIND,
};

const THROUGH_THE_LOWER: After = After {
    lower: (2, true),
    ..LEFT_BEHIND
};

#[test]
fn a_seal_overtakes_a_header_held_for_settlement() {
    assert_eq!(
        each(Mode::Unscheduled, held_for_settlement),
        [RECOVERS, THROUGH_THE_LOWER]
    );
}

#[test]
fn following_a_seal_overtakes_a_header_held_for_settlement() {
    assert_eq!(
        each(Mode::Following, held_for_settlement),
        [RECOVERS, LEFT_BEHIND]
    );
}

#[test]
fn a_seal_overtakes_a_header_whose_body_is_missing() {
    assert_eq!(
        each(Mode::Unscheduled, body_missing),
        [RECOVERS, THROUGH_THE_LOWER]
    );
}

#[test]
fn following_a_seal_overtakes_a_header_whose_body_is_missing() {
    assert_eq!(each(Mode::Following, body_missing), [RECOVERS, LEFT_BEHIND]);
}

#[test]
fn a_seal_overtakes_a_header_past_the_frame_budget() {
    assert_eq!(
        each(Mode::Unscheduled, past_the_budget),
        [RECOVERS, THROUGH_THE_LOWER]
    );
}

#[test]
fn following_a_seal_overtakes_a_header_past_the_frame_budget() {
    assert_eq!(
        each(Mode::Following, past_the_budget),
        [RECOVERS, LEFT_BEHIND]
    );
}

#[test]
fn a_header_beside_its_draining_seal() {
    assert_eq!(
        each(Mode::Unscheduled, beside_the_seal),
        [
            After {
                seal: CAUGHT_UP,
                ..RECOVERS
            },
            After {
                seal: CAUGHT_UP,
                header: CAUGHT_UP,
                lower: CAUGHT_UP,
                ..LEFT_BEHIND
            }
        ]
    );
}

#[test]
fn following_a_header_beside_its_draining_seal() {
    assert_eq!(
        each(Mode::Following, beside_the_seal),
        [
            After {
                seal: CAUGHT_UP,
                ..RECOVERS
            },
            LEFT_BEHIND
        ]
    );
}

/// The first GLOBAL frame a header anchored to `anchor` can no longer ride.
const fn past_the_window(anchor: u64) -> u64 {
    anchor + 2 + quil_execution::global_intrinsic::frame_header::STORAGE_ANCHOR_LOCKSTEP_WINDOW
}

impl Closing {
    /// GLOBAL's frames up to `end`, which carries the seal, while the proofs of
    /// frame 1 never settle and leaders hold all three headers: the frame the
    /// shard's header rode, if any, and the archive's copy after.
    fn sealed_at(&mut self, end: u64) -> (Option<u64>, Reached) {
        let filter = self.archive.rig.session.filter.clone();
        let settling = Settling::of(&filter, std::slice::from_ref(&self.body));
        let mut rode = None;
        loop {
            let number = self.archive.parent.header.as_ref().unwrap().frame_number + 1;
            let mut pool = Vec::new();
            if rode.is_none() {
                pool.extend([&self.first, &self.lower, &self.header]);
            }
            if number == end {
                pool.push(&self.seal);
            }
            let taken = proposed(
                &self.archive,
                &pool,
                held_bodies(&self.archive.rig),
                Some(settling.check()),
                Admission::Unchecked,
            );
            for shard in order(&taken).into_iter().flatten() {
                assert_eq!(
                    shard,
                    (filter.clone(), 3),
                    "only the shard's highest header rides"
                );
                rode = Some(number);
            }
            let next = self.archive.carrying(taken);
            self.archive.execute(&next);
            if number == end {
                self.archive.publish(&[]);
                assert_eq!(executed_tip(&self.archive.rig), Some(3));
                return (rode, self.copy());
            }
        }
    }
}

/// [`Closing::sealed_at`] for the repeated seal of a checkpoint anchored
/// `later` GLOBAL frames after frame 1.
fn sealed_at(end: u64, later: u64) -> (Option<u64>, Reached) {
    let mut case = Closing::anchored(
        hypergraph_base_domain().to_vec(),
        |_, _| {},
        |_| claim(),
        false,
        Shape::Again,
        later,
    );
    case.sealed_at(end)
}

/// How long a committee would have to keep a repeated seal back for the held
/// header to ride first. The header a leader carries is the checkpoint's, by
/// the checkpoint's anchor, eleven GLOBAL frames after it; the header of the
/// frame with the requests, whose anchor is `later` older, never rides. A
/// wait that ends when frame 1's header leaves its window ends too early once
/// the checkpoint is anchored three frames later; one that ends when the
/// checkpoint's header leaves its own does not.
#[test]
fn a_wait_before_a_repeated_seal_ends_by_the_checkpoint_s_anchor() {
    let _recording = Recording::start();
    for (mode, beside) in [(Mode::Unscheduled, CAUGHT_UP), (Mode::Following, BEHIND)] {
        let _mode = mode.start();
        for later in 0..=5 {
            let anchor = FIRST_ANCHOR + later;
            let by_the_requests = sealed_at(past_the_window(FIRST_ANCHOR), later);
            let by_the_checkpoint = sealed_at(past_the_window(anchor), later);
            println!(
                "MEASURE later={later} end_by_requests={by_the_requests:?} \
                 end_by_checkpoint={by_the_checkpoint:?}"
            );
            assert_eq!(
                by_the_requests,
                match later {
                    0..=2 => (Some(anchor + 11), CAUGHT_UP),
                    // Beside the seal, which is executed first.
                    3 => (Some(anchor + 11), beside),
                    _ => (None, BEHIND),
                },
                "checkpoint anchored {later} later, wait ended by the requests' anchor"
            );
            assert_eq!(
                by_the_checkpoint,
                (Some(anchor + 11), CAUGHT_UP),
                "checkpoint anchored {later} later, wait ended by its own anchor"
            );
        }
    }
}

/// A coin another user sent, whose delivery the shard's frame 1 carries.
struct SentCoin {
    policy: TokenPolicy,
    output: quil_lattice_ct::confidential::transfer::Output,
    address: [u8; 32],
    block: u64,
}

/// What [`SentCoin::seen`] reads.
type Seen = (bool, u64, u64, Vec<u64>);

const APPLICATION: [u8; 32] = quil_execution::domains::QUIL_TOKEN;
const TX: [u8; 32] = [7; 32];

impl SentCoin {
    fn new() -> Self {
        use quil_lattice_ct::confidential::{
            relation::membership::IDENTITY_BYTES,
            transfer::{parameter_context, Output, MEMO_BYTES},
            AmountOpening, CommitmentKey,
        };
        let policy = TokenPolicy::for_network(1);
        let context = parameter_context(&policy.network, &APPLICATION);
        let output = Output {
            owner: [9; IDENTITY_BYTES],
            commitment: CommitmentKey::derive(&context)
                .commit(7, &AmountOpening::from_seed(&context, &[9; 32])),
            memo: [9; MEMO_BYTES],
        };
        let (address, _) = coin_identity(&context, 1, &output).unwrap();
        let block =
            coin_blocks::block_for_address(coin_blocks::INITIAL_BLOCK_BITS, &address).unwrap();
        Self {
            policy,
            output,
            address,
            block,
        }
    }

    /// GLOBAL commits the sender's spend: it consumes the sender's coin and
    /// queues this one for its block.
    fn commit(&self, state: &HypergraphState) {
        let outcome = global_commit::commit_entry(
            state,
            0,
            &APPLICATION,
            &SpendEntry {
                kind: quil_execution::token_intrinsic::constants::TYPE_LATTICE_TRANSACTION,
                tx_id: TX,
                source_frame: 1,
                context: quil_lattice_ct::confidential::transfer::parameter_context(
                    &self.policy.network,
                    &APPLICATION,
                ),
                root_digest: None,
                consumptions: vec![[0x0c; 32]],
                outputs: vec![self.address],
                escrow_create: None,
                escrow_claim: None,
                fee: 5,
                settlement: None,
            },
            ShardPath::WHOLE,
        )
        .unwrap();
        assert!(
            matches!(outcome, global_commit::Outcome::Committed { .. }),
            "setup: GLOBAL must commit the spend: {outcome:?}"
        );
    }

    /// The delivery, proving the record GLOBAL's state on `rig` holds.
    fn delivery(&self, rig: &Rig) -> (Vec<u8>, [u8; 32]) {
        let record = global_commit::delivery_address(&APPLICATION, self.block, 0).unwrap();
        let global = quil_execution::domains::GLOBAL;
        let blob = HypergraphState::new(rig.crdt.clone())
            .get(
                &global,
                &record,
                &quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap(),
            )
            .unwrap()
            .expect("setup: GLOBAL queued the coin");
        let forest = quil_forest::Forest::in_memory();
        let global_root = forest
            .commit_shard_phase_raw(
                b"sent-coin",
                quil_forest::Phase::VertexAdds,
                0,
                [(
                    record.to_vec(),
                    quil_tries::vertex_leaf_value(&blob).unwrap(),
                )],
            )
            .unwrap();
        let membership = forest
            .build_vertex_membership_proof(
                b"sent-coin",
                quil_forest::Phase::VertexAdds,
                0,
                &[global, record].concat(),
                &blob,
            )
            .unwrap();
        let bytes = CoinDelivery {
            network: self.policy.network,
            application: APPLICATION,
            cited_global_frame: 1,
            global_root,
            block: self.block,
            seq: 0,
            source_frame: 1,
            tx_id: TX,
            source_shard: ShardPath::WHOLE,
            delivered: Delivered::Coin(self.output.clone()),
            forest_proof: quil_forest::MembershipProof {
                inputs: vec![membership],
            }
            .to_bytes(),
        }
        .encode()
        .unwrap();
        (bytes, global_root)
    }

    fn claim(&self, rig: &Rig) -> Claim {
        let (delivery, root) = self.delivery(rig);
        let bundle = CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest::wrap(delivery).unwrap())],
            timestamp: 7,
        };
        carried(&bundle, root.to_vec())
    }

    /// Whether the archive's shard state holds the coin, how many coins its
    /// block holds, how many GLOBAL committed to the block, and the sequence
    /// numbers a child owning the block still has to deliver from this state.
    fn seen(&self, rig: &Rig) -> Seen {
        let state = HypergraphState::new(rig.crdt.clone());
        let adds = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
        let pending = delivery::pending_deliveries(
            &state,
            &state,
            &self.policy.network,
            &APPLICATION,
            &self.child(),
            self.policy.snapshots,
            8,
        )
        .unwrap();
        (
            state
                .get(&APPLICATION, &self.address, &adds)
                .unwrap()
                .is_some(),
            roots::block_count(
                &state,
                &self.policy.network,
                &APPLICATION,
                self.block,
                self.policy.snapshots,
            )
            .unwrap(),
            global_commit::block_sequence(&state, &APPLICATION, self.block).unwrap(),
            pending.iter().map(|delivery| delivery.seq).collect(),
        )
    }

    /// Had the split left the coin's block to no child, GLOBAL would deliver
    /// again what the shard holding the block's records did not attest: from
    /// `rig`'s copy that is nothing.
    fn assert_no_replacement(&self, rig: &Rig) {
        let state = HypergraphState::new(rig.crdt.clone());
        let below: Vec<Vec<bool>> = [false, true]
            .map(|bit| [coin_blocks::block_path(self.block), vec![bit]].concat())
            .to_vec();
        let marked = global_commit::reconcile_orphans(&state, 9, &APPLICATION, &below, &[]);
        assert_eq!(marked.unwrap(), (1, 0), "setup: no child owns the block");
        let sent = || global_commit::block_sequence(&state, &APPLICATION, self.block).unwrap();
        let before = sent();
        let (_, held, _, _) = self.seen(rig);
        global_commit::apply_orphan_attestation(&state, 10, &APPLICATION, self.block, held, 0)
            .unwrap();
        let orphan = global_commit::orphan(&state, &APPLICATION, self.block)
            .unwrap()
            .unwrap();
        assert_eq!((orphan.coins, sent()), (1, before), "GLOBAL sent it again");
        state.abort();
    }

    /// The half of the split that owns the coin's block.
    fn child(&self) -> [bool; 1] {
        [coin_blocks::block_path(self.block)[0]]
    }

    /// Apply the delivery again as that child's first frame on `rig`'s copy of
    /// the shard, without keeping the result.
    fn redelivered(&self, rig: &Rig, bytes: &[u8]) -> quil_types::error::Result<[u8; 32]> {
        self.redelivered_to(rig, bytes, &self.child())
    }

    /// The same as the first frame of the shard at `path`.
    fn redelivered_to(
        &self,
        rig: &Rig,
        bytes: &[u8],
        path: &[bool],
    ) -> quil_types::error::Result<[u8; 32]> {
        let state = HypergraphState::new(rig.crdt.clone());
        let applied = delivery::verify_and_apply(
            &state,
            FrameExecutionContext {
                frame_number: 4,
                finalized_global_frame: Some(2),
                venue: Some(Venue::Application),
                shard: ShardPath::from_bits(path),
                pomw_basis: None,
            },
            rig.clock.as_ref(),
            &self.policy.network,
            &APPLICATION,
            bytes,
            false,
            self.policy.snapshots,
        );
        state.abort();
        applied
    }
}

/// Frame 1 delivers a coin to another user. GLOBAL consumed the sender's coin
/// and counts this one as sent to its block. The archive's copy after the seal
/// passed the held header, the coin as that copy shows it once the header came
/// again, and whether a child started from the copy accepts the delivery.
fn coin_overtaken(shape: Shape) -> (After, Seen, bool) {
    let coin = SentCoin::new();
    let mut case = Closing::on(
        APPLICATION.to_vec(),
        |_, state| coin.commit(state),
        |rig| coin.claim(rig),
        false,
        shape,
    );
    let filter = case.archive.rig.session.filter.clone();
    let settling = Settling::of(&filter, std::slice::from_ref(&case.body));
    let bodies = held_bodies(&case.archive.rig);
    let pool = [&case.header, &case.seal];
    let taken = proposed(
        &case.archive,
        &pool,
        bodies,
        Some(settling.check()),
        Admission::Unchecked,
    );
    assert_eq!(order(&taken), [None], "the seal rides without the header");
    let next = case.archive.carrying(taken);
    case.archive.execute(&next);
    settling.settle(&filter);
    assert_eq!(
        coin.seen(&case.archive.rig),
        (false, 0, 1, vec![0]),
        "after the seal: no coin, none counted; GLOBAL sent one, still to deliver"
    );
    let after = case.after();
    case.assert_control_matches();
    assert_eq!(
        coin.seen(&case.control.rig),
        (true, 1, 1, vec![]),
        "control: the coin is there and nothing is left to deliver"
    );
    let (bytes, _) = coin.delivery(&case.archive.rig);
    let refused = coin.redelivered(&case.control.rig, &bytes).unwrap_err();
    assert!(
        refused.to_string().contains("out of sequence"),
        "control: a child on the sealed state refuses it: {refused}"
    );
    let accepted = coin.redelivered(&case.archive.rig, &bytes);
    assert!(accepted.as_ref().map_or(true, |at| *at == coin.address));
    (after, coin.seen(&case.archive.rig), accepted.is_ok())
}

#[test]
fn a_coin_the_seal_overtook() {
    assert_eq!(
        each(Mode::Unscheduled, coin_overtaken),
        [
            (RECOVERS, (true, 1, 1, vec![]), false),
            (THROUGH_THE_LOWER, (true, 1, 1, vec![]), false),
        ]
    );
}

#[test]
fn following_a_coin_the_seal_overtook() {
    assert_eq!(
        each(Mode::Following, coin_overtaken),
        [
            (RECOVERS, (true, 1, 1, vec![]), false),
            (LEFT_BEHIND, (false, 0, 1, vec![0]), true),
        ]
    );
}

/// The application's shard at `path`.
fn shard_of(path: &[bool]) -> Vec<u8> {
    quil_forest::encode_shard_bit_path(&APPLICATION, path)
}

/// A repeated seal that waited until the window of its checkpoint's header
/// passed, over a frame that delivers a coin to another user: the archive
/// holds the sealed state with the coin once, a successor refuses the
/// delivery, and GLOBAL would send nothing again.
fn delivered_once(split: bool) {
    let _recording = Recording::start();
    for mode in [Mode::Unscheduled, Mode::Following] {
        let _mode = mode.start();
        for later in [0, 3, 5] {
            let coin = SentCoin::new();
            let half = coin.child();
            let filter = if split {
                APPLICATION.to_vec()
            } else {
                shard_of(&half)
            };
            let mut case = Closing::requested(
                filter.clone(),
                |rig, state| {
                    coin.commit(state);
                    if split {
                        return closing(state, rig, 1, true);
                    }
                    let whole = DesiredCommittee {
                        filter: APPLICATION.to_vec(),
                        members: rig.session.members.clone(),
                    };
                    let vacant = shard_of(&[!half[0]]);
                    handoff::schedule_with_vacant(
                        state,
                        1,
                        vec![filter.clone()],
                        vec![vacant],
                        vec![whole],
                    )
                    .unwrap()
                },
                |rig| coin.claim(rig),
                false,
                Shape::Again,
                later,
            );
            let anchor = FIRST_ANCHOR + later;
            assert_eq!(
                case.sealed_at(past_the_window(anchor)),
                (Some(anchor + 11), CAUGHT_UP),
                "checkpoint anchored {later} later"
            );
            let rig = &case.archive.rig;
            assert_eq!(
                coin.seen(rig),
                (true, 1, 1, vec![]),
                "the coin is there once and nothing is left to deliver"
            );
            let (bytes, _) = coin.delivery(rig);
            let successor: &[bool] = if split { &half } else { &[] };
            let refused = coin.redelivered_to(rig, &bytes, successor).unwrap_err();
            assert!(refused.to_string().contains("out of sequence"), "{refused}");
            coin.assert_no_replacement(rig);
        }
    }
}

#[test]
fn a_split_whose_repeated_seal_waited_delivers_its_coin_once() {
    delivered_once(true);
}

#[test]
fn a_merge_whose_repeated_seal_waited_delivers_its_coin_once() {
    delivered_once(false);
}
