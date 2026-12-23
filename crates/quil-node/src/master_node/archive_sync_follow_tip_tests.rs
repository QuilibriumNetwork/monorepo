//! The follow executed tip frame. Below it an archive's shard state, and the
//! world size a GLOBAL frame records and voters compare, are those of a build
//! without the rule. From it on a session's shard moves only through headers
//! GLOBAL execution went through, one GLOBAL frame later, and a body is waited
//! for only where the frame's voters could ask for it. Built on the
//! reproducers' rig.

use std::sync::Arc;

use quil_consensus::leader_provider::LeaderProvider as _;
use quil_cw_consensus::handoff::{Checkpoint, Seal, Session};
use quil_engine::{
    global_finalization::{FinalizationStep, GlobalFinalizationPipeline},
    leader_provider::ShardBodyAsk,
};
use quil_execution::{
    global_intrinsic::handoff::{self, CertificateSubmission, DesiredCommittee, SealSubmission},
    hypergraph_intrinsic::hypergraph_base_domain,
    hypergraph_state::HypergraphState,
};
use quil_types::{
    proto::global::{FrameHeader, GlobalFrame, MessageBundle},
    store::ClockStore,
};

use super::{
    fh_r1_tests::{single, Rig, StubFrameProver},
    fh_r2_tests::{executed_tip, malformed_report, named, report, reporting, FollowTip},
};

/// What the body of [`Claim`] adds to the world, and the vertex root it leaves
/// its shard with, on release base `d4c570418`.
const GROWTH: u64 = 170;
const ROOT: &str = "e1fdcd3a864af284125b52bce46807da82337eda243e3fef97bcfa73fdc5b4db";

/// A body that grows its shard: a settlement's claim, and what its frame's
/// header and the cited GLOBAL frame 1 commit to.
struct Claim {
    body: MessageBundle,
    requests_root: Vec<u8>,
    global_root: Vec<u8>,
}

fn claim() -> Claim {
    use quil_execution::{
        message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest},
        token_intrinsic::{
            settlement_claim::{bundle_context, SettlementClaim},
            settlement_record::{create_record, SettlementEntry},
        },
    };
    use sha3::{Digest as _, Sha3_256};
    const NETWORK: [u8; 32] = [1; 32];
    const RECEIPT: [u8; 32] = [0x5e; 32];
    let application = hypergraph_base_domain();
    let mut paid = CanonicalMessageBundle {
        requests: vec![None],
        timestamp: 7,
    };
    let mut claim = SettlementClaim {
        network: NETWORK,
        application,
        cited_global_frame: 1,
        global_root: [0; 32],
        receipt: RECEIPT,
        settlement: 1 << 60,
        context: bundle_context(&paid).unwrap(),
        payment_address: [0; 32],
        payment: 0,
        forest_proof: Vec::new(),
        claimant_key_type: 0,
        claimant_public_key: Vec::new(),
        claimant_signature: Vec::new(),
    };
    let blob = create_record(&SettlementEntry {
        receipt: RECEIPT,
        parameter_context: quil_lattice_ct::confidential::transfer::parameter_context(
            &NETWORK,
            &quil_execution::domains::QUIL_TOKEN,
        ),
        destination: application,
        context: claim.context,
        settlement: claim.settlement,
        payment_address: [0; 32],
        payment: 0,
        claimant: [0; 32],
    })
    .unwrap();
    let forest = quil_forest::Forest::in_memory();
    claim.global_root = forest
        .commit_shard_phase_raw(
            b"strict-vouch",
            quil_forest::Phase::VertexAdds,
            0,
            [(
                RECEIPT.to_vec(),
                quil_tries::vertex_leaf_value(&blob).unwrap(),
            )],
        )
        .unwrap();
    let membership = forest
        .build_vertex_membership_proof(
            b"strict-vouch",
            quil_forest::Phase::VertexAdds,
            0,
            &[quil_execution::domains::GLOBAL, RECEIPT].concat(),
            &blob,
        )
        .unwrap();
    claim.forest_proof = quil_forest::MembershipProof {
        inputs: vec![membership],
    }
    .to_bytes();
    paid.requests[0] = Some(CanonicalMessageRequest::wrap(claim.encode().unwrap()).unwrap());
    let canonical = paid.to_canonical_bytes().unwrap();
    let key = Sha3_256::new()
        .chain_update(0u64.to_be_bytes())
        .chain_update(&canonical)
        .finalize()
        .to_vec();
    let requests_root = quil_forest::commit(
        &quil_forest::MemTreeStore::default(),
        0,
        vec![(key, Vec::new())],
    )
    .unwrap();
    Claim {
        body: quil_engine::consensus_wire::decode_app_message_bundle(&canonical).unwrap(),
        requests_root: requests_root.0.to_vec(),
        global_root: claim.global_root.to_vec(),
    }
}

/// An archive that executed GLOBAL frames 1 and 2, and the last of them.
struct Archive {
    rig: Rig,
    pipeline: GlobalFinalizationPipeline,
    parent: GlobalFrame,
}

impl Archive {
    fn of(rig: Rig) -> Self {
        let pipeline = rig.pipeline();
        let parent = rig.publish_through(&pipeline, 2);
        Self {
            rig,
            pipeline,
            parent,
        }
    }

    /// The same on the shard `claim`'s body runs on, holding the GLOBAL frame
    /// it cites.
    fn citing(rig: Rig, claim: &Claim) -> Self {
        let archive = Self::of(rig);
        let mut cited = archive.rig.clock.get_global_clock_frame(1).unwrap();
        cited.header.as_mut().unwrap().prover_tree_commitment = claim.global_root.clone();
        archive.store(&cited);
        archive
    }

    fn store(&self, frame: &GlobalFrame) {
        let txn = self.rig.clock.new_transaction(false).unwrap();
        self.rig
            .clock
            .put_global_clock_frame(frame, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
    }

    /// The next GLOBAL frame, carrying `bundles`.
    fn carrying(&self, bundles: Vec<MessageBundle>) -> GlobalFrame {
        self.rig.next_frame(&self.parent, bundles)
    }

    /// The next GLOBAL frame, carrying `headers`.
    fn next(&self, headers: &[FrameHeader]) -> GlobalFrame {
        self.carrying(headers.iter().cloned().map(single).collect())
    }

    /// Execute `frame`, the next one.
    fn execute(&mut self, frame: &GlobalFrame) {
        let number = frame.header.as_ref().unwrap().frame_number;
        assert!(self.pipeline.offer(frame.clone()));
        assert!(
            matches!(
                self.pipeline.step(number),
                FinalizationStep::Published { .. }
            ),
            "GLOBAL frame {number} must publish"
        );
        self.parent = frame.clone();
    }

    fn publish(&mut self, headers: &[FrameHeader]) {
        let frame = self.next(headers);
        self.execute(&frame);
    }

    /// Whether the hook lets the next GLOBAL frame, which carries nothing,
    /// execute.
    fn ready(&self) -> bool {
        (self.rig.hook)(&self.next(&[])).unwrap()
    }

    /// The world size GLOBAL frame `number` recorded, as voters on frame
    /// `number + 1` compare it.
    fn recorded(&self, number: u64) -> u64 {
        let size = self.rig.crdt.world_size_at(number).unwrap();
        assert_eq!(
            self.rig.leader.local_world_state_size(number + 1),
            Some(size),
            "setup: voters compare the recorded size"
        );
        size
    }

    fn shard_root(&self) -> String {
        hex::encode(
            self.rig
                .crdt
                .current_forest_phase_root(&self.rig.session.filter, 0)
                .unwrap(),
        )
    }
}

/// The session's frame 1 carrying `claim`, with what `edit` sets.
fn claiming(rig: &Rig, claim: &Claim, edit: impl FnOnce(&mut FrameHeader)) -> FrameHeader {
    rig.certified_as(1, 2, vec![0x33; 32], |header| {
        header.requests_root = claim.requests_root.clone();
        edit(header);
    })
}

fn set_frame(frame: Option<u64>) {
    handoff::set_follow_executed_tip_frame_for_thread(frame);
}

/// Unscheduled, and in the last frame below the follow executed tip frame, a
/// header execution refuses moves its shard as on the release base: the same
/// world size and shard root. The constants were read on that base.
#[test]
fn below_the_frame_the_recorded_size_and_root_are_the_base_ones() {
    let claim = claim();
    for frame in [None, Some(4)] {
        let _follow = FollowTip;
        set_frame(frame);
        let mut archive = Archive::citing(Rig::on(hypergraph_base_domain().to_vec()), &claim);
        let refused = claiming(&archive.rig, &claim, malformed_report);
        archive
            .rig
            .admit_body_of(&refused, vec![claim.body.clone()]);
        let before = archive.recorded(2);
        archive.publish(&[refused]);
        assert_eq!(
            executed_tip(&archive.rig),
            None,
            "setup: execution refuses it"
        );
        assert_eq!(
            (
                archive.rig.height(),
                archive.recorded(3) - before,
                archive.shard_root().as_str(),
            ),
            (1, GROWTH, ROOT),
            "below: follow frame {frame:?}: GLOBAL frame 3 must record what the base records"
        );
    }
}

/// From the frame itself the same header moves nothing, and the valid one of
/// its number leaves the shard as the base's does, one GLOBAL frame after the
/// one that executed it.
#[test]
fn from_the_frame_a_refused_header_records_nothing() {
    let _follow = FollowTip::from(3);
    let claim = claim();
    let mut archive = Archive::citing(Rig::on(hypergraph_base_domain().to_vec()), &claim);
    let refused = claiming(&archive.rig, &claim, malformed_report);
    archive
        .rig
        .admit_body_of(&refused, vec![claim.body.clone()]);
    let (size, root) = (archive.recorded(2), archive.shard_root());
    archive.publish(&[refused]);
    assert_eq!(
        (
            archive.rig.height(),
            archive.recorded(3),
            archive.shard_root()
        ),
        (0, size, root.clone()),
        "boundary: the frame itself must refuse the header"
    );
    let valid = claiming(&archive.rig, &claim, |_| {});
    archive.rig.admit_body_of(&valid, vec![claim.body.clone()]);
    archive.publish(&[valid]);
    assert_eq!(
        (archive.rig.height(), archive.shard_root()),
        (0, root),
        "the valid header waits for its execution"
    );
    archive.publish(&[]);
    assert_eq!(archive.rig.height(), 1, "then it moves the shard");
    assert_eq!(archive.shard_root(), ROOT);
}

/// Two archives execute the same GLOBAL frames. With the rule in one of them
/// only, they record different world sizes, so each refuses the other's next
/// proposal; with one frame in both they agree.
#[test]
fn two_builds_disagree_on_the_size_without_the_frame() {
    let _follow = FollowTip;
    let claim = claim();
    let sizes = |gates: [Option<u64>; 2]| {
        set_frame(None);
        let rig = Rig::on(hypergraph_base_domain().to_vec());
        let twin = rig.twin();
        let mut archives = [Archive::citing(rig, &claim), Archive::citing(twin, &claim)];
        let refused = claiming(&archives[0].rig, &claim, malformed_report);
        let frame = archives[0].next(std::slice::from_ref(&refused));
        for (archive, gate) in archives.iter_mut().zip(gates) {
            archive
                .rig
                .admit_body_of(&refused, vec![claim.body.clone()]);
            set_frame(gate);
            archive.execute(&frame);
        }
        let [one, other] = archives;
        (one.recorded(3), other.recorded(3))
    };
    let (without, with) = sizes([None, Some(0)]);
    assert_eq!(
        without.checked_sub(with),
        Some(GROWTH),
        "two builds: the rule in one build only must change the size it records"
    );
    for frame in [None, Some(3), Some(4)] {
        let (one, other) = sizes([frame, frame]);
        assert_eq!(one, other, "two builds: one frame, one size");
    }
}

/// The frames around the activation each move their shard once: the last frame
/// below it before it executes, the first one from it at the next GLOBAL
/// frame. The hook of the activation frame itself needs no record of the frame
/// before.
#[test]
fn each_frame_around_the_activation_moves_its_header_once() {
    const FROM: u64 = 4;
    let _follow = FollowTip::from(FROM);
    let mut archive = Archive::of(Rig::new());
    let first = archive.rig.certified(1, 2);
    let second = archive.rig.certified_over(2, 2, named(&first).to_vec());
    let third = archive.rig.certified_over(3, 2, named(&second).to_vec());
    for header in [&first, &second, &third] {
        archive.rig.admit_body(header);
    }
    archive.publish(&[first]);
    assert_eq!(archive.rig.height(), 1, "boundary: below, before execution");
    let next = archive.next(&[second]);
    let below = archive.parent.clone();
    archive
        .rig
        .db
        .inner()
        .delete(quil_store::encoding::clock_global_frame_key(FROM - 1))
        .unwrap();
    let ready = (archive.rig.hook)(&next);
    assert!(
        matches!(ready, Ok(true)),
        "boundary: the activation frame reads no record below it: {ready:?}"
    );
    archive.store(&below);
    archive.execute(&next);
    assert_eq!(archive.rig.height(), 1, "boundary: the frame itself waits");
    archive.publish(&[third]);
    assert_eq!(archive.rig.height(), 2, "boundary: and the next follows it");
    archive.publish(&[]);
    assert_eq!(archive.rig.height(), 3, "boundary: as every later one");
}

/// A GLOBAL frame may carry a shard's headers in any order: both move it, once
/// each, at the next GLOBAL frame.
#[test]
fn headers_out_of_order_move_the_shard_once() {
    let _follow = FollowTip::from(0);
    let mut archive = Archive::of(Rig::new());
    let first = archive.rig.certified(1, 2);
    let second = archive.rig.certified_over(2, 2, named(&first).to_vec());
    archive.rig.admit_body(&first);
    archive.rig.admit_body(&second);
    archive.publish(&[second, first]);
    assert_eq!(
        (executed_tip(&archive.rig), archive.rig.height()),
        (Some(2), 0)
    );
    archive.publish(&[]);
    assert_eq!(archive.rig.height(), 2, "order: both frames move the shard");
}

/// Execution refuses a frame's header and accepts its child's: the child
/// brings the frame, whose body runs too.
#[test]
fn an_accepted_child_brings_its_refused_parent() {
    let _follow = FollowTip::from(0);
    let claim = claim();
    let mut archive = Archive::citing(Rig::on(hypergraph_base_domain().to_vec()), &claim);
    let refused = claiming(&archive.rig, &claim, malformed_report);
    archive
        .rig
        .admit_body_of(&refused, vec![claim.body.clone()]);
    let child = archive.rig.certified_over(2, 2, named(&refused).to_vec());
    archive.rig.admit_body(&child);
    archive.publish(&[refused]);
    archive.publish(&[child]);
    assert_eq!(
        (executed_tip(&archive.rig), archive.rig.height()),
        (Some(2), 0),
        "setup: execution accepts the child alone"
    );
    archive.publish(&[]);
    assert_eq!(
        (archive.rig.height(), archive.shard_root().as_str()),
        (2, ROOT),
        "child: the shard must move through both frames"
    );
}

/// An altered copy of an executed header beside the genuine ones, before or
/// after them: the shard moves through the frames the committee certified.
#[test]
fn an_altered_copy_beside_the_genuine_header_is_not_followed() {
    type Alter = fn(&mut FrameHeader);
    let alters: [(&str, Alter); 4] = [
        ("number", |header| header.frame_number -= 1),
        ("parent", |header| header.parent_selector = vec![0x44; 32]),
        ("attestation", |header| {
            header.storage_attestation = vec![0xff; 3];
        }),
        ("timestamp", |header| header.timestamp += 1),
    ];
    let _follow = FollowTip::from(0);
    for (case, alter) in alters {
        for altered_last in [true, false] {
            let mut archive = Archive::of(Rig::new());
            let first = archive.rig.certified(1, 2);
            let second = archive.rig.certified_over(2, 2, named(&first).to_vec());
            let third = archive.rig.certified_over(3, 2, named(&second).to_vec());
            for genuine in [&first, &second, &third] {
                archive.rig.admit_body(genuine);
            }
            archive.publish(&[first]);
            let mut altered = third.clone();
            alter(&mut altered);
            let mut headers = [altered, second.clone(), third.clone()];
            if altered_last {
                headers.rotate_left(1);
            }
            archive.publish(&headers);
            assert_eq!(
                (executed_tip(&archive.rig), archive.rig.height()),
                (Some(3), 1),
                "setup: {case}"
            );
            assert!(
                archive.ready(),
                "copy: {case}, last {altered_last}: nothing but the genuine frames is waited for"
            );
            assert_eq!(archive.rig.height(), 3, "copy: {case}: the shard moves");
            for genuine in [&second, &third] {
                let stored = archive
                    .rig
                    .clock
                    .get_shard_clock_frame_header(&genuine.address, genuine.frame_number)
                    .unwrap();
                assert_eq!(
                    (
                        named(&stored),
                        stored.timestamp,
                        &stored.storage_attestation
                    ),
                    (
                        named(genuine),
                        genuine.timestamp,
                        &genuine.storage_attestation
                    ),
                    "copy: {case}, last {altered_last}: the genuine header must be stored"
                );
            }
        }
    }
}

/// An archive whose GLOBAL frame 4 executed shard frames 2 and 3: the shard is
/// at frame 1, every body through 3 held.
fn with_two_executed_headers() -> Archive {
    with_two_executed_headers_behind(&[])
}

/// The same, with `others` before the shard's headers in GLOBAL frame 4.
fn with_two_executed_headers_behind(others: &[FrameHeader]) -> Archive {
    let mut archive = Archive::of(Rig::new());
    let first = reporting(&archive.rig, 1, &[0x33; 32], report(0x11, 5, 1));
    let second = reporting(&archive.rig, 2, &named(&first), report(0x11, 6, 2));
    let stale = reporting(&archive.rig, 3, &named(&second), report(0x11, 5, 3));
    archive.publish(&[first]);
    archive.publish(&[others, &[second, stale]].concat());
    assert_eq!(
        (executed_tip(&archive.rig), archive.rig.height()),
        (Some(3), 1),
        "setup: GLOBAL accepted frame 3 and the shard is at frame 1"
    );
    archive
}

/// Commit what `write` stages, as GLOBAL frame `frame`'s execution leaves it.
fn committed<T>(rig: &Rig, frame: u64, write: impl FnOnce(&HypergraphState) -> T) -> T {
    let state = HypergraphState::new(rig.crdt.clone());
    let written = write(&state);
    state.commit().unwrap();
    state.abort();
    rig.crdt
        .commit_with_global_cursor(
            frame,
            &quil_store::encoding::global_materialized_cursor_key(),
        )
        .unwrap();
    if frame == 0 {
        let root = rig.crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap();
        rig.crdt.record_prover_root(0, root.to_vec());
    }
    written
}

/// Ask `rig`'s session, at GLOBAL frame `frame`, to close for a successor of
/// the same members on its own shard, or on the two halves of it.
fn closing(state: &HypergraphState, rig: &Rig, frame: u64, split: bool) -> handoff::Request {
    let filter = &rig.session.filter;
    let targets = if split {
        [false, true]
            .iter()
            .map(|bit| {
                let (app, mut path) = quil_forest::decode_shard_filter_or_root(filter, 32).unwrap();
                path.push(*bit);
                quil_forest::encode_shard_bit_path(&app, &path)
            })
            .collect()
    } else {
        vec![filter.clone()]
    };
    let targets = targets
        .into_iter()
        .map(|filter| DesiredCommittee {
            filter,
            members: rig.session.members.clone(),
        })
        .collect();
    handoff::schedule(state, frame, vec![filter.clone()], targets).unwrap()
}

/// `rig`'s session sealed for `request`: at its base, or, for a last frame, at
/// a view above that frame's own, as a session whose seal was proposed again.
fn sealed(
    rig: &Rig,
    request: &handoff::Request,
    last: Option<&FrameHeader>,
) -> CertificateSubmission {
    let (view, checkpoint) = match last {
        None => (1, (0, 0, rig.session.genesis)),
        Some(last) => (
            last.rank + 6,
            (last.frame_number, last.rank + 3, named(last)),
        ),
    };
    let seal = Seal {
        request: request.id().unwrap(),
        session: rig.session.id().unwrap(),
        view,
        checkpoint: Checkpoint {
            frame: checkpoint.0,
            view: checkpoint.1,
            digest: checkpoint.2,
            state_roots: [[0; 32]; 4],
            history_root: [0; 32],
        },
    };
    let certificate = rig.certify_seal(&seal);
    CertificateSubmission { seal, certificate }
}

/// `submission` with `drain` as a GLOBAL frame carries it.
fn seal_bundle(submission: CertificateSubmission, drain: &[&FrameHeader]) -> MessageBundle {
    use quil_execution::global_intrinsic::conversions;
    use quil_types::proto::global::{message_request::Request, MessageRequest};
    let drain = drain
        .iter()
        .map(|header| {
            conversions::frame_header_from_proto(header)
                .to_canonical_bytes()
                .unwrap()
        })
        .collect();
    MessageBundle {
        requests: vec![MessageRequest {
            request: Some(Request::CommitteeHandoff(
                SealSubmission { submission, drain }
                    .to_canonical_bytes()
                    .unwrap(),
            )),
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// `submission`'s successor on `filter`, on a state never committed.
fn successor(rig: &Rig, submission: &CertificateSubmission, filter: &[u8]) -> Session {
    let ahead = HypergraphState::new(rig.crdt.clone());
    assert!(
        handoff::apply_submission(&ahead, 3, submission).unwrap(),
        "setup: the session must seal"
    );
    let successor = handoff::head(&ahead, filter).unwrap().unwrap();
    ahead.abort();
    successor
}

/// Record executed tips' GLOBAL frames, and execute seal drains, from the
/// first frame, on this thread until dropped.
struct Recording;

impl Recording {
    fn start() -> Self {
        handoff::set_presence_report_frame_for_thread(Some(0));
        handoff::set_seal_drain_frame_for_thread(Some(0));
        Self
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        handoff::set_presence_report_frame_for_thread(None);
        handoff::set_seal_drain_frame_for_thread(None);
    }
}

/// A seal's drain takes the session's tip past an executed header, and the
/// sealed shard may never have another: it moves with the next GLOBAL frame.
#[test]
fn a_header_below_a_sealed_tip_is_followed() {
    let _follow = FollowTip::from(0);
    let archive = with_two_executed_headers();
    let rig = &archive.rig;
    committed(rig, 4, |state| {
        let request = closing(state, rig, 3, false);
        let mut submission = sealed(rig, &request, None);
        submission.seal.view = 12;
        submission.seal.checkpoint = Checkpoint {
            frame: 4,
            view: 9,
            digest: [0x44; 32],
            state_roots: [[1; 32]; 4],
            history_root: [0; 32],
        };
        submission.certificate = rig.certify_seal(&submission.seal);
        let seal = &submission.seal;
        handoff::record_session_tip(state, 4, &seal.session, &seal.checkpoint).unwrap();
        assert!(
            handoff::apply_submission(state, 4, &submission).unwrap(),
            "setup: the session must seal"
        );
    });
    assert_eq!(executed_tip(rig), Some(4), "setup: the tip passed frame 3");
    assert!(archive.ready(), "seal: nothing to wait for");
    assert_eq!(
        rig.height(),
        3,
        "seal: headers the tip has passed must move the shard by the next GLOBAL frame"
    );
}

/// A header with no session leaves no executed tip to follow: its shard moves
/// before its GLOBAL frame executes, as below the frame.
#[test]
fn a_header_without_a_session_moves_its_shard_at_once() {
    let _follow = FollowTip::from(0);
    let mut archive = Archive::of(Rig::legacy());
    let first = reporting(&archive.rig, 1, &[0x33; 32], report(0x11, 5, 1));
    let other = reporting(&archive.rig, 2, &named(&first), report(0x11, 5, 2));
    archive.publish(&[first, other]);
    assert_eq!(
        archive.rig.height(),
        2,
        "legacy: a header no executed tip covers must not wait for one"
    );
}

/// An archive that took its state from a peer lacks older GLOBAL records. An
/// executed header whose anchor is one of them waits for it, the record is
/// asked for, and the wait ends once it is back.
#[test]
fn an_executed_header_waits_for_an_anchor_a_state_jump_skipped() {
    let _follow = FollowTip::from(0);
    let archive = with_two_executed_headers();
    let rig = &archive.rig;
    let next = archive.next(&[]);
    let anchor = rig.clock.get_global_clock_frame(2).unwrap();
    rig.db
        .inner()
        .delete(quil_store::encoding::clock_global_frame_key(2))
        .unwrap();
    let ready = (rig.hook)(&next);
    assert!(
        matches!(ready, Ok(false)),
        "jump: the missing anchor of an executed header must be waited for: {ready:?}"
    );
    assert_eq!(rig.height(), 1, "the shard stays at frame 1 meanwhile");
    assert_eq!(
        rig.wanted.lock().unwrap().needed,
        [2],
        "jump: the missing anchor must be asked for"
    );
    archive.store(&anchor);
    let ready = (rig.hook)(&next);
    assert!(matches!(ready, Ok(true)), "jump: the wait ends: {ready:?}");
    assert_eq!(rig.height(), 3, "jump: and the headers move the shard");
}

/// A header whose address is shorter than any shard's, which GLOBAL execution
/// skips, in the frame that executes another shard's headers. Reading its
/// certificate fails the same way on every retry, so it must cost only
/// itself: the next GLOBAL frame publishes and the other shard moves.
#[test]
fn a_header_with_a_short_address_does_not_stop_the_others() {
    let _follow = FollowTip::from(0);
    let short = Rig::legacy().certified_as(1, 2, vec![0x33; 32], |header| {
        header.address = vec![0x68; 8];
        header.accumulator = report(0x11, 5, 1);
    });
    let mut archive = with_two_executed_headers_behind(&[short]);
    archive.publish(&[]);
    assert_eq!(
        archive.rig.height(),
        3,
        "short address: the other shard's headers must move it"
    );
}

/// A store that cannot read an executed header's session says nothing about
/// the header: the pass stops, the shard stays, and the retry ends it.
#[test]
fn a_store_read_error_stops_the_pass_until_the_retry() {
    let _follow = FollowTip::from(0);
    let archive = with_two_executed_headers();
    let rig = &archive.rig;
    let id = rig.session.id().unwrap();
    let tip = handoff::session_tip(&HypergraphState::new(rig.crdt.clone()), &id)
        .unwrap()
        .unwrap();
    let (store, hook) = on_failing_store(rig, 4, &tip);
    let next = archive.next(&[]);
    store.fail_vertex_reads(Some("adds"));
    for _ in 0..2 {
        let ready = hook(&next);
        assert!(
            matches!(&ready, Err(error) if error.is_execution_unavailable()),
            "store: an unreadable session must stop the pass: {ready:?}"
        );
        assert_eq!(rig.height(), 1, "store: the shard stays meanwhile");
    }
    store.fail_vertex_reads(None);
    let ready = hook(&next);
    assert!(
        matches!(ready, Ok(true)),
        "store: the retry ends it: {ready:?}"
    );
    assert_eq!(rig.height(), 3, "store: and the headers move the shard");
}

/// The hook of `rig`, over a copy of its session, and of the session's tip
/// `tip`, committed at GLOBAL frame `frame` in a store whose reads can be
/// made to fail.
fn on_failing_store(
    rig: &Rig,
    frame: u64,
    tip: &Checkpoint,
) -> (
    Arc<quil_hypergraph::testing::MemStore>,
    quil_engine::global_finalization::SequencedIngest,
) {
    let store = Arc::new(quil_hypergraph::testing::MemStore::new());
    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        store.clone(),
        Arc::new(quil_tries::ShaInclusionProver),
    ));
    let state = HypergraphState::new(crdt.clone());
    handoff::initialize(&state, 0, &rig.session).unwrap();
    handoff::record_session_tip(&state, frame, &rig.session.id().unwrap(), tip).unwrap();
    state.commit().unwrap();
    crdt.commit(frame).unwrap();
    let hook = super::sequenced_ingest_hook(
        rig.ingest.clone(),
        crdt,
        Arc::new(StubFrameProver),
        rig.registry.clone(),
        rig.clock.clone(),
        rig.wanted.clone(),
    );
    (store, hook)
}

/// A tip record that does not decode is this store's corruption, and this
/// archive's execution refuses the session's headers on it: the shard does
/// not move, and the frame goes on rather than failing on every retry until
/// the store is repaired.
#[test]
fn an_undecodable_tip_does_not_stop_the_pass() {
    let _follow = FollowTip::from(0);
    let archive = with_two_executed_headers();
    let rig = &archive.rig;
    let id = rig.session.id().unwrap();
    committed(rig, 4, |state| {
        handoff::write_session_tip_bytes(state, 4, &id, &[0xff; 3]).unwrap();
    });
    let tip = handoff::session_tip(&HypergraphState::new(rig.crdt.clone()), &id);
    assert!(
        tip.is_err_and(|error| !error.is_execution_unavailable()),
        "setup: the tip must not decode"
    );
    assert!(archive.ready(), "tip: it must not stop the pass");
    assert_eq!(rig.height(), 1, "tip: the shard must stay");
}

/// What a GLOBAL voter does about the bodies of `header`, carried by proposed
/// frame `number`, on this archive's present state.
fn voter_asks(rig: &Rig, header: &FrameHeader, number: u64) -> ShardBodyAsk {
    let judge = super::live_header_judge(
        rig.crdt.clone(),
        Arc::new(StubFrameProver),
        rig.registry.clone(),
        rig.clock.clone(),
    );
    super::shard_body_fetch(rig.ingest.clone(), judge)(header, number)
}

/// The requests root of a frame whose body nobody serves, which no archive can
/// rebuild from its header, or of one that carried no requests.
fn requests_root(withheld: bool) -> Vec<u8> {
    vec![if withheld { 0x77 } else { 0 }; 32]
}

/// The session's frame `frame` over `parent`, its body withheld, or empty and
/// held.
fn frame_of(rig: &Rig, frame: u64, parent: [u8; 32], withheld: bool) -> FrameHeader {
    let header = rig.certified_as(frame, 2, parent.to_vec(), |header| {
        header.requests_root = requests_root(withheld);
    });
    if !withheld {
        rig.admit_body(&header);
    }
    header
}

/// An archive whose session closes for a split, or for a membership successor,
/// asked for in GLOBAL frame 1.
fn closing_archive(split: bool) -> (Archive, handoff::Request) {
    let rig = Rig::new();
    let request = committed(&rig, 0, |state| closing(state, &rig, 1, split));
    (Archive::of(rig), request)
}

/// A GLOBAL frame authorizes a session and then carries its first header. The
/// state before the frame has no such session, so voters do not wait for the
/// body; execution accepts the header. The next frame does not wait for that
/// body either: the shard's next header brings it.
#[test]
fn a_session_authorized_in_the_same_frame_is_passed_over() {
    let _follow = FollowTip::from(0);
    for withheld in [true, false] {
        let (mut archive, request) = closing_archive(true);
        let submission = sealed(&archive.rig, &request, None);
        let filter = &request.targets[0].committee.filter;
        // The rig then signs and reads as the child session.
        archive.rig.session = successor(&archive.rig, &submission, filter);
        let header = frame_of(&archive.rig, 1, [0x33; 32], withheld);
        assert_eq!(
            voter_asks(&archive.rig, &header, 3),
            ShardBodyAsk::Refused,
            "same frame: a voter must not wait for the body"
        );
        let frame = archive.carrying(vec![seal_bundle(submission, &[]), single(header.clone())]);
        archive.execute(&frame);
        assert_eq!(
            (executed_tip(&archive.rig), archive.rig.height()),
            (Some(1), 0),
            "same frame: execution must accept the header"
        );
        assert!(
            archive.ready(),
            "same frame: withheld {withheld}: the next frame must not wait for the body"
        );
        assert_eq!(archive.rig.height(), 0, "same frame: passed over");
        if !withheld {
            let child = frame_of(&archive.rig, 2, named(&header), false);
            archive.publish(&[child]);
            archive.publish(&[]);
            assert_eq!(
                archive.rig.height(),
                2,
                "same frame: the next header must move the shard through both"
            );
        }
    }
}

/// A drain recorded a session's last frame, which asks no archive for its
/// body, and the seal closed the session at a higher view. A later GLOBAL
/// frame carries that frame's header: judged before execution it is refused,
/// so voters do not wait, and the next frame does not either.
#[test]
fn a_drained_last_frame_carried_later_is_passed_over() {
    let _follow = FollowTip::from(0);
    for withheld in [true, false] {
        let archive = Archive::of(Rig::new());
        let rig = &archive.rig;
        let header = frame_of(rig, 1, [0x33; 32], withheld);
        committed(rig, 2, |state| {
            let request = closing(state, rig, 1, false);
            let submission = sealed(rig, &request, Some(&header));
            // A drain records the frame's own view, the seal a higher one.
            let tip = Checkpoint {
                view: header.rank,
                ..submission.seal.checkpoint.clone()
            };
            handoff::record_session_tip(state, 2, &submission.seal.session, &tip).unwrap();
            assert!(
                handoff::apply_submission(state, 2, &submission).unwrap(),
                "setup: the session must seal"
            );
        });
        assert_eq!(
            voter_asks(rig, &header, 3),
            ShardBodyAsk::Refused,
            "drained: a voter must not wait for the body"
        );
        let carrying = archive.next(std::slice::from_ref(&header));
        let ready = (rig.hook)(&carrying);
        assert!(matches!(ready, Ok(true)), "drained: frame 3: {ready:?}");
        archive.store(&carrying);
        committed(rig, 3, |_| {});
        let ready = (rig.hook)(&rig.next_frame(&carrying, Vec::new()));
        assert!(
            matches!(ready, Ok(true)),
            "drained: withheld {withheld}: the next frame must not wait: {ready:?}"
        );
        assert_eq!(rig.height(), 0, "drained: passed over");
    }
}

/// A seal's drain asks no archive for its frames' bodies: the next GLOBAL
/// frame goes on without them.
#[test]
fn a_drained_frame_whose_body_is_missing_is_not_waited_for() {
    let _recording = Recording::start();
    let _follow = FollowTip::from(0);
    let (mut archive, request) = closing_archive(true);
    let last = frame_of(&archive.rig, 1, [0x33; 32], true);
    let submission = sealed(&archive.rig, &request, Some(&last));
    let frame = archive.carrying(vec![seal_bundle(submission, &[&last])]);
    archive.execute(&frame);
    assert_eq!(executed_tip(&archive.rig), Some(1), "setup: drained");
    assert!(
        archive.ready(),
        "drain: a drained frame's body must not be waited for"
    );
    assert_eq!(archive.rig.height(), 0);
}

/// A shard's last frame before a split, in the GLOBAL frame that also seals
/// its session at a higher view: no later header of the shard would bring it,
/// so the next GLOBAL frame moves the shard.
#[test]
fn the_last_frame_before_a_split_sealed_in_its_own_frame_is_followed() {
    let _recording = Recording::start();
    let _follow = FollowTip::from(0);
    let (mut archive, request) = closing_archive(true);
    let last = archive.rig.certified(1, 2);
    let submission = sealed(&archive.rig, &request, Some(&last));
    assert_eq!(
        voter_asks(&archive.rig, &last, 3),
        ShardBodyAsk::Asked,
        "last frame: voters asked for its body"
    );
    archive.rig.admit_body(&last);
    let frame = archive.carrying(vec![single(last), seal_bundle(submission.clone(), &[])]);
    archive.execute(&frame);
    let state = HypergraphState::new(archive.rig.crdt.clone());
    let child = &request.targets[0].committee.filter;
    assert!(
        handoff::head(&state, child).unwrap().is_some(),
        "setup: the frame must split the shard"
    );
    assert_eq!(archive.rig.height(), 0);
    archive.publish(&[]);
    assert_eq!(
        archive.rig.height(),
        1,
        "last frame: it must move the shard by the next GLOBAL frame"
    );
}

/// The same with the seal also draining that frame, on either side of its
/// header: whether the header or the drain executed it is not recorded, and a
/// drain asks nobody for the body, so it is passed over without a wait.
#[test]
fn a_last_frame_its_seal_also_drains_is_passed_over() {
    for header_first in [true, false] {
        let _recording = Recording::start();
        let _follow = FollowTip::from(0);
        let (mut archive, request) = closing_archive(true);
        let last = frame_of(&archive.rig, 1, [0x33; 32], true);
        let submission = sealed(&archive.rig, &request, Some(&last));
        let mut bundles = vec![seal_bundle(submission, &[&last]), single(last)];
        if header_first {
            bundles.reverse();
        }
        let frame = archive.carrying(bundles);
        archive.execute(&frame);
        assert_eq!(executed_tip(&archive.rig), Some(1), "setup: executed");
        assert!(
            archive.ready(),
            "drained: header first {header_first}: its body must not be waited for"
        );
        assert_eq!(archive.rig.height(), 0, "drained: passed over");
    }
}

/// An archive where a sealed and replaced session's seal can be carried again:
/// its successor, on the same shard, is the rig's session.
fn succeeded_archive(split_successor: bool) -> (Archive, CertificateSubmission) {
    let mut rig = Rig::new();
    let replayed = committed(&rig, 0, |state| {
        let request = closing(state, &rig, 1, false);
        let submission = sealed(&rig, &request, None);
        assert!(handoff::apply_submission(state, 2, &submission).unwrap());
        submission
    });
    let filter = rig.session.filter.clone();
    let state = HypergraphState::new(rig.crdt.clone());
    rig.session = handoff::head(&state, &filter).unwrap().unwrap();
    assert_eq!(rig.session.generation, 2, "setup: the successor");
    if split_successor {
        committed(&rig, 0, |state| closing(state, &rig, 2, true));
    }
    (Archive::of(rig), replayed)
}

/// A session's seal, carried again after its successor was authorized, beside
/// the successor's header: whether that frame authorized the successor is not
/// recorded, so the header is passed over without a wait, and the next one
/// brings its frame. Without the seal it moves the shard by the next frame.
#[test]
fn a_header_beside_its_sessions_repeated_seal_is_passed_over() {
    let _follow = FollowTip::from(0);
    for repeated in [true, false] {
        let (mut archive, seal) = succeeded_archive(false);
        let first = frame_of(&archive.rig, 1, [0x33; 32], false);
        let second = frame_of(&archive.rig, 2, named(&first), false);
        let mut bundles = vec![single(first)];
        if repeated {
            bundles.insert(0, seal_bundle(seal, &[]));
        }
        let frame = archive.carrying(bundles);
        archive.execute(&frame);
        assert_eq!(executed_tip(&archive.rig), Some(1), "setup: executed");
        archive.publish(&[second]);
        assert_eq!(
            archive.rig.height(),
            u64::from(!repeated),
            "repeated seal: {repeated}: the header beside it must be passed over"
        );
        archive.publish(&[]);
        assert_eq!(archive.rig.height(), 2, "repeated seal: brought later");
    }
}

/// The same repeated seal where the session closes for a split asked for in an
/// earlier GLOBAL frame: the session was the split's source then, so this frame
/// did not authorize it, and its last frame moves the shard.
#[test]
fn the_last_frame_before_a_split_beside_a_repeated_seal_is_followed() {
    let _follow = FollowTip::from(0);
    let (mut archive, seal) = succeeded_archive(true);
    let last = archive.rig.certified(1, 2);
    assert_eq!(voter_asks(&archive.rig, &last, 3), ShardBodyAsk::Asked);
    archive.rig.admit_body(&last);
    let frame = archive.carrying(vec![seal_bundle(seal, &[]), single(last)]);
    archive.execute(&frame);
    assert_eq!(executed_tip(&archive.rig), Some(1), "setup: executed");
    archive.publish(&[]);
    assert_eq!(
        archive.rig.height(),
        1,
        "split source: it must move the shard by the next GLOBAL frame"
    );
}

/// A session authorized and asked to split in one GLOBAL frame: the split does
/// not show that the session preceded the frame, so its header there is passed
/// over without a wait.
#[test]
fn a_session_authorized_and_split_in_one_frame_is_passed_over() {
    let _follow = FollowTip::from(0);
    let (mut archive, request) = closing_archive(true);
    let submission = sealed(&archive.rig, &request, None);
    let filter = &request.targets[0].committee.filter;
    archive.rig.session = successor(&archive.rig, &submission, filter);
    let header = frame_of(&archive.rig, 1, [0x33; 32], true);
    let frame = archive.carrying(vec![seal_bundle(submission, &[]), single(header)]);
    archive.execute(&frame);
    assert_eq!(executed_tip(&archive.rig), Some(1), "setup: executed");
    committed(&archive.rig, 3, |state| {
        closing(state, &archive.rig, 3, true)
    });
    assert!(
        archive.ready(),
        "split at once: the header's body must not be waited for"
    );
    assert_eq!(archive.rig.height(), 0);
}

/// A shard's last frame before a membership change, sealed at a higher view in
/// its own GLOBAL frame, its body missing. Every archive passes it over, and
/// the successor's first header, built on it, waits for the body and then
/// moves the shard through both.
#[test]
fn a_membership_change_leaves_its_last_frame_to_the_successor() {
    let _recording = Recording::start();
    let _follow = FollowTip::from(0);
    let claim = claim();
    let rig = Rig::on(hypergraph_base_domain().to_vec());
    let rigs = [rig.twin(), rig];
    let mut requests = Vec::new();
    let mut archives = rigs.map(|rig| {
        requests.push(committed(&rig, 0, |state| closing(state, &rig, 1, false)));
        Archive::citing(rig, &claim)
    });
    assert_eq!(requests[0], requests[1], "setup: one network");
    let last = claiming(&archives[0].rig, &claim, |_| {});
    let submission = sealed(&archives[0].rig, &requests[0], Some(&last));
    let frame = archives[0].carrying(vec![single(last.clone()), seal_bundle(submission, &[])]);
    for (index, archive) in archives.iter_mut().enumerate() {
        archive.execute(&frame);
        assert_eq!(executed_tip(&archive.rig), Some(1), "setup: executed");
        assert!(
            archive.ready(),
            "membership: archive {index} must not wait for the last frame's body"
        );
        assert_eq!(archive.rig.height(), 0, "membership: archive {index}");
        let state = HypergraphState::new(archive.rig.crdt.clone());
        let next = handoff::head(&state, &last.address).unwrap().unwrap();
        assert_eq!((next.generation, next.base_frame), (2, 1), "setup");
        archive.rig.session = next;
    }
    let successors = frame_of(&archives[0].rig, 2, [0x33; 32], false);
    let carrying = archives[0].next(std::slice::from_ref(&successors));
    for archive in &mut archives {
        archive.rig.admit_body(&successors);
        archive.execute(&carrying);
        assert_eq!(executed_tip(&archive.rig), Some(2), "setup: successor");
        assert!(!archive.ready(), "membership: now the body is waited for");
        archive.rig.admit_body_of(&last, vec![claim.body.clone()]);
        let need = quil_engine::leader_provider::ShardBodyNeed::for_vote(&successors);
        let held = quil_engine::archive_ingest::lock_ingest(archive.rig.ingest.get().unwrap())
            .held_bodies();
        assert_eq!(
            held.held_for_vote(&need),
            Some(2),
            "membership: a voter must count the successor's header as held"
        );
        archive.publish(&[]);
        assert_eq!(
            (archive.rig.height(), archive.shard_root().as_str()),
            (2, ROOT),
            "membership: the successor's header must move the shard through both"
        );
    }
}

/// An archive whose shard's session was sealed at its last frame, 1, in GLOBAL
/// frame 3, which passed that frame over, holding the bodies of it and of the
/// successor's frames 2 through `top`, none carried yet. Returns the headers
/// of frames 1 through `top`.
fn passed_over_below(claim: &Claim, top: u64) -> (Archive, Vec<FrameHeader>) {
    let rig = Rig::on(hypergraph_base_domain().to_vec());
    let request = committed(&rig, 0, |state| closing(state, &rig, 1, false));
    let mut archive = Archive::citing(rig, claim);
    let last = claiming(&archive.rig, claim, |_| {});
    let submission = sealed(&archive.rig, &request, Some(&last));
    let frame = archive.carrying(vec![single(last.clone()), seal_bundle(submission, &[])]);
    archive.execute(&frame);
    assert!(archive.ready(), "setup: the last frame is passed over");
    assert_eq!(archive.rig.height(), 0, "setup: and moved nothing");
    let state = HypergraphState::new(archive.rig.crdt.clone());
    archive.rig.session = handoff::head(&state, &last.address).unwrap().unwrap();
    assert_eq!(archive.rig.session.base_frame, 1, "setup: the successor");
    archive.rig.admit_body_of(&last, vec![claim.body.clone()]);
    let mut headers = vec![last];
    for number in 2..=top {
        let parent = named(headers.last().unwrap());
        headers.push(frame_of(&archive.rig, number, parent, false));
    }
    (archive, headers)
}

/// What a leader, and a voter, count as held for `header`.
fn counted(archive: &Archive, header: &FrameHeader) -> (Option<u64>, Option<u64>) {
    let held =
        quil_engine::archive_ingest::lock_ingest(archive.rig.ingest.get().unwrap()).held_bodies();
    let mut need = quil_engine::leader_provider::ShardBodyNeed::for_vote(header);
    let voter = held.held_for_vote(&need);
    need.vote = false;
    (held.frames_held_for(&need), voter)
}

/// The successor's frames that no GLOBAL frame carried, one or two of them,
/// lie between the passed over frame and the first header carried: that header
/// moves the shard through all of them, the passed over one included.
#[test]
fn a_header_above_the_successors_first_frame_brings_the_passed_over_one() {
    let _recording = Recording::start();
    let _follow = FollowTip::from(0);
    let claim = claim();
    let mut moved = Vec::new();
    for top in [3, 4] {
        let (mut archive, headers) = passed_over_below(&claim, top);
        archive.publish(&headers[top as usize - 1..]);
        assert_eq!(executed_tip(&archive.rig), Some(top), "setup: executed");
        let ready = archive.ready();
        moved.push((ready, archive.rig.height(), archive.shard_root()));
    }
    assert_eq!(
        moved,
        [(true, 3, ROOT.to_string()), (true, 4, ROOT.to_string())],
        "ingest: the header must move the shard through every frame below it"
    );
}

/// A leader counts the same headers as held, before any GLOBAL frame carries
/// them.
#[test]
fn a_leader_counts_a_header_above_the_successors_first_frame() {
    let _recording = Recording::start();
    let _follow = FollowTip::from(0);
    let claim = claim();
    let held = [3, 4].map(|top| {
        let (archive, headers) = passed_over_below(&claim, top);
        counted(&archive, headers.last().unwrap()).0
    });
    assert_eq!(
        held,
        [Some(3), Some(4)],
        "leader: every body below the header is held"
    );
}

/// And so does a voter.
#[test]
fn a_voter_counts_a_header_above_the_successors_first_frame() {
    let _recording = Recording::start();
    let _follow = FollowTip::from(0);
    let claim = claim();
    let held = [3, 4].map(|top| {
        let (archive, headers) = passed_over_below(&claim, top);
        counted(&archive, headers.last().unwrap()).1
    });
    assert_eq!(
        held,
        [Some(3), Some(4)],
        "voter: every body below the header is held"
    );
}

/// Unscheduled, and below the follow executed tip frame, a session's genesis
/// names the frame its predecessor sealed too, whether the header or a buffered
/// copy names it: leader and voter count the header, and sequenced ingest takes
/// the frames below it, so no archive waits where another votes.
#[test]
fn below_the_frame_a_genesis_parent_names_the_sealed_frame() {
    let _recording = Recording::start();
    let claim = claim();
    let mut found = Vec::new();
    for (frame, top) in [(None, 2), (None, 3), (Some(10), 3)] {
        let _follow = FollowTip::from(0);
        let (archive, headers) = passed_over_below(&claim, top);
        set_frame(frame);
        let header = headers.last().unwrap();
        let counted = counted(&archive, header);
        let ready = (archive.rig.hook)(&archive.next(std::slice::from_ref(header))).unwrap();
        found.push((counted, ready, archive.rig.height()));
    }
    let taken = |top| ((Some(top), Some(top)), true, top);
    assert_eq!(
        found,
        [taken(2), taken(3), taken(3)],
        "below: leader, voter and ingest must read a genesis parent alike"
    );
}

/// The successor's first frame, dropped for another one a GLOBAL frame carried
/// before the follow executed tip frame: from that frame on, a header built on
/// the dropped one has it taken back from memory, nobody asked for it, and the
/// shard moves through it.
#[test]
fn a_frame_dropped_before_is_taken_back() {
    let _recording = Recording::start();
    let _follow = FollowTip::from(0);
    let claim = claim();
    let (mut archive, headers) = passed_over_below(&claim, 3);
    let carrying = archive.next(&headers[2..]);
    let other = frame_of(&archive.rig, 2, [0x33; 32], true);
    set_frame(None);
    let carried_other = archive.next(std::slice::from_ref(&other));
    assert!(
        !(archive.rig.hook)(&carried_other).unwrap(),
        "setup: dropped"
    );
    set_frame(Some(0));
    archive.execute(&carrying);
    let mut asked = archive.rig.gap_requests();
    let ready = archive.ready();
    assert_eq!(
        (ready, archive.rig.height(), archive.shard_root().as_str()),
        (true, 3, ROOT),
        "dropped: the genuine frame must be taken back and move the shard"
    );
    assert!(asked.try_recv().is_err(), "dropped: and nobody asked");
}

/// The end of a GLOBAL frame's wait is told once, with its duration, and only
/// when the wait itself was logged.
#[test]
fn the_end_of_a_logged_wait_is_told_once() {
    use std::time::Instant;
    let now = Instant::now();
    let mut told = Vec::new();
    for wait in [None, Some((5, now, None)), Some((4, now, Some(now)))] {
        let mut wait = wait;
        told.push(super::ended_wait(&mut wait, 5).is_some());
        assert!(wait.is_none(), "wait: over");
    }
    let mut wait = Some((5, now, Some(now)));
    told.extend([0; 2].map(|_| super::ended_wait(&mut wait, 5).is_some()));
    assert_eq!(told, [false, false, false, true, false], "wait: told once");
}

/// Bound fee votes and allow the fence they bring from the first frame, on
/// this thread until dropped.
struct FeeFence;

impl FeeFence {
    fn start() -> Self {
        quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(Some(0));
        handoff::set_early_fence_frame_for_thread(Some(0));
        Self
    }
}

impl Drop for FeeFence {
    fn drop(&mut self) {
        quil_execution::fee_vote::set_fee_vote_bound_frame_for_thread(None);
        handoff::set_early_fence_frame_for_thread(None);
    }
}

/// The session's frame `frame` voting `vote`, its body empty and held.
fn voting(rig: &Rig, frame: u64, vote: u32) -> FrameHeader {
    let header = rig.certified_as(frame, 2, vec![0x33; 32], |header| {
        header.fee_multiplier_vote = vote as _;
    });
    rig.admit_body(&header);
    header
}

/// A header that fences its session, then that session's certified next frame,
/// which execution refuses: the shard does not move through it, and the frame
/// of that number it stores is the successor's.
#[test]
fn a_frame_refused_behind_its_sessions_fence_is_not_followed() {
    let _fence = FeeFence::start();
    let _follow = FollowTip::from(0);
    let mut archive = Archive::of(Rig::new());
    let refused = voting(&archive.rig, 1, 100);
    archive.publish(&[voting(&archive.rig, 2, 0), refused.clone()]);
    assert_eq!(executed_tip(&archive.rig), None, "setup: both refused");
    let state = HypergraphState::new(archive.rig.crdt.clone());
    archive.rig.session = handoff::head(&state, &refused.address).unwrap().unwrap();
    assert_eq!(archive.rig.session.generation, 2, "setup: fenced");
    archive.publish(&[]);
    assert_eq!(
        archive.rig.height(),
        0,
        "fence: a refused frame must not move the shard"
    );
    let valid = voting(&archive.rig, 1, 100);
    archive.publish(std::slice::from_ref(&valid));
    archive.publish(&[]);
    assert_eq!(archive.rig.height(), 1, "fence: the successor's moves it");
    let stored = archive
        .rig
        .clock
        .get_shard_clock_frame_header(&valid.address, 1)
        .unwrap();
    assert_eq!(
        named(&stored),
        named(&valid),
        "fence: the stored frame must be the successor's"
    );
}

/// A frame before which the successor is not authorized: its header there,
/// alone or in one bundle with the header that authorizes it, is refused.
fn refuses_a_successors_header(
    case: &str,
    mut archives: [Archive; 2],
    frame_before: u64,
    fencing: Option<FrameHeader>,
) {
    let shard = archives[0].rig.session.filter.clone();
    for archive in &mut archives {
        while archive.parent.header.as_ref().unwrap().frame_number < frame_before {
            archive.publish(&[]);
        }
    }
    let [archive, twin] = &mut archives;
    let fencing: Vec<_> = fencing.into_iter().collect();
    twin.publish(&fencing);
    let state = HypergraphState::new(twin.rig.crdt.clone());
    let next = handoff::head(&state, &shard).unwrap().unwrap();
    assert_ne!(next, archive.rig.session, "setup: {case}: a successor");
    archive.rig.session = next.clone();
    let first = next.base_frame + 1;
    let header = archive
        .rig
        .certified_as(first, frame_before, vec![0x33; 32], |header| {
            header.requests_root = requests_root(true);
            header.fee_multiplier_vote = 100;
        });
    twin.rig.session = next;
    twin.publish(std::slice::from_ref(&header));
    assert_eq!(
        executed_tip(&twin.rig),
        Some(first),
        "setup: {case}: the frame after the authorizing one accepts the header"
    );
    let mut bundle = MessageBundle::default();
    for header in fencing.into_iter().chain([header]) {
        bundle.requests.extend(single(header).requests);
    }
    let frame = archive.carrying(vec![bundle]);
    archive.execute(&frame);
    assert_eq!(
        executed_tip(&archive.rig),
        None,
        "creation: {case}: execution must refuse a header of a session its own frame authorizes"
    );
    assert!(archive.ready(), "creation: {case}: and nothing waits");
}

/// Apart from a seal, only a header's own execution authorizes a session, so
/// no header of a session it authorizes is executed in the same GLOBAL frame:
/// by a fee vote's fence here, by the session pass below. A new way to
/// authorize one breaks what [`super::follow_executed_header`] rests on, and
/// must fail here.
#[test]
fn a_session_a_fee_fence_authorizes_has_no_header_in_its_frame() {
    let _fence = FeeFence::start();
    let _follow = FollowTip::from(0);
    let rig = Rig::new();
    let archives = [rig.twin(), rig].map(Archive::of);
    let fencing = voting(&archives[0].rig, 1, 0);
    refuses_a_successors_header("fee fence", archives, 2, Some(fencing));
}

/// `rigs` with their shard registered, their session closing for a membership
/// change asked for in GLOBAL frame 1, and session passes on. The policy and
/// the epoch length are the process's: these tests need one of their own.
fn passing(seal: bool) -> [Archive; 2] {
    use quil_types::{
        consensus::{set_committee_handoff_policy, CommitteeHandoffPolicy, LegacyHistory},
        store::{KvDb, ShardInfo, ShardsStore},
    };
    let rig = Rig::new();
    let archives = [rig.twin(), rig].map(|rig| {
        let filter = &rig.session.filter;
        let mut shard_key =
            quil_hypergraph::addressing::get_bloom_filter_indices(filter, 256, 3).to_vec();
        shard_key.extend_from_slice(filter);
        let txn = rig.db.new_batch(false).unwrap();
        quil_store::RocksShardsStore::new(rig.db.inner())
            .put_app_shard(
                txn.as_ref(),
                &ShardInfo {
                    shard_key,
                    prefix: vec![],
                    size: vec![],
                    data_shards: 0,
                    commitment: vec![],
                },
            )
            .unwrap();
        txn.commit().unwrap();
        committed(&rig, 0, |state| {
            let request = closing(state, &rig, 1, false);
            if seal {
                let submission = sealed(&rig, &request, None);
                assert!(
                    !handoff::apply_submission(state, 2, &submission).unwrap(),
                    "setup: the pass authorizes the successor"
                );
            }
        });
        Archive::of(rig)
    });
    set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
        activation_frame: 0,
        chain_id: archives[0].rig.session.chain_id,
        legacy_history: LegacyHistory::Migrate,
        membership_boundary_frame: 0,
        first_session_boundary_frame: 0,
    }));
    archives
}

/// See [`a_session_a_fee_fence_authorizes_has_no_header_in_its_frame`]: the
/// pass that authorizes a sealed session's successor.
#[test]
fn a_session_the_session_pass_authorizes_has_no_header_in_its_frame() {
    let _follow = FollowTip::from(0);
    handoff::set_seal_successor_eligibility_frame_for_thread(Some(0));
    let archives = passing(true);
    refuses_a_successors_header(
        "session pass",
        archives,
        handoff::schedule::SESSION_PASS_FRAMES - 1,
        None,
    );
    handoff::set_seal_successor_eligibility_frame_for_thread(None);
    quil_types::consensus::set_committee_handoff_policy(None);
}

/// See [`a_session_a_fee_fence_authorizes_has_no_header_in_its_frame`]: the
/// pass that fences a session that never sealed.
#[test]
fn a_session_a_stalled_fence_authorizes_has_no_header_in_its_frame() {
    const PASS: u64 = handoff::schedule::SESSION_PASS_FRAMES;
    let _follow = FollowTip::from(0);
    let archives = passing(false);
    let epoch = quil_types::consensus::epoch_length_frames();
    quil_types::consensus::set_epoch_length_frames(PASS);
    let due = handoff::schedule::fence_due_frame(1);
    refuses_a_successors_header(
        "stalled fence",
        archives,
        due.next_multiple_of(PASS) - 1,
        None,
    );
    quil_types::consensus::set_epoch_length_frames(epoch);
    quil_types::consensus::set_committee_handoff_policy(None);
}
