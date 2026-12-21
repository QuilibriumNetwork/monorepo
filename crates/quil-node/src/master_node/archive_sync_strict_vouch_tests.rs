//! The strict vouch frame. Below it an archive's shard state, and the world
//! size a GLOBAL frame records and voters compare, are those of a build
//! without the rule; from it on a header execution refuses moves nothing, and
//! every hold ends. Built on the reproducers' rig.

use std::sync::Arc;

use quil_consensus::leader_provider::LeaderProvider as _;
use quil_engine::global_finalization::{FinalizationStep, GlobalFinalizationPipeline};
use quil_execution::{
    global_intrinsic::handoff, hypergraph_intrinsic::hypergraph_base_domain,
    hypergraph_state::HypergraphState,
};
use quil_types::{
    proto::global::{FrameHeader, GlobalFrame, MessageBundle},
    store::ClockStore,
};

use super::{
    fh_r1_tests::{single, Rig, StubFrameProver},
    fh_r2_tests::{executed_tip, malformed_report, named, report, reporting, StrictVouch},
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

    /// The next GLOBAL frame, carrying `headers`.
    fn next(&self, headers: &[FrameHeader]) -> GlobalFrame {
        self.rig
            .next_frame(&self.parent, headers.iter().cloned().map(single).collect())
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
    handoff::set_strict_vouch_frame_for_thread(frame);
}

/// Unscheduled, and in the last frame below the strict vouch frame, a header
/// execution refuses moves its shard as on the release base: the same world
/// size and shard root. The constants were read on that base.
#[test]
fn below_the_frame_the_recorded_size_and_root_are_the_base_ones() {
    let claim = claim();
    for frame in [None, Some(4)] {
        let _strict = StrictVouch;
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
            "below: strict vouch frame {frame:?}: GLOBAL frame 3 must record what the base records"
        );
    }
}

/// From the strict vouch frame itself the same header moves nothing, and the
/// valid one of its number leaves the shard as the base's does.
#[test]
fn from_the_frame_a_refused_header_records_nothing() {
    let _strict = StrictVouch::from(3);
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
        (0, size, root),
        "boundary: the strict vouch frame itself must refuse the header"
    );
    let valid = claiming(&archive.rig, &claim, |_| {});
    archive.rig.admit_body_of(&valid, vec![claim.body.clone()]);
    archive.publish(&[valid]);
    assert_eq!(archive.rig.height(), 1, "the valid header moves the shard");
    assert_eq!(archive.shard_root(), ROOT);
}

/// Two archives execute the same GLOBAL frames. With the rule in one of them
/// only, they record different world sizes, so each refuses the other's next
/// proposal; with one strict vouch frame in both they agree.
#[test]
fn two_builds_disagree_on_the_size_without_the_frame() {
    let _strict = StrictVouch;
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
        assert_eq!(one, other, "two builds: one strict vouch frame, one size");
    }
}

/// A hold starts at the strict vouch frame: the frame before it moves the
/// shard through a report that equivocates, as the base does.
#[test]
fn a_hold_starts_at_the_frame() {
    for (frame, height) in [(5, 2), (4, 1)] {
        let _strict = StrictVouch::from(frame);
        let mut archive = Archive::of(Rig::new());
        let first = reporting(&archive.rig, 1, &[0x33; 32], report(0x11, 5, 1));
        let other = reporting(&archive.rig, 2, &named(&first), report(0x11, 5, 2));
        archive.publish(&[first]);
        archive.publish(&[other]);
        assert_eq!(
            executed_tip(&archive.rig),
            Some(1),
            "setup: execution refuses the equivocating report"
        );
        assert_eq!(
            archive.rig.height(),
            height,
            "boundary: a hold at GLOBAL frame 4 with strict vouch frame {frame}"
        );
        archive.publish(&[]);
        assert_eq!(
            archive.rig.height(),
            height,
            "and the next frame moves nothing"
        );
    }
}

/// An archive whose GLOBAL frame 4 held shard frame 3 and then accepted it:
/// the shard is at frame 2, every body through 3 held.
fn holding_an_accepted_header() -> Archive {
    holding_an_accepted_header_behind(&[])
}

/// The same, with `others` before the shard's headers in GLOBAL frame 4.
fn holding_an_accepted_header_behind(others: &[FrameHeader]) -> Archive {
    let mut archive = Archive::of(Rig::new());
    let first = reporting(&archive.rig, 1, &[0x33; 32], report(0x11, 5, 1));
    let second = reporting(&archive.rig, 2, &named(&first), report(0x11, 6, 2));
    let stale = reporting(&archive.rig, 3, &named(&second), report(0x11, 5, 3));
    archive.publish(&[first]);
    archive.publish(&[others, &[second, stale]].concat());
    assert_eq!(
        (executed_tip(&archive.rig), archive.rig.height()),
        (Some(3), 2),
        "setup: GLOBAL accepted frame 3 and the shard waits at frame 2"
    );
    archive
}

/// A seal's drain takes the session's tip past a held header, and the sealed
/// shard may never have another: the hold ends with the next GLOBAL frame.
#[test]
fn a_hold_ends_when_a_seal_takes_the_tip_past_it() {
    use handoff::{CertificateSubmission, DesiredCommittee};
    use quil_cw_consensus::handoff::{Checkpoint, Seal};
    let _strict = StrictVouch::from(0);
    let archive = holding_an_accepted_header();
    let rig = &archive.rig;
    let state = HypergraphState::new(rig.crdt.clone());
    let request = handoff::schedule(
        &state,
        3,
        vec![rig.session.filter.clone()],
        vec![DesiredCommittee {
            filter: rig.session.filter.clone(),
            members: rig.session.members.clone(),
        }],
    )
    .unwrap();
    let seal = Seal {
        request: request.id().unwrap(),
        session: rig.session.id().unwrap(),
        view: 12,
        checkpoint: Checkpoint {
            frame: 4,
            view: 9,
            digest: [0x44; 32],
            state_roots: [[1; 32]; 4],
            history_root: [0; 32],
        },
    };
    let certificate = rig.certify_seal(&seal);
    handoff::record_session_tip(&state, 4, &seal.session, &seal.checkpoint).unwrap();
    assert!(
        handoff::apply_submission(&state, 4, &CertificateSubmission { seal, certificate }).unwrap(),
        "setup: the session must seal"
    );
    state.commit().unwrap();
    state.abort();
    rig.crdt
        .commit_with_global_cursor(4, &quil_store::encoding::global_materialized_cursor_key())
        .unwrap();
    assert_eq!(executed_tip(rig), Some(4), "setup: the tip passed frame 3");
    assert_eq!(rig.height(), 2, "the shard holds at frame 2 meanwhile");
    let ready = (rig.hook)(&archive.next(&[]));
    assert!(
        matches!(ready, Ok(true)),
        "seal: nothing to wait for: {ready:?}"
    );
    assert_eq!(
        rig.height(),
        3,
        "seal: a held header the tip has passed must move the shard by the next GLOBAL frame"
    );
}

/// A header with no session has no record of its acceptance to end a hold by,
/// so it is never held: its shard moves as below the strict vouch frame.
#[test]
fn a_header_without_a_session_is_never_held() {
    let _strict = StrictVouch::from(0);
    let mut archive = Archive::of(Rig::legacy());
    let first = reporting(&archive.rig, 1, &[0x33; 32], report(0x11, 5, 1));
    let other = reporting(&archive.rig, 2, &named(&first), report(0x11, 5, 2));
    archive.publish(&[first, other]);
    assert_eq!(
        archive.rig.height(),
        2,
        "legacy: a header no hold can end for must not be held"
    );
}

/// An archive that took its state from a peer lacks older GLOBAL records. A
/// held header whose anchor is one of them is waited for, the record is asked
/// for, and the hold ends once it is back.
#[test]
fn a_hold_waits_for_an_anchor_a_state_jump_skipped() {
    let _strict = StrictVouch::from(0);
    let archive = holding_an_accepted_header();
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
        "jump: the missing anchor of a held header must be waited for: {ready:?}"
    );
    assert_eq!(rig.height(), 2, "the shard holds at frame 2 meanwhile");
    assert_eq!(
        rig.wanted.lock().unwrap().needed,
        [2],
        "jump: the missing anchor must be asked for"
    );
    archive.store(&anchor);
    let ready = (rig.hook)(&next);
    assert!(matches!(ready, Ok(true)), "jump: the wait ends: {ready:?}");
    assert_eq!(rig.height(), 3, "jump: and the held header moves the shard");
}

/// A header whose address is shorter than any shard's, which GLOBAL execution
/// skips, in the frame that holds another shard's header. Reading its
/// certificate fails the same way on every retry, so it must cost only
/// itself: the next GLOBAL frame publishes and the held header moves its shard.
#[test]
fn a_header_with_a_short_address_does_not_stop_the_release() {
    let _strict = StrictVouch::from(0);
    let short = Rig::legacy().certified_as(1, 2, vec![0x33; 32], |header| {
        header.address = vec![0x68; 8];
        header.accumulator = report(0x11, 5, 1);
    });
    let mut archive = holding_an_accepted_header_behind(&[short]);
    let next = archive.next(&[]);
    let ready = (archive.rig.hook)(&next);
    assert!(
        matches!(ready, Ok(true)),
        "short address: the header must not stop the release: {ready:?}"
    );
    assert_eq!(
        archive.rig.height(),
        3,
        "short address: the held header of the other shard must be released"
    );
    archive.execute(&next);
}

/// A store that cannot read a held header's session says nothing about the
/// header: the pass stops, the hold stays, and the retry ends it.
#[test]
fn a_store_read_error_stops_the_release_until_the_retry() {
    let _strict = StrictVouch::from(0);
    let archive = holding_an_accepted_header();
    let rig = &archive.rig;
    let id = rig.session.id().unwrap();
    let tip = handoff::session_tip(&HypergraphState::new(rig.crdt.clone()), &id)
        .unwrap()
        .unwrap();
    let (store, hook) = on_failing_store(rig, 4, Some(&tip));
    let next = archive.next(&[]);
    store.fail_vertex_reads(Some("adds"));
    for _ in 0..2 {
        let ready = hook(&next);
        assert!(
            matches!(&ready, Err(error) if error.is_execution_unavailable()),
            "store: an unreadable session must stop the pass: {ready:?}"
        );
        assert_eq!(
            rig.height(),
            2,
            "store: the shard holds at frame 2 meanwhile"
        );
    }
    store.fail_vertex_reads(None);
    let ready = hook(&next);
    assert!(
        matches!(ready, Ok(true)),
        "store: the retry ends it: {ready:?}"
    );
    assert_eq!(
        rig.height(),
        3,
        "store: and the held header moves the shard"
    );
}

/// The hook of `rig`, over a copy of its session, and of the session's tip
/// `tip`, committed at GLOBAL frame `frame` in a store whose reads can be
/// made to fail.
fn on_failing_store(
    rig: &Rig,
    frame: u64,
    tip: Option<&quil_cw_consensus::handoff::Checkpoint>,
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
    if let Some(tip) = tip {
        handoff::record_session_tip(&state, frame, &rig.session.id().unwrap(), tip).unwrap();
    }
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

/// A seal of the rig's session whose drain carries `drained`.
fn sealing(rig: &Rig, drained: &FrameHeader) -> MessageBundle {
    use quil_cw_consensus::handoff::{Checkpoint, Seal};
    use quil_execution::global_intrinsic::conversions;
    use quil_types::proto::global::{message_request::Request, MessageRequest};
    let seal = handoff::SealSubmission {
        submission: handoff::CertificateSubmission {
            seal: Seal {
                request: [1; 32],
                session: rig.session.id().unwrap(),
                view: 9,
                checkpoint: Checkpoint {
                    frame: 1,
                    view: 5,
                    digest: [0x33; 32],
                    state_roots: [[0x40; 32]; 4],
                    history_root: [0x44; 32],
                },
            },
            certificate: vec![1],
        },
        drain: vec![conversions::frame_header_from_proto(drained)
            .to_canonical_bytes()
            .unwrap()],
    };
    MessageBundle {
        requests: vec![MessageRequest {
            request: Some(Request::CommitteeHandoff(
                seal.to_canonical_bytes().unwrap(),
            )),
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// A store read that fails while a frame's reports are read says nothing of
/// the report it was for, and a later report of the same application, after
/// a shard header's or a seal's drained one, is judged against that one: the
/// pass stops, and the retry holds the later report execution refuses.
#[test]
fn a_store_read_error_reading_a_report_stops_the_pass() {
    use quil_execution::token_intrinsic::global_accumulator;
    let _strict = StrictVouch::from(0);
    for drained in [false, true] {
        let case = if drained { "drain" } else { "shard" };
        let archive = Archive::of(Rig::new());
        let rig = &archive.rig;
        let next = if drained {
            let first = rig.certified_as(1, 2, vec![0x33; 32], |header| {
                header.accumulator = report(0x11, 5, 1);
            });
            let other = reporting(rig, 1, &[0x33; 32], report(0x11, 5, 2));
            rig.next_frame(&archive.parent, vec![sealing(rig, &first), single(other)])
        } else {
            let first = reporting(rig, 1, &[0x33; 32], report(0x11, 5, 1));
            let other = reporting(rig, 2, &named(&first), report(0x11, 5, 2));
            archive.next(&[first, other])
        };
        let (store, hook) = on_failing_store(rig, 2, None);
        // Only a frame's reports read the root history; the first of them
        // reads it first.
        let (_, application, _) =
            global_accumulator::verify_report(&rig.session.filter, &report(0x11, 5, 1))
                .unwrap()
                .unwrap();
        let history = global_accumulator::root_history_address(&application).unwrap();
        let mut failed = false;
        store.fail_vertex_reads_where(Some(Box::new(move |key: &[u8]| {
            let fail = !failed && key.ends_with(&history);
            failed |= fail;
            fail
        })));
        let ready = hook(&next);
        assert!(
            matches!(&ready, Err(error) if error.is_execution_unavailable()),
            "{case}: a report read that fails must stop the pass: {ready:?}"
        );
        assert_eq!(rig.height(), 0, "{case}: nothing moves meanwhile");
        let ready = hook(&next);
        assert!(
            matches!(ready, Ok(true)),
            "{case}: the retry goes on: {ready:?}"
        );
        assert_eq!(
            rig.height(),
            u64::from(!drained),
            "{case}: the retry must hold the report contradicting the earlier one"
        );
    }
}

/// A tip record that does not decode is this store's corruption, and this
/// archive's execution refuses the session's headers on it: the release
/// skips the held header, and the frame goes on rather than failing on every
/// retry until the store is repaired.
#[test]
fn an_undecodable_tip_does_not_stop_the_release() {
    let _strict = StrictVouch::from(0);
    let archive = holding_an_accepted_header();
    let rig = &archive.rig;
    let id = rig.session.id().unwrap();
    let state = HypergraphState::new(rig.crdt.clone());
    handoff::write_session_tip_bytes(&state, 4, &id, &[0xff; 3]).unwrap();
    state.commit().unwrap();
    state.abort();
    rig.crdt
        .commit_with_global_cursor(4, &quil_store::encoding::global_materialized_cursor_key())
        .unwrap();
    let tip = handoff::session_tip(&HypergraphState::new(rig.crdt.clone()), &id);
    assert!(
        tip.is_err_and(|error| !error.is_execution_unavailable()),
        "setup: the tip must not decode"
    );
    let ready = (rig.hook)(&archive.next(&[]));
    assert!(
        matches!(ready, Ok(true)),
        "tip: an undecodable tip must not stop the release: {ready:?}"
    );
    assert_eq!(
        rig.height(),
        2,
        "tip: the held header must stay unmaterialized"
    );
}
