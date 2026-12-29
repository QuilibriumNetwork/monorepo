//! Applying a frame's prover operations repeats validation's checks on the
//! state the frame has built so far, whether one bundle carries them or two.
use super::*;
use quil_execution::global_intrinsic::addressed_signature::AddressedSignature;
use quil_execution::global_intrinsic::prover_filter_ops::{ProverLeave, ProverPause};
use quil_execution::global_intrinsic::prover_ops::{ProverConfirm, ProverReject};
use quil_execution::global_intrinsic::{conversions, materialize};
use quil_execution::global_schema::{read_field, write_field, GLOBAL_INTRINSIC_ADDRESS};
use quil_execution::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
use quil_types::consensus::{epoch_start_frame, set_staged_state_recheck_epoch_for_thread};
use quil_types::proto::global::message_request::Request;
use quil_types::store::RequestStatus;

const EPOCH: u64 = 10;
const ALLOCATION: &str = "allocation:ProverAllocation";
/// The shards of the prover under test and of its sibling, which no grid
/// registers.
const SHARD: [u8; 32] = [0x35; 32];
const SIBLING_SHARD: [u8; 32] = [0x36; 32];
const ACTIVE: u8 = 1;
const PAUSED: u8 = 2;
const LEAVING: u8 = 3;

fn applied_at() -> u64 {
    epoch_start_frame(EPOCH) + 10
}

/// A frame of the epoch before [`applied_at`]'s.
fn left_at() -> u64 {
    epoch_start_frame(EPOCH - 1) + 10
}

fn key(n: u8) -> Vec<u8> {
    vec![n; quil_crypto::FALCON_PUBLIC_KEY_LEN]
}

fn signed_by(n: u8) -> Option<AddressedSignature> {
    Some(AddressedSignature {
        signature: vec![0xab; AddressedSignature::SIG_LEN_SINGLE],
        address: materialize::prover_address_from_pubkey(&key(n))
            .unwrap()
            .to_vec(),
    })
}

/// Prover 1's operation before its reject in these tests.
#[derive(Clone, Copy)]
enum First {
    Confirm,
    Leave,
}

fn first(op: First) -> Request {
    let filters = vec![SHARD.to_vec()];
    match op {
        First::Confirm => Request::Confirm(conversions::prover_confirm_to_proto(&ProverConfirm {
            filter: Vec::new(),
            frame_number: applied_at(),
            public_key_signature_bls48581: signed_by(1),
            filters,
            leaf_roots: Vec::new(),
            release: None,
        })),
        First::Leave => Request::Leave(conversions::prover_leave_to_proto(&ProverLeave {
            filters,
            frame_number: applied_at(),
            public_key_signature_bls48581: signed_by(1),
        })),
    }
}

fn reject() -> Request {
    Request::Reject(conversions::prover_reject_to_proto(&ProverReject {
        filter: Vec::new(),
        frame_number: applied_at(),
        public_key_signature_bls48581: signed_by(1),
        filters: vec![SHARD.to_vec()],
    }))
}

/// Prover 2's pause of its own allocation.
fn sibling() -> Request {
    Request::Pause(conversions::prover_pause_to_proto(&ProverPause {
        filter: SIBLING_SHARD.to_vec(),
        frame_number: applied_at(),
        public_key_signature_bls48581: signed_by(2),
    }))
}

fn bundle(requests: Vec<Request>) -> quil_types::proto::global::MessageBundle {
    quil_types::proto::global::MessageBundle {
        requests: requests
            .into_iter()
            .map(|request| quil_types::proto::global::MessageRequest {
                request: Some(request),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

/// Seed `public_key` as an active prover on `filter` with `fields` of its
/// allocation set besides.
fn seat(
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    public_key: &[u8],
    filter: &[u8],
    fields: &[(&str, &[u8])],
) {
    crate::genesis::seed_active_prover_on_filter(crdt, public_key, 1000, 0, filter).unwrap();
    let state = HypergraphState::new(crdt.clone());
    let adds = vertex_adds_discriminator().unwrap();
    let at = materialize::allocation_address(public_key, filter).unwrap();
    let blob = state
        .get(&GLOBAL_INTRINSIC_ADDRESS, &at, &adds)
        .unwrap()
        .unwrap();
    let mut tree = quil_execution::prover_registry::rebuild_vertex_tree_from_blob(&blob);
    for (name, value) in fields {
        write_field(&mut tree, ALLOCATION, name, value).unwrap();
    }
    let blob = quil_execution::prover_registry::vertex_tree_to_blob(&tree);
    state
        .set(&GLOBAL_INTRINSIC_ADDRESS, &at, &adds, 0, blob)
        .unwrap();
    state.commit().unwrap();
}

/// What the frame left: prover 1's status, leave frame and leave confirm
/// frame, and prover 2's status.
type Left = (u8, u64, u64, u8);

/// Execute `op`, prover 1's reject and prover 2's pause in one frame with
/// the recheck active from `recheck`: in one bundle, or, with `split`, the
/// reject in a second bundle, each of the two also carrying a shard header.
fn execute(op: First, split: bool, recheck: u64) -> Left {
    let shard = quil_crypto::FalconSigner::generate();
    let current = 1_000_000u64.to_be_bytes();
    let fixture = Fixture::open_with_keys(
        Arc::new(quil_store::RocksDb::open_in_memory().unwrap()),
        Some(|crdt: &Arc<quil_hypergraph::HypergraphCrdt>| {
            seat(
                crdt,
                shard.public_key(),
                &REWARDED_APP,
                &[("Epoch", &current)],
            );
            let (location, value) = app_data(1);
            crdt.add_vertex(&location, &value).unwrap();
            let epoch = EPOCH.to_be_bytes();
            let left = left_at().to_be_bytes();
            match op {
                First::Confirm => seat(
                    crdt,
                    &key(1),
                    &SHARD,
                    &[("Status", &[LEAVING]), ("LeaveFrameNumber", &left)],
                ),
                First::Leave => seat(crdt, &key(1), &SHARD, &[("Epoch", &epoch)]),
            }
            seat(crdt, &key(2), &SIBLING_SHARD, &[("Epoch", &current)]);
            crdt.commit(0).unwrap();
        }),
        Arc::new(crate::test_support::AcceptAllKeyManager),
    );
    install_header_deps(&fixture);
    let number = applied_at();
    fixture.advance_checkpoint(number - 1);
    let mut input = state_frame(
        &fixture.source,
        number,
        41,
        digest_from_identity([0x11; 32]),
    );
    input.requests = if split {
        let header = with_shard_header(input.clone(), &shard)
            .requests
            .remove(0)
            .requests
            .remove(0)
            .request
            .unwrap();
        vec![
            bundle(vec![header.clone(), first(op)]),
            bundle(vec![header, reject(), sibling()]),
        ]
    } else {
        vec![bundle(vec![first(op), reject(), sibling()])]
    };
    body_root(&mut input);

    set_staged_state_recheck_epoch_for_thread(Some(recheck));
    fixture.source.materialize(&input).unwrap();
    set_staged_state_recheck_epoch_for_thread(None);

    let outcomes = fixture
        .clock
        .get_global_clock_frame_outcomes(number)
        .unwrap();
    assert_eq!(outcomes.len(), input.requests.len());
    for outcome in &outcomes {
        assert!(
            !matches!(
                outcome.status,
                RequestStatus::Rejected | RequestStatus::Skipped
            ),
            "validation takes every bundle: {}",
            outcome.error
        );
    }
    let state = HypergraphState::new(fixture.source.hypergraph.clone());
    let field = |n: u8, filter: &[u8], name: &str| {
        let at = materialize::allocation_address(&key(n), filter).unwrap();
        let blob = state
            .get(
                &GLOBAL_INTRINSIC_ADDRESS,
                &at,
                &vertex_adds_discriminator().unwrap(),
            )
            .unwrap()
            .unwrap();
        let tree = quil_execution::prover_registry::rebuild_vertex_tree_from_blob(&blob);
        read_field(&tree, ALLOCATION, name).unwrap_or_default()
    };
    let frame = |name: &str| {
        <[u8; 8]>::try_from(field(1, &SHARD, name).as_slice()).map_or(0, u64::from_be_bytes)
    };
    (
        field(1, &SHARD, "Status")[0],
        frame("LeaveFrameNumber"),
        frame("LeaveConfirmFrameNumber"),
        field(2, &SIBLING_SHARD, "Status")[0],
    )
}

#[test]
fn a_reject_repeats_the_timing_check_behind_its_bundles_operations() {
    assert_eq!(
        execute(First::Confirm, false, EPOCH),
        (LEAVING, left_at(), applied_at(), PAUSED),
        "a reject behind a confirm in one bundle is checked on the bundle's state"
    );
    assert_eq!(
        execute(First::Leave, false, EPOCH),
        (LEAVING, applied_at(), 0, PAUSED),
        "a reject behind a leave in one bundle is checked on the bundle's state"
    );
}

#[test]
fn a_reject_repeats_the_timing_check_behind_its_frames_earlier_bundle() {
    assert_eq!(
        execute(First::Confirm, true, EPOCH),
        (LEAVING, left_at(), applied_at(), PAUSED),
        "a reject behind another bundle's confirm is checked on the frame's state"
    );
    assert_eq!(
        execute(First::Leave, true, EPOCH),
        (LEAVING, applied_at(), 0, PAUSED),
        "a reject behind another bundle's leave is checked on the frame's state"
    );
}

/// Before the recheck epoch the same frames leave what they always did.
#[test]
fn before_the_recheck_epoch_a_reject_applies_as_validated() {
    for recheck in [EPOCH + 1, u64::MAX] {
        for split in [false, true] {
            assert_eq!(
                execute(First::Confirm, split, recheck),
                (ACTIVE, left_at(), applied_at(), PAUSED),
                "before the recheck epoch a reject behind a confirm applies (split {split})"
            );
            assert_eq!(
                execute(First::Leave, split, recheck),
                (ACTIVE, applied_at(), 0, PAUSED),
                "before the recheck epoch a reject behind a leave applies (split {split})"
            );
        }
    }
}
