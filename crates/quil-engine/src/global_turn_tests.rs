//! One turn's line over a frame of known content: every field's value, and
//! that what the node did not see is left out.

use super::*;
use crate::frame_materializer::tests::logged;
use quil_types::proto::{
    global::{FrameHeader, GlobalFrameHeader, MessageBundle, MessageRequest},
    token::TokenOperation,
};

const VIEW: u64 = 9;
const LEADER: [u8; 32] = [8; 32];

fn shield(version: u8) -> Request {
    let mut bytes = vec![0; 100];
    bytes[..4].copy_from_slice(&0x0516u32.to_be_bytes());
    bytes[4..12].copy_from_slice(b"QCT3SH\0\x02");
    bytes[11] = version;
    Request::TokenOperation(TokenOperation {
        canonical_bytes: bytes,
    })
}

/// Frame 7 with two shard headers, three storage proofs of 60 bytes in all,
/// one shield batch and one single shielded coin, in two bundles.
fn frame() -> GlobalFrame {
    let bundle = |requests: Vec<Request>| MessageBundle {
        requests: requests
            .into_iter()
            .map(|request| MessageRequest {
                request: Some(request),
                ..Default::default()
            })
            .collect(),
        timestamp: 1,
    };
    GlobalFrame {
        header: Some(GlobalFrameHeader {
            frame_number: 7,
            rank: VIEW,
            prover: LEADER.to_vec(),
            ..Default::default()
        }),
        requests: vec![
            bundle(vec![
                Request::Shard(FrameHeader::default()),
                Request::StorageEpochProof(vec![1; 10]),
                shield(3),
            ]),
            bundle(vec![
                Request::StorageEpochProof(vec![2; 20]),
                Request::Shard(FrameHeader::default()),
                shield(2),
                Request::StorageEpochProof(vec![3; 30]),
            ]),
        ],
    }
}

/// The `name=value` fields of the line logged for [`frame`].
fn fields(turn: Turn, local: &[u8], publication: Publication) -> Vec<String> {
    let line = TurnLine::of(&frame(), turn, local, publication).unwrap();
    let text = logged(|| line.log("GLOBAL frame published atomically"));
    assert!(text.contains("INFO"), "{text}");
    assert!(text.contains("GLOBAL frame published atomically"), "{text}");
    text.split_whitespace()
        .filter(|word| word.contains('='))
        .map(str::to_owned)
        .collect()
}

fn assert_fields(fields: &[String], want: &[&str]) {
    for want in want {
        assert!(
            fields.iter().any(|field| field == want),
            "WRONG-FIELD: no {want} in {fields:?}"
        );
    }
}

fn assert_absent(fields: &[String], names: &[&str]) {
    for name in names {
        let written = fields
            .iter()
            .find(|field| field.split('=').next() == Some(name));
        assert!(
            written.is_none(),
            "WRITTEN-UNKNOWN: {name} in {written:?}, which this node did not see"
        );
    }
}

fn published() -> Publication {
    Publication {
        processed: Some(5),
        skipped: Some(2),
        times: PublicationTimes {
            execute_ms: Some(950),
            publish_ms: Some(130),
            reward_ms: Some(310),
        },
    }
}

/// The first vote and the first certificate count, in any number.
fn vote(turns: &GlobalTurns) {
    let first = Instant::now();
    for (quorum, after) in [(false, 0), (false, 200), (true, 700), (true, 900)] {
        turns.votes(VIEW, quorum, first + Duration::from_millis(after));
    }
}

#[test]
fn a_leaders_line_names_every_stage_and_the_frames_content() {
    let turns = GlobalTurns::default();
    turns.proposed(
        VIEW,
        Duration::from_millis(1500),
        Some(Duration::from_millis(1100)),
        Instant::now(),
    );
    vote(&turns);
    turns.certified(VIEW, 4321);
    let fields = fields(turns.take(VIEW), &[], published());
    assert_fields(
        &fields,
        &[
            "frame=7",
            "view=9",
            "role=\"leader\"",
            "headers=2",
            "bytes=4321",
            "storage_proofs=3",
            "storage_proof_bytes=60",
            "shield_batches=1",
            "processed=5",
            "skipped=2",
            "build_ms=400",
            "vdf_ms=1100",
            "quorum_ms=700",
            "execute_ms=950",
            "reward_ms=310",
            "publish_ms=130",
        ],
    );
    assert_eq!(fields.len(), 16, "no other field: {fields:?}");
}

#[test]
fn a_voters_line_has_no_build_or_header_proof_time() {
    let turns = GlobalTurns::default();
    turns.voting(VIEW, Instant::now());
    vote(&turns);
    let fields = fields(turns.take(VIEW), &[7; 32], published());
    assert_fields(&fields, &["role=\"voter\"", "quorum_ms=700"]);
    assert_absent(&fields, &["build_ms", "vdf_ms", "bytes"]);
}

/// A node that restarted since, executing the canonical record in place: it
/// knows the frame, and that the frame is its own by the address in it.
#[test]
fn what_the_node_did_not_see_is_absent_not_zero() {
    let unseen = [
        "bytes",
        "processed",
        "skipped",
        "build_ms",
        "vdf_ms",
        "quorum_ms",
        "execute_ms",
        "reward_ms",
        "publish_ms",
    ];
    let stranger = fields(Turn::default(), &[7; 32], Publication::default());
    assert_absent(&stranger, &unseen);
    assert_absent(&stranger, &["role"]);
    assert_fields(&stranger, &["frame=7", "headers=2", "storage_proofs=3"]);
    let own = fields(Turn::default(), &LEADER, Publication::default());
    assert_absent(&own, &unseen);
    assert_fields(&own, &["role=\"leader\""]);
}

/// Consensus reports a view's votes and certificate again from its journal
/// after a restart, moments apart.
#[test]
fn replayed_votes_give_no_time_to_quorum() {
    let turns = GlobalTurns::default();
    vote(&turns);
    let fields = fields(turns.take(VIEW), &LEADER, published());
    assert_absent(&fields, &["quorum_ms"]);
}

#[test]
fn a_certificate_without_an_earlier_vote_gives_no_time_to_quorum() {
    let now = Instant::now();
    let turns = GlobalTurns::default();
    turns.voting(VIEW, now);
    turns.votes(VIEW, true, now);
    turns.votes(VIEW, false, now + Duration::from_millis(5));
    assert_eq!(turns.take(VIEW).quorum_ms(), None);
}

/// A member may vote before this node had its turn, even in the view before.
/// The span then counts from this node's turn, as if that vote had come with
/// it; a first vote after the turn is where it starts.
#[test]
fn an_early_vote_does_not_move_the_time_to_quorum() {
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    for leads in [false, true] {
        for (first_vote, want) in [(0, 700), (5000, 700), (5200, 500)] {
            let turns = GlobalTurns::default();
            turns.votes(VIEW, false, at(first_vote));
            if leads {
                turns.proposed(VIEW, Duration::from_millis(100), None, at(5000));
            } else {
                turns.voting(VIEW, at(5000));
            }
            turns.votes(VIEW, false, at(5300));
            turns.votes(VIEW, true, at(5700));
            assert_eq!(
                turns.take(VIEW).quorum_ms(),
                Some(want),
                "MOVED-START: first vote at {first_vote}, this node's turn at 5000, \
                 leads: {leads}"
            );
        }
    }
}

/// A deferred vote is asked for again, after other members voted.
#[test]
fn a_node_asked_again_to_vote_counts_from_the_first_time() {
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let turns = GlobalTurns::default();
    turns.voting(VIEW, at(0));
    turns.votes(VIEW, false, at(100));
    turns.voting(VIEW, at(400));
    turns.votes(VIEW, true, at(700));
    assert_eq!(
        turns.take(VIEW).quorum_ms(),
        Some(600),
        "RESTARTED-SPAN: a repeated question moved the start"
    );
}

#[test]
fn a_published_view_forgets_it_and_the_earlier_ones() {
    let turns = GlobalTurns::default();
    for view in [7, 8, 9, 10] {
        turns.certified(view, view as usize);
    }
    assert_eq!(turns.take(9).bytes, Some(9));
    assert_eq!(turns.lock().keys().copied().collect::<Vec<_>>(), [10]);
    for view in 0..2 * MAX_VIEWS as u64 {
        turns.voting(100 + view, Instant::now());
    }
    assert_eq!(
        turns.lock().len(),
        MAX_VIEWS,
        "bounded without a publication"
    );
    assert!(
        turns.take(99 + 2 * MAX_VIEWS as u64).voting,
        "the newest stay"
    );
}

/// A proposal may prove its header several times; each counts, and none of an
/// earlier proposal does.
#[test]
fn header_proofs_of_one_proposal_add_up() {
    note_proof(Duration::from_millis(9));
    start_proofs();
    assert_eq!(take_proofs(), None);
    note_proof(Duration::from_millis(20));
    note_proof(Duration::from_millis(30));
    assert_eq!(take_proofs(), Some(Duration::from_millis(50)));
    assert_eq!(take_proofs(), None);
}
