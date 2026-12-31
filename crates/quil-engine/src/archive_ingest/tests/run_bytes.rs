//! What the run above a gap-fetched frame holds in memory.

use super::*;
use crate::frame_validator::MAX_REPLAY_CHAIN_BYTES;
use crate::test_alloc::{peak_by, retained_by};
use prost::Message as _;
use quil_types::proto::global::{
    message_request::Request, MessageBundle, MessageRequest, StorageAttestation, StorageOpening,
};

pub(super) const MIB: isize = 1 << 20;

/// The headers of `count` frames from frame 10 up, each naming the one below
/// as its parent under a valid output and the root of no requests, none with a
/// certificate.
pub(super) fn linked_headers(filter: &[u8], count: u64) -> Vec<FrameHeader> {
    let rho = quil_crypto::porep::derive_storage_beacon(0, &[]);
    let mut parent = vec![0; 32];
    (10..10 + count)
        .map(|number| {
            let mut h = FrameHeader {
                address: filter.to_vec(),
                frame_number: number,
                rank: number,
                state_roots: vec![vec![0; 32]; 4],
                parent_selector: parent.clone(),
                requests_root: vec![0; 32],
                ..Default::default()
            };
            h.output = quil_crypto::porep::deterministic_app_frame_output(
                &h.parent_selector,
                &h.requests_root,
                &h.state_roots,
                &rho,
                h.frame_number,
                h.rank,
                &h.prover,
                h.difficulty,
                h.fee_multiplier_vote,
                h.timestamp,
                &h.storage_attestation_root,
                quil_execution::global_intrinsic::frame_header::fee_total_from_bytes(&h.fee_total),
                &h.settlements,
                &h.accumulator,
                &h.spends,
            );
            parent = frame_identity(&h).unwrap().to_vec();
            h
        })
        .collect()
}

/// A frame body of `openings` storage openings, each of 1,025 empty path
/// commitments (two bytes each encoded, a `Vec` each decoded), padded to at
/// most `wire` encoded bytes; without requests when `wire` is 0. The padding
/// is spread over 64 requests: the frame bound counts a second copy of the
/// longest field.
pub(super) fn encoded_body(openings: usize, wire: usize) -> Vec<u8> {
    let body = |padding: usize| {
        let padded = MessageBundle {
            requests: vec![
                MessageRequest {
                    request: Some(Request::CommitteeHandoff(vec![0x5f; padding / 64])),
                    ..Default::default()
                };
                64
            ],
            timestamp: 0,
        };
        AppShardFrame {
            header: None,
            requests: if wire == 0 { vec![] } else { vec![padded] },
            storage_attestation: Some(StorageAttestation {
                openings: vec![
                    StorageOpening {
                        path_commits: vec![Vec::new(); 1025],
                        ..Default::default()
                    };
                    openings
                ],
            }),
        }
        .encode_to_vec()
    };
    // Room for the header and the longer length prefixes.
    body(wire.saturating_sub(body(0).len() + 1024))
}

struct Measured {
    shape: &'static str,
    /// Frames handed over, children asked for, and the error.
    frames: usize,
    fetches: u64,
    error: String,
    /// The encoded size of a frame, and the heap its decode takes.
    wire: usize,
    frame: isize,
    /// The most heap the run took, and what it handed over.
    peak: isize,
    held: isize,
    first_whole: bool,
}

/// Follow a run of uncertified frames, each with `body`, served without end.
fn follow(shape: &'static str, body: Vec<u8>) -> Measured {
    let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
    let headers = linked_headers(&filter, 2 + MAX_LINKED_RUN as u64);
    let frame = |number: u64| {
        let mut frame = AppShardFrame::decode(body.as_slice()).unwrap();
        frame.header = Some(headers[(number - 10) as usize].clone());
        frame
    };
    let encoded = frame(10).encode_to_vec();
    let wire = encoded.len();
    let admitted = crate::frame_bound::check_frame(&encoded);
    assert!(
        admitted.is_ok(),
        "{shape}: a peer can send it: {admitted:?}"
    );
    drop(encoded);
    let (_, heap) = peak_by(|| frame(10));

    let validator = fixture().0.validator();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let fetches = std::cell::Cell::new(0);
    let fetch = |number: u64| {
        fetches.set(fetches.get() + 1);
        let frame = frame(number);
        async move { Some(frame) }
    };
    let (((run, prepared), held), peak) = peak_by(|| {
        retained_by(|| runtime.block_on(prepare_gap_fetched(&validator, frame(10), fetch)))
    });
    Measured {
        shape,
        frames: run.len(),
        fetches: fetches.get(),
        error: prepared.unwrap_err().to_string(),
        wire,
        frame: heap,
        peak,
        held,
        first_whole: run[0] == frame(10),
    }
}

/// The frames above a gap-fetched frame are kept within a budget of decoded
/// bytes, and the frame asked for is kept whatever its size. They were
/// bounded by count only, 32 frames of up to 64 MiB decoded each, and one
/// peer serving linked frames without a certificate made an archive hold
/// them all, in each of its concurrent gap fetches.
#[test]
fn an_uncertified_run_holds_its_budget_and_the_frame_asked_for() {
    let measured = [
        follow("1 MiB encoded", encoded_body(8, 1 << 20)),
        follow("small encoded, large decoded", encoded_body(100, 0)),
        follow("largest", encoded_body(696, (32 << 20) - 5)),
    ];
    for m in &measured {
        eprintln!(
            "{}: {} frames held of {} fetched, {} B encoded and {:.1} MiB decoded a frame, \
             peak {:.1} MiB, held {:.1} MiB, {}",
            m.shape,
            m.frames,
            m.fetches + 1,
            m.wire,
            m.frame as f64 / MIB as f64,
            m.peak as f64 / MIB as f64,
            m.held as f64 / MIB as f64,
            m.error,
        );
    }
    let budget = MAX_REPLAY_CHAIN_BYTES as isize;
    for m in &measured {
        let shape = m.shape;
        assert!(m.first_whole, "{shape}: the frame asked for is kept whole");
        assert_eq!(m.fetches, MAX_LINKED_RUN as u64, "{shape}: followed on");
        assert!(
            m.error.contains("no certified descendant within 32 frames"),
            "{shape}: {}",
            m.error
        );
        assert!(
            m.held <= budget + m.frame + MIB,
            "{shape}: the run holds {} bytes, past its budget and the frame asked for",
            m.held
        );
        // The frame asked for, the child at hand, and the encoding that
        // counts it, made only when it can fit.
        let counting = (m.wire as isize).min(budget);
        assert!(
            m.peak <= budget + 2 * m.frame + counting + MIB,
            "{shape}: the run took {} bytes, past its budget, two frames and a count",
            m.peak
        );
    }
}

/// A run within the budget is handed over whole, whether or not it reaches a
/// certified frame.
#[tokio::test]
async fn a_run_within_its_budget_is_handed_over_whole() {
    let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
    let frames: Vec<AppShardFrame> = linked_headers(&filter, 4)
        .into_iter()
        .map(|header| AppShardFrame {
            header: Some(header),
            ..AppShardFrame::decode(encoded_body(2, 4096).as_slice()).unwrap()
        })
        .collect();
    let validator = fixture().0.validator();
    let fetch = |number: u64| {
        let frame = frames.get((number - 10) as usize).cloned();
        async move { frame }
    };
    let (run, prepared) = prepare_gap_fetched(&validator, frames[0].clone(), fetch).await;
    assert_eq!(run, frames);
    let error = prepared.unwrap_err().to_string();
    assert!(
        error.contains("certified descendant unavailable: frame 14 not fetched"),
        "{error}"
    );
}

/// The frames of a run from frame 10 up, with `bodies`.
fn run_with(bodies: &[Vec<u8>]) -> Vec<AppShardFrame> {
    let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
    linked_headers(&filter, bodies.len() as u64)
        .into_iter()
        .zip(bodies)
        .map(|(header, body)| AppShardFrame {
            header: Some(header),
            ..AppShardFrame::decode(body.as_slice()).unwrap()
        })
        .collect()
}

/// A frame that fits what is left of the budget is kept, and the run followed
/// from it, though one below it did not fit.
#[tokio::test]
async fn a_frame_that_fits_after_a_dropped_one_is_kept() {
    // About 9 MiB decoded: each opening's commitments take 2,048 slots.
    let (large, small) = (encoded_body(200, 0), encoded_body(2, 0));
    let frames = run_with(&[small.clone(), large.clone(), large, small]);
    let validator = fixture().0.validator();
    let fetched = std::cell::RefCell::new(Vec::new());
    let fetch = |number: u64| {
        fetched.borrow_mut().push(number);
        let frame = frames.get((number - 10) as usize).cloned();
        async move { frame }
    };
    let (run, prepared) = prepare_gap_fetched(&validator, frames[0].clone(), fetch).await;
    let numbers: Vec<u64> = run
        .iter()
        .map(|frame| frame.header.as_ref().unwrap().frame_number)
        .collect();
    assert_eq!(numbers, vec![10, 11, 13], "frame 12 alone does not fit");
    assert!(run.iter().all(|frame| frames.contains(frame)));
    assert_eq!(*fetched.borrow(), vec![11, 12, 13, 14]);
    let error = prepared.unwrap_err().to_string();
    assert!(error.contains("frame 14 not fetched"), "{error}");
    crate::off_runtime::checks::assert_off_the_runtime(1);
}

/// A header is as large as the peer that serves it makes it. Past the budget
/// the headers of a run are not kept either: one is in memory at a time, next
/// to what the budget kept.
#[test]
fn one_header_of_a_dropped_frame_is_in_memory_at_a_time() {
    // About 13 MiB decoded, so that no header below fits after it.
    let (kept, small) = (encoded_body(280, 0), encoded_body(2, 0));
    let mut frames = run_with(&[
        small.clone(),
        kept,
        small.clone(),
        small.clone(),
        small.clone(),
        small,
    ]);
    let heavy = 12 << 20;
    for frame in &mut frames[2..] {
        // The output does not bind it.
        frame.header.as_mut().unwrap().storage_attestation = vec![0x5f; heavy];
        let admitted = crate::frame_bound::check_frame(&frame.encode_to_vec());
        assert!(admitted.is_ok(), "a peer can send it: {admitted:?}");
    }
    let validator = fixture().0.validator();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let fetch = |number: u64| {
        let frame = frames.get((number - 10) as usize).cloned();
        async move { frame }
    };
    let ((run, prepared), peak) =
        peak_by(|| runtime.block_on(prepare_gap_fetched(&validator, frames[0].clone(), fetch)));
    let error = prepared.unwrap_err().to_string();
    assert!(error.contains("frame 16 not fetched"), "{error}");
    assert!(
        peak <= MAX_REPLAY_CHAIN_BYTES as isize + heavy as isize + 2 * MIB,
        "the run took {peak} bytes, past its budget and one header"
    );
    assert_eq!(run, frames[..2], "the frames that fit are handed over");
}
