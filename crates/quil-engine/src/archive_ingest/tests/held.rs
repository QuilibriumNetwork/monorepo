//! The frames without a certificate an archive holds: what they take, and
//! what one a peer made up keeps it from asking for.

use super::run_bytes::{encoded_body, linked_headers, MIB};
use super::*;
use crate::test_alloc::retained_by;
use prost::Message as _;

type Asked = tokio::sync::mpsc::Receiver<(Vec<u8>, u64)>;

/// The frame numbers asked for since the last call, ascending.
fn asks(asked: &mut Asked) -> Vec<u64> {
    let mut numbers: Vec<u64> = std::iter::from_fn(|| asked.try_recv().ok())
        .map(|(_, number)| number)
        .collect();
    numbers.sort_unstable();
    numbers
}

/// `frame` with another output: as valid to a check that needs no
/// signature, and linked to by none of the shard's frames.
fn made_up(frame: &AppShardFrame) -> AppShardFrame {
    let mut frame = frame.clone();
    frame.header.as_mut().unwrap().output = vec![0xee; 32];
    frame
}

/// Let `ingest` ask again for every frame it asked for, as once its retry
/// interval passed.
pub(crate) fn forget_asks(ingest: &mut ArchiveAppShardIngest) {
    ingest.requested.clear();
}

/// The numbers of `frames` of `address` that `ingest` holds without a
/// certificate.
pub(crate) fn held_of(
    ingest: &ArchiveAppShardIngest,
    address: &[u8],
    frames: RangeInclusive<u64>,
) -> Vec<u64> {
    frames
        .filter(|&number| ingest.is_held(address, number))
        .collect()
}

/// Large frames without a certificate, which any peer can make up, are held
/// within a budget of decoded bytes per shard and over all shards, the
/// nearest to the cursor first. They were bounded by count only: 32 of up to
/// 64 MiB in each shard.
#[tokio::test(flavor = "multi_thread")]
async fn frames_without_a_certificate_are_held_within_a_budget_of_decoded_bytes() {
    let (ingest, _) = fixture();
    let verifier = ingest.verifier();
    let ingest = std::sync::Mutex::new(ingest.sequenced());
    // About 23 MiB decoded: three fit a shard's budget, eleven that of all.
    let body = encoded_body(500, 0);
    let shards: Vec<Vec<u8>> = (1..=5).map(|shard| vec![shard; 32]).collect();
    let mut total = 0;
    for shard in &shards {
        let headers = linked_headers(shard, 4);
        let ((), bytes) = retained_by(|| {
            for header in headers {
                let mut frame = AppShardFrame::decode(body.as_slice()).unwrap();
                frame.header = Some(header);
                admit_fetched(&ingest, &verifier, shard, vec![frame]);
            }
        });
        assert!(
            bytes <= 81 * MIB,
            "one shard's held frames take {bytes} bytes, past its budget"
        );
        total += bytes;
        assert!(
            total <= 257 * MIB,
            "the held frames of all shards take {total} bytes, past their budget"
        );
    }
    let ingest = ingest.into_inner().unwrap();
    for shard in &shards {
        let held = held_of(&ingest, shard, 10..=13);
        assert!(!held.is_empty(), "each shard keeps a frame");
        let nearest: Vec<u64> = (10..).take(held.len()).collect();
        assert_eq!(held, nearest, "the nearest frames are kept");
    }
}

/// A made-up frame held at the next height kept the shard's own from being
/// asked for, though the frame buffered above it does not link to it. The
/// shard's own is asked for, and taken.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_frame_the_buffered_one_above_does_not_link_to_is_asked_for() {
    let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
    let frames = chain(&filter, 3);
    let (tx, mut asked) = tokio::sync::mpsc::channel(8);
    let mut ingest = fixture().0.with_gap_fetch(tx);
    ingest.admit(&filter, frames[0].clone(), true);
    ingest.admit(&filter, made_up(&frames[1]), false);
    ingest.admit(&filter, frames[2].clone(), true);
    ingest.retry_pending();
    assert_eq!(ingest.materialized_height(&filter).unwrap(), 1);
    assert_eq!(asks(&mut asked), vec![2], "frame 2 is asked for");
    ingest.admit(&filter, frames[1].clone(), false);
    ingest.retry_pending();
    assert_eq!(ingest.materialized_height(&filter).unwrap(), 3);
}

/// While a GLOBAL frame waits, a frame held without a certificate is asked
/// for with the frames above it: if it was made up, none of them links to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_frame_a_global_frame_waits_for_is_asked_for() {
    let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
    let frames = chain(&filter, 3);
    let (tx, mut asked) = tokio::sync::mpsc::channel(8);
    let mut ingest = fixture().0.sequenced().with_gap_fetch(tx);
    ingest.admit(&filter, frames[0].clone(), true);
    ingest.admit(&filter, made_up(&frames[1]), false);
    assert!(!ingest.materialize_through(&filter, 3).unwrap());
    assert_eq!(
        asks(&mut asked),
        vec![2, 3],
        "the GLOBAL frame waits for both"
    );
}

/// A body check asks for the last frame a header needs though one is held
/// without a certificate, since no ask above it can show that one made up.
/// Below the last, the frame above is asked for instead.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_frame_at_the_end_of_a_body_check_is_asked_for() {
    let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
    let frames = chain(&filter, 3);
    let (tx, mut asked) = tokio::sync::mpsc::channel(8);
    let mut ingest = fixture().0.sequenced().with_prefetch(tx);
    ingest.admit(&filter, frames[0].clone(), true);
    ingest.admit(&filter, made_up(&frames[1]), false);
    assert!(!ingest.holds_bodies_through(&filter, 2, false).unwrap());
    assert_eq!(asks(&mut asked), vec![2], "the last frame is asked for");
    forget_asks(&mut ingest);
    assert!(!ingest.holds_bodies_through(&filter, 3, false).unwrap());
    assert_eq!(asks(&mut asked), vec![3], "only the last frame is");
}

/// A frame held as the one GLOBAL committed is the shard's own, so it is not
/// asked for; one held below it that it does not link to is.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_frame_the_committed_one_above_does_not_link_to_is_asked_for() {
    let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
    let frames = chain(&filter, 3);
    let sealed = frame_identity(frames[2].header.as_ref().unwrap()).unwrap();
    let (tx, mut asked) = tokio::sync::mpsc::channel(8);
    let mut ingest = fixture_over(sealed_global(&filter, 3, sealed), None)
        .sequenced()
        .with_prefetch(tx);
    ingest.admit(&filter, frames[0].clone(), true);
    ingest.admit(&filter, made_up(&frames[1]), false);
    ingest.admit(&filter, frames[2].clone(), false);
    assert!(!ingest.holds_bodies_through(&filter, 3, false).unwrap());
    assert_eq!(
        asks(&mut asked),
        vec![2],
        "only the frame the committed one does not link to is asked for"
    );
}
