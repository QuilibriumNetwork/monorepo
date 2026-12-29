//! What an archive does with a certified header whose chain names another
//! frame, where GLOBAL committed one, than the committed frame: which side
//! answers, how long, and what ends a wait. A session's certificate does not
//! compare the parent a header names with the session's executed tip, so the
//! answer is the voters' and the ingest's. The follow executed tip frame is
//! unscheduled, as on mainnet, unless a test sets it.

use std::sync::{Arc, Mutex};

use quil_engine::archive_ingest::ArchiveAppShardIngest;

use super::*;

/// Steps of the pipeline a wait is watched through: far past the attempts the
/// rig's pipeline counts before it hands a frame to the legacy materializer.
/// A wait on a committed copy reads no clock, so none has to pass.
const STEPS: usize = 64;

/// Frames held above the cursor from which the voters' record no longer has
/// the lowest one by one: the buffer, the copies remembered past it, and one.
const PAST_THE_RECORD: u64 = 128 + 256 + 1;

/// The archive's executed tip and its shard's height.
type At = (Option<u64>, u64);

fn at(archive: &Archive) -> At {
    (executed_tip(&archive.rig), archive.rig.height())
}

/// Offer `frame`, the next one, and step until it publishes; false when it
/// still waits after [`STEPS`] steps.
fn publishes(archive: &mut Archive, frame: &GlobalFrame) -> bool {
    let number = frame.header.as_ref().unwrap().frame_number;
    assert!(archive.pipeline.offer(frame.clone()));
    for _ in 0..STEPS {
        match archive.pipeline.step(number) {
            FinalizationStep::Published { .. } => {
                archive.parent = frame.clone();
                return true;
            }
            FinalizationStep::Retry(_) => {}
            step => panic!("GLOBAL frame {number} must publish or wait: {step:?}"),
        }
    }
    false
}

/// Another frame `number` over `parent` than the one [`frame_of`] makes, by
/// the same session, held by nobody.
fn other_of(rig: &Rig, number: u64, parent: [u8; 32]) -> FrameHeader {
    rig.certified_as(number, 2, parent.to_vec(), |header| header.timestamp += 1)
}

/// An archive whose shard and executed tip are at frame 2, which `edit` may
/// change before it is certified, and the headers of that frame and of
/// another frame 2 over the same frame 1.
fn at_two(edit: impl FnOnce(&mut FrameHeader)) -> (Archive, FrameHeader, FrameHeader) {
    let mut archive = Archive::of(Rig::new());
    let first = frame_of(&archive.rig, 1, [0x33; 32], false);
    let second = archive.rig.certified_as(2, 2, named(&first).to_vec(), edit);
    archive.rig.admit_body(&second);
    let other = other_of(&archive.rig, 2, named(&first));
    archive.publish(&[first]);
    archive.publish(std::slice::from_ref(&second));
    (archive, second, other)
}

/// The archive's ingest and hook as its next process builds them, holding no
/// body yet. The pipeline keeps the hook it was built with, as its executor
/// takes one only, so a test runs the new hook itself.
fn reopen(archive: &mut Archive) {
    let rig = &mut archive.rig;
    let ingest = ArchiveAppShardIngest::new(
        rig.registry.clone(),
        Arc::new(quil_crypto::FalconKeyConstructor),
        Arc::new(StubFrameProver),
        rig.manager.clone(),
        Arc::new(quil_tries::ShaInclusionProver),
        rig.crdt.clone(),
        rig.clock.clone(),
    )
    .sequenced();
    let cell = super::super::AppIngestCell::default();
    assert!(cell.set(Arc::new(Mutex::new(ingest))).is_ok());
    rig.hook = super::super::sequenced_ingest_hook(
        cell.clone(),
        rig.crdt.clone(),
        Arc::new(StubFrameProver),
        rig.registry.clone(),
        rig.clock.clone(),
        rig.wanted.clone(),
    );
    rig.ingest = cell;
}

/// A header over another frame 2 than the committed one: the leader does not
/// count it as held and a voter declines it. Were the GLOBAL frame finalized
/// all the same, its execution would wait without a bound, and a restarted
/// ingest that holds the body again would wait too. The committed frame's own
/// child publishes.
#[test]
fn a_header_over_another_frame_than_the_committed_one_is_declined() {
    let (mut archive, second, _) = at_two(|_| {});
    let child = frame_of(&archive.rig, 3, named(&second), false);
    let counts = counted(&archive, &child);
    let frame = archive.next(std::slice::from_ref(&child));
    let published = publishes(&mut archive, &frame);
    assert_eq!(
        (counts, published, at(&archive)),
        ((Some(1), Some(1)), true, (Some(3), 3)),
        "control: the committed frame's child must publish"
    );

    let (mut archive, _, other) = at_two(|_| {});
    let child = frame_of(&archive.rig, 3, named(&other), false);
    assert_eq!(
        counted(&archive, &child),
        (None, None),
        "neither a leader nor a voter may count the header as held"
    );
    assert_eq!(
        voter_asks(&archive.rig, &child, 5),
        ShardBodyAsk::OtherFrame { frame: 3 },
        "a voter must decline it as another frame"
    );
    let frame = archive.next(std::slice::from_ref(&child));
    let first = publishes(&mut archive, &frame);
    reopen(&mut archive);
    archive.rig.admit_body(&child);
    let reopened = (0..STEPS).any(|_| (archive.rig.hook)(&frame).unwrap());
    assert_eq!(
        (first, reopened, at(&archive)),
        (false, false, (Some(2), 2)),
        "finalized, the frame waits, also after a restart"
    );
}

/// The headers of frames 3 through `top` over `parent`, each held.
fn chain_over(archive: &Archive, parent: &FrameHeader, top: u64) -> Vec<FrameHeader> {
    let mut chain: Vec<FrameHeader> = Vec::new();
    for number in 3..=top {
        let parent = named(chain.last().unwrap_or(parent));
        chain.push(frame_of(&archive.rig, number, parent, false));
    }
    chain
}

/// The same chain held further above the cursor than the voters remember its
/// frames one by one: neither a leader nor a voter counts its header, as at
/// one frame less. Finalized all the same, it would still wait. The committed
/// frame's own chain, held as far, is counted and publishes.
#[test]
fn a_long_chain_over_another_frame_is_declined() {
    let top = 2 + PAST_THE_RECORD;
    let mut seen = Vec::new();
    for committed in [true, false] {
        let (mut archive, second, other) = at_two(|_| {});
        let parent = if committed { second } else { other };
        let chain = chain_over(&archive, &parent, top - 1);
        let below = counted(&archive, chain.last().unwrap());
        let header = frame_of(&archive.rig, top, named(chain.last().unwrap()), false);
        let past = counted(&archive, &header);
        let asked = (!committed).then(|| voter_asks(&archive.rig, &header, 5));
        let frame = archive.next(std::slice::from_ref(&header));
        let published = publishes(&mut archive, &frame);
        seen.push((below, past, asked, published, at(&archive)));
    }
    let held = |frames| (Some(frames), Some(frames));
    assert_eq!(
        seen,
        [
            (
                held(PAST_THE_RECORD - 1),
                held(PAST_THE_RECORD),
                None,
                true,
                (Some(top), top)
            ),
            (
                (None, None),
                (None, None),
                Some(ShardBodyAsk::OtherFrame { frame: 3 }),
                false,
                (Some(2), 2)
            ),
        ],
        "long_chain_counted: over the committed frame 2, then over another"
    );
}

/// The same after a restart, once the archive holds the chain again.
#[test]
fn a_restarted_archive_declines_a_long_chain_over_another_frame() {
    let top = 2 + PAST_THE_RECORD;
    let mut seen = Vec::new();
    for committed in [true, false] {
        let (mut archive, second, other) = at_two(|_| {});
        let parent = if committed { second } else { other };
        let chain = chain_over(&archive, &parent, top);
        reopen(&mut archive);
        for header in &chain {
            archive.rig.admit_body(header);
        }
        seen.push(counted(&archive, chain.last().unwrap()));
    }
    let held = Some(PAST_THE_RECORD);
    assert_eq!(
        seen,
        [(held, held), (None, None)],
        "restarted_long_chain_counted: over the committed frame 2, then over another"
    );
}

/// GLOBAL state from a peer whose executed tip is past the committed frame
/// ends the wait: the records no longer commit the stored frame, and the next
/// header moves the shard.
#[test]
fn records_past_the_committed_frame_end_the_wait() {
    let (mut archive, _, other) = at_two(|_| {});
    let third = frame_of(&archive.rig, 3, named(&other), false);
    let fourth = frame_of(&archive.rig, 4, named(&third), false);
    let waiting = archive.next(std::slice::from_ref(&third));
    let published = publishes(&mut archive, &waiting);
    let rig = &archive.rig;
    archive.store(&waiting);
    committed(rig, 5, |state| {
        let tip = Checkpoint {
            frame: 3,
            view: third.rank,
            digest: named(&third),
            state_roots: [[0; 32]; 4],
            history_root: [0; 32],
        };
        handoff::record_session_tip(state, 5, &rig.session.id().unwrap(), &tip).unwrap();
    });
    let ready = (rig.hook)(&rig.next_frame(&waiting, vec![single(fourth)])).unwrap();
    assert_eq!(
        (published, ready, rig.height()),
        (false, true, 4),
        "the wait must end with the records"
    );
}

/// A frame 2 whose header lacks a state root leaves the executed tip at frame
/// 1: GLOBAL commits no frame 2, and a header over another one is counted and
/// publishes.
#[test]
fn a_frame_without_whole_state_roots_holds_nothing_back() {
    let (mut archive, _, other) = at_two(|header| {
        header.state_roots.pop();
    });
    let before = at(&archive);
    let child = frame_of(&archive.rig, 3, named(&other), false);
    let counts = counted(&archive, &child);
    let frame = archive.next(std::slice::from_ref(&child));
    let published = publishes(&mut archive, &frame);
    assert_eq!(
        (before, counts, published, at(&archive)),
        ((Some(1), 2), (Some(1), Some(1)), true, (Some(3), 3)),
        "roots: the header must be counted and publish"
    );
}

/// Across a sealed checkpoint: the sealed session's header over another frame
/// than the sealed one is refused and holds nothing back, the successor's
/// first frame publishes, and a header over another first frame of the
/// successor waits as within one session.
#[test]
fn a_chain_through_a_sealed_checkpoint_waits_only_within_the_successor() {
    let _recording = Recording::start();
    let (mut archive, request) = closing_archive(false);
    let last = frame_of(&archive.rig, 1, [0x33; 32], false);
    let other = other_of(&archive.rig, 1, [0x33; 32]);
    let late = frame_of(&archive.rig, 2, named(&other), false);
    let submission = sealed(&archive.rig, &request, Some(&last));
    let frame = archive.carrying(vec![single(last.clone()), seal_bundle(submission, &[])]);
    let mut published = vec![publishes(&mut archive, &frame)];
    let state = HypergraphState::new(archive.rig.crdt.clone());
    archive.rig.session = handoff::head(&state, &last.address).unwrap().unwrap();
    assert_eq!(archive.rig.session.base_frame, 1, "setup: the successor");

    let asked = voter_asks(&archive.rig, &late, 4);
    let frame = archive.next(&[late]);
    published.push(publishes(&mut archive, &frame));
    let first = frame_of(&archive.rig, 2, [0x33; 32], false);
    let frame = archive.next(std::slice::from_ref(&first));
    published.push(publishes(&mut archive, &frame));
    let sealed_side = at(&archive);

    let other = other_of(&archive.rig, 2, [0x33; 32]);
    let child = frame_of(&archive.rig, 3, named(&other), false);
    let counts = counted(&archive, &child);
    let frame = archive.next(&[child]);
    published.push(publishes(&mut archive, &frame));
    assert_eq!(
        (asked, published, sealed_side, counts, at(&archive)),
        (
            ShardBodyAsk::Refused,
            vec![true, true, true, false],
            (Some(2), 2),
            (None, None),
            (Some(2), 2)
        ),
        "checkpoint: only the header within the successor may wait"
    );
}

/// From the follow executed tip frame on, the header's own execution moves
/// the tip past the committed frame before the ingest follows it: voters still
/// decline the header, and finalized all the same it publishes and moves the
/// shard with the next GLOBAL frame.
#[test]
fn from_the_frame_such_a_header_is_declined_and_never_waited_for() {
    let _follow = FollowTip::from(0);
    let (mut archive, _, other) = at_two(|_| {});
    let ready = archive.ready();
    let before = at(&archive);
    let child = frame_of(&archive.rig, 3, named(&other), false);
    let counts = counted(&archive, &child);
    let frame = archive.next(std::slice::from_ref(&child));
    let published = publishes(&mut archive, &frame);
    let followed = archive.ready();
    assert_eq!(
        (ready, before, counts, published, followed, at(&archive)),
        (true, (Some(2), 2), (None, None), true, true, (Some(3), 3)),
        "followed: the header must be declined by voters and never waited for"
    );
}
