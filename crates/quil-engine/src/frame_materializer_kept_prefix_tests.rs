//! The ancestors an attempt executed serve the next one also when it stopped
//! before the last of them.
use super::*;
use crate::frame_materializer::selected_parent::{ANCESTOR_TIME, CAPTURES, CAPTURE_TIME};
use std::time::Duration;

/// `length` frames in a row over `rig`'s genesis, each held as a candidate,
/// and the state a child of the last one names. They start with `frames`.
fn chain(rig: &Rig, mut frames: Vec<GlobalFrame>, length: u64) -> (Vec<GlobalFrame>, GlobalFrame) {
    let expected = Fixture::new(Some(rig.signer.public_key()));
    for frame in &frames {
        expected.source.materialize(frame).unwrap();
    }
    loop {
        let parent = frames.last().unwrap();
        let number = parent.header.as_ref().unwrap().frame_number + 1;
        let child = state_frame(&expected.source, number, 40 + number, id(parent));
        if number > length {
            frames.iter().for_each(|frame| rig.put(frame));
            return (frames, child);
        }
        expected.source.materialize(&child).unwrap();
        frames.push(child);
    }
}

/// Another frame in the place of `frame`: same parent and state, its own
/// identity.
fn sibling(frame: &GlobalFrame) -> GlobalFrame {
    let mut other = frame.clone();
    other.header.as_mut().unwrap().output[1] ^= 1;
    assert_ne!(id(frame), id(&other));
    other
}

/// The ancestors a vote's execution of `parent` took from an earlier one,
/// once it is ready for `child`, or why it stopped.
fn attempt(
    rig: &Rig,
    parent: &GlobalFrame,
    child: &GlobalFrame,
) -> std::result::Result<usize, String> {
    let number = parent.header.as_ref().unwrap().frame_number;
    let context = rig.context(parent);
    let lease = rig
        .executor
        .prepare(context, number, &rig.blocks, &rig.verifier, false)
        .map_err(|error| error.to_string())?;
    let mut child = child.header.clone().unwrap();
    child.rank = context.view;
    assert!(
        lease.matches_child(&child),
        "PREFIX-STATE: the parent executes to another state"
    );
    Ok(lease.kept_ancestors())
}

fn stopped_at_the_deadline(attempt: &std::result::Result<usize, String>) -> bool {
    attempt
        .as_ref()
        .is_err_and(|error| error.contains("deadline exceeded"))
}

/// Seven ancestors of 25 s each are past the 60 s an attempt has, and no one
/// of them is. Three fit an attempt, and the next one starts from them.
#[test]
fn an_ancestry_longer_than_the_deadline_completes_over_attempts() {
    let rig = Rig::new();
    let (frames, child) = chain(&rig, vec![rig.deploy()], 7);
    let parent = frames.last().unwrap();
    ANCESTOR_TIME.set(Duration::from_secs(25));
    let attempts: Vec<_> = (0..3).map(|_| attempt(&rig, parent, &child)).collect();
    assert!(
        attempts[..2].iter().all(stopped_at_the_deadline),
        "PREFIX-SETUP: {attempts:?}"
    );
    assert_eq!(attempts[2], Ok(6), "PREFIX-DEADLINE: {attempts:?}");
    proposes_and_votes(&rig, &rig, parent);
}

/// Where a capture takes 5 s, an attempt makes one between its ancestors and
/// one when it stops, and still keeps all it executed.
#[test]
fn slow_captures_are_not_made_after_every_ancestor() {
    let rig = Rig::new();
    let (frames, child) = chain(&rig, vec![rig.deploy()], 5);
    let parent = frames.last().unwrap();
    ANCESTOR_TIME.set(Duration::from_secs(25));
    CAPTURE_TIME.set(Duration::from_secs(5));
    let stopped = attempt(&rig, parent, &child);
    assert!(stopped_at_the_deadline(&stopped), "{stopped:?}");
    let captures = CAPTURES.get();
    assert_eq!(
        (attempt(&rig, parent, &child), captures),
        (Ok(3), 2),
        "PREFIX-SLOW: ancestors kept of 3 executed, captures made"
    );
}

/// A kept prefix serves only an ancestry that starts with all of its frames.
#[test]
fn a_kept_prefix_serves_only_an_ancestry_that_starts_with_it() {
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    // The frames an attempt over three executes before it stops, and what it
    // then leaves an ancestry that shares the first frame, or none.
    for (executed, shares, reused) in [(1, true, 1), (2, true, 0), (1, false, 0)] {
        let rig = member(&signer, Fixture::new(Some(signer.public_key())));
        let (frames, child) = chain(&rig, vec![rig.deploy()], 3);
        let other = if shares {
            vec![frames[0].clone(), sibling(&frames[1])]
        } else {
            vec![sibling(&frames[0])]
        };
        let length = other.len() as u64;
        let (other, child_of_other) = chain(&rig, other, length);
        ANCESTOR_TIME.set(Duration::from_secs(61) / executed);
        let stopped = attempt(&rig, &frames[2], &child);
        ANCESTOR_TIME.set(Duration::ZERO);
        assert!(stopped_at_the_deadline(&stopped), "{stopped:?}");
        assert_eq!(
            attempt(&rig, other.last().unwrap(), &child_of_other),
            Ok(reused),
            "PREFIX-SHARED: {executed} kept, first frame shared: {shares}"
        );
    }
}

/// An attempt over fewer ancestors that stops leaves the longer execution an
/// earlier one finished, and both serve the attempts after it.
#[test]
fn a_stopped_attempt_leaves_a_finished_execution() {
    let rig = Rig::new();
    let (frames, child) = chain(&rig, vec![rig.deploy()], 5);
    let (parent, below) = (&frames[4], &frames[3]);
    assert_eq!(attempt(&rig, parent, &child), Ok(0));
    ANCESTOR_TIME.set(Duration::from_secs(25));
    let stopped = attempt(&rig, below, parent);
    assert!(stopped_at_the_deadline(&stopped), "{stopped:?}");
    let next = [
        attempt(&rig, parent, &child),
        attempt(&rig, below, parent),
        attempt(&rig, below, parent),
    ];
    assert_eq!(
        next,
        [Ok(5), Ok(3), Ok(4)],
        "PREFIX-BESIDE: ancestors taken over the higher parent, then twice over the one below"
    );
}

/// Ten ancestors of 25 s each, attempted every 250 s, take longer in all than
/// a kept execution or its database view lives unused. Each attempt adds some,
/// so the fourth has them all.
#[test]
fn an_ancestry_longer_than_the_kept_age_completes_over_attempts() {
    let rig = Rig::new();
    let (frames, child) = chain(&rig, vec![rig.deploy()], 10);
    let parent = frames.last().unwrap();
    ANCESTOR_TIME.set(Duration::from_secs(25));
    let attempts: Vec<_> = (0..4)
        .map(|_| {
            let attempt = attempt(&rig, parent, &child);
            quil_forest::advance_execution_clock(Duration::from_secs(250));
            attempt
        })
        .collect();
    assert!(
        attempts[..3].iter().all(stopped_at_the_deadline),
        "PREFIX-SETUP: {attempts:?}"
    );
    assert_eq!(attempts[3], Ok(9), "PREFIX-AGE: {attempts:?}");
    proposes_and_votes(&rig, &rig, parent);
}

/// Votes that add no ancestor do not lengthen the life of what they reuse.
#[test]
fn reuse_alone_does_not_renew_a_kept_execution() {
    let rig = Rig::new();
    let (frames, child) = chain(&rig, vec![rig.deploy()], 2);
    let votes = [0, 140, 140, 40].map(|seconds| {
        quil_forest::advance_execution_clock(Duration::from_secs(seconds));
        attempt(&rig, &frames[1], &child)
    });
    assert_eq!(
        votes,
        [Ok(0), Ok(2), Ok(2), Ok(0)],
        "PREFIX-UNUSED: ancestors taken at 0, 140, 280 and 320 s"
    );
}

/// Three frames that add the most metadata one may add up to more than one
/// capture after the last of them may copy. Each is kept as it is executed,
/// so the next vote executes none of them again.
#[test]
fn an_ancestry_too_large_for_one_capture_is_executed_once() {
    let (mut rig, raw) = rig_with_paid_bundles(&[&[0; 4][..]; 3]);
    let mut frames = vec![frame_carrying(&rig, &raw[0])];
    rig.put(&frames[0]);
    for (number, raw) in (2..).zip(&raw[1..]) {
        assert!(rig.collector.add_message(number - 1, raw.clone()));
        let mut next = proposed_frame(&rig, &rig.executor, frames.last().unwrap());
        next.header.as_mut().unwrap().rank = 40 + number;
        assert_eq!(carried(&next.requests), vec![raw.clone()]);
        rig.put(&next);
        frames.push(next);
    }
    let added = added_metadata(&rig, &frames.iter().collect::<Vec<_>>());
    let (most, together) = (*added.iter().max().unwrap(), added.iter().sum::<usize>());
    let cap = (most + together) / 2 / frames.len();
    assert!(most <= cap * frames.len(), "{added:?}");
    rig.executor = Arc::new(GlobalParentExecutor::new(
        rig.source.clone(),
        rig.leader.clone(),
        0,
        0,
        rig.genesis,
        GlobalParentLimits {
            branch: metadata_cap(cap),
            max_ancestors: frames.len(),
            ..GlobalParentLimits::default()
        },
    ));
    let votes = [(); 2].map(|_| {
        rig.executor
            .prepare(
                rig.context(&frames[2]),
                3,
                &rig.blocks,
                &rig.verifier,
                false,
            )
            .map(|lease| lease.kept_ancestors())
            .map_err(|error| error.to_string())
    });
    assert_eq!(
        votes,
        [Ok(0), Ok(3)],
        "PREFIX-CAPTURE: ancestors a vote took from the one before; they add {added:?}, {cap} a frame"
    );
}
