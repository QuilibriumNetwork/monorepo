//! A published GLOBAL frame's own headers move their shards through the
//! archive's hook, from the follow executed tip frame on, and the world size at
//! the end of the frame outlives that and a restart.

use super::*;

/// The hook settles published frame `number` now.
fn settle(archive: &Archive, number: u64) {
    assert!(
        archive.rig.hook.settle_due(number),
        "setup: frame {number} has yet to settle"
    );
    assert!(archive.rig.hook.settle(number).unwrap());
    assert!(!archive.rig.hook.settle_due(number));
}

/// The size the next process of `archive` compares and declares for frame
/// `number`.
fn after_restart(archive: &Archive, number: u64) -> u64 {
    let (crdt, _) = archive.rig.restarted();
    crdt.world_size_at(number).unwrap()
}

fn stored_size(archive: &Archive) -> Option<Vec<u8>> {
    archive
        .rig
        .db
        .inner()
        .get(quil_store::encoding::global_world_size_key())
        .unwrap()
}

/// An archive whose GLOBAL frame 3 executed the session's frame 1, whose body
/// grows the shard by [`GROWTH`].
fn with_a_growing_header() -> Archive {
    let claim = claim();
    let mut archive = Archive::citing(Rig::on(hypergraph_base_domain().to_vec()), &claim);
    let header = claiming(&archive.rig, &claim, |_| {});
    archive.rig.admit_body_of(&header, vec![claim.body.clone()]);
    archive.publish(&[header]);
    archive
}

fn live_size(archive: &Archive) -> u64 {
    archive.rig.crdt.live_world_size()
}

/// The last frame below the activation moves its shard before it executes and
/// has nothing to settle; the activation frame and the one after it settle as
/// soon as they are published, and the frame after finds them settled. Without
/// an activation nothing settles.
#[test]
fn the_frames_around_the_activation_settle_from_it_on() {
    const FROM: u64 = 4;
    for activated in [true, false] {
        let _follow = FollowTip;
        set_frame(activated.then_some(FROM));
        let mut archive = Archive::of(Rig::new());
        let first = archive.rig.certified(1, 2);
        let second = archive.rig.certified_over(2, 2, named(&first).to_vec());
        let third = archive.rig.certified_over(3, 2, named(&second).to_vec());
        for (number, header) in (FROM - 1..).zip([first, second, third]) {
            archive.rig.admit_body(&header);
            archive.publish(&[header]);
            let moved = number - 2;
            if !activated || number < FROM {
                assert_eq!(
                    (archive.rig.height(), archive.rig.hook.settle_due(number)),
                    (moved, false),
                    "GATE: frame {number} (activated {activated}) moves its shard before it executes"
                );
                continue;
            }
            assert_eq!(archive.rig.height(), moved - 1, "frame {number} waits");
            settle(&archive, number);
            assert_eq!(
                archive.rig.height(),
                moved,
                "SETTLE: frame {number}'s own header did not move its shard"
            );
        }
        archive.publish(&[]);
        assert_eq!(archive.rig.height(), 3, "each header moves it once");
        assert_eq!(
            stored_size(&archive).is_some(),
            activated,
            "a size record only from the activation"
        );
    }
}

/// The size at the end of a frame is the one before its own headers move their
/// shards, in this process and in every later one.
#[test]
fn a_restart_after_a_frame_settled_declares_the_size_at_its_end() {
    let _follow = FollowTip::from(3);
    let mut archive = with_a_growing_header();
    let size = archive.recorded(3);
    assert_eq!(after_restart(&archive, 3), size, "not settled yet");
    settle(&archive, 3);
    assert_eq!(live_size(&archive), size + GROWTH, "setup: the shard grew");
    assert_eq!(archive.recorded(3), size);
    assert_eq!(
        after_restart(&archive, 3),
        size,
        "RESTART-SIZE: the next process declares what the frame's own headers added"
    );
    archive.publish(&[]);
    assert_eq!(archive.recorded(4), size + GROWTH);
    assert_eq!(after_restart(&archive, 4), size + GROWTH);
}

/// A store an older build wrote has no size record. The first start takes the
/// live size and keeps it: the right one, unless that build had already moved
/// the shards for the next frame.
#[test]
fn a_store_without_a_size_record_starts_from_the_live_size_and_keeps_it() {
    let _follow = FollowTip::from(3);
    let archive = with_a_growing_header();
    let size = archive.recorded(3);
    let forget = || {
        archive
            .rig
            .db
            .inner()
            .delete(quil_store::encoding::global_world_size_key())
            .unwrap();
    };
    forget();
    assert_eq!(after_restart(&archive, 3), size, "nothing moved since");
    assert!(stored_size(&archive).is_some(), "and is recorded");
    settle(&archive, 3);
    assert_eq!(
        after_restart(&archive, 3),
        size,
        "FIRST-START: a later start reads the record the first one made"
    );

    forget();
    let first = after_restart(&archive, 3);
    assert_eq!(first, size + GROWTH, "the live size, already moved");
    assert_eq!(after_restart(&archive, 3), first, "and it stays");
}

/// An archive that replays canonical frames records the sizes and reaches the
/// shard state of one that executed them as they finalized and settled each.
#[test]
fn a_replay_records_the_sizes_live_execution_recorded() {
    let _follow = FollowTip::from(3);
    let claim = claim();
    let rig = Rig::on(hypergraph_base_domain().to_vec());
    let twin = rig.twin();
    let mut live = Archive::citing(rig, &claim);
    let replaying = Archive::citing(twin, &claim);
    let header = claiming(&live.rig, &claim, |_| {});
    for archive in [&live, &replaying] {
        archive.rig.admit_body_of(&header, vec![claim.body.clone()]);
    }
    let third = live.next(&[header]);
    live.execute(&third);
    settle(&live, 3);
    let fourth = live.next(&[]);
    live.execute(&fourth);

    for frame in [&third, &fourth] {
        replaying.store(frame);
    }
    for frame in [&third, &fourth] {
        assert!((replaying.rig.hook)(frame).unwrap());
        replaying.rig.source.materialize(frame).unwrap();
    }
    for number in [3, 4] {
        assert_eq!(
            replaying.recorded(number),
            live.recorded(number),
            "REPLAY: another size at the end of frame {number}"
        );
    }
    assert_eq!(replaying.shard_root(), live.shard_root());
}
