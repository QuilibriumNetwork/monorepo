use super::size_gap_tests::{a_block_a_row, has_all, warned, Sized, APP};
use quil_forest::{Phase, RebuildLimits};
use quil_hypergraph::HypergraphCrdt;
use std::time::Duration;

/// A lost node over more leaves than one rebuild may read is left out of the
/// buckets, as it was before its leaves were read, and told of in one line
/// however many shards are under it. A node that cannot be read is still an
/// error.
#[test]
fn past_the_limits_a_bucket_is_what_it_was_and_told_once() {
    for (phase, unreadable) in [
        (Phase::VertexAdds, false),
        (Phase::VertexAdds, true),
        // Its leaves are not counted, which would meet the row too.
        (Phase::VertexRemoves, true),
    ] {
        let tree = Sized::new();
        if phase == Phase::VertexRemoves {
            tree.remove_upper();
        }
        if unreadable {
            tree.forest().clear_size_index(&APP, phase).unwrap();
            tree.db.put(tree.newest_node(phase, 1), b"bad").unwrap();
        } else {
            tree.lose_upper(phase);
        }
        let mut node = tree.open();
        node.set_rebuild_limits(RebuildLimits {
            leaves: 1,
            ..RebuildLimits::default()
        });
        // Four of these 64 shards are under the lost node.
        node.set_app_shard_prefixes(APP, quil_forest::genesis_grid_prefixes(0));
        let (rebuilt, lines) = warned(|| node.rebucket_app(&APP));
        assert_eq!(rebuilt.is_err(), unreadable, "LIMIT-READ: {rebuilt:?}");
        if !unreadable {
            assert_eq!(node.total_size(), 96.into(), "LIMIT-SIZE");
        }
        let application = format!("application=\"{}\" ", hex::encode(APP));
        let of_phase = format!("phase={} ", phase as u8);
        let told = [
            "ERROR ",
            &application,
            &of_phase,
            "path=\"8\" ",
            "why=its leaves pass the limit of one rebuild",
            concat!(
                "this archive's sizes may differ from the others': restore its store from a \
                 healthy archive: ",
                quil_forest::restore_keeps!()
            ),
        ];
        assert!(
            lines.len() == 1 && has_all(&lines[0], &told),
            "LIMIT-TOLD: {lines:?}"
        );
        assert_eq!(node.lost_node_rebuilds(), 1, "LIMIT-TWICE");
        let (_, lines) = warned(|| [0, 1, 2].map(|_| node.rebucket_app(&APP).is_err()));
        assert_eq!(lines.len(), 2, "told at the 2nd and 4th time: {lines:?}");
        assert_eq!(node.lost_node_rebuilds(), 1, "LIMIT-TWICE");
    }
}

/// A store without the node over the upper half, one of whose leaves cannot be
/// read, and that leaf's value: damaging it again mends it.
fn unread_upper() -> (Sized, Vec<u8>) {
    let options = a_block_a_row();
    let tree = Sized::filled(tempfile::tempdir().unwrap(), &options);
    let phase = Phase::VertexAdds;
    tree.lose_upper(phase);
    // Not the last leaf: a look for the next tree's root may read its block.
    let value = tree.db.get(tree.value_row(phase, 0x81)).unwrap().unwrap();
    let value = value.to_vec();
    tree.db.flush().unwrap();
    let Sized { dir, db, store } = tree;
    drop((db, store));
    crate::test_damage::flip_in_table(dir.path(), &value);
    (Sized::opened(dir, &options), value)
}

/// `tree` as a restarted node opens it, with this first wait after leaves
/// that failed to read.
fn waiting(tree: &Sized, unread_wait: Duration) -> HypergraphCrdt {
    let mut node = tree.open();
    node.set_rebuild_limits(RebuildLimits {
        unread_wait,
        ..RebuildLimits::default()
    });
    node
}

/// The size `node` has after its buckets are counted anew in `frame`; `None`
/// if that is refused, which stores nothing.
fn refresh(node: &HypergraphCrdt, frame: u64) -> Option<num_bigint::BigInt> {
    node.record_prover_root(frame, Vec::new());
    let was = node.total_size();
    let counted = node.rebucket_app(&APP);
    if counted.is_err() {
        assert_eq!(node.total_size(), was, "UNREAD-STORED: {counted:?}");
        return None;
    }
    Some(node.total_size())
}

/// Buckets over a missing node whose leaves cannot be read are refused, and
/// the leaves are not read again before the wait is over, whatever the frame.
/// Then they are, and a node that reads is at once.
#[test]
fn unread_leaves_are_read_again_only_after_a_wait() {
    let phase = Phase::VertexAdds;
    let (tree, value) = unread_upper();
    let held = {
        let whole = Sized::new();
        let row = whole.newest_node(phase, 1);
        (row.clone(), whole.db.get(&row).unwrap().unwrap().to_vec())
    };

    let waits = waiting(&tree, Duration::MAX);
    let (_, lines) = warned(|| {
        for frame in 10..13 {
            assert_eq!(refresh(&waits, frame), None, "UNREAD-GUESS");
        }
    });
    assert!(
        !lines.is_empty()
            && lines.iter().all(|line| has_all(
                line,
                &[
                    "ERROR ",
                    "this node's leaves cannot be read; this archive's sizes may differ from the \
                     others': it reads the leaves again by itself; check the disk first, and \
                     restore its store from a healthy archive only if they still cannot be read",
                ]
            )),
        "UNREAD-TOLD: {lines:?}"
    );
    assert_eq!(
        waits.lost_node_rebuilds(),
        1,
        "UNREAD-AGAIN: the leaves were read again before the wait was over"
    );

    let asks = waiting(&tree, Duration::ZERO);
    for sweeps in 1..4 {
        assert_eq!(refresh(&asks, 10), None, "UNREAD-GUESS");
        assert_eq!(asks.lost_node_rebuilds(), sweeps, "UNREAD-HELD");
    }
    crate::test_damage::flip_in_table(tree.dir.path(), &value);
    assert_eq!(refresh(&asks, 10), Some(192.into()), "UNREAD-HELD");
    assert_eq!(asks.lost_node_rebuilds(), 4);

    tree.db.put(&held.0, &held.1).unwrap();
    assert_eq!(refresh(&waits, 13), Some(192.into()), "UNREAD-STICKS");
    assert_eq!(waits.lost_node_rebuilds(), 1, "nothing left to prove");
}

/// A split size whose error stops the node goes by the leaves as they read
/// now, not by a refresh that could not read them, and what it read answers
/// for the buckets too.
#[test]
fn a_split_size_does_not_wait_to_read_leaves_again() {
    let (tree, value) = unread_upper();
    let node = waiting(&tree, Duration::MAX);
    let split = || node.unified_live_size_at_bits(&APP, &[]);
    assert_eq!(refresh(&node, 10), None, "UNREAD-GUESS");
    assert!(split().is_err(), "a split size without its leaves");

    crate::test_damage::flip_in_table(tree.dir.path(), &value);
    let size = split();
    assert!(
        matches!(size, Ok(Some(192))),
        "SPLIT-HELD: the leaves read, and the split size is {size:?}"
    );
    assert_eq!(node.lost_node_rebuilds(), 3, "one for each read");
    assert_eq!(refresh(&node, 10), Some(192.into()), "SPLIT-FORGOTTEN");
    assert_eq!(node.lost_node_rebuilds(), 3, "SPLIT-FORGOTTEN");
}
