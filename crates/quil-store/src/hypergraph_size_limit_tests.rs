use super::size_gap_tests::{has_all, warned, Sized, APP};
use quil_forest::{Phase, RebuildLimits};

/// A lost node over more leaves than one rebuild may read is left out of the
/// buckets, as it was before its leaves were read, and told of in one line
/// however many shards are under it. A node that cannot be read is still an
/// error.
#[test]
fn past_the_limits_a_bucket_is_what_it_was_and_told_once() {
    for unreadable in [false, true] {
        let tree = Sized::new();
        let phase = Phase::VertexAdds;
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
        let told = [
            "ERROR ",
            &application,
            "phase=0 ",
            "path=\"8\" ",
            "why=its leaves pass the limit of one rebuild",
            "restore this archive's store from a healthy archive",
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
