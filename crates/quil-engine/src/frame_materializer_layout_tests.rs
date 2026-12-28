//! A shard split whose size buckets the store does not give: the frame that
//! split it stands, and the next one waits for the row.
use super::*;
use crate::test_damage::UnreadRoot;
use quil_forest::Phase;
use quil_types::store::ShardsStore as _;

const APP: [u8; 32] = [0x44; 32];

/// Register `prefixes` as the shards of the application, and no others.
fn register(fixture: &Fixture, prefixes: &[Vec<u32>]) {
    let shards = quil_store::RocksShardsStore::new(fixture.db.inner());
    let txn = fixture.store.new_transaction(false).unwrap();
    for row in shards.range_app_shards().unwrap() {
        shards
            .delete_app_shard(txn.as_ref(), &row.shard_key, &row.prefix)
            .unwrap();
    }
    for prefix in prefixes {
        shards
            .put_app_shard(
                txn.as_ref(),
                &quil_types::store::ShardInfo {
                    shard_key: [vec![0; 3], APP.to_vec()].concat(),
                    prefix: prefix.clone(),
                    size: vec![],
                    data_shards: 1,
                    commitment: vec![],
                },
            )
            .unwrap();
    }
    txn.commit().unwrap();
}

/// An archive with four vertices of 48 bytes in one shard, two in each half
/// of the application.
fn whole() -> Fixture {
    let fixture = Fixture::seeded(None, |crdt| {
        for key in [0x01, 0x02, 0x81, 0x82] {
            let vertex = quil_hypergraph::addressing::Location {
                app_address: APP,
                data_address: [key; 32],
            };
            crdt.add_vertex(&vertex, &[key; 48]).unwrap();
        }
    });
    register(&fixture, &[vec![]]);
    let manager = &fixture.source.execution_manager;
    manager.try_refresh_shard_prefixes().unwrap();
    fixture
}

fn split(fixture: &Fixture) {
    register(fixture, &[vec![0], vec![128]]);
}

fn next_frame(fixture: &Fixture) -> quil_types::proto::global::GlobalFrame {
    let source = &fixture.source;
    let root = source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    frame(source.last_materialized_frame() + 1, root)
}

/// The sizes the rewards of the two halves go by.
fn halves(fixture: &Fixture) -> [Option<u64>; 2] {
    use num_traits::ToPrimitive as _;
    [0u8, 128].map(|half| {
        fixture
            .source
            .hypergraph
            .sub_shard_metadata_for_filter(&[&APP[..], &[half]].concat())
            .and_then(|shard| shard.size.to_u64())
    })
}

/// No frame executes on the layout from before a split: the children have no
/// size in it, and the other archives reward them. The frame that split the
/// shard is durable and not repeated.
#[test]
fn no_frame_executes_on_a_layout_the_store_did_not_let_change() {
    let fixture = whole();
    let source = &fixture.source;
    let unread = UnreadRoot::new(fixture.db.inner(), &APP, Phase::VertexAdds);
    split(&fixture);
    source.materialize(&next_frame(&fixture)).unwrap();
    assert_eq!(source.last_materialized_frame(), 1, "the frame stands");

    let after = next_frame(&fixture);
    for attempt in ["first", "second"] {
        let refused = source.materialize(&after).map(|done| done.processed);
        assert!(
            matches!(refused, Err(QuilError::ExecutionUnavailable(_))),
            "OLD-LAYOUT: the next frame executed with halves of {:?} at the {attempt} attempt: \
             {refused:?}",
            halves(&fixture)
        );
        assert_eq!(source.last_materialized_frame(), 1, "OLD-LAYOUT: {attempt}");
        assert!(
            !source.hypergraph.has_staged_mutations(),
            "LAYOUT-STAGED: {attempt}"
        );
    }

    unread.mend();
    source
        .materialize(&after)
        .expect("LAYOUT-STICKS: the row reads");
    assert_eq!(source.last_materialized_frame(), 2);
    assert_eq!(halves(&fixture), [Some(96); 2]);
}

/// The caller's loop waits between two retries, warns of all of them once and
/// goes on once the row reads. No branch executes on the old layout meanwhile.
#[test]
fn the_wait_for_a_layout_is_paced_and_ends_with_the_row() {
    let failures = || crate::bounded_warn::failing_attempts(LAYOUT_REFRESH);
    let fixture = whole();
    let source = &fixture.source;
    let retry = || match source.retry_owed_layouts() {
        OwedLayouts::Settled => None,
        OwedLayouts::Retry(wait) => Some(wait),
        OwedLayouts::GaveUp(why) => panic!("LAYOUT-STOPS: {why}"),
    };
    assert_eq!(retry(), None, "a healthy store waits");
    let unread = UnreadRoot::new(fixture.db.inner(), &APP, Phase::VertexAdds);
    split(&fixture);
    source.materialize(&next_frame(&fixture)).unwrap();
    assert_eq!(failures(), Some(1));

    let started = std::time::Instant::now();
    let first = retry().expect("the row does not read");
    assert_eq!(first, BOUNDARY_PASS_HOLD_FIRST_WAIT);
    assert_eq!(failures(), Some(2));
    retry().expect("the row does not read");
    let retried = failures();
    // A loaded host may take the whole wait to get here.
    if started.elapsed() < first {
        assert_eq!(retried, Some(2), "retried before its wait");
    }

    unread.mend();
    // The bad row refuses a capture too: only now does the owed layout alone.
    source.capture_execution_branch(limits()).unwrap();
    assert_eq!(
        halves(&fixture),
        [Some(96); 2],
        "a branch executes on the old layout"
    );
    assert_eq!(failures(), None);
    assert_eq!(retry(), None, "LAYOUT-STICKS: the row reads");
}

/// The wait changes nothing but the time: the sizes and the roots end as on
/// an archive whose store read all along, which waits for nothing.
#[test]
fn an_archive_that_waited_for_its_layout_ends_as_a_healthy_one() {
    let run = |damaged: bool| {
        let fixture = whole();
        let source = &fixture.source;
        let unread = damaged.then(|| UnreadRoot::new(fixture.db.inner(), &APP, Phase::VertexAdds));
        split(&fixture);
        source.materialize(&next_frame(&fixture)).unwrap();
        if let Some(unread) = unread {
            assert_eq!(halves(&fixture), [None; 2], "harness: the split is refused");
            unread.mend();
        } else {
            assert_eq!(
                halves(&fixture),
                [Some(96); 2],
                "the split is sized at once"
            );
        }
        source.materialize(&next_frame(&fixture)).unwrap();
        let crdt = &source.hypergraph;
        (
            halves(&fixture),
            crdt.total_size(),
            crdt.current_forest_phase_root(&APP, 0).unwrap(),
            crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap(),
            [1, 2].map(|frame| (crdt.prover_root_at(frame), crdt.world_size_at(frame))),
        )
    };
    let healthy = run(false);
    assert_eq!(healthy.0, [Some(96); 2]);
    assert_eq!(run(true), healthy);
}
