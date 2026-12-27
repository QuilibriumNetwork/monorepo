//! A node that executes GLOBAL frames as its poller stores them commits the
//! same application roots whether or not its shard rows read at once.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::Arc;

use quil_hypergraph::{HypergraphCrdt, Location};
use quil_types::error::{QuilError, Result};
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
use quil_types::store::{ClockStore, ShardInfo, ShardKey, ShardsStore};

use super::engines::refresh_crdt_shard_prefixes;
use super::inline_frames::{InlineSteps, SharedInlineFrames};
use crate::unified_consolidation::tests::FaultyShards;

const APP: [u8; 32] = [0x3c; 32];
/// This frame changes no state.
const IDLE: u64 = 4;

type Roots = Vec<(u64, HashMap<ShardKey, Vec<Vec<u8>>>)>;

fn frame(number: u64) -> GlobalFrame {
    GlobalFrame {
        header: Some(GlobalFrameHeader {
            frame_number: number,
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// A node with one tree per shard, whose frame 1 splits its application, so
/// the roots of the frames after it follow the layout they execute on.
struct Node {
    clock: quil_store::RocksClockStore,
    shards: FaultyShards,
    crdt: HypergraphCrdt,
    frames: SharedInlineFrames,
    committed: RefCell<Roots>,
    refreshed: RefCell<Vec<u64>>,
    /// The stored frames that do not read, and whether they are gone.
    unread: RefCell<HashMap<u64, bool>>,
    unprepared: Cell<usize>,
    /// The frames whose reset ran, each with the frames committed before it.
    resets: RefCell<Vec<(u64, Vec<u64>)>>,
}

impl Node {
    fn new() -> Self {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let hg = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let crdt = HypergraphCrdt::new(hg, Arc::new(quil_tries::ShaInclusionProver));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        crdt.refresh_app_shard_prefixes(APP, vec![vec![]]).unwrap();
        Self {
            clock: quil_store::RocksClockStore::new(db.inner()),
            shards: FaultyShards::new(db.inner()),
            crdt,
            frames: SharedInlineFrames::default(),
            committed: RefCell::default(),
            refreshed: RefCell::default(),
            unread: RefCell::default(),
            unprepared: Cell::new(0),
            resets: RefCell::default(),
        }
    }

    fn split(&self) {
        let txn = self.clock.new_transaction(false).unwrap();
        for bit in [false, true] {
            let row = ShardInfo {
                shard_key: [vec![0; 3], APP.to_vec()].concat(),
                prefix: quil_forest::bit_path_to_prefix(&[bit]),
                size: Vec::new(),
                data_shards: 0,
                commitment: Vec::new(),
            };
            self.shards.put_app_shard(txn.as_ref(), &row).unwrap();
        }
        txn.commit().unwrap();
    }

    /// Execute and commit frame `number`.
    fn execute(&self, number: u64) -> bool {
        if number == IDLE {
            return false;
        }
        for id in 0..8u8 {
            let mut data_address = [id * 32; 32];
            data_address[31] = number as u8;
            let at = Location {
                app_address: APP,
                data_address,
            };
            self.crdt.add_vertex(&at, b"state").unwrap();
        }
        let roots = self.crdt.commit(number).unwrap();
        self.committed.borrow_mut().push((number, roots));
        if number == 1 {
            self.split();
        }
        true
    }

    /// The poller stores frame `number` and runs it.
    fn poll(&self, number: u64) -> bool {
        let node = self;
        node.frames.run(
            number,
            &frame(number),
            &InlineSteps {
                reset: &|number| {
                    let before = node.numbers();
                    node.resets.borrow_mut().push((number, before));
                },
                prepare: &|_| match node.unprepared.get() {
                    0 => Ok(()),
                    left => {
                        node.unprepared.set(left - 1);
                        Err(QuilError::Store("injected size fault".into()))
                    }
                },
                execute: &|number, frame| {
                    assert_eq!(frame.header.as_ref().unwrap().frame_number, number);
                    node.execute(number)
                },
                refresh_layouts: &|number| {
                    refresh_crdt_shard_prefixes(&node.crdt, &node.shards)?;
                    node.refreshed.borrow_mut().push(number);
                    Ok(())
                },
                stored: &|number| -> Result<GlobalFrame> {
                    match node.unread.borrow().get(&number) {
                        None => Ok(frame(number)),
                        Some(true) => Err(QuilError::NotFound("frame".into())),
                        Some(false) => Err(QuilError::Store("injected frame fault".into())),
                    }
                },
            },
        )
    }

    /// Gossip brings frame `number`: whether it executed at once.
    fn gossip(&self, number: u64) -> bool {
        self.frames
            .run_gossiped(number, || self.execute(number))
            .is_some()
    }

    fn numbers(&self) -> Vec<u64> {
        self.committed.borrow().iter().map(|done| done.0).collect()
    }
}

/// The roots of frames 1 to 6 without a fault.
fn unfaulted() -> Roots {
    let node = Node::new();
    for number in 1..=6 {
        assert!(node.poll(number));
    }
    assert_eq!(node.numbers(), [1, 2, 3, 5, 6]);
    assert_eq!(
        *node.refreshed.borrow(),
        [1, 2, 3, 5, 6],
        "a frame that changed nothing leaves the layouts"
    );
    node.committed.into_inner()
}

/// The failed read after frame 1 is made up before frame 2 executes.
#[test]
fn a_frame_after_one_failed_layout_read_executes_on_the_new_layout() {
    let node = Node::new();
    node.shards.fail_reads(0, 1);
    for number in 1..=6 {
        assert!(node.poll(number), "frame {number}");
    }
    assert!(
        *node.committed.borrow() == unfaulted(),
        "a frame executed on the old layout"
    );
}

#[test]
fn frames_wait_for_the_layouts_and_then_execute_in_order() {
    let node = Node::new();
    // After frame 1 and before frames 2 and 3.
    node.shards.fail_reads(0, 3);
    assert_eq!([1, 2, 3].map(|n| node.poll(n)), [true, false, false]);
    assert_eq!(node.numbers(), [1], "a frame executed on the old layout");
    assert!(node.poll(4));
    assert_eq!(node.numbers(), [1, 2, 3]);
    assert!(node.poll(5) && node.poll(6));
    assert!(*node.committed.borrow() == unfaulted());
}

#[test]
fn nothing_executes_while_the_layouts_never_load() {
    let node = Node::new();
    node.shards.fail_reads(0, usize::MAX);
    assert!(node.poll(1));
    for number in 2..=6 {
        assert!(!node.poll(number), "frame {number}");
    }
    assert_eq!(node.numbers(), [1], "a frame executed on the old layout");
    assert!(!node.crdt.has_staged_mutations());
}

/// The layouts fail again after a frame that had waited.
#[test]
fn a_second_failure_while_frames_wait_keeps_their_order() {
    let node = Node::new();
    node.shards.fail_reads(0, 2);
    assert!(node.poll(1) && !node.poll(2));
    // Before frame 2 the read succeeds; after it, it fails.
    node.shards.fail_reads(1, 1);
    assert!(!node.poll(3));
    assert_eq!(node.numbers(), [1, 2]);
    assert!(node.poll(4) && node.poll(5) && node.poll(6));
    assert!(*node.committed.borrow() == unfaulted());
}

#[test]
fn a_waiting_frame_that_does_not_read_is_tried_again() {
    let node = Node::new();
    node.shards.fail_reads(0, 2);
    assert!(node.poll(1) && !node.poll(2));
    node.unread.borrow_mut().insert(2, false);
    let caught_up = node.poll(3);
    assert_eq!(
        node.numbers(),
        [1],
        "a frame executed before an earlier one"
    );
    assert!(!caught_up);
    node.unread.borrow_mut().clear();
    assert!(node.poll(4) && node.poll(5) && node.poll(6));
    assert!(*node.committed.borrow() == unfaulted());
}

/// One that is gone does not hold the ones after it for ever.
#[test]
fn a_waiting_frame_no_longer_stored_is_passed_over() {
    let node = Node::new();
    node.shards.fail_reads(0, 2);
    assert!(node.poll(1) && !node.poll(2));
    node.unread.borrow_mut().insert(2, true);
    assert!(node.poll(3));
    assert_eq!(node.numbers(), [1, 3]);
}

#[test]
fn a_frame_whose_sizes_do_not_load_waits_too() {
    let node = Node::new();
    assert!(node.poll(1));
    node.unprepared.set(2);
    assert!(!node.poll(2) && !node.poll(3));
    assert_eq!(node.numbers(), [1]);
    assert!(node.poll(4) && node.poll(5) && node.poll(6));
    assert!(*node.committed.borrow() == unfaulted());
}

/// Gossip that ran frames 2 and 3 on the layout frame 1 replaced would commit
/// other roots.
#[test]
fn a_frame_from_gossip_waits_for_the_layouts_too() {
    let node = Node::new();
    // After frame 1 and before frames 2 and 3.
    node.shards.fail_reads(0, 3);
    assert!(node.poll(1));
    let early = [2, 3].map(|number| (node.gossip(number), node.poll(number)));
    assert_eq!(node.numbers(), [1], "a frame executed on the old layout");
    assert_eq!(early, [(false, false); 2]);
    // The layouts load before frame 4.
    assert!(!node.gossip(4), "gossip passed the frames that wait");
    assert!(node.poll(4));
    assert_eq!(node.numbers(), [1, 2, 3]);
    assert_eq!(
        *node.resets.borrow(),
        [(2, vec![1]), (3, vec![1, 2]), (4, vec![1, 2, 3])],
        "a reset gossip left runs right before its frame"
    );
    // Nothing waits: gossip executes again.
    assert!(node.gossip(5) && node.poll(6));
    assert_eq!(node.resets.borrow().len(), 3);
    assert!(*node.committed.borrow() == unfaulted());
}

/// Frames also wait for their sizes, with no layout owed.
#[test]
fn a_frame_from_gossip_does_not_pass_the_frames_that_wait() {
    let node = Node::new();
    assert!(node.poll(1));
    node.unprepared.set(1);
    assert!(!node.poll(2));
    assert!(!node.gossip(3), "gossip passed the frames that wait");
    assert!((3..=6).all(|number| node.poll(number)));
    assert!(*node.committed.borrow() == unfaulted());
}

/// The state jumped to holds frames 2 to 4; run on it, they would change it.
#[test]
fn a_state_jump_drops_the_waiting_frames_it_covers() {
    let node = Node::new();
    node.shards.fail_reads(0, 5);
    assert!(node.poll(1));
    for number in 2..=5 {
        assert!(!node.gossip(number) && !node.poll(number));
    }
    node.frames.state_jumped(4);
    assert!(node.poll(6));
    assert_eq!(
        node.numbers(),
        [1, 5, 6],
        "a frame executed on a state newer than it"
    );
    assert_eq!(*node.resets.borrow(), [(5, vec![1])]);
    assert_eq!(
        node.refreshed.borrow().first(),
        Some(&6),
        "the layouts stay owed over the jump"
    );
}
