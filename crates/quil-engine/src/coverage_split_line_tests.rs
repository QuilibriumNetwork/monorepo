//! The line of parents waiting to split: how many may fall due in one epoch,
//! who goes first, and what holds or gives back a place.

use super::tests::{build_merge_monitor, merge_events, CapturingDistributor, ShardsRegistry};
use super::*;
use crate::frame_materializer::tests::logged;
use quil_types::consensus::epoch_for_frame;
use quil_types::store::ShardChangeKind::{self, Merge, Split};
use std::collections::HashSet;

/// Every shard's bit path and Active prover count.
type Grid = Vec<(Vec<bool>, u32)>;
type Pending = Arc<Mutex<Vec<PendingShardChange>>>;

const APP: [u8; 32] = [0x11; 32];
const FRAME: u64 = 1500;
const CAP: usize = MAX_SPLITS_PER_EPOCH as usize;

fn shard(bits: &[bool]) -> Vec<u8> {
    quil_forest::encode_shard_bit_path(&APP, bits)
}

/// The `depth`-bit path of `index`.
fn path(depth: u32, index: u32) -> Vec<bool> {
    (0..depth).rev().map(|bit| index >> bit & 1 == 1).collect()
}

/// `count` crowded sibling shards, in filter order.
fn crowded(count: u32) -> Grid {
    (0..count).map(|i| (path(7, i), 33 + i % 5)).collect()
}

fn children(parent: &[u8]) -> Vec<Vec<u8>> {
    let (_, bits) = quil_forest::decode_shard_bit_path(parent, 32).unwrap();
    [false, true]
        .map(|bit| shard(&[bits.as_slice(), &[bit]].concat()))
        .to_vec()
}

fn change(kind: ShardChangeKind, parent: Vec<u8>, effective_epoch: u64) -> PendingShardChange {
    PendingShardChange {
        kind,
        children: children(&parent),
        parent,
        effective_epoch,
        proposed_frame: 0,
    }
}

/// `count` changes of shards outside the grids above.
fn others(kind: ShardChangeKind, count: u32, effective_epoch: u64) -> Vec<PendingShardChange> {
    (0..count)
        .map(|i| change(kind, shard(&path(20, i)), effective_epoch))
        .collect()
}

/// One leader's monitor over `grid` and the network's committed changes.
struct Leader {
    monitor: CoverageMonitor,
    events: Arc<CapturingDistributor>,
}

impl Leader {
    fn new(grid: &Grid, pending: &Pending) -> Self {
        let events = Arc::new(CapturingDistributor(Mutex::new(Vec::new())));
        let monitor = CoverageMonitor::new(
            Arc::new(ShardsRegistry(
                grid.iter()
                    .map(|(bits, active)| (shard(bits), ProverStatus::Active, *active))
                    .collect(),
            )),
            events.clone(),
            CoverageThresholds::mainnet(),
            Arc::new(AtomicBool::new(false)),
        );
        monitor.set_split_proposer(Arc::new(|parent| Some(children(parent))));
        let pending = pending.clone();
        monitor.set_pending_change_provider(Arc::new(move || Ok(pending.lock().unwrap().clone())));
        Self { monitor, events }
    }

    /// The parents this leader proposes at `frame`, in order.
    fn leads(&self, frame: u64) -> Vec<Vec<u8>> {
        self.events.0.lock().unwrap().clear();
        self.monitor.propose_split_rebalance(frame);
        self.events
            .0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|event| match &event.data {
                ControlEventData::ShardSplit { filter, .. } => Some(filter.clone()),
                _ => None,
            })
            .collect()
    }
}

fn none() -> Pending {
    Pending::default()
}

fn pending(changes: Vec<PendingShardChange>) -> Pending {
    Arc::new(Mutex::new(changes))
}

fn commit(pending: &Pending, parents: Vec<Vec<u8>>, frame: u64) {
    pending.lock().unwrap().extend(
        parents
            .into_iter()
            .map(|p| change(Split, p, epoch_for_frame(frame) + 2)),
    );
}

fn first(grid: &Grid, skip: usize, count: usize) -> Vec<Vec<u8>> {
    grid[skip..skip + count]
        .iter()
        .map(|(bits, _)| shard(bits))
        .collect()
}

#[test]
fn one_epoch_holds_at_most_the_cap() {
    let grid = crowded(40);
    assert_eq!(
        Leader::new(&grid, &none()).leads(FRAME),
        first(&grid, 0, CAP),
        "SPLIT-CAP: the first parents by filter split, no more than the cap"
    );
}

#[test]
fn only_changes_due_in_the_same_epoch_take_a_place() {
    let epoch = epoch_for_frame(FRAME);
    let mut changes = others(Split, 15, epoch + 2);
    changes[10..]
        .iter_mut()
        .for_each(|c| c.effective_epoch = epoch + 1);
    let leader = Leader::new(&crowded(40), &pending(changes));
    assert_eq!(
        leader.leads(FRAME).len(),
        CAP - 10,
        "SPLIT-DUE: ten changes are due in the epoch a new split would get"
    );
}

#[test]
fn pending_merges_take_a_place() {
    let changes = others(Merge, 3, epoch_for_frame(FRAME) + 2);
    let leader = Leader::new(&crowded(40), &pending(changes));
    assert_eq!(
        leader.leads(FRAME).len(),
        CAP - 3,
        "SPLIT-MERGES: three merges due leave room for the cap less three"
    );
}

#[test]
fn an_unread_pending_set_proposes_no_split_and_warns_until_it_reads() {
    let grid = crowded(40);
    let leader = Leader::new(&grid, &none());
    let fail = || Err(quil_types::error::QuilError::Store("unreadable".into()));
    leader.monitor.set_pending_change_provider(Arc::new(fail));
    let mut proposed = Vec::new();
    let log = logged(|| {
        for frame in FRAME..FRAME + 5 {
            proposed.extend(leader.leads(frame));
        }
    });
    assert_eq!(
        proposed.len(),
        0,
        "SPLIT-UNREAD: a split was proposed without knowing how many are due"
    );
    let warned: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("WARN") && line.contains("pending shard changes"))
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "SPLIT-WARNS: one warning for five failed reads: {log}"
    );

    leader
        .monitor
        .set_pending_change_provider(Arc::new(|| Ok(Vec::new())));
    let log = logged(|| {
        assert_eq!(
            leader.leads(FRAME + 5),
            first(&grid, 0, CAP),
            "the next frame that can read them proposes"
        );
    });
    assert!(
        log.lines()
            .any(|line| line.contains("succeeded after failures") && line.contains("attempts=5")),
        "SPLIT-RECOVERS: the end of the failed reads is not logged: {log}"
    );
}

#[test]
fn leaders_reading_the_same_state_pick_the_same_parents() {
    let grid = crowded(40);
    let shuffled: Grid = (0..40).map(|i| grid[(i * 7 + 3) % 40].clone()).collect();
    let pending = none();
    let one = Leader::new(&grid, &pending).leads(FRAME);
    let two = Leader::new(&shuffled, &pending).leads(FRAME + 5);
    assert_eq!(
        one, two,
        "SPLIT-ORDER: another registry order picked other parents"
    );
}

#[test]
fn an_open_proposal_holds_its_place() {
    let grid = crowded(40);
    let leader = Leader::new(&grid, &none());
    assert_eq!(leader.leads(FRAME).len(), CAP);
    assert_eq!(
        leader.leads(FRAME + 1).len(),
        0,
        "SPLIT-OPEN: uncommitted proposals gave their places away"
    );
    assert_eq!(
        leader.leads(FRAME + REBALANCE_COOLDOWN_FRAMES),
        first(&grid, 0, CAP),
        "the same parents are tried again once their proposals are void"
    );
}

/// A proposal of an epoch's last frame can still commit in the next epoch, and
/// then falls due with that epoch's own.
#[test]
fn an_open_proposal_holds_its_place_across_an_epochs_edge() {
    let first_frame = quil_types::consensus::epoch_start_frame(3);
    let leader = Leader::new(&crowded(40), &none());
    assert_eq!(leader.leads(first_frame - 1).len(), CAP);
    assert_eq!(
        leader.leads(first_frame).len(),
        0,
        "SPLIT-EDGE: the new epoch forgot proposals that can still commit"
    );
}

/// The worst line without a merge: the waiting parent sorts last of its depth,
/// and every other shard, the children of each split too, is crowded at once
/// and more crowded than it. Only shallower shards and its own depth's sort
/// ahead, each splits once, and their count bounds the wait.
#[test]
fn a_waiting_parent_is_reached_while_new_ones_sort_ahead() {
    const DEPTH: usize = 7;
    let waiting = vec![true; DEPTH];
    // The grid: 64 shards of six bits, the last one split into `waiting` and its
    // sibling. Leaders that served the most crowded first would never reach it.
    let mut grid: Grid = (0..63).map(|i| (path(6, i), 40)).collect();
    grid.push((path(DEPTH as u32, 126), 40));
    grid.push((waiting.clone(), 33));
    let ahead: usize = grid
        .iter()
        .filter(|(bits, _)| *bits != waiting)
        .map(|(bits, _)| (1 << (DEPTH - bits.len() + 1)) - 1)
        .sum();

    let pending = none();
    let first_epoch = epoch_for_frame(FRAME);
    let length = quil_types::consensus::epoch_length_frames();
    let bound = (ahead as u64 + 1).div_ceil(CAP as u64);
    // A split relieves its parent two epochs on, so the line is also idle
    // while the changes proposed so far are pending: two epochs a level.
    let bound = bound + 2 * DEPTH as u64;
    let mut served = None;
    for waited in 0..=bound {
        let frame = FRAME + waited * length;
        let epoch = first_epoch + waited;
        pending.lock().unwrap().retain(|due| {
            if due.effective_epoch > epoch {
                return true;
            }
            grid.retain(|(bits, _)| shard(bits) != due.parent);
            for child in &due.children {
                let (_, bits) = quil_forest::decode_shard_bit_path(child, 32).unwrap();
                grid.push((bits, 40));
            }
            false
        });
        // Another leader each epoch: none remembers who waited.
        let proposed = Leader::new(&grid, &pending).leads(frame);
        assert!(proposed.len() <= CAP);
        if proposed.contains(&shard(&waiting)) {
            served = Some(waited);
            break;
        }
        commit(&pending, proposed, frame);
    }
    let served = served.unwrap_or_else(|| {
        panic!("SPLIT-WAIT: the parent still waits after {bound} epochs, {ahead} splits ahead")
    });
    assert!(served > 0, "it did wait");
}

#[test]
fn a_shard_that_cannot_divide_takes_no_place() {
    let grid = crowded(40);
    let leader = Leader::new(&grid, &none());
    let whole: HashSet<Vec<u8>> = first(&grid, 0, CAP).into_iter().collect();
    leader.monitor.set_split_proposer(Arc::new(move |parent| {
        (!whole.contains(parent)).then(|| children(parent))
    }));
    assert_eq!(
        leader.leads(FRAME),
        first(&grid, CAP, CAP),
        "SPLIT-WHOLE: shards that cannot divide held the line"
    );
}

#[test]
fn a_parent_tried_twice_goes_behind_the_others() {
    let grid = crowded(CAP as u32 + 5);
    let leader = Leader::new(&grid, &none());
    let refused = first(&grid, 0, CAP);
    assert_eq!(leader.leads(FRAME), refused);
    assert_eq!(leader.leads(FRAME + REBALANCE_COOLDOWN_FRAMES), refused);
    let third = leader.leads(FRAME + 2 * REBALANCE_COOLDOWN_FRAMES);
    let mut expected = first(&grid, CAP, 5);
    expected.extend(first(&grid, 0, CAP - 5));
    assert_eq!(
        third, expected,
        "SPLIT-TRIES: parents whose splits never commit held the line"
    );
    // A new epoch gives them their places again.
    let next = FRAME + quil_types::consensus::epoch_length_frames();
    assert_eq!(leader.leads(next), refused);
}

/// The most splits one epoch can hold: each of the leaders whose proposals are
/// open together adds a full cap when no two see the same parents. Once those
/// commit, no leader proposes more for that epoch.
#[test]
fn leaders_with_differing_views_exceed_the_cap_by_a_cap_each_at_most() {
    const LEADERS: usize = 4;
    let grid = crowded(120);
    let pending = none();
    let leaders: Vec<Leader> = (0..LEADERS)
        .map(|k| Leader::new(&grid[k * 30..(k + 1) * 30].to_vec(), &pending))
        .collect();
    let mut open = Vec::new();
    for frame in 0..8 {
        open.extend(leaders[frame % LEADERS].leads(FRAME + frame as u64));
    }
    commit(&pending, open, FRAME);
    let after = FRAME + 2 * REBALANCE_COOLDOWN_FRAMES;
    for (k, leader) in leaders.iter().enumerate() {
        let more = leader.leads(after + k as u64);
        commit(&pending, more, after);
    }
    assert_eq!(
        pending.lock().unwrap().len(),
        LEADERS * CAP,
        "SPLIT-LEADERS: one epoch holds more than a cap for each leader"
    );
}

/// A starved pair and its inventory.
fn starved_pair() -> (Vec<u8>, Vec<ShardCoverageEntry>) {
    let parent = vec![0xAA; 32];
    let inventory = [0x00, 0x80]
        .map(|suffix| ShardCoverageEntry {
            filter: [parent.as_slice(), &[suffix]].concat(),
            size: 1 << 20,
            active_count: 1,
            joining_count: 0,
        })
        .to_vec();
    (parent, inventory)
}

#[test]
fn a_merge_is_proposed_while_no_split_has_room() {
    let (parent, inventory) = starved_pair();
    let (monitor, events) = build_merge_monitor();
    let full = others(Split, CAP as u32, epoch_for_frame(FRAME) + 2);
    monitor.set_pending_change_provider(Arc::new(move || Ok(full.clone())));
    monitor.propose_merge_rebalance(FRAME, &inventory);
    let merges: Vec<Vec<u8>> = merge_events(&events).into_iter().map(|m| m.1).collect();
    assert_eq!(
        merges,
        vec![parent],
        "SPLIT-ROOM-MERGE: a merge waited for the splits' room"
    );
}

#[test]
fn an_unread_pending_set_stops_no_merge() {
    let (parent, inventory) = starved_pair();
    let (monitor, events) = build_merge_monitor();
    monitor.set_pending_change_provider(Arc::new(|| {
        Err(quil_types::error::QuilError::Store("unreadable".into()))
    }));
    monitor.propose_merge_rebalance(FRAME, &inventory);
    let merges: Vec<Vec<u8>> = merge_events(&events).into_iter().map(|m| m.1).collect();
    assert_eq!(
        merges,
        vec![parent],
        "SPLIT-UNREAD-MERGE: a failed read stopped a merge"
    );
}

#[test]
fn the_wait_is_logged_once_an_epoch() {
    let grid = crowded(40);
    let leader = Leader::new(&grid, &none());
    let next = FRAME + quil_types::consensus::epoch_length_frames();
    let log = logged(|| {
        for frame in [FRAME, FRAME + 1, next, next + 1] {
            leader.leads(frame);
        }
    });
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("wait for a later epoch"))
        .collect();
    assert_eq!(lines.len(), 2, "SPLIT-LOG: one line an epoch: {log}");
    assert!(lines[0].contains("waiting=23") && lines[0].contains("longest_wait_epochs=0"));
    assert!(lines[1].contains("longest_wait_epochs=1"), "{}", lines[1]);
}

/// Shards whose data cannot divide wait for nothing, whatever the room.
#[test]
fn shards_that_cannot_divide_are_not_counted_as_waiting() {
    let grid = crowded(40);
    let leader = Leader::new(&grid, &none());
    let whole: HashSet<Vec<u8>> = first(&grid, 20, 20).into_iter().collect();
    leader.monitor.set_split_proposer(Arc::new(move |parent| {
        (!whole.contains(parent)).then(|| children(parent))
    }));
    let log = logged(|| assert_eq!(leader.leads(FRAME).len(), CAP));
    assert!(
        log.contains("waiting=3 "),
        "SPLIT-INDIVISIBLE: only three of the shards without room can divide: {log}"
    );
}
