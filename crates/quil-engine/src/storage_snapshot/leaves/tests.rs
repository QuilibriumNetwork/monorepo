use quil_hypergraph::Location;
use rand::{Rng, SeedableRng};

use super::*;
use crate::coverage::tests::{build_merge_monitor, merge_events, CapturingDistributor};
use crate::coverage::CoverageMonitor;
use crate::storage_snapshot::tests::{capture_logs, test_crdt};

const APP: [u8; 32] = [0x5A; 32];
/// Holds one of the [`VALUE`]-byte values, not two.
const ONE_VALUE: u128 = 450;
const VALUE: usize = 300;
const TOO_MANY: &str = "resulting shard would have too many storage leaves";
const UNREADABLE: &str = "could not count the resulting shard's storage leaves";
const NEAR: &str = "shard storage seal near its size limit";
const ENDED: &str = "shard storage seal no longer near its size limit";

fn location(first: [u8; 4]) -> Location {
    let mut data_address = [7; 32];
    data_address[..4].copy_from_slice(&first);
    Location {
        app_address: APP,
        data_address,
    }
}

/// `leads` as the first address bits of one value each, committed.
fn shard_of(leads: &[u32]) -> Arc<HypergraphCrdt> {
    let crdt = test_crdt();
    for lead in leads {
        crdt.add_vertex(&location(lead.to_be_bytes()), &[3; VALUE])
            .unwrap();
    }
    crdt.commit(1).unwrap();
    split_in_halves(&crdt);
    crdt
}

/// Cut the app into its two halves, so that the inventory sizes each.
fn split_in_halves(crdt: &HypergraphCrdt) {
    let prefixes = [false, true].map(|bit| quil_forest::bit_path_to_prefix(&[bit]));
    crdt.refresh_app_shard_prefixes(APP, prefixes.to_vec())
        .unwrap();
}

/// `2^bits` addresses, one under each of the first `bits` bits.
fn even(bits: u32) -> Vec<u32> {
    (0..1 << bits).map(|lead| lead << (32 - bits)).collect()
}

fn halves() -> [Vec<u8>; 2] {
    [false, true].map(|bit| quil_forest::encode_shard_bit_path(&APP, &[bit]))
}

/// The app's two half shards as the inventory sizes them, both starved.
fn pair(crdt: &HypergraphCrdt) -> [ShardCoverageEntry; 2] {
    halves().map(|filter| ShardCoverageEntry {
        size: crdt
            .sub_shard_metadata_for_filter(&filter)
            .map_or(0, |live| u64::try_from(live.size).unwrap()),
        filter,
        active_count: 1,
        joining_count: 0,
    })
}

/// A leader reading `crdt`, on a thread whose leaves hold one value.
fn leader(crdt: &Arc<HypergraphCrdt>) -> (CoverageMonitor, Arc<CapturingDistributor>) {
    set_leaf_caps_for_thread(Some(LeafCaps::bytes(ONE_VALUE)));
    let (monitor, events) = build_merge_monitor();
    monitor.set_unified_provider(Arc::new(|| true));
    monitor.set_merge_leaf_counter(merge_leaf_counter(crdt.clone()));
    (monitor, events)
}

/// The app as its members capture it, from each half at its roots.
fn members_capture(crdt: &Arc<HypergraphCrdt>, epoch: u64) -> Captured {
    let sources = halves().map(|half| current_source(crdt, &half, epoch));
    capture_at(crdt, &APP, epoch, &sources).unwrap()
}

/// Whether the merge of the app's halves, `leaves` in all, is proposed.
fn proposed(crdt: &Arc<HypergraphCrdt>, leaves: usize) -> bool {
    let (monitor, events) = leader(crdt);
    let members = members_capture(crdt, 5).prefixes.len();
    assert_eq!(members, leaves, "the shard's leaves");
    monitor.propose_merge_rebalance(100, &pair(crdt));
    let events = merge_events(&events).len();
    events == 1
}

fn lines(logs: &Mutex<Vec<u8>>, text: &str) -> Vec<String> {
    String::from_utf8(logs.lock().unwrap().clone())
        .unwrap()
        .lines()
        .filter(|line| line.contains(text))
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_merge_is_proposed_up_to_the_leaf_bound() {
    assert!(proposed(&shard_of(&even(4)), 16), "16 leaves refused");
    let mut leads = even(4);
    leads.push(0x0800_0000);
    assert!(
        !proposed(&shard_of(&leads), 17),
        "OVER-BOUND: 17 leaves proposed"
    );
    assert!(
        !proposed(&shard_of(&even(5)), 32),
        "OVER-BOUND: 32 leaves proposed"
    );
}

/// Leaves hold removed values, so a shard whose live size is one value may
/// have as many as a full one.
#[test]
fn removed_values_count_toward_the_leaf_bound() {
    let mut leads = even(4);
    leads.push(0x0800_0000);
    let crdt = shard_of(&leads);
    for lead in &leads[1..] {
        crdt.remove_vertex(&location(lead.to_be_bytes())).unwrap();
    }
    crdt.commit(2).unwrap();
    let live: u64 = pair(&crdt).iter().map(|half| half.size).sum();
    assert!((1..2 * VALUE as u64).contains(&live), "{live} live bytes");
    assert!(
        !proposed(&crdt, 17),
        "OVER-BOUND: 17 leaves of removed values proposed"
    );
}

/// Two values under one long run of address bits split at every bit of it.
#[test]
fn skewed_addresses_count_toward_the_leaf_bound() {
    // Apart at bit 15, then at bit 16, from the first.
    assert!(proposed(&shard_of(&[0, 1 << 17]), 16), "16 leaves refused");
    assert!(
        !proposed(&shard_of(&[0, 1 << 16]), 17),
        "OVER-BOUND: 17 leaves of skewed addresses proposed"
    );
}

#[test]
fn a_refused_merge_is_logged_once_a_cooldown() {
    let logs = capture_logs();
    let crdt = shard_of(&even(5));
    let (monitor, events) = leader(&crdt);
    for frame in 100..130 {
        monitor.propose_merge_rebalance(frame, &pair(&crdt));
    }
    assert_eq!(
        lines(&logs, TOO_MANY).len(),
        1,
        "REPEATED: lines a cooldown"
    );
    monitor.propose_merge_rebalance(130, &pair(&crdt));
    assert_eq!(lines(&logs, TOO_MANY).len(), 2);
    assert!(merge_events(&events).is_empty());
}

/// The app's vertex add nodes `depth` levels deep, by their store keys.
fn nodes(db: &quil_forest::CoordinatedDb, depth: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut prefix = quil_store::FOREST_NAMESPACE.to_vec();
    prefix.extend_from_slice(&[3, 33, quil_forest::Phase::VertexAdds as u8]);
    prefix.extend_from_slice(&APP);
    prefix.push(b'n');
    // Then the node's version and its depth, eight bytes each.
    let at = prefix.len() + 8;
    db.iterator(rocksdb::IteratorMode::From(
        &prefix,
        rocksdb::Direction::Forward,
    ))
    .map(|row| row.unwrap())
    .take_while(|(key, _)| key.starts_with(&prefix))
    .filter(|(key, _)| key[at..at + 8] == depth.to_le_bytes())
    .map(|(key, value)| (key.to_vec(), value.to_vec()))
    .collect()
}

/// A store, and a node on it whose app holds 16 values in 16 leaves.
fn held_in_a_database() -> (quil_store::RocksDb, Arc<HypergraphCrdt>) {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let crdt = Arc::new(HypergraphCrdt::new(
        Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
        Arc::new(quil_hypergraph::testing::StubProver),
    ));
    crdt.set_forest(quil_forest::Forest::with_namespace(
        db.inner(),
        quil_store::FOREST_NAMESPACE.to_vec(),
    ));
    crdt.set_unified_tree(true);
    for lead in even(4) {
        crdt.add_vertex(&location(lead.to_be_bytes()), &[3; VALUE])
            .unwrap();
    }
    crdt.commit(1).unwrap();
    split_in_halves(&crdt);
    (db, crdt)
}

/// A merge whose halves are over the bound by their sizes is refused for that
/// over a tree with a lost node too, whose leaves cannot be counted.
#[test]
fn an_over_bound_merge_over_a_lost_node_is_refused_by_its_sizes() {
    let logs = capture_logs();
    let (db, crdt) = held_in_a_database();
    let mut inventory = pair(&crdt);
    let (key, _) = nodes(&db.inner(), 1).pop().expect("a node");
    db.inner().delete(&key).unwrap();
    // 9 leaves and 8.
    inventory[0].size = 17 << 29;
    inventory[1].size = 15 << 29;
    let (monitor, events) = leader(&crdt);
    monitor.propose_merge_rebalance(100, &inventory);
    assert!(merge_events(&events).is_empty());
    let told = [TOO_MANY, UNREADABLE].map(|text| lines(&logs, text).len());
    assert_eq!(told, [1, 0], "OVER-BOUND: not refused by its sizes");
}

/// A tree this node lost part of is refused with one warning a cooldown, not
/// read as empty, and its merge is proposed once the part is back.
#[test]
fn an_unreadable_shard_is_refused_until_it_reads() {
    let logs = capture_logs();
    let (db, crdt) = held_in_a_database();
    let inventory = pair(&crdt);
    assert!(inventory.iter().all(|half| half.size > 0));
    let (monitor, events) = leader(&crdt);
    let mut frame = 100;
    for (round, depth) in [0, 1].into_iter().enumerate() {
        let (key, value) = nodes(&db.inner(), depth).pop().expect("a node");
        db.inner().delete(&key).unwrap();
        for at in frame..frame + 30 {
            monitor.propose_merge_rebalance(at, &inventory);
        }
        assert_eq!(
            merge_events(&events).len(),
            round,
            "UNREADABLE: a merge was proposed without the node at depth {depth}"
        );
        assert_eq!(
            lines(&logs, UNREADABLE).len(),
            round + 1,
            "one warning a cooldown"
        );
        db.inner().put(&key, &value).unwrap();
        monitor.propose_merge_rebalance(frame + 30, &inventory);
        assert_eq!(merge_events(&events).len(), round + 1, "readable again");
        frame += 60;
    }
    let warned = lines(&logs, UNREADABLE);
    assert!(
        warned.iter().all(|line| line.contains("WARN")),
        "{warned:?}"
    );
}

/// Fewer bytes than the inventory measured are not the whole shard. An empty
/// half's nominal size is no measure of its data.
#[test]
fn a_shard_read_smaller_than_its_inventory_is_refused() {
    // Every value in the first half.
    let crdt = shard_of(&[0, 1 << 28, 2 << 28]);
    let caps = LeafCaps::bytes(ONE_VALUE);
    let [mut held, mut empty] = pair(&crdt);
    assert!(held.size > 0 && empty.size == 0);
    let count = |held: &_, empty: &_| merged_leaves(&crdt, &APP, [held, empty], 5, 16, caps);
    empty.size = 1 << 20;
    assert!(count(&held, &empty).unwrap().is_some());
    held.size = u64::try_from(members_capture(&crdt, 5).size(&[]).unwrap()).unwrap();
    assert!(count(&held, &empty).unwrap().is_some());
    held.size += 1;
    assert!(
        count(&held, &empty).is_err(),
        "SHORT: counted a shard smaller than its inventory"
    );
}

/// A shard of random addresses, some close together, some values removed.
fn random_shard(rng: &mut impl Rng) -> Arc<HypergraphCrdt> {
    let crdt = test_crdt();
    let base: u32 = rng.gen();
    // Each half has a value, so each has a snapshot.
    let mut leads = vec![0, u32::MAX];
    for _ in 0..rng.gen_range(1..40) {
        leads.push(if rng.gen_bool(0.3) {
            base ^ (1 << rng.gen_range(16..32))
        } else {
            rng.gen()
        });
    }
    for lead in &leads {
        let value = vec![rng.gen(); rng.gen_range(1..600)];
        crdt.add_vertex(&location(lead.to_be_bytes()), &value)
            .unwrap();
    }
    crdt.commit(1).unwrap();
    split_in_halves(&crdt);
    for lead in &leads {
        if rng.gen_bool(0.3) {
            crdt.remove_vertex(&location(lead.to_be_bytes())).unwrap();
        }
    }
    crdt.commit(2).unwrap();
    crdt
}

/// Caps that split some of a [`random_shard`], by bytes or by nodes, and an
/// epoch on either side of persistent storage.
fn random_rule(rng: &mut impl Rng) -> (u64, LeafCaps) {
    let caps = LeafCaps {
        bytes: rng.gen_range(600..6_000),
        nodes: rng.gen_range(64..256),
    };
    (rng.gen_range(9..11), caps)
}

/// The rule as each member tiled its shard before a merge's leaves were
/// counted by it, kept as it was.
fn tiled_before(captured: &Captured, caps: LeafCaps) -> Vec<Vec<bool>> {
    let mut leaves = Vec::new();
    let mut pending = vec![Vec::new()];
    while let Some(relative) = pending.pop() {
        let bits = [captured.bits.as_slice(), &relative].concat();
        let fits = captured.size(&bits).unwrap() <= caps.bytes
            && (!quil_types::consensus::persistent_storage_at(captured.epoch)
                || captured.node_count(&leaf_prefix(&relative)).unwrap() <= caps.nodes);
        if bits.len() >= 256 || fits {
            leaves.push(relative);
            continue;
        }
        pending.push([relative.as_slice(), &[true]].concat());
        pending.push([relative.as_slice(), &[false]].concat());
    }
    leaves.sort();
    leaves
}

/// Members tile a shard as they did, and a leader counts the leaves they
/// will tile a merged one into.
#[test]
fn a_leader_counts_the_leaves_members_tile() {
    quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(10));
    let mut rng = rand::rngs::StdRng::seed_from_u64(208);
    let mut by_nodes = 0;
    for round in 0..60 {
        let crdt = random_shard(&mut rng);
        for _ in 0..4 {
            let (epoch, caps) = random_rule(&mut rng);
            set_leaf_caps_for_thread(Some(caps));
            let captured = members_capture(&crdt, epoch);
            let before = tiled_before(&captured, caps);
            assert_eq!(
                captured.partition(caps).unwrap(),
                before,
                "PARTITION: round {round}: members tile the shard otherwise"
            );
            let [first, second] = pair(&crdt);
            let count =
                |limit| merged_leaves(&crdt, &APP, [&first, &second], epoch, limit, caps).unwrap();
            assert_eq!(
                count(usize::MAX),
                Some(captured.prefixes.len()),
                "COUNT: round {round}: the leader counts other leaves than the members"
            );
            assert_eq!(count(before.len()), Some(before.len()));
            if before.len() > 1 {
                assert_eq!(count(before.len() - 1), None);
            }
            let bytes_alone = LeafCaps {
                nodes: u64::MAX,
                ..caps
            };
            by_nodes += usize::from(tiled_before(&captured, bytes_alone).len() < before.len());
        }
    }
    assert!(by_nodes > 20, "the node cap split {by_nodes} shards");
    set_leaf_caps_for_thread(None);
    quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
}

/// Judge `member`'s seat on a shard of `leads` in `epoch`, its leaves filled
/// to `percent`.
fn judge(member: &[u8], leads: &[u32], epoch: u64, percent: u128) {
    let crdt = shard_of(leads);
    let one = members_capture(&crdt, epoch).size(&[]).unwrap() / leads.len() as u128;
    set_leaf_caps_for_thread(Some(LeafCaps::bytes((one * 100).div_ceil(percent))));
    let captured = members_capture(&crdt, epoch);
    note_seal_size(member, &captured);
    note_seal_size(member, &captured);
    set_leaf_caps_for_thread(None);
}

/// The operator is told once an epoch of a seat over the bound, or at it with
/// a leaf over 90% full, and once when it no longer is.
#[test]
fn a_seat_near_its_size_limit_is_named_once_an_epoch_until_it_ends() {
    quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(10));
    let logs = capture_logs();
    let near = || lines(&logs, NEAR).len();
    let mut over = even(4);
    over.push(0x0800_0000);
    let member = [0xD1; 32];

    judge(&member, &over, 9, 80);
    judge(&member, &even(3), 10, 95);
    judge(&member, &even(4), 11, 89);
    assert_eq!(near(), 0, "EDGE: 16 leaves at 89% are named");
    judge(&member, &even(4), 12, 92);
    assert_eq!(near(), 1, "EDGE: 16 leaves at 92%, once in the epoch");
    judge(&member, &over, 13, 83);
    assert_eq!(near(), 2, "EDGE: 17 leaves, once in the epoch");
    let named = lines(&logs, NEAR).pop().unwrap();
    for part in [
        "WARN",
        &format!("filter={}", hex::encode(APP)),
        "epoch=13",
        "leaves=17",
        "empty=0",
        "fullest_leaf_percent=82",
        "estimated_bytes=3933766",
        "budget_bytes=4190208",
        "share_percent=93",
    ] {
        assert!(named.contains(part), "no {part} in {named}");
    }
    assert!(lines(&logs, ENDED).is_empty());
    judge(&member, &even(4), 14, 80);
    judge(&member, &even(4), 15, 80);
    assert_eq!(near(), 2);
    assert_eq!(lines(&logs, ENDED).len(), 1, "END: one line when it ends");

    // The estimate follows the member's last seal.
    note_seal_bytes(&member, 200_000, 2);
    judge(&member, &over, 16, 80);
    let named = lines(&logs, NEAR).pop().unwrap();
    assert!(named.contains("estimated_bytes=1700000"), "{named}");
    quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
}

#[test]
fn an_over_budget_seal_names_its_leaves_bytes_and_budget() {
    assert!(over_budget(SEAL_BUDGET_BYTES, 16, 16).is_none());
    let refusal = over_budget(SEAL_BUDGET_BYTES + 1, 18, 32)
        .unwrap()
        .to_string();
    for part in ["4190209 bytes", "leaf 18 of 32", "budget 4190208"] {
        assert!(refusal.contains(part), "no {part} in {refusal}");
    }
}
