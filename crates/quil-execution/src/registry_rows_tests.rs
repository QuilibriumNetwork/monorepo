// Included into `prover_registry::tests`.

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

fn row_address(n: u64) -> [u8; 32] {
    [n as u8 + 1; 32]
}

/// A row of any kind the registry reads: provers (some retired), allocations
/// owned by provers with and without rows, leaf roots whose keys collide
/// across rows, rewards, rows without a type and rows that do not decode.
fn random_row(rng: &mut Rng) -> Vec<u8> {
    let filters = [vec![0xA1u8; 32], vec![0xA2u8; 32], vec![0xA3u8; 33]];
    let cls = "allocation:ProverAllocation";
    match rng.below(8) {
        0 | 1 => build_sub_tree(vec![
            type_hash_leaf("prover:Prover"),
            field_leaf("prover:Prover", "PublicKey", vec![0xC0 + rng.below(4) as u8; 57 + rng.below(3) as usize]),
            field_leaf("prover:Prover", "Status", vec![rng.below(5) as u8]),
            field_leaf("prover:Prover", "Seniority", rng.below(1000).to_be_bytes().to_vec()),
        ]),
        2..=4 => {
            // An empty owner does not decode.
            let owner = match rng.below(16) {
                0 | 1 => vec![9u8; 20],
                2 => Vec::new(),
                _ => row_address(rng.below(10)).to_vec(),
            };
            let mut fields = vec![
                type_hash_leaf(cls),
                field_leaf(cls, "Prover", owner),
                field_leaf(cls, "Status", vec![rng.below(5) as u8]),
                field_leaf(cls, "ConfirmationFilter", filters[rng.below(3) as usize].clone()),
                field_leaf(cls, "LastActiveFrameNumber", rng.below(100).to_be_bytes().to_vec()),
            ];
            if rng.below(2) == 0 {
                let release = crate::global_intrinsic::prover_release::Release { version: [2, 1, 0], patch: 26, subpatch: 3 };
                fields.push(field_leaf(cls, "RingEpoch", rng.below(5).to_be_bytes().to_vec()));
                fields.push(field_leaf(cls, "RingSeniority", rng.below(5).to_be_bytes().to_vec()));
                fields.push(field_leaf(cls, "Ring", vec![rng.below(3) as u8]));
                fields.push(field_leaf(cls, "Release", release.to_bytes().to_vec()));
            }
            build_sub_tree(fields)
        }
        5 if rng.below(2) == 0 => {
            // A hash registration (epochs 1 and 2 in these tests), sealed or
            // still awaiting its seal.
            use crate::global_intrinsic::materialize::{mark_registration_sealed, upsert_leaf_root_registration};
            let epoch = 1 + rng.below(2);
            let tree = upsert_leaf_root_registration(
                None,
                &[rng.below(2) as u8 + 1; 32],
                &filters[rng.below(2) as usize],
                &[rng.below(2) as u32],
                epoch,
                &[rng.below(250) as u8; 96],
                rng.below(9),
                100,
            )
            .unwrap();
            let tree = if rng.below(2) == 0 { mark_registration_sealed(&tree, epoch, 101).unwrap().unwrap() } else { tree };
            vertex_tree_to_blob(&tree)
        }
        5 => {
            let tree = crate::global_intrinsic::materialize::create_leaf_root_vertex_tree(
                &[rng.below(2) as u8 + 1; 32],
                &filters[rng.below(2) as usize],
                &[rng.below(2) as u32],
                rng.below(3),
                &[rng.below(250) as u8; 74],
                rng.below(9),
                100,
            )
            .unwrap();
            let mut tree = tree;
            if rng.below(3) == 0 {
                // A second slot for the same epoch: the later slot wins.
                let cls = "leafroot:LeafRootRegistration";
                let epoch = crate::global_schema::read_field(&tree, cls, "Epoch").unwrap();
                crate::global_schema::write_field(&mut tree, cls, "PrevEpoch", &epoch).unwrap();
                crate::global_schema::write_field(&mut tree, cls, "PrevLeafRoot", &[0x5A; 74]).unwrap();
            }
            vertex_tree_to_blob(&tree)
        }
        6 if rng.below(2) == 0 => {
            // A storage seat; two members on two shards, so keys repeat.
            let mut seat = crate::global_intrinsic::storage_seat::Seat::new(
                [rng.below(2) as u8 + 1; 32], filters[rng.below(2) as usize].clone(),
            );
            seat.register(1 + rng.below(2), &[vec![rng.below(3) as u32]], 100);
            if rng.below(2) == 0 {
                seat.seal(1, 101);
            }
            vertex_tree_to_blob(&seat.to_tree().unwrap())
        }
        6 if rng.below(2) == 0 => {
            // A storage snapshot record; two shards, epochs sharing a ring slot.
            let snapshot = quil_types::consensus::StorageSnapshotRoots {
                epoch: 2 + 4 * rng.below(2), frame: 40 + rng.below(5), anchor: 7, roots: [[rng.below(3) as u8; 32]; 4],
            };
            let filter = filters[rng.below(2) as usize].clone();
            vertex_tree_to_blob(&crate::global_intrinsic::storage_snapshot::to_tree(&filter, &snapshot).unwrap())
        }
        6 => build_sub_tree(vec![type_hash_leaf("reward:ProverReward")]),
        _ if rng.below(2) == 0 => vec![0xEE; 1 + rng.below(40) as usize],
        _ => build_sub_tree(vec![field_leaf("prover:Prover", "Seniority", vec![1; 8])]),
    }
}

fn put_row(store: &RocksHypergraphStore, phase: &str, address: &[u8; 32], value: Option<&[u8]>) {
    let shard = quil_store::encoding::prover_registry_shard();
    let mut vk = shard.l2.to_vec();
    vk.extend_from_slice(address);
    let key = quil_store::encoding::hypergraph_vertex_data_key("vertex", phase, &shard, &vk);
    let txn = store.new_transaction(false).unwrap();
    match value {
        Some(value) => txn.set(&key, value).unwrap(),
        None => txn.delete(&key).unwrap(),
    }
    txn.commit().unwrap();
}

fn refreshed(store: &RocksHypergraphStore, limits: RegistryLimits) -> InMemoryProverRegistry {
    let mut registry = InMemoryProverRegistry::new();
    registry.refresh_with_limits(store, limits).unwrap();
    registry
}

// Publication updates a branch's registry from the rows its frame wrote
// instead of rescanning them all; one archive spent 3 s per frame on the
// rescan. The update must leave exactly what a rescan leaves.
#[test]
fn row_updates_leave_what_a_full_refresh_leaves() {
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(1));
    let (_tmp, store) = temp_store();
    let limits = RegistryLimits::UNBOUNDED;
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for n in 0..24 {
        put_row(&store, "adds", &row_address(n), Some(&random_row(&mut rng)));
        if rng.below(6) == 0 {
            put_row(&store, "removes", &row_address(n), Some(&[1, 2, 3]));
        }
    }
    let mut updated = refreshed(&store, limits);
    let mut updates = 0;
    for round in 0..300 {
        let mut written: std::collections::BTreeMap<[u8; 32], registry_rows::Written> = Default::default();
        for _ in 0..1 + rng.below(4) {
            let address = row_address(rng.below(26));
            let entry = written.entry(address).or_default();
            match rng.below(10) {
                0..=5 => {
                    put_row(&store, "adds", &address, Some(&random_row(&mut rng)));
                    entry.adds = true;
                }
                6 => {
                    put_row(&store, "adds", &address, None);
                    entry.adds = true;
                }
                7 | 8 => {
                    put_row(&store, "removes", &address, Some(&vec![7; 1 + rng.below(9) as usize]));
                    entry.removes = true;
                }
                _ => {
                    put_row(&store, "removes", &address, None);
                    entry.removes = true;
                }
            }
        }
        let snapshot = store.capture_tree_snapshot().unwrap().unwrap();
        let fresh = refreshed(&store, limits);
        if updated.update_rows(snapshot.as_ref(), &written, limits, None).unwrap() {
            updates += 1;
            assert_eq!(updated.content(), fresh.content(), "round {round}");
            assert!(updated.scanned.is_none(), "an update is not a database scan");
        } else {
            updated = fresh;
        }
    }
    assert!(updates > 250, "updates applied: {updates}");
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
}

/// What the rows of a store hold, read without the row index: every row
/// charged, each effective one decoded in both passes.
fn scanned_without_an_index(
    adds: &std::collections::BTreeMap<[u8; 32], Vec<u8>>,
    removes: &std::collections::BTreeMap<[u8; 32], Vec<u8>>,
) -> InMemoryProverRegistry {
    let shard = quil_store::encoding::prover_registry_shard();
    let mut budget = RegistryBudget::new(RegistryLimits::UNBOUNDED).unwrap();
    let mut largest = 0;
    for value in adds.values().chain(removes.values()) {
        budget.input(64, value.len(), true).unwrap();
        largest = largest.max(value.len());
    }
    let effective: Vec<(Vec<u8>, Vec<u8>)> = adds
        .iter()
        .filter(|(address, _)| !removes.contains_key(*address))
        .map(|(address, value)| ([&shard.l2[..], &address[..]].concat(), value.clone()))
        .collect();
    let mut registry = InMemoryProverRegistry::new();
    registry.decode_vertices(&effective, &mut budget).unwrap();
    registry.resource_usage = budget.usage;
    (registry.largest_row, registry.largest_value) = (64 + largest, largest);
    registry.from_rows = true;
    registry
}

// The index keeps rows that feed no record by kind alone. After a refresh and
// after every kind of row update the registry must hold what a scan of the
// same rows without the index gives, and an archive's committee what the scan
// of the committed tree gives.
#[test]
fn indexed_rows_leave_what_a_scan_without_the_index_reads() {
    use std::collections::BTreeMap;
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(1));
    let limits = RegistryLimits::UNBOUNDED;
    for archive in [false, true] {
        let (_tmp, store) = temp_store();
        let crdt = quil_hypergraph::HypergraphCrdt::new(store.clone(), Arc::new(quil_types::crypto::NoopInclusionProver));
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        let (mut adds, mut removes) = (BTreeMap::new(), BTreeMap::new());
        let refresh = || {
            let mut registry = InMemoryProverRegistry::new();
            let snapshot = store.capture_tree_snapshot().unwrap().unwrap();
            registry.refresh_rows(snapshot.as_ref(), limits, archive, None).unwrap();
            registry
        };
        for n in 0..24 {
            let row = random_row(&mut rng);
            put_row(&store, "adds", &row_address(n), Some(&row));
            adds.insert(row_address(n), row);
        }
        let mut updated = refresh();
        // Rows added, changed, deleted, tombstoned and untombstoned; then
        // provers, allocations, rewards, unknown rows, leaf roots, seats and
        // snapshots compared.
        let (mut edits, mut kinds, mut scans) = ([0usize; 5], [0usize; 7], 0);
        for round in 0..200 {
            let mut written: BTreeMap<[u8; 32], registry_rows::Written> = BTreeMap::new();
            for _ in 0..1 + rng.below(4) {
                let address = row_address(rng.below(26));
                let entry = written.entry(address).or_default();
                let edit = rng.below(10);
                let (phase, rows, value) = match edit {
                    0..=5 => ("adds", &mut adds, Some(random_row(&mut rng))),
                    6 => ("adds", &mut adds, None),
                    7 => ("removes", &mut removes, Some(vec![7; 1 + rng.below(9) as usize])),
                    _ => ("removes", &mut removes, None),
                };
                put_row(&store, phase, &address, value.as_deref());
                let held = match &value {
                    Some(value) => rows.insert(address, value.clone()).is_some(),
                    None => rows.remove(&address).is_some(),
                };
                match edit {
                    0..=5 => edits[usize::from(held)] += 1,
                    6 => edits[2] += usize::from(held),
                    7 => edits[3] += usize::from(!held && adds.contains_key(&address)),
                    _ => edits[4] += usize::from(held && adds.contains_key(&address)),
                }
                entry.adds |= phase == "adds";
                entry.removes |= phase == "removes";
            }
            let expected = scanned_without_an_index(&adds, &removes);
            let snapshot = store.capture_tree_snapshot().unwrap().unwrap();
            assert!(updated.update_rows(snapshot.as_ref(), &written, limits, None).unwrap(), "round {round}");
            let fresh = refresh();
            assert_eq!(fresh.content(), expected.content(), "refresh, archive {archive}, round {round}");
            assert_eq!(updated.content(), expected.content(), "update, archive {archive}, round {round}");
            for (kind, held) in kinds.iter_mut().zip([
                expected.prover_vertex_count, expected.allocation_vertex_count, expected.reward_vertex_count,
                expected.unknown_vertex_count, expected.leaf_root_vertex_count, expected.seat_cache.len(),
                expected.snapshot_cache.len(),
            ]) {
                *kind += held;
            }

            for registry in [&fresh, &updated] {
                let indexed = registry.rows.as_ref().unwrap().committee_scan(None).unwrap();
                assert!(archive || indexed.is_none());
                // No scan: two rows name one seat, and the reader takes the tree.
                let Some(indexed) = indexed else { continue };
                let full = CommittedProverScan::try_scan(&crdt).unwrap();
                assert_eq!(indexed.addr_to_pubkey, full.addr_to_pubkey, "round {round}");
                assert_eq!(indexed.seniority, full.seniority, "round {round}");
                assert_eq!(indexed.ring_keys, full.ring_keys, "round {round}");
                assert_eq!(indexed.releases, full.releases, "round {round}");
                assert_eq!(indexed.seats, full.seats, "round {round}");
                assert_eq!(format!("{:?}", indexed.allocations), format!("{:?}", full.allocations), "round {round}");
                scans += 1;
            }
        }
        assert!(edits.iter().all(|n| *n > 0), "edits seen: {edits:?}");
        assert!(kinds.iter().all(|n| *n > 0), "rows seen: {kinds:?}");
        assert!(!archive || scans > 100, "committees compared: {scans}");
    }
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
}

// Members find their storage seats — what to seal, what they committed —
// through the registry, which live nodes build from rows; the rows path once
// left the registrations awaiting a seal out, so no member ever proved one.
#[test]
fn rows_carry_storage_seats() {
    use crate::global_intrinsic::storage_seat::Seat;
    let (_tmp, store) = temp_store();
    let limits = RegistryLimits::UNBOUNDED;
    let (member, filter) = ([0x31u8; 32], vec![0xA1u8; 32]);
    let mut seat = Seat::new(member, filter.clone());
    seat.register(4, &[vec![2], vec![1]], 201);
    let address = row_address(3);
    put_row(&store, "adds", &address, Some(&vertex_tree_to_blob(&seat.to_tree().unwrap())));
    let mut registry = refreshed(&store, limits);
    assert!(registry.from_rows);
    let slot = registry.get_storage_seat_slot(&member, &filter, 4).unwrap();
    assert_eq!((slot.leaves.clone(), slot.registered_at, slot.sealed_at), (vec![vec![1], vec![2]], 201, None));
    assert!(registry.get_storage_seat_slot(&member, &filter, 5).is_none());

    seat.seal(4, 205);
    put_row(&store, "adds", &address, Some(&vertex_tree_to_blob(&seat.to_tree().unwrap())));
    let written = [(address, registry_rows::Written { adds: true, ..Default::default() })].into_iter().collect();
    let snapshot = store.capture_tree_snapshot().unwrap().unwrap();
    assert!(registry.update_rows(snapshot.as_ref(), &written, limits, None).unwrap());
    assert_eq!(registry.get_storage_seat_slot(&member, &filter, 4).unwrap().sealed_at, Some(205));
    assert_eq!(registry.content(), refreshed(&store, limits).content());
}

#[test]
fn rows_carry_storage_snapshots() {
    use crate::global_intrinsic::storage_snapshot;
    use quil_types::consensus::StorageSnapshotRoots;
    let (_tmp, store) = temp_store();
    let limits = RegistryLimits::UNBOUNDED;
    let filter = vec![0xA2u8; 33];
    let snapshot = |epoch: u64, seed: u8| StorageSnapshotRoots { epoch, frame: 50, anchor: 9, roots: [[seed; 32]; 4] };
    let address = row_address(4);
    put_row(&store, "adds", &address, Some(&vertex_tree_to_blob(&storage_snapshot::to_tree(&filter, &snapshot(5, 1)).unwrap())));
    let mut registry = refreshed(&store, limits);
    assert!(registry.from_rows);
    assert_eq!(registry.get_storage_snapshot(&filter, 5), Some(&snapshot(5, 1)));
    assert_eq!(registry.get_storage_snapshot(&filter, 9), None, "the ring slot holds epoch 5");

    // The record reused for epoch 9.
    put_row(&store, "adds", &address, Some(&vertex_tree_to_blob(&storage_snapshot::to_tree(&filter, &snapshot(9, 2)).unwrap())));
    let written = [(address, registry_rows::Written { adds: true, ..Default::default() })].into_iter().collect();
    let captured = store.capture_tree_snapshot().unwrap().unwrap();
    assert!(registry.update_rows(captured.as_ref(), &written, limits, None).unwrap());
    assert_eq!(registry.get_storage_snapshot(&filter, 9), Some(&snapshot(9, 2)));
    assert_eq!(registry.get_storage_snapshot(&filter, 5), None);
    assert_eq!(registry.content(), refreshed(&store, limits).content());
}

// An update a refresh would refuse fails the same way and changes nothing.
#[test]
fn a_row_update_past_a_limit_fails_like_a_refresh_and_changes_nothing() {
    let (_tmp, store) = temp_store();
    let mut rng = Rng(7);
    for n in 0..8 {
        put_row(&store, "adds", &row_address(n), Some(&random_row(&mut rng)));
    }
    let limits = RegistryLimits { max_record_bytes: 4096, ..RegistryLimits::UNBOUNDED };
    let mut registry = refreshed(&store, limits);
    let before = registry.content();
    put_row(&store, "adds", &row_address(3), Some(&vec![0xEE; 8192]));
    let written = [(row_address(3), registry_rows::Written { adds: true, removes: false })].into();
    let snapshot = store.capture_tree_snapshot().unwrap().unwrap();
    assert!(registry.update_rows(snapshot.as_ref(), &written, limits, None).is_err());
    assert!(InMemoryProverRegistry::new().refresh_with_limits(store.as_ref(), limits).is_err());
    assert_eq!(registry.content(), before);
}

// Where a row update could differ from a refresh it declines.
#[test]
fn a_row_update_declines_after_a_direct_edit_or_with_no_rows_left() {
    let (_tmp, store) = temp_store();
    let limits = RegistryLimits::UNBOUNDED;
    let only = row_address(0);
    put_row(&store, "adds", &only, Some(&build_sub_tree(vec![
        type_hash_leaf("allocation:ProverAllocation"),
        field_leaf("allocation:ProverAllocation", "Prover", row_address(0).to_vec()),
        field_leaf("allocation:ProverAllocation", "Status", vec![1]),
        field_leaf("allocation:ProverAllocation", "ConfirmationFilter", vec![0xA1; 32]),
    ])));
    let written = [(only, registry_rows::Written { adds: true, removes: false })].into();

    let mut edited = refreshed(&store, limits);
    assert_eq!(edited.update_prover_activity(&only, &[0xA1; 32], 50), 1);
    let snapshot = store.capture_tree_snapshot().unwrap().unwrap();
    assert!(!edited.update_rows(snapshot.as_ref(), &written, limits, None).unwrap());

    let mut emptied = refreshed(&store, limits);
    put_row(&store, "adds", &only, None);
    let snapshot = store.capture_tree_snapshot().unwrap().unwrap();
    assert!(!emptied.update_rows(snapshot.as_ref(), &written, limits, None).unwrap(), "a refresh would read the legacy tree");
}

// Committee-indexed reads fetch rows in batches, in address order. A read
// out of that order was caught only by a debug assertion; a release build
// returned another address's row. It fails now, at any row of a batch.
#[test]
fn a_batched_row_read_out_of_address_order_fails() {
    let (_tmp, store) = temp_store();
    let addresses = [row_address(1), row_address(2), row_address(3)];
    for (n, address) in addresses.iter().enumerate() {
        put_row(&store, "adds", address, Some(&[n as u8 + 1; 4]));
    }
    let written: std::collections::BTreeMap<[u8; 32], registry_rows::Written> =
        addresses.iter().map(|a| (*a, registry_rows::Written { adds: true, removes: false })).collect();
    let snapshot = store.capture_tree_snapshot().unwrap().unwrap();
    let shard = quil_store::encoding::prover_registry_shard();
    let page = RegistryLimits::UNBOUNDED.page();
    let reader = || registry_rows::phase_reader(snapshot.as_ref(), &shard, "adds", &written, page, true);

    let mut read = reader();
    for (n, address) in addresses.iter().enumerate() {
        assert_eq!(read(address).unwrap(), Some(vec![n as u8 + 1; 4]), "in order, each address reads its own row");
    }
    let mut read = reader();
    assert_eq!(read(&addresses[0]).unwrap(), Some(vec![1; 4]));
    assert!(read(&addresses[2]).is_err(), "the next buffered row is the second address's");
    assert!(reader()(&addresses[1]).is_err(), "a batch starts at the first address");
}
