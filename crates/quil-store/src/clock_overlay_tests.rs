use super::*;
use crate::{OverlayHypergraphStore, RocksClockStore};
use quil_types::store::{HypergraphStore, RequestOutcome, RequestStatus};

fn limits() -> quil_forest::OverlayLimits {
    quil_forest::OverlayLimits {
        max_delta_bytes: 2 << 20,
        max_delta_entries: 10_000,
        max_record_bytes: 64 << 10,
        max_read_bytes: 8 << 20,
        max_read_operations: 10_000,
        max_cursors: 16,
    }
}
fn database() -> (tempfile::TempDir, quil_forest::CoordinatedDb) {
    let dir = tempfile::tempdir().unwrap();
    let db = quil_forest::CoordinatedDb::new(rocksdb::DB::open_default(dir.path()).unwrap());
    (dir, db)
}
fn branch(db: quil_forest::CoordinatedDb) -> (Arc<ExecutionOverlay>, OverlayClockStore) {
    let overlay = Arc::new(ExecutionOverlay::capture(db, limits()).unwrap());
    let store = OverlayClockStore::new(overlay.clone());
    (overlay, store)
}
fn frame(n: u64) -> g::GlobalFrame {
    g::GlobalFrame {
        header: Some(g::GlobalFrameHeader {
            frame_number: n,
            rank: n,
            prover: vec![9],
            output: vec![n as u8; 32],
            ..Default::default()
        }),
        requests: vec![
            g::MessageBundle {
                timestamp: n as _,
                ..Default::default()
            },
            g::MessageBundle::default(),
        ],
    }
}
fn identity(f: &g::GlobalFrame) -> [u8; 32] {
    quil_crypto::poseidon::hash_bytes_to_32(&f.header.as_ref().unwrap().output).unwrap()
}
fn app(filter: &[u8], n: u64) -> g::AppShardFrame {
    g::AppShardFrame {
        header: Some(g::FrameHeader {
            address: filter.to_vec(),
            frame_number: n,
            rank: n,
            output: vec![n as u8; 32],
            ..Default::default()
        }),
        ..Default::default()
    }
}
fn outcomes() -> Vec<RequestOutcome> {
    vec![RequestOutcome {
        status: RequestStatus::Failed,
        error: "rejected operation".into(),
    }]
}
fn put(store: &dyn ClockStore, f: &g::GlobalFrame) {
    let t = store.new_transaction(false).unwrap();
    store.put_global_clock_frame(f, t.as_ref()).unwrap();
    t.commit().unwrap();
}

/// A header kept apart, its body never received, serves an execution branch's
/// header reads as it does the primary store's; whole-frame reads still miss
/// it, and a frame's own record comes first.
#[test]
fn a_branch_reads_a_header_kept_apart() {
    let (_dir, db) = database();
    let primary = RocksClockStore::new(db.clone());
    primary.put_global_frame(&frame(5), None).unwrap();
    let mut lone = frame(3);
    lone.requests.clear();
    lone.header.as_mut().unwrap().requests_root = vec![7; 64];
    crate::header_is_enough(primary.put_global_frame(&lone, None)).unwrap();
    assert!(primary.get_global_frame(3).is_err(), "premise: kept apart");

    let (overlay, store) = branch(db);
    assert_eq!(
        store
            .get_global_clock_frame_header(3)
            .expect("a branch misses a header kept apart"),
        lone.header.unwrap()
    );
    for read in [
        store.get_global_clock_frame(3).map(|_| ()),
        store.get_global_clock_frame_header(4).map(|_| ()),
    ] {
        assert!(matches!(read, Err(QuilError::NotFound(_))));
    }
    put(&store, &frame(3));
    assert_eq!(
        store.get_global_clock_frame_header(3).unwrap(),
        frame(3).header.unwrap()
    );
    overlay.close();
}

#[test]
fn canonical_frame_replay_preserves_publication_and_real_writes_name_the_caller() {
    use quil_types::store::KvDb;
    let rocks = crate::RocksDb::open_in_memory().unwrap();
    let db = rocks.inner();
    let clock = RocksClockStore::new(db.clone());
    let store: &dyn ClockStore = &clock;
    let direct = rocks.new_batch(false).unwrap();
    let original = frame(7);
    clock.put_global_frame(&original, None).unwrap();
    let execution = ExecutionOverlay::capture(db.clone(), limits()).unwrap();
    execution.get(&e::clock_global_frame_key(7)).unwrap();
    clock.warm_global_frame_cache().unwrap();
    let before = db.latest_sequence_number();
    let mut prefix = original.clone();
    for take in [2, 1, 0] {
        prefix.requests.truncate(take);
        store
            .put_global_clock_frame(&prefix, direct.as_ref())
            .unwrap();
        assert_eq!(db.latest_sequence_number(), before);
        assert_eq!(clock.get_global_frame(7).unwrap(), original);
    }
    execution.prepare_commit().unwrap().commit(&db).unwrap();

    let execution = ExecutionOverlay::capture(db.clone(), limits()).unwrap();
    let mut certified = original.clone();
    certified
        .header
        .as_mut()
        .unwrap()
        .public_key_signature_bls48581 =
        Some(quil_types::proto::keys::Bls48581AggregateSignature {
            signature: vec![5; 64],
            ..Default::default()
        });
    // A new certificate alone must invalidate the private execution, while the
    // old body remains readable through the cache and by a fresh store handle.
    prefix.header.clone_from(&certified.header);
    let before = db.latest_sequence_number();
    let caller_line = line!() + 1;
    let written = store.put_global_clock_frame(&prefix, direct.as_ref());
    written.unwrap();
    assert_eq!(db.latest_sequence_number(), before + 1);
    assert_eq!(
        RocksClockStore::new(db.clone())
            .get_global_frame(7)
            .unwrap(),
        certified
    );
    let stale = execution.prepare_commit().unwrap().commit(&db).unwrap_err();
    assert!(
        matches!(&stale, quil_forest::DatabaseCommitError::Stale {
        writer, global_frame: Some(7), prefix: None, ..
    } if writer.file() == file!() && writer.line() == caller_line),
        "{stale}"
    );
    assert!(stale.to_string().contains("canonical GLOBAL frame 7"));
    assert_eq!(clock.get_global_frame(7).unwrap(), certified);

    // An explicit clock transaction may contain other canonical work even
    // when its frame is identical.
    let txn = store.new_transaction(false).unwrap();
    store
        .put_global_clock_frame(&certified, txn.as_ref())
        .unwrap();
    txn.set(b"sibling", b"in the same transaction").unwrap();
    txn.commit().unwrap();
    assert_eq!(
        db.get(b"sibling").unwrap().unwrap(),
        b"in the same transaction"
    );
}

#[test]
fn canonical_frame_replay_checks_durable_bundles_and_both_indices() {
    let (_dir, db) = database();
    let clock = RocksClockStore::new(db.clone());
    let mut f = frame(0);
    f.requests[0].timestamp = 123;
    clock.put_global_frame(&f, None).unwrap();
    clock.warm_global_frame_cache().unwrap();
    let body = e::clock_global_frame_request_key(0, 0);
    let changed = g::MessageBundle {
        timestamp: 999,
        ..Default::default()
    };
    db.put(&body, changed.encode_to_vec()).unwrap();
    let mut prefix = f.clone();
    prefix.requests.truncate(1);
    let before = db.latest_sequence_number();
    clock.put_global_frame(&prefix, None).unwrap();
    assert_eq!(db.latest_sequence_number(), before + 1);
    assert_eq!(clock.get_global_frame(0).unwrap(), f);
    assert_eq!(
        db.get(&body).unwrap().unwrap(),
        f.requests[0].encode_to_vec()
    );

    db.delete(&body).unwrap(); // a hole with the following row still intact
    let before = db.latest_sequence_number();
    clock.put_global_frame(&f, None).unwrap();
    assert_eq!(db.latest_sequence_number(), before + 1);
    assert_eq!(
        db.get(&body).unwrap().unwrap(),
        f.requests[0].encode_to_vec()
    );
    for key in [
        e::clock_global_earliest_index(),
        e::clock_global_latest_index(),
    ] {
        db.put(&key, b"malformed").unwrap();
        let before = db.latest_sequence_number();
        clock.put_global_frame(&prefix, None).unwrap();
        assert_eq!(db.latest_sequence_number(), before + 1);
        assert_eq!(db.get(&key).unwrap().unwrap(), 0u64.to_be_bytes());
    }

    // A header-only worker write must not delete an already stored body.
    let before = db.latest_sequence_number();
    prefix.requests.clear();
    clock.put_global_frame(&prefix, None).unwrap();
    assert_eq!(db.latest_sequence_number(), before);
    assert_eq!(clock.get_global_frame(0).unwrap(), f);
    assert_eq!(
        RocksClockStore::new(db.clone())
            .get_global_frame(0)
            .unwrap(),
        f
    );
}

#[test]
fn canonical_request_comparison_includes_the_last_encodable_index_and_height() {
    let (_dir, db) = database();
    let clock = RocksClockStore::new(db.clone());
    let mut f = frame(u64::MAX);
    f.requests.clear();
    clock.put_global_frame(&f, None).unwrap();
    let last = g::MessageBundle {
        timestamp: 7,
        ..Default::default()
    };
    db.put(
        e::clock_global_frame_request_key(u64::MAX, u16::MAX),
        last.encode_to_vec(),
    )
    .unwrap();
    let before = db.latest_sequence_number();
    clock.put_global_frame(&f, None).unwrap();
    assert_eq!(db.latest_sequence_number(), before);
    assert_eq!(
        clock.get_global_frame(u64::MAX).unwrap().requests,
        vec![last.clone()]
    );

    f.requests
        .resize(usize::from(u16::MAX) + 1, g::MessageBundle::default());
    *f.requests.last_mut().unwrap() = last;
    clock.put_global_frame(&f, None).unwrap();
    assert_eq!(db.latest_sequence_number(), before + u64::from(u16::MAX));
    let before = db.latest_sequence_number();
    f.requests.last_mut().unwrap().timestamp += 1;
    clock.put_global_frame(&f, None).unwrap();
    assert_eq!(db.latest_sequence_number(), before + 1);
    clock.put_global_frame(&f, None).unwrap();
    assert_eq!(db.latest_sequence_number(), before + 1);
    assert_eq!(clock.get_global_frame(u64::MAX).unwrap(), f);
}

#[test]
fn concurrent_canonical_frame_replays_write_once_across_store_handles() {
    let (_dir, db) = database();
    let start = std::sync::Barrier::new(8);
    let f = frame(11);
    let before = db.latest_sequence_number();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let clock = RocksClockStore::new(db.clone());
            let (start, f) = (&start, &f);
            scope.spawn(move || {
                start.wait();
                clock.put_global_frame(f, None).unwrap();
            });
        }
    });
    // Header, two indices and one row per bundle.
    assert_eq!(
        db.latest_sequence_number() - before,
        3 + f.requests.len() as u64
    );
}

fn proposal(n: u64) -> g::GlobalProposal {
    g::GlobalProposal {
        state: Some(frame(n)),
        parent_quorum_certificate: Some(g::QuorumCertificate {
            rank: n - 1,
            ..Default::default()
        }),
        prior_rank_timeout_certificate: Some(g::TimeoutCertificate {
            rank: n - 2,
            ..Default::default()
        }),
        vote: Some(g::ProposalVote {
            rank: n,
            selector: vec![9],
            ..Default::default()
        }),
    }
}

#[test]
fn outcomes_do_not_overwrite_certification_and_legacy_decoding_is_bounded() {
    let (dir, db) = database();
    let store = RocksClockStore::new(db.clone());
    let expected = proposal(5);
    let t = store.new_transaction(false).unwrap();
    store
        .put_certified_global_state(&expected, t.as_ref())
        .unwrap();
    t.commit().unwrap();
    let certified = db
        .get(e::clock_global_certified_state_key(5))
        .unwrap()
        .unwrap();
    assert_eq!(certified.len(), 24);
    store
        .put_global_clock_frame_outcomes(5, &outcomes())
        .unwrap();
    assert_eq!(store.get_certified_global_state(5).unwrap(), expected);
    assert_eq!(
        db.get(e::clock_global_certified_state_key(5))
            .unwrap()
            .unwrap(),
        certified
    );
    assert_eq!(
        store.get_global_clock_frame_outcomes(5).unwrap(),
        outcomes()
    );
    let legacy = crate::clock_codec::encode_outcomes(&outcomes(), 1024).unwrap();
    db.put(e::clock_global_certified_state_key(6), &legacy)
        .unwrap();
    assert_eq!(
        store.get_global_clock_frame_outcomes(6).unwrap(),
        outcomes()
    );
    store.put_global_clock_frame_outcomes(6, &[]).unwrap();
    assert!(store.get_global_clock_frame_outcomes(6).unwrap().is_empty());
    db.put(e::clock_global_certified_state_key(7), certified)
        .unwrap();
    assert!(store.get_global_clock_frame_outcomes(7).unwrap().is_empty());
    // A legacy 24-byte outcome is indistinguishable from a certified-state row.
    let ambiguous = vec![RequestOutcome {
        status: RequestStatus::Failed,
        error: "x".repeat(15),
    }];
    let ambiguous = crate::clock_codec::encode_outcomes(&ambiguous, 1024).unwrap();
    assert_eq!(ambiguous.len(), 24);
    db.put(e::clock_global_certified_state_key(8), ambiguous)
        .unwrap();
    assert!(store.get_global_clock_frame_outcomes(8).unwrap().is_empty());
    let mut invalid_status = legacy.clone();
    invalid_status[4] = 255;
    let mut trailing = legacy.clone();
    trailing.push(0);
    for invalid in [
        u32::MAX.to_be_bytes().to_vec(),
        legacy[..legacy.len() - 1].to_vec(),
        invalid_status,
        trailing,
    ] {
        db.put(e::clock_global_frame_outcomes_key(9), invalid)
            .unwrap();
        assert!(store.get_global_clock_frame_outcomes(9).is_err());
    }
    drop(store);
    drop(db);
    let db = quil_forest::CoordinatedDb::new(rocksdb::DB::open_default(dir.path()).unwrap());
    let store = RocksClockStore::new(db);
    assert_eq!(store.get_certified_global_state(5).unwrap(), expected);
    assert_eq!(
        store.get_global_clock_frame_outcomes(5).unwrap(),
        outcomes()
    );
}

fn fill(store: &dyn ClockStore) {
    put(store, &frame(3));
    let t = store.new_transaction(false).unwrap();
    store
        .put_global_clock_frame_candidate(&frame(4), t.as_ref())
        .unwrap();
    store
        .put_certified_global_state(&proposal(5), t.as_ref())
        .unwrap();
    store
        .put_peer_seniority_map(t.as_ref(), &[3; 32], &HashMap::from([("peer".into(), 12)]))
        .unwrap();
    let timeout = g::TimeoutState {
        timeout_tick: 8,
        vote: Some(g::ProposalVote {
            selector: vec![9],
            ..Default::default()
        }),
        latest_quorum_certificate: Some(g::QuorumCertificate {
            filter: vec![3; 32],
            ..Default::default()
        }),
        ..Default::default()
    };
    store.put_timeout_vote(t.as_ref(), &timeout).unwrap();
    store
        .stage_shard_clock_frame(&[6; 32], &app(&[3; 32], 6), t.as_ref())
        .unwrap();
    t.commit().unwrap();
    let t = store.new_transaction(false).unwrap();
    store
        .commit_shard_clock_frame(&[3; 32], 6, &[6; 32], t.as_ref(), false)
        .unwrap();
    store
        .put_certified_app_shard_state(
            &g::AppShardProposal {
                state: Some(app(&[3; 32], 6)),
                ..Default::default()
            },
            t.as_ref(),
        )
        .unwrap();
    t.commit().unwrap();
    store
        .put_global_clock_frame_outcomes(5, &outcomes())
        .unwrap();
    store.put_shard_frame_fee_total(&[3; 32], 6, 123).unwrap();
    store
        .put_shard_frame_settlements(&[3; 32], 6, b"settled")
        .unwrap();
    store.put_shard_frame_spends(&[3; 32], 6, b"spent").unwrap();
    store
        .put_shard_frame_accumulator(&[3; 32], 6, &[7; 32], b"report")
        .unwrap();
    store
        .set_total_distance(&[3; 32], 6, &[6; 32], &BigInt::from(987))
        .unwrap();
}
fn inspect(store: &dyn ClockStore) {
    assert_eq!(store.get_global_clock_frame(3).unwrap(), frame(3));
    assert_eq!(store.get_earliest_global_clock_frame().unwrap(), frame(3));
    assert_eq!(store.get_latest_global_clock_frame().unwrap(), frame(5));
    assert_eq!(
        store
            .get_global_clock_frame_candidate(4, &identity(&frame(4)))
            .unwrap(),
        frame(4)
    );
    assert_eq!(
        store.range_global_clock_frame_candidates(4, 4, 5).unwrap(),
        vec![frame(4)]
    );
    assert_eq!(
        store.get_latest_certified_global_state().unwrap(),
        proposal(5)
    );
    assert_eq!(
        store.get_earliest_certified_global_state().unwrap(),
        proposal(5)
    );
    assert_eq!(store.get_latest_quorum_certificate(&[]).unwrap().rank, 4);
    assert_eq!(store.get_quorum_certificate(&[], 4).unwrap().rank, 4);
    assert_eq!(store.get_latest_timeout_certificate(&[]).unwrap().rank, 3);
    assert_eq!(store.get_timeout_certificate(&[], 3).unwrap().rank, 3);
    assert_eq!(store.get_proposal_votes(&[], 5).unwrap().len(), 1);
    assert_eq!(
        store.get_proposal_vote(&[], 5, &[9]).unwrap().selector,
        vec![9]
    );
    assert_eq!(store.get_timeout_votes(&[3; 32], 8).unwrap().len(), 1);
    assert_eq!(
        store
            .get_timeout_vote(&[3; 32], 8, &[9])
            .unwrap()
            .timeout_tick,
        8
    );
    assert_eq!(
        store.get_global_clock_frame_outcomes(5).unwrap(),
        outcomes()
    );
    assert_eq!(
        store.get_latest_shard_clock_frame(&[3; 32]).unwrap(),
        app(&[3; 32], 6)
    );
    assert_eq!(
        store.get_shard_clock_frame(&[3; 32], 6, false).unwrap(),
        app(&[3; 32], 6)
    );
    assert!(
        store
            .get_staged_shard_clock_frame(&[3; 32], 6, &[6; 32], false)
            .is_err(),
        "a committed frame keeps only its canonical copy"
    );
    assert_eq!(
        store
            .get_latest_certified_app_shard_state(&[3; 32])
            .unwrap()
            .state,
        Some(app(&[3; 32], 6))
    );
    assert_eq!(
        store.get_shard_frame_fee_total(&[3; 32], 6).unwrap(),
        Some(123)
    );
    assert_eq!(
        store.get_shard_frame_settlements(&[3; 32], 6).unwrap(),
        Some(b"settled".to_vec())
    );
    assert_eq!(
        store.get_shard_frame_spends(&[3; 32], 6).unwrap(),
        Some(b"spent".to_vec())
    );
    assert_eq!(
        store.get_shard_frame_accumulator(&[3; 32], 6).unwrap(),
        Some(vec![7; 32])
    );
    assert_eq!(
        store
            .get_shard_accumulator_report(&[3; 32], &[7; 32])
            .unwrap(),
        Some(b"report".to_vec())
    );
    assert_eq!(
        store.get_total_distance(&[3; 32], 6, &[6; 32]).unwrap(),
        BigInt::from(987)
    );
    assert_eq!(
        store.get_peer_seniority_map(&[3; 32]).unwrap().get("peer"),
        Some(&12)
    );
}

#[test]
fn clock_overlay_matches_durable_records_and_isolates_parent_and_siblings() {
    let (_dir, db) = database();
    let (_expected_dir, expected_db) = database();
    let primary = RocksClockStore::new(db.clone());
    let expected = RocksClockStore::new(expected_db.clone());
    let (overlay, store) = branch(db.clone());
    let (sibling, sibling_store) = branch(db.clone());
    let sequence = db.latest_sequence_number();
    fill(&store);
    fill(&expected);
    inspect(&store);
    inspect(&expected);
    let mut actual = overlay.cursor(&[0], &[1]).unwrap();
    actual.seek(&[0]).unwrap();
    let mut rows = Vec::new();
    while let Some(key) = actual.key() {
        rows.push((key.to_vec(), actual.value().unwrap().to_vec()));
        actual.next().unwrap();
    }
    let expected_rows: Vec<_> = expected_db
        .iterator(rocksdb::IteratorMode::Start)
        .map(|r| {
            let (k, v) = r.unwrap();
            (k.to_vec(), v.to_vec())
        })
        .collect();
    assert_eq!(rows, expected_rows);
    assert_eq!(db.latest_sequence_number(), sequence);
    assert!(primary.get_global_clock_frame(5).is_err());
    assert!(sibling_store.get_global_clock_frame(5).is_err());
    let child = Arc::new(overlay.fork(limits()).unwrap());
    let child_store = OverlayClockStore::new(child.clone());
    let retained = store.read().unwrap();
    let mut revised = frame(5);
    revised.requests.clear();
    put(&store, &revised);
    assert_eq!(store.get_global_clock_frame(5).unwrap(), revised);
    assert_eq!(retained.global(5).unwrap(), frame(5));
    drop(actual);
    overlay.close();
    assert!(retained.global(5).is_err());
    inspect(&child_store);
    assert_eq!(db.latest_sequence_number(), sequence);
    child.close();
    sibling.close();
}

#[test]
fn clock_capture_ignores_later_primary_changes_and_shares_hypergraph_transactions() {
    let (_dir, db) = database();
    let primary = RocksClockStore::new(db.clone());
    fill(&primary);
    let (overlay, store) = branch(db.clone());
    primary.reset_global_clock_frames().unwrap();
    primary.put_global_clock_frame_outcomes(5, &[]).unwrap();
    inspect(&store);
    let hg = OverlayHypergraphStore::new(overlay.clone());
    assert!(hg.backing_store_identity() == store.backing_store_identity());
    let sequence = db.latest_sequence_number();
    let txn = hg.new_transaction(false).unwrap();
    store
        .put_global_clock_frame(&frame(10), txn.as_ref())
        .unwrap();
    txn.set(b"state/commit", b"same batch").unwrap();
    assert!(store.get_global_clock_frame(10).is_err());
    assert!(overlay.get(b"state/commit").unwrap().is_none());
    txn.commit().unwrap();
    assert_eq!(store.get_global_clock_frame(10).unwrap(), frame(10));
    assert_eq!(
        overlay.get(b"state/commit").unwrap(),
        Some(b"same batch".to_vec())
    );
    assert_eq!(db.latest_sequence_number(), sequence);
    overlay.close();
}

#[test]
fn clock_transactions_reject_foreign_stores_and_poison_all_partial_writes() {
    let (_dir, db) = database();
    let primary = RocksClockStore::new(db.clone());
    let overlay = Arc::new(
        ExecutionOverlay::capture(
            db.clone(),
            quil_forest::OverlayLimits {
                max_record_bytes: 256,
                ..limits()
            },
        )
        .unwrap(),
    );
    let store = OverlayClockStore::new(overlay.clone());
    let (other, sibling) = branch(db.clone());
    for foreign in [
        primary.new_transaction(false).unwrap(),
        sibling.new_transaction(false).unwrap(),
    ] {
        assert!(store
            .put_global_clock_frame(&frame(1), foreign.as_ref())
            .is_err());
        foreign.commit().unwrap();
    }
    let sequence = db.latest_sequence_number();
    let txn = store.new_transaction(false).unwrap();
    txn.set(b"earlier", b"must abort").unwrap();
    let mut large = frame(1);
    large.header.as_mut().unwrap().output = vec![1; 300];
    assert!(store.put_global_clock_frame(&large, txn.as_ref()).is_err());
    assert!(txn.commit().is_err());
    assert!(overlay.get(b"earlier").unwrap().is_none());
    let txn = store.new_transaction(false).unwrap();
    store
        .put_global_clock_frame(&frame(1), txn.as_ref())
        .unwrap();
    assert!(store
        .put_peer_seniority_map(txn.as_ref(), &[], &HashMap::from([("x".repeat(500), 1)]))
        .is_err());
    assert!(txn.commit().is_err());
    assert!(store.get_global_clock_frame(1).is_err());
    assert_eq!(db.latest_sequence_number(), sequence);
    assert!(store.compact_data(&[]).is_err());
    overlay.close();
    other.close();
}

#[test]
fn clock_transactions_read_staged_frames_and_keep_indices_monotonic() {
    let (_dir, db) = database();
    let (overlay, store) = branch(db);
    let txn = store.new_transaction(false).unwrap();
    for n in [10, 2, 7] {
        store
            .put_global_clock_frame(&frame(n), txn.as_ref())
            .unwrap();
    }
    store
        .stage_shard_clock_frame(&[4; 32], &app(&[3; 32], 4), txn.as_ref())
        .unwrap();
    store
        .commit_shard_clock_frame(&[3; 32], 4, &[4; 32], txn.as_ref(), false)
        .unwrap();
    txn.commit().unwrap();
    assert_eq!(store.get_latest_global_clock_frame().unwrap(), frame(10));
    assert_eq!(store.get_earliest_global_clock_frame().unwrap(), frame(2));
    assert_eq!(
        store.get_latest_shard_clock_frame(&[3; 32]).unwrap(),
        app(&[3; 32], 4)
    );
    let txn = store.new_transaction(false).unwrap();
    store
        .commit_shard_clock_frame(&[3; 32], u64::MAX, &[5; 32], txn.as_ref(), false)
        .unwrap();
    txn.commit().unwrap();
    assert_eq!(
        store.get_latest_shard_clock_frame(&[3; 32]).unwrap(),
        app(&[3; 32], 4)
    );
    assert_eq!(
        store
            .get_global_clock_frame_candidate(10, &identity(&frame(10)))
            .unwrap(),
        frame(10)
    );
    assert!(store
        .get_global_clock_frame_candidate(10, &identity(&frame(2)))
        .is_err());
    let txn = store.new_transaction(false).unwrap();
    store
        .stage_shard_clock_frame(&[5; 32], &app(&[3; 32], 5), txn.as_ref())
        .unwrap();
    assert!(store
        .commit_shard_clock_frame(&[2; 32], 5, &[5; 32], txn.as_ref(), false)
        .is_err());
    assert!(txn.commit().is_err());
    assert!(store
        .get_staged_shard_clock_frame(&[3; 32], 5, &[5; 32], false)
        .is_err());
    overlay.close();
}

#[test]
fn clock_range_deletion_preserves_neighbor_filters_and_bounds_empty_work() {
    let (_dir, db) = database();
    let overlay = Arc::new(
        ExecutionOverlay::capture(
            db.clone(),
            quil_forest::OverlayLimits {
                max_delta_entries: 64,
                ..limits()
            },
        )
        .unwrap(),
    );
    let store = OverlayClockStore::new(overlay.clone());
    let txn = store.new_transaction(false).unwrap();
    for filter in [&[1][..], &[1, 0][..]] {
        for n in [0, 1, u64::MAX] {
            txn.set(
                &e::clock_shard_frame_key(filter, n),
                &app(filter, n).encode_to_vec(),
            )
            .unwrap();
            txn.set(
                &e::clock_shard_parent_index_key(filter, n, &[255; 32]),
                b"parent",
            )
            .unwrap();
            txn.set(
                &e::clock_data_total_distance_key(filter, n, &[255; 32]),
                b"distance",
            )
            .unwrap();
        }
    }
    txn.commit().unwrap();
    assert!(store
        .delete_shard_clock_frame_range(&[1], 0, u64::MAX)
        .is_err());
    assert_eq!(
        store.get_shard_clock_frame(&[1], 0, false).unwrap(),
        app(&[1], 0)
    );
    store.delete_shard_clock_frame_range(&[1], 0, 2).unwrap();
    for n in [0, 1] {
        assert!(store.get_shard_clock_frame(&[1], n, false).is_err());
        assert!(overlay
            .get(&e::clock_shard_parent_index_key(&[1], n, &[255; 32]))
            .unwrap()
            .is_none());
        assert!(overlay
            .get(&e::clock_data_total_distance_key(&[1], n, &[255; 32]))
            .unwrap()
            .is_none());
        assert!(overlay
            .get(&e::clock_shard_parent_index_key(&[1, 0], n, &[255; 32]))
            .unwrap()
            .is_some());
    }
    store.move_shard_clock_head_back(&[1, 0], 0, 1, 2).unwrap();
    let head = store.get_latest_shard_clock_frame_number(&[1, 0]).unwrap();
    assert_eq!(head, Some(0));
    assert!(store.get_shard_clock_frame(&[1, 0], 1, false).is_err());
    store.reset_shard_clock_frames(&[1]).unwrap();
    assert!(store.get_shard_clock_frame(&[1], u64::MAX, false).is_err());
    for n in [0, u64::MAX] {
        assert_eq!(
            store.get_shard_clock_frame(&[1, 0], n, false).unwrap(),
            app(&[1, 0], n)
        );
    }
    assert_eq!(db.latest_sequence_number(), 0);
    overlay.close();
}

#[test]
fn clock_reads_propagate_budget_and_corruption_errors_without_empty_fallbacks() {
    let (_dir, db) = database();
    let primary = RocksClockStore::new(db.clone());
    fill(&primary);
    let (overlay, store) = branch(db.clone());
    let t = store.new_transaction(false).unwrap();
    t.set(&e::clock_global_certified_state_latest_index(), b"broken")
        .unwrap();
    t.commit().unwrap();
    assert!(store.get_latest_certified_global_state().is_err());
    let t = store.new_transaction(false).unwrap();
    t.delete(&e::clock_global_frame_request_key(3, 0)).unwrap();
    t.commit().unwrap();
    assert!(store.get_global_clock_frame(3).is_err());
    while overlay.get(b"exhaust budget").is_ok() {}
    assert!(matches!(
        store.get_global_clock_frame(5),
        Err(QuilError::ExecutionUnavailable(_))
    ));
    assert!(matches!(
        store.get_proposal_votes(&[], 5),
        Err(QuilError::ExecutionUnavailable(_))
    ));
    let t = store.new_transaction(false).unwrap();
    assert!(store
        .put_global_clock_frame(&frame(20), t.as_ref())
        .is_err());
    assert!(t.commit().is_err());
    overlay.close();
    assert!(store.new_transaction(false).is_err());
    let limited = Arc::new(
        ExecutionOverlay::capture(
            db,
            quil_forest::OverlayLimits {
                max_cursors: 0,
                ..limits()
            },
        )
        .unwrap(),
    );
    assert!(OverlayClockStore::new(limited.clone())
        .get_global_clock_frame(5)
        .is_err());
    limited.close();
}

/// A branch over a store whose frame index is damaged reads the outermost
/// stored frame and executes the next one: refused, an archive executed none
/// until a canonical frame rewrote the index. The index a branch writes never
/// stops short of a stored frame.
#[test]
fn a_branch_over_a_damaged_frame_index_uses_the_stored_frames() {
    type Damage = fn(&quil_forest::CoordinatedDb, &[u8]);
    let damages: [(&str, Damage); 2] = [
        ("no number", |db, key| db.put(key, [0; 7]).unwrap()),
        ("damaged block", crate::testing::damage_value),
    ];
    for (kind, damage) in damages {
        let (_dir, db) = database();
        let primary = RocksClockStore::new(db.clone());
        for n in [4, 9] {
            put(&primary, &frame(n));
        }
        damage(&db, &e::clock_global_latest_index());
        let (overlay, store) = branch(db);
        let read = store.get_latest_global_clock_frame();
        assert_eq!(read.ok(), Some(frame(9)), "REFUSED-GLOBAL-INDEX: {kind}");
        for (n, latest) in [(5, 9), (10, 10)] {
            put(&store, &frame(n));
            assert_eq!(
                overlay.get(&e::clock_global_latest_index()).unwrap(),
                Some(u64::to_be_bytes(latest).to_vec()),
                "BRANCH-LOWERED: frame {n}, {kind}"
            );
        }
        let earliest = store.get_earliest_global_clock_frame().unwrap();
        assert_eq!(earliest, frame(4), "{kind}");
        overlay.close();
    }
}

/// The write alone, as a branch executes a frame without reading the head.
#[test]
fn a_branch_write_over_a_damaged_frame_index_keeps_the_stored_head() {
    let (_dir, db) = database();
    let primary = RocksClockStore::new(db.clone());
    for n in [4, 9] {
        put(&primary, &frame(n));
    }
    crate::testing::damage_value(&db, &e::clock_global_latest_index());
    let (overlay, store) = branch(db);
    put(&store, &frame(5));
    let index = overlay.get(&e::clock_global_latest_index()).unwrap();
    assert_eq!(index, Some(9u64.to_be_bytes().to_vec()), "BRANCH-LOWERED");
    overlay.close();
}

/// The same of a shard's latest frame, whose filter other filters begin with.
#[test]
fn a_branch_over_a_damaged_shard_index_uses_the_stored_frames() {
    let (_dir, db) = database();
    let primary = RocksClockStore::new(db.clone());
    let filter = [3; 32];
    let longer = [&filter[..], &[0; 8]].concat();
    for (filter, n) in [(&filter[..], 4), (&filter[..], 9), (&longer[..], 70)] {
        primary
            .store_shard_clock_frame_for_serving(&[], &app(filter, n))
            .unwrap();
    }
    let index = e::clock_shard_latest_index(&filter);
    db.put(&index, [0; 7]).unwrap();
    let (overlay, store) = branch(db);
    let read = store.get_latest_shard_clock_frame(&filter);
    assert_eq!(read.ok(), Some(app(&filter, 9)), "REFUSED-SHARD-INDEX");
    for (n, latest) in [(5, 9), (10, 10)] {
        let txn = store.new_transaction(false).unwrap();
        store
            .stage_shard_clock_frame(&[7; 32], &app(&filter, n), txn.as_ref())
            .unwrap();
        store
            .commit_shard_clock_frame(&filter, n, &[7; 32], txn.as_ref(), false)
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(
            overlay.get(&index).unwrap(),
            Some(u64::to_be_bytes(latest).to_vec()),
            "BRANCH-LOWERED-SHARD: frame {n}"
        );
    }
    overlay.close();
}

#[test]
fn clock_accumulator_and_candidate_replacements_are_atomic() {
    let (_dir, db) = database();
    let (overlay, store) = branch(db.clone());
    store
        .put_shard_frame_accumulator(&[3; 32], 1, &[4; 32], b"original")
        .unwrap();
    assert!(store
        .put_shard_frame_accumulator(&[3; 32], 2, &[4; 32], b"conflict")
        .is_err());
    assert!(store
        .get_shard_frame_accumulator(&[3; 32], 2)
        .unwrap()
        .is_none());
    assert_eq!(
        store
            .get_shard_accumulator_report(&[3; 32], &[4; 32])
            .unwrap(),
        Some(b"original".to_vec())
    );
    for requests in [2, 0, 1] {
        let mut f = frame(3);
        f.requests.truncate(requests);
        let t = store.new_transaction(false).unwrap();
        store
            .put_global_clock_frame_candidate(&f, t.as_ref())
            .unwrap();
        t.commit().unwrap();
        assert_eq!(
            store
                .get_global_clock_frame_candidate(3, &identity(&f))
                .unwrap(),
            f
        );
    }
    let t = store.new_transaction(false).unwrap();
    store
        .put_global_clock_frame_candidate(&frame(u64::MAX), t.as_ref())
        .unwrap();
    t.commit().unwrap();
    assert_eq!(
        store
            .range_global_clock_frame_candidates(u64::MAX, u64::MAX, 1)
            .unwrap(),
        vec![frame(u64::MAX)]
    );
    assert_eq!(db.latest_sequence_number(), 0);
    overlay.close();

    let tiny = Arc::new(
        ExecutionOverlay::capture(
            db.clone(),
            quil_forest::OverlayLimits {
                max_delta_bytes: 90,
                ..limits()
            },
        )
        .unwrap(),
    );
    let tiny_store = OverlayClockStore::new(tiny.clone());
    // The report fits by itself, but the report plus frame digest does not.
    assert!(tiny_store
        .put_shard_frame_accumulator(&[3; 32], 1, &[4; 32], &[5; 20])
        .is_err());
    assert!(tiny_store
        .get_shard_accumulator_report(&[3; 32], &[4; 32])
        .unwrap()
        .is_none());
    assert!(tiny_store
        .get_shard_frame_accumulator(&[3; 32], 1)
        .unwrap()
        .is_none());
    assert_eq!(db.latest_sequence_number(), 0);
    tiny.close();
}

#[test]
fn clock_candidates_support_legacy_records_and_vote_scans_keep_filters_separate() {
    let (_dir, db) = database();
    let legacy = frame(7);
    db.put(
        e::clock_global_frame_candidate_key(7, &identity(&legacy)),
        legacy.encode_to_vec(),
    )
    .unwrap();
    let (overlay, store) = branch(db);
    assert_eq!(
        store
            .get_global_clock_frame_candidate(7, &identity(&legacy))
            .unwrap(),
        legacy
    );
    let t = store.new_transaction(false).unwrap();
    for filter in [vec![], vec![0]] {
        let vote = g::ProposalVote {
            filter: filter.clone(),
            rank: 3,
            selector: vec![9],
            ..Default::default()
        };
        store.put_proposal_vote(t.as_ref(), &vote).unwrap();
        store
            .put_timeout_vote(
                t.as_ref(),
                &g::TimeoutState {
                    vote: Some(vote),
                    timeout_tick: 3,
                    latest_quorum_certificate: Some(g::QuorumCertificate {
                        filter,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    t.commit().unwrap();
    for filter in [&[][..], &[0][..]] {
        let votes = store.get_proposal_votes(filter, 3).unwrap();
        assert_eq!(votes.len(), 1);
        assert_eq!(votes[0].filter, filter);
        let timeouts = store.get_timeout_votes(filter, 3).unwrap();
        assert_eq!(timeouts.len(), 1);
        assert_eq!(
            timeouts[0]
                .latest_quorum_certificate
                .as_ref()
                .unwrap()
                .filter,
            filter
        );
    }
    let t = store.new_transaction(false).unwrap();
    t.set(&e::clock_proposal_vote_key(&[], 3, &[8]), &[255])
        .unwrap();
    t.set(
        &e::clock_global_frame_candidate_key(7, &identity(&legacy)),
        &frame(8).header.unwrap().encode_to_vec(),
    )
    .unwrap();
    t.commit().unwrap();
    assert!(store.get_proposal_votes(&[], 3).is_err());
    assert!(store
        .get_global_clock_frame_candidate(7, &identity(&legacy))
        .is_err());
    overlay.close();
}

/// A branch over a store that strips GLOBAL request bundles writes a
/// canonical frame as that store does, its header alone below the moved
/// boundary; a candidate, no record yet, keeps its bundles.
#[test]
fn a_branch_of_a_store_that_strips_requests_writes_headers_alone() {
    use quil_types::consensus::{
        set_committee_handoff_policy, CommitteeHandoffPolicy, LegacyHistory,
    };
    set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
        activation_frame: 0,
        chain_id: [7; 32],
        legacy_history: LegacyHistory::Discard,
        membership_boundary_frame: u64::MAX,
        first_session_boundary_frame: u64::MAX,
    }));
    let (_dir, db) = database();
    db.strip_global_requests();
    let (overlay, store) = branch(db);
    for n in [10, 8] {
        put(&store, &frame(n));
        assert!(
            overlay
                .get(&e::clock_global_frame_request_key(n, 0))
                .unwrap()
                .is_none(),
            "BRANCH-BODY-STORED: of frame {n}"
        );
        assert_eq!(
            overlay
                .get(&e::clock_global_requests_retained_index())
                .unwrap(),
            Some(11u64.to_be_bytes().to_vec()),
            "after frame {n}"
        );
        assert_eq!(
            store.get_global_clock_frame(n).unwrap().header,
            frame(n).header
        );
    }
    let t = store.new_transaction(false).unwrap();
    store
        .put_global_clock_frame_candidate(&frame(11), t.as_ref())
        .unwrap();
    t.commit().unwrap();
    let held = store.get_global_clock_frame_candidate(11, &identity(&frame(11)));
    assert_eq!(held.unwrap(), frame(11));
    overlay.close();
}
