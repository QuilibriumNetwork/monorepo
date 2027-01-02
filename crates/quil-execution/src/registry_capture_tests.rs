// Included into `prover_registry::tests`.
// `refresh_from_capture` reading only the rows a sync wrote.

type Rows = std::collections::BTreeMap<[u8; 32], Vec<u8>>;

/// The same snapshot, refusing its rows while `fails` and failing the test
/// when a row is read while `registry`'s lock is held.
struct WatchedCapture<'a> {
    inner: &'a dyn SnapshotReadable,
    registry: &'a SharedProverRegistry,
    fails: bool,
}

impl SnapshotReadable for WatchedCapture<'_> {
    fn load_tree_blob(&self, set: &str, phase: &str, shard: &ShardKey) -> QuilResult<Option<Vec<u8>>> {
        self.inner.load_tree_blob(set, phase, shard)
    }

    fn page_vertex_underlying_fixed(
        &self,
        set: &str,
        phase: &str,
        shard: &ShardKey,
        domain: &[u8; 32],
        after: Option<&[u8; 32]>,
        limits: quil_types::store::VertexPageLimits,
    ) -> QuilResult<quil_types::store::VertexDataPage> {
        assert!(self.registry.inner.is_free(), "REFRESH-LOCKED: a row was read under the registry lock");
        if self.fails {
            return Err(QuilError::Store("unreadable".into()));
        }
        self.inner.page_vertex_underlying_fixed(set, phase, shard, domain, after, limits)
    }

    fn scan_point(&self) -> Option<ScanPoint> {
        self.inner.scan_point()
    }
}

/// Refresh `registry` from `capture`, whose rows must be read without its lock.
fn refresh_at(
    registry: &SharedProverRegistry,
    store: &RocksHypergraphStore,
    capture: &dyn SnapshotReadable,
) -> QuilResult<RegistryRefresh> {
    registry.refresh_from_capture(
        store,
        &WatchedCapture { inner: capture, registry, fails: false },
        |database, sequence| store.prover_rows_since(database, sequence),
    )
}

/// `registry` holds exactly what reading every row of `capture` leaves,
/// allocation rings (kept outside `content`) included.
fn assert_full_read(registry: &SharedProverRegistry, capture: &dyn SnapshotReadable, at: &str) {
    let mut fresh = InMemoryProverRegistry::new();
    fresh.refresh_from_snapshot(capture).unwrap();
    let rings = |r: &InMemoryProverRegistry| {
        let rows = r.rows.as_ref().unwrap();
        (0..=u8::MAX)
            .map(|n| match rows.committed_ring(&[n; 32]) {
                registry_rows::CommittedRing::Unassigned => -1,
                registry_rows::CommittedRing::Assigned(ring) => i32::from(ring),
                registry_rows::CommittedRing::Invalid => -2,
            })
            .collect::<Vec<_>>()
    };
    registry.read(|held| {
        assert_eq!(held.content(), fresh.content(), "REFRESH-DIFFERS: {at}");
        assert_eq!(rings(held), rings(&fresh), "REFRESH-DIFFERS: rings, {at}");
        assert_eq!(held.scanned, fresh.scanned, "REFRESH-DIFFERS: scan, {at}");
    });
}

fn synced_prover(n: u8, seniority: u64) -> Vec<u8> {
    build_sub_tree(vec![
        type_hash_leaf("prover:Prover"),
        field_leaf("prover:Prover", "PublicKey", vec![n; 57]),
        field_leaf("prover:Prover", "Status", vec![1]),
        field_leaf("prover:Prover", "Seniority", seniority.to_be_bytes().to_vec()),
    ])
}

/// Prover `owner`'s allocation: its status, the frame it was kicked at and
/// the epoch, with the ring that epoch assigned.
fn synced_allocation(owner: u8, status: u8, kicked: u64, epoch: u64) -> Vec<u8> {
    let cls = "allocation:ProverAllocation";
    build_sub_tree(vec![
        type_hash_leaf(cls),
        field_leaf(cls, "Prover", vec![owner; 32]),
        field_leaf(cls, "Status", vec![status]),
        field_leaf(cls, "ConfirmationFilter", vec![0xA0 + owner % 3; 32]),
        field_leaf(cls, "KickFrameNumber", kicked.to_be_bytes().to_vec()),
        field_leaf(cls, "Epoch", epoch.to_be_bytes().to_vec()),
        field_leaf(cls, "Ring", vec![(epoch % 4) as u8]),
        field_leaf(cls, "RingEpoch", epoch.to_be_bytes().to_vec()),
        field_leaf(cls, "RingSeniority", 5u64.to_be_bytes().to_vec()),
    ])
}

/// Sync `target`'s GLOBAL vertices to exactly `rows`, as a regular node
/// installs what an archive serves: local records the archive lacks go too.
fn sync_to(target: &quil_hypergraph::HypergraphCrdt, rows: &Rows) {
    let shard = quil_store::encoding::prover_registry_shard().l2;
    let archive = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        Arc::new(quil_hypergraph::testing::MemStore::new()),
        Arc::new(quil_hypergraph::testing::StubProver),
    ));
    for (address, row) in rows {
        let location = quil_hypergraph::Location { app_address: shard, data_address: *address };
        archive.add_vertex(&location, row).unwrap();
    }
    archive.commit(1).unwrap();
    let (version, root) = archive.serve_forest_head(&shard, 0).unwrap();
    let reader = quil_hypergraph::testing::CrdtTreeReader { source: archive, shard_id: shard.to_vec(), phase: 0 };
    let anchor = quil_forest::SubtreeSyncAnchor::AppRoot(root);
    let mut plan = target.prepare_phase_sync(&reader, version, &shard, 0, &[], Some(anchor), None).unwrap();
    while !plan.remaining().is_empty() {
        let blobs: Vec<Vec<u8>> = plan.remaining().iter().take(3)
            .map(|(key, leaf)| leaf.as_ref().map(|_| rows[key].clone()).unwrap_or_default())
            .collect();
        target.apply_sync_chunk(&mut plan, &blobs).unwrap();
    }
    assert_eq!(target.finish_phase_sync(&plan).unwrap(), root);
}

/// A verified GLOBAL sync updates the registry from the rows it installed,
/// and leaves what reading every row leaves: through joins, confirmations,
/// leaves, evictions, records the sync removed and an epoch boundary.
#[test]
fn a_sync_refreshes_the_registry_from_the_rows_it_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let db = quil_store::RocksDb::open(dir.path()).unwrap();
    let store = Arc::new(RocksHypergraphStore::new(db.inner()));
    let node = quil_hypergraph::HypergraphCrdt::new(
        store.clone() as Arc<dyn HypergraphStore>,
        Arc::new(quil_types::crypto::NoopInclusionProver),
    );
    node.set_forest(quil_forest::Forest::with_namespace(db.inner(), quil_store::FOREST_NAMESPACE));
    let (prover, allocation) = (|n: u8| [n; 32], |n: u8| [n + 100; 32]);
    let mut rows = Rows::new();
    for n in 1..=40u8 {
        rows.insert(prover(n), synced_prover(n, 10));
        rows.insert(allocation(n), synced_allocation(n, 1, 0, 7));
    }
    let registry = SharedProverRegistry::new();
    sync_to(&node, &rows);
    let capture = store.capture_tree_snapshot().unwrap().unwrap();
    let first = refresh_at(&registry, &store, capture.as_ref()).unwrap();
    assert_eq!((first.mode(), first.rows_read), ("full", 80), "the first load reads every row");

    type Step = (&'static str, usize, fn(&mut Rows));
    let steps: [Step; 7] = [
        ("joins", 4, |rows| for n in [41u8, 42] {
            rows.insert([n; 32], synced_prover(n, 3));
            rows.insert([n + 100; 32], synced_allocation(n, 0, 0, 7));
        }),
        ("confirmations", 2, |rows| for n in [41u8, 42] {
            rows.insert([n + 100; 32], synced_allocation(n, 1, 0, 7));
        }),
        ("leaves", 2, |rows| for n in [3u8, 4] {
            rows.insert([n + 100; 32], synced_allocation(n, 3, 0, 7));
        }),
        ("evictions", 2, |rows| for n in [5u8, 6] {
            rows.insert([n + 100; 32], synced_allocation(n, 4, 900, 7));
        }),
        ("deleted rows", 3, |rows| for address in [[7u8; 32], [107; 32], [108; 32]] {
            rows.remove(&address);
        }),
        ("an epoch boundary", 40, |rows| for n in (1..=42u8).filter(|n| ![7, 8].contains(n)) {
            rows.insert([n + 100; 32], synced_allocation(n, 1, 0, 8));
        }),
        ("no change", 0, |_| ()),
    ];
    for (step, changed, change) in steps {
        change(&mut rows);
        sync_to(&node, &rows);
        let capture = store.capture_tree_snapshot().unwrap().unwrap();
        let refresh = refresh_at(&registry, &store, capture.as_ref()).unwrap();
        assert_full_read(&registry, capture.as_ref(), step);
        assert_eq!(
            (refresh.mode(), refresh.rows_read), ("written rows", changed),
            "REFRESH-FULL: {step} read rows its sync did not write"
        );
    }
    // Prover 7 is gone; 41 and 42 joined.
    assert_eq!(registry.read(|r| r.distinct_provers()), 41);
}

/// Any mix of row writes and removals, with more landing after each capture:
/// the registry holds each capture, never a later row.
#[test]
fn a_refresh_from_written_rows_holds_its_capture_not_a_later_state() {
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(1));
    let (_tmp, store) = temp_store();
    let mut rng = Rng(0x51AB_7E11_0C3D_9A27);
    for n in 0..24 {
        put_row(&store, "adds", &row_address(n), Some(&random_row(&mut rng)));
    }
    let registry = SharedProverRegistry::new();
    let write = |rng: &mut Rng| {
        let address = row_address(rng.below(26));
        match rng.below(10) {
            0..=5 => put_row(&store, "adds", &address, Some(&random_row(rng))),
            6 => put_row(&store, "adds", &address, None),
            7 | 8 => put_row(&store, "removes", &address, Some(&[7; 5])),
            _ => put_row(&store, "removes", &address, None),
        }
    };
    let mut written_rows = 0;
    for round in 0..200 {
        for _ in 0..rng.below(4) {
            write(&mut rng);
        }
        let capture = store.capture_tree_snapshot().unwrap().unwrap();
        for _ in 0..rng.below(3) {
            write(&mut rng);
        }
        let refresh = refresh_at(&registry, &store, capture.as_ref()).unwrap();
        assert_full_read(&registry, capture.as_ref(), &format!("round {round}"));
        written_rows += usize::from(refresh.written_rows);
    }
    assert!(written_rows >= 195, "REFRESH-FULL: {written_rows} of 200 refreshes read only written rows");
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
}

/// Every row is read where the written ones cannot bring the cache up to
/// date, and the next refresh reads written rows again.
#[test]
fn a_refresh_reads_every_row_when_the_written_ones_do_not_suffice() {
    let (_tmp, store) = temp_store();
    let put = |n: u8, status: u8| put_row(&store, "adds", &[n; 32], Some(&synced_allocation(1, status, 0, 7)));
    put_row(&store, "adds", &[1; 32], Some(&synced_prover(1, 10)));
    put(101, 1);
    let registry = SharedProverRegistry::new();
    let refresh = |at: &str, want: (&str, usize)| {
        let capture = store.capture_tree_snapshot().unwrap().unwrap();
        let got = refresh_at(&registry, &store, capture.as_ref()).unwrap();
        assert_full_read(&registry, capture.as_ref(), at);
        assert_eq!((got.mode(), got.rows_read), want, "REFRESH-MODE: {at}");
    };
    refresh("at start", ("full", 2));
    put(102, 1);
    refresh("after one write", ("written rows", 1));

    // A direct edit (an eviction) differs from the rows though none changed.
    let filter = vec![0xA1; 32];
    registry.update_prover_activity(&[1; 32], &filter, 50).unwrap();
    refresh("after a direct edit", ("full", 3));
    put(102, 3);
    refresh("after the edit's full read", ("written rows", 1));

    // Rows that cannot be listed.
    put(102, 1);
    let capture = store.capture_tree_snapshot().unwrap().unwrap();
    let unlisted = registry.refresh_from_capture(store.as_ref(), capture.as_ref(), |_, _| None).unwrap();
    assert_eq!((unlisted.mode(), unlisted.rows_read), ("full", 3), "REFRESH-MODE: unlisted rows");
    assert_full_read(&registry, capture.as_ref(), "unlisted rows");
    let point = capture.scan_point().unwrap();
    assert_eq!(store.prover_rows_since(point.database, point.from), Some(vec![]));
    assert_eq!(store.prover_rows_since(point.database + 1, point.from), None, "another database's scan");

    // A capture older than the cache: read in full, then not installed.
    put(102, 3);
    refresh("a newer state", ("written rows", 1));
    let held = registry.read(|r| r.content());
    let older = refresh_at(&registry, &store, capture.as_ref()).unwrap();
    assert_eq!(older.mode(), "full", "REFRESH-MODE: an older capture");
    assert_eq!(registry.read(|r| r.content()), held, "an older capture replaced a newer registry");
}

/// A failed read leaves the registry as it was, whichever rows it read, and
/// the next refresh takes up what it missed.
#[test]
fn a_failed_refresh_from_a_capture_changes_nothing() {
    let (_tmp, store) = temp_store();
    put_row(&store, "adds", &[1; 32], Some(&synced_prover(1, 10)));
    let registry = SharedProverRegistry::new();
    let fail = || {
        let capture = store.capture_tree_snapshot().unwrap().unwrap();
        let held = registry.read(|r| (r.content(), r.scanned));
        let failing = WatchedCapture { inner: capture.as_ref(), registry: &registry, fails: true };
        registry
            .refresh_from_capture(store.as_ref(), &failing, |d, s| store.prover_rows_since(d, s))
            .expect_err("REFRESH-FAILED: an unreadable row was taken as read");
        assert_eq!(registry.read(|r| (r.content(), r.scanned)), held, "REFRESH-FAILED: the registry changed");
    };
    fail();
    assert!(!registry.initial_load_complete(), "a failed first read is not a load");
    let capture = store.capture_tree_snapshot().unwrap().unwrap();
    refresh_at(&registry, &store, capture.as_ref()).unwrap();
    put_row(&store, "adds", &[2; 32], Some(&synced_prover(2, 10)));
    fail();
    let capture = store.capture_tree_snapshot().unwrap().unwrap();
    let refresh = refresh_at(&registry, &store, capture.as_ref()).unwrap();
    assert_eq!((refresh.mode(), refresh.rows_read), ("written rows", 1));
    assert_full_read(&registry, capture.as_ref(), "after a failed refresh");
}

/// An edit during a read makes its result stale: the read repeats from a
/// new capture, never under the registry lock, and gives up on a registry
/// edited during each.
#[test]
fn an_edit_during_a_refresh_from_a_capture_repeats_its_read() {
    let (_tmp, store) = temp_store();
    put_row(&store, "adds", &[1; 32], Some(&synced_prover(1, 10)));
    put_row(&store, "adds", &[101; 32], Some(&synced_allocation(1, 1, 0, 7)));
    let registry = SharedProverRegistry::new();
    let capture = store.capture_tree_snapshot().unwrap().unwrap();
    refresh_at(&registry, &store, capture.as_ref()).unwrap();
    let filter = vec![0xA1; 32];
    // Refresh while the first `edits` reads each meet an edit.
    let refresh = |edits: u64| {
        put_row(&store, "adds", &[2; 32], Some(&synced_prover(2, edits)));
        let capture = store.capture_tree_snapshot().unwrap().unwrap();
        let reads = std::cell::Cell::new(0);
        let result = registry.refresh_from_capture(store.as_ref(), capture.as_ref(), |database, sequence| {
            reads.set(reads.get() + 1);
            if reads.get() <= edits {
                registry.update_prover_activity(&[1; 32], &filter, 50 + reads.get()).unwrap();
            }
            store.prover_rows_since(database, sequence)
        });
        (result, reads.get())
    };
    let (result, reads) = refresh(1);
    assert_eq!((result.unwrap().mode(), reads), ("full", 2), "REFRESH-OVERLAP: the stale read was installed");
    let capture = store.capture_tree_snapshot().unwrap().unwrap();
    assert_full_read(&registry, capture.as_ref(), "after an overlapped read");
    let (result, reads) = refresh(u64::MAX);
    assert!(result.is_err() && reads == u64::from(CAPTURE_READS), "REFRESH-OVERLAP: {result:?} after {reads} reads");
    assert_eq!(refresh(0).0.unwrap().mode(), "full", "an edited registry reads every row");
}

/// A registry sharing the rows keeps the ones it read.
#[test]
fn a_refresh_from_written_rows_leaves_a_registry_sharing_them() {
    let (_tmp, store) = temp_store();
    put_row(&store, "adds", &[1; 32], Some(&synced_prover(1, 10)));
    let registry = SharedProverRegistry::new();
    let first = store.capture_tree_snapshot().unwrap().unwrap();
    refresh_at(&registry, &store, first.as_ref()).unwrap();
    let sharing = SharedProverRegistry::new();
    *sharing.inner.edit().unwrap() = registry.read(|r| r.clone());
    put_row(&store, "adds", &[101; 32], Some(&synced_allocation(1, 1, 0, 7)));
    let second = store.capture_tree_snapshot().unwrap().unwrap();
    assert_eq!(refresh_at(&registry, &store, second.as_ref()).unwrap().mode(), "written rows");
    assert_full_read(&registry, second.as_ref(), "the refreshed registry");
    assert_full_read(&sharing, first.as_ref(), "the registry sharing its rows");
}

/// Called with the count of row reads so far, before each.
type OnRowRead = Arc<dyn Fn(usize) + Send + Sync>;

/// A capture that calls `on_read` before it reads a row.
struct HookedCapture {
    inner: Arc<dyn SnapshotReadable>,
    scan: Option<ScanPoint>,
    reads: Arc<std::sync::atomic::AtomicUsize>,
    on_read: OnRowRead,
}

impl SnapshotReadable for HookedCapture {
    fn load_tree_blob(&self, set: &str, phase: &str, shard: &ShardKey) -> QuilResult<Option<Vec<u8>>> {
        self.inner.load_tree_blob(set, phase, shard)
    }

    fn page_vertex_underlying_fixed(
        &self,
        set: &str,
        phase: &str,
        shard: &ShardKey,
        domain: &[u8; 32],
        after: Option<&[u8; 32]>,
        limits: quil_types::store::VertexPageLimits,
    ) -> QuilResult<quil_types::store::VertexDataPage> {
        (self.on_read)(self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1);
        self.inner.page_vertex_underlying_fixed(set, phase, shard, domain, after, limits)
    }

    fn scan_point(&self) -> Option<ScanPoint> {
        self.scan
    }
}

/// `store`, whose captures call `on_read` before each row they read.
fn hooked(
    store: &Arc<RocksHypergraphStore>,
    on_read: impl Fn(usize) + Send + Sync + 'static,
) -> quil_hypergraph::testing::MemStore {
    hooked_beside_writes(store, 0, on_read)
}

/// [`hooked`], whose first `writes` captures each meet a write: prover 2's
/// row changes once the snapshot is taken and before its scan interval ends,
/// so the interval holds the sequences of both states.
fn hooked_beside_writes(
    store: &Arc<RocksHypergraphStore>,
    writes: u64,
    on_read: impl Fn(usize) + Send + Sync + 'static,
) -> quil_hypergraph::testing::MemStore {
    let hooked = quil_hypergraph::testing::MemStore::new();
    let store = store.clone();
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let on_read: OnRowRead = Arc::new(on_read);
    let captures = std::sync::atomic::AtomicU64::new(0);
    hooked.capture_from(move || {
        let inner = store.capture_tree_snapshot()?.unwrap();
        let mut scan = inner.scan_point().unwrap();
        let capture = captures.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if capture < writes {
            put_row(&store, "adds", &[2; 32], Some(&synced_prover(2, 99 + capture)));
            scan.to = store.capture_tree_snapshot()?.unwrap().scan_point().unwrap().to;
        }
        Ok(Some(Arc::new(HookedCapture {
            inner,
            scan: Some(scan),
            reads: reads.clone(),
            on_read: on_read.clone(),
        })))
    });
    hooked
}

/// A store holding prover 1 and its active allocation, a registry that read
/// them, and then prover 2, which the registry lacks.
fn registry_behind_its_store() -> (tempfile::TempDir, Arc<RocksHypergraphStore>, SharedProverRegistry) {
    let (tmp, store) = temp_store();
    put_row(&store, "adds", &[1; 32], Some(&synced_prover(1, 10)));
    put_row(&store, "adds", &[101; 32], Some(&synced_allocation(1, 1, 0, 7)));
    let registry = SharedProverRegistry::new();
    let capture = store.capture_tree_snapshot().unwrap().unwrap();
    refresh_at(&registry, &store, capture.as_ref()).unwrap();
    put_row(&store, "adds", &[2; 32], Some(&synced_prover(2, 10)));
    (tmp, store, registry)
}

/// Kick prover 1's allocation as an eviction lands: its row, then the cache.
fn evict_prover_1(registry: &SharedProverRegistry, store: &RocksHypergraphStore, frame: u64) {
    assert!(registry.inner.is_free(), "CATCH-UP-LOCKED: a row was read under the registry lock");
    put_row(store, "adds", &[101; 32], Some(&synced_allocation(1, 4, frame, 7)));
    let candidate = EvictionCandidate {
        prover_address: vec![1; 32],
        confirmation_filter: vec![0xA1; 32],
        vertex_address: vec![101; 32],
        effective_inactive: 0,
    };
    registry.note_evictions(frame, &[candidate]).unwrap();
}

/// A slow disk can hold a catch-up's row read for minutes. Whoever needs the
/// registry meanwhile (leader selection, a peer's request) is answered from
/// the rows it already held.
#[test]
fn a_catch_up_waiting_for_a_row_leaves_the_registry_readable() {
    let (_tmp, store, registry) = registry_behind_its_store();
    let (reading, row_read) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (reading, released) = (std::sync::Mutex::new(reading), std::sync::Mutex::new(released));
    let blocked = hooked(&store, move |read| {
        if read == 1 {
            reading.lock().unwrap().send(()).unwrap();
            // Ends with the sender too, should the test fail.
            let _ = released.lock().unwrap().recv();
        }
    });
    std::thread::scope(|scope| {
        let release = release;
        let catch_up = scope.spawn(|| registry.catch_up(&blocked, |d, s| store.prover_rows_since(d, s)));
        row_read.recv().expect("the catch-up reads the new row");
        let readable = registry.inner.try_read().is_ok();
        assert!(readable, "CATCH-UP-LOCKED: no answer while the catch-up reads a row");
        assert_eq!(registry.read(|r| r.distinct_provers()), 1, "the rows held before the catch-up");
        release.send(()).unwrap();
        assert_eq!(catch_up.join().unwrap().unwrap(), RegistryCatchUp::Updated { rows: 1 });
    });
    let capture = store.capture_tree_snapshot().unwrap().unwrap();
    assert_full_read(&registry, capture.as_ref(), "after the blocked row");
}

/// An eviction that lands while a catch-up reads is not undone by the rows
/// it read before, be it every row (the first case, where no row can be
/// listed) or the written ones. One during every read does not repeat them
/// for ever: the last read holds the other writers off, so a catch-up always
/// ends up to date.
#[test]
fn a_catch_up_keeps_an_eviction_that_lands_while_it_reads() {
    for (listable, evictions) in [(false, 1), (true, 1), (true, u64::MAX)] {
        let (_tmp, store, registry) = registry_behind_its_store();
        let listed = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let evicting = {
            let (store, registry, listed) = (store.clone(), registry.clone(), listed.clone());
            let evicted = std::sync::atomic::AtomicU64::new(0);
            hooked(&store.clone(), move |_| {
                // One eviction per listing, at the first row read after it.
                let listing = listed.load(std::sync::atomic::Ordering::SeqCst);
                if listing <= evictions.min(u64::from(CAPTURE_READS) - 1)
                    && evicted.swap(listing, std::sync::atomic::Ordering::SeqCst) < listing
                {
                    evict_prover_1(&registry, &store, 900 + listing);
                }
            })
        };
        let outcome = registry.catch_up(&evicting, |database, sequence| {
            listed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            store.prover_rows_since(database, sequence).filter(|_| listable)
        });
        assert_eq!(outcome.unwrap(), RegistryCatchUp::Refreshed, "an edited cache is read in full");
        let status = registry.read(|r| r.get_prover_info(&[1; 32]).unwrap().allocations[0].status);
        assert_eq!(status, ProverStatus::Rejected, "CATCH-UP-LOST: the eviction during the read");
        let capture = store.capture_tree_snapshot().unwrap().unwrap();
        assert_full_read(&registry, capture.as_ref(), "after an eviction during the read");
        let reads = listed.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(reads, evictions.saturating_add(1).min(u64::from(CAPTURE_READS)));
    }
}

/// A refresh that ends while a catch-up reads: the catch-up keeps a registry
/// read at a later state than its own, and otherwise reads what that refresh
/// lacks. It never puts older rows back.
#[test]
fn a_catch_up_overtaken_by_a_refresh_never_goes_back() {
    for later in [true, false] {
        let (_tmp, store, registry) = registry_behind_its_store();
        let older = store.capture_tree_snapshot().unwrap().unwrap();
        put_row(&store, "adds", &[3; 32], Some(&synced_prover(3, 10)));
        let overtaken = {
            let (store, registry) = (store.clone(), registry.clone());
            hooked(&store.clone(), move |read| {
                if read > 1 {
                    return;
                }
                assert!(registry.inner.is_free(), "CATCH-UP-LOCKED: a row was read under the registry lock");
                if later {
                    put_row(&store, "adds", &[2; 32], Some(&synced_prover(2, 99)));
                    registry.refresh_from_store(store.as_ref()).unwrap();
                } else {
                    refresh_at(&registry, &store, older.as_ref()).unwrap();
                }
            })
        };
        let listings = std::cell::Cell::new(0);
        let outcome = registry.catch_up(&overtaken, |database, sequence| {
            listings.set(listings.get() + 1);
            store.prover_rows_since(database, sequence)
        });
        let rows = if later { 2 } else { 1 };
        let capture = store.capture_tree_snapshot().unwrap().unwrap();
        assert_full_read(&registry, capture.as_ref(), "after a refresh overtook the catch-up");
        assert_eq!(outcome.unwrap(), RegistryCatchUp::Updated { rows });
        assert_eq!(listings.get(), if later { 1 } else { 2 }, "reads, later refresh: {later}");
    }
}

/// `registry` holds `store`'s rows as they are now, not those of a full read
/// that began before them.
fn assert_newest(registry: &SharedProverRegistry, store: &RocksHypergraphStore, at: &str) {
    let seniority = |r: &InMemoryProverRegistry| r.get_prover_info(&[2; 32]).unwrap().seniority;
    let capture = store.capture_tree_snapshot().unwrap().unwrap();
    let mut newest = InMemoryProverRegistry::new();
    newest.refresh_from_snapshot(capture.as_ref()).unwrap();
    let held = registry.read(seniority);
    assert_eq!(held, seniority(&newest), "OLDER-SCAN-WON: {at}");
    assert_full_read(registry, capture.as_ref(), at);
}

/// A refresh that ends while a catch-up reads every row can hold rows its
/// capture lacks though their scan intervals touch. The catch-up reads again,
/// and its last read holds the other writers off.
#[test]
fn a_full_catch_up_overtaken_by_a_refresh_keeps_the_newer_rows() {
    for overtaken in 1..u64::from(CAPTURE_READS) {
        let (_tmp, store, registry) = registry_behind_its_store();
        let beside_writes = hooked_beside_writes(&store, overtaken, |_| ());
        let listings = std::cell::Cell::new(0);
        // Nothing can be listed, so every read is of every row.
        let outcome = registry.catch_up(&beside_writes, |_, _| {
            listings.set(listings.get() + 1);
            if listings.get() <= overtaken {
                registry.refresh_from_store(store.as_ref()).unwrap();
            }
            None
        });
        assert_eq!(outcome.unwrap(), RegistryCatchUp::Refreshed);
        assert_newest(&registry, &store, "a catch-up that read every row");
        assert_eq!(listings.get(), overtaken + 1, "one more read than refreshes that overtook it");
    }
}

/// The same for a refresh from a capture, which a catch-up overtakes. It
/// gives up, and says so, on a registry that moved during each of its reads.
#[test]
fn a_full_refresh_from_a_capture_overtaken_by_a_catch_up_keeps_the_newer_rows() {
    for overtaken in [1, u64::MAX] {
        let (_tmp, store, registry) = registry_behind_its_store();
        let beside_writes = hooked_beside_writes(&store, overtaken, |_| ());
        let capture = beside_writes.capture_tree_snapshot().unwrap().unwrap();
        let listings = std::cell::Cell::new(0);
        let refreshed = registry.refresh_from_capture(&beside_writes, capture.as_ref(), |_, _| {
            listings.set(listings.get() + 1);
            if listings.get() <= overtaken {
                registry.catch_up(store.as_ref(), |d, s| store.prover_rows_since(d, s)).unwrap();
            }
            None
        });
        assert_newest(&registry, &store, "a refresh from a capture");
        let reads = overtaken.saturating_add(1).min(u64::from(CAPTURE_READS));
        assert_eq!(listings.get(), reads, "reads of a refresh overtaken {overtaken} times");
        match refreshed {
            Ok(refresh) => assert_eq!((refresh.mode(), overtaken), ("full", 1)),
            Err(error) => {
                assert_eq!(overtaken, u64::MAX, "{error}");
                assert!(error.to_string().contains("changed during each of 3 reads"), "{error}");
            }
        }
    }
}

/// A capture waits for its refresh's turn while another refresh installs newer
/// rows. Their scan intervals touch, so nothing proves the capture older, and
/// the refresh that got its turn reads a new one.
#[test]
fn a_capture_overtaken_before_its_refresh_keeps_the_newer_rows() {
    let (_tmp, store, registry) = registry_behind_its_store();
    let capture = hooked_beside_writes(&store, 1, |_| ()).capture_tree_snapshot().unwrap().unwrap();
    registry.refresh_from_store(store.as_ref()).unwrap();
    let refresh = registry.refresh_from_capture(store.as_ref(), capture.as_ref(), |_, _| None).unwrap();
    assert_newest(&registry, &store, "a capture taken before the last refresh");
    assert_eq!(refresh.mode(), "full");
}

/// The same where only the written rows are read: the registry and the capture
/// have one scan interval, and the registry read the later state in it.
#[test]
fn written_rows_of_a_capture_older_than_the_registry_do_not_replace_newer_ones() {
    let (_tmp, store, registry) = registry_behind_its_store();
    let older = hooked_beside_writes(&store, 1, |_| ()).capture_tree_snapshot().unwrap().unwrap();
    let newer = HookedCapture {
        inner: store.capture_tree_snapshot().unwrap().unwrap(),
        scan: older.scan_point(),
        reads: Arc::default(),
        on_read: Arc::new(|_| ()),
    };
    for (capture, at) in [(&newer as &dyn SnapshotReadable, "the later state"), (older.as_ref(), "the older state")] {
        let refresh = refresh_at(&registry, &store, capture).unwrap();
        let seniority = registry.read(|r| r.get_prover_info(&[2; 32]).unwrap().seniority);
        assert_eq!(seniority, 99, "OLDER-ROWS-WON: {at} of one scan interval");
        assert_eq!(refresh.mode(), "written rows", "{at}");
    }
    assert_newest(&registry, &store, "written rows of an older capture");
}

/// An eviction leaves the registry's scan as it was, so the scan does not prove
/// a capture taken before it the later one.
#[test]
fn a_capture_older_than_an_eviction_does_not_undo_it() {
    let (_tmp, store, registry) = registry_behind_its_store();
    let capture = store.capture_tree_snapshot().unwrap().unwrap();
    evict_prover_1(&registry, &store, 900);
    refresh_at(&registry, &store, capture.as_ref()).unwrap();
    let status = registry.read(|r| r.get_prover_info(&[1; 32]).unwrap().allocations[0].status);
    assert_eq!(status, ProverStatus::Rejected, "EVICTION-UNDONE: by a capture taken before it");
    assert_newest(&registry, &store, "a capture older than an eviction");
}

/// A repeated read's new capture can be overtaken before it is read, too.
#[test]
fn a_repeated_read_overtaken_after_its_capture_keeps_the_newer_rows() {
    let (_tmp, store, registry) = registry_behind_its_store();
    let capture = store.capture_tree_snapshot().unwrap().unwrap();
    let beside_writes = hooked_beside_writes(&store, 1, |_| ());
    let overtaken = quil_hypergraph::testing::MemStore::new();
    {
        let (store, registry) = (store.clone(), registry.clone());
        overtaken.capture_from(move || {
            let capture = beside_writes.capture_tree_snapshot();
            registry.catch_up(store.as_ref(), |d, s| store.prover_rows_since(d, s)).unwrap();
            capture
        });
    }
    let listings = std::cell::Cell::new(0);
    registry
        .refresh_from_capture(&overtaken, capture.as_ref(), |_, _| {
            listings.set(listings.get() + 1);
            if listings.get() == 1 {
                // Repeats the first read.
                registry.update_prover_activity(&[1; 32], &[0xA1; 32], 50).unwrap();
            }
            None
        })
        .unwrap();
    assert_newest(&registry, &store, "a repeated read's capture");
}

/// The same for a refresh from the store, which a catch-up overtakes.
#[test]
fn a_store_refresh_overtaken_by_a_catch_up_keeps_the_newer_rows() {
    let (_tmp, store, registry) = registry_behind_its_store();
    let overtaken = {
        let (store, registry) = (store.clone(), registry.clone());
        hooked_beside_writes(&store.clone(), 1, move |read| {
            if read == 1 {
                registry.catch_up(store.as_ref(), |d, s| store.prover_rows_since(d, s)).unwrap();
            }
        })
    };
    registry.refresh_from_store(&overtaken).unwrap();
    assert_newest(&registry, &store, "a refresh from the store");
}

/// A scan that moved, but not past the full read, does not repeat it: every
/// row takes tens of seconds to read.
#[test]
fn a_full_read_later_than_the_scan_that_moved_is_installed() {
    let (_tmp, store, registry) = registry_behind_its_store();
    let older = store.capture_tree_snapshot().unwrap().unwrap();
    put_row(&store, "adds", &[3; 32], Some(&synced_prover(3, 10)));
    let listings = std::cell::Cell::new(0);
    let outcome = registry.catch_up(store.as_ref(), |_, _| {
        listings.set(listings.get() + 1);
        refresh_at(&registry, &store, older.as_ref()).unwrap();
        None
    });
    assert_eq!(outcome.unwrap(), RegistryCatchUp::Refreshed);
    assert_newest(&registry, &store, "a full read later than the scan that moved");
    assert_eq!(listings.get(), 1, "FULL-READ-REPEATED: the scan that moved was older");
}

/// The written rows can delete the last prover row. They then cannot
/// reproduce a full read, and the catch-up reads every row instead.
#[test]
fn a_catch_up_whose_written_rows_leave_none_reads_every_row() {
    let (_tmp, store) = temp_store();
    put_row(&store, "adds", &[1; 32], Some(&synced_prover(1, 10)));
    let registry = SharedProverRegistry::new();
    registry.refresh_from_store(store.as_ref()).unwrap();
    // Starts the journal.
    registry.catch_up(store.as_ref(), |d, s| store.prover_rows_since(d, s)).unwrap();
    assert_eq!(registry.read(|r| r.distinct_provers()), 1);

    put_row(&store, "adds", &[1; 32], None);
    let listed = std::cell::RefCell::new(Vec::new());
    let outcome = registry.catch_up(store.as_ref(), |database, sequence| {
        let keys = store.prover_rows_since(database, sequence);
        listed.borrow_mut().push(keys.as_ref().map(Vec::len));
        keys
    });
    let held = registry.read(|r| r.distinct_provers());
    assert_eq!(held, 0, "EVERY-ROW-SKIPPED: the deleted prover is still held");
    assert_eq!(outcome.unwrap(), RegistryCatchUp::Refreshed);
    assert_eq!(*listed.borrow(), [Some(1), Some(1)], "the written row, then every row");
}

/// The slow catch-up's log line names the rows the journal listed, every
/// read, and how long readers were stopped: not while a row was read.
#[test]
fn a_catch_up_reports_its_reads_apart_from_its_lock() {
    let (_tmp, store, registry) = registry_behind_its_store();
    let row_read = std::time::Duration::from_millis(50);
    let slow = hooked(&store, move |_| std::thread::sleep(row_read));
    let journal = |database: u64, sequence: u64| store.prover_rows_since(database, sequence);
    let (outcome, timing) = registry.catch_up_timed(&slow, &journal, None).unwrap();
    assert_eq!(outcome, RegistryCatchUp::Updated { rows: 1 });
    assert_eq!(
        (timing.catch_up, timing.listed, timing.reads, timing.vertices, timing.provers),
        (true, Some(1), 1, 1, 2),
        "catch-up timing miscounts its rows"
    );
    assert!(timing.read >= row_read + timing.list, "{timing:?}");
    assert!(timing.total >= timing.read + timing.write_wait + timing.lock_held, "{timing:?}");
}
