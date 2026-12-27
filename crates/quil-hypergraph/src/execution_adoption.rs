//! Prepare all bounded metadata and locks before a canonical storage commit.
use super::*;

struct Metadata {
    forest_version: u64,
    roots: BTreeMap<u64, Vec<u8>>,
    world_sizes: BTreeMap<u64, u64>,
    phase_versions: SharedMap<(Vec<u8>, usize), u64>,
    global_versions: HashMap<u8, u64>,
    prefixes: SharedMap<[u8; 32], Vec<Vec<u32>>>,
    bit_paths: SharedMap<[u8; 32], Vec<Vec<bool>>>,
    shard_metadata: SharedMap<ShardKey, ShardMetadata>,
    sizes: SharedMap<Vec<u8>, (u64, i128)>,
    covered: Vec<i32>,
    unified: bool,
    exact: bool,
}

/// Constructed under a retained execution capture. All fallible locks and
/// bounded allocations are acquired before returning. `adopt` only moves the
/// prepared values and keeps the live forest/store/observers/snapshots intact.
pub struct PreparedCrdtAdoption<'a> {
    source: &'a HypergraphCrdt,
    _forest: RwLockWriteGuard<'a, Forest>,
    roots: RwLockWriteGuard<'a, BTreeMap<u64, Vec<u8>>>,
    world_sizes: RwLockWriteGuard<'a, BTreeMap<u64, u64>>,
    phase_versions: RwLockWriteGuard<'a, SharedMap<(Vec<u8>, usize), u64>>,
    global_versions: RwLockWriteGuard<'a, HashMap<u8, u64>>,
    prefixes: RwLockWriteGuard<'a, SharedMap<[u8; 32], Vec<Vec<u32>>>>,
    bit_paths: RwLockWriteGuard<'a, SharedMap<[u8; 32], Vec<Vec<bool>>>>,
    shard_metadata: RwLockWriteGuard<'a, SharedMap<ShardKey, ShardMetadata>>,
    sizes: RwLockWriteGuard<'a, SharedMap<Vec<u8>, (u64, i128)>>,
    /// Kept so that the coverage policy checked below cannot change before
    /// the commit. For reading: async tasks read it, and must not wait for
    /// the disk.
    _covered: RwLockReadGuard<'a, Vec<i32>>,
    state: Option<Metadata>,
    notifications: Vec<PreparedVertexNotification>,
    /// The prover-shard rows the branch's commits wrote, for the source's
    /// kept rows to take as the branch's storage publishes.
    rows: Option<crate::committed_rows::RowsPublication>,
    // Registration takes this lock for writing. Retain it through publication
    // so a cache either participates below or bootstraps after this adoption.
    _observers: RwLockReadGuard<'a, Vec<Arc<dyn quil_types::store::LocalVertexCommitObserver>>>,
}

struct PreparedVertexNotification {
    observer: Arc<dyn quil_types::store::LocalVertexCommitObserver>,
    keys: Vec<[u8; 64]>,
    overflowed: bool,
}

#[cfg(any(test, feature = "test-utils"))]
thread_local! {
    static ON_FOREST_WAIT: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "test-utils"))]
impl HypergraphCrdt {
    /// Runs `hook` once, on this thread, as its next
    /// [`ExecutionCapture::await_forest_readers`] begins: with the locks the
    /// wait keeps, and before its patience starts to run.
    pub fn on_forest_wait_for_test(hook: impl FnOnce() + 'static) {
        ON_FOREST_WAIT.set(Some(Box::new(hook)));
    }
}

fn unavailable(message: &str) -> QuilError {
    QuilError::ExecutionUnavailable(message.into())
}

/// Readers hold these briefly; waiting them out keeps an executed frame
/// from being discarded. One deadline covers the metadata write locks below.
fn write<'a, T>(
    patience: &quil_types::lock_patience::Patience,
    lock: &'a RwLock<T>,
    name: &'static str,
) -> Result<RwLockWriteGuard<'a, T>> {
    patience.write(name, lock).ok_or_else(|| {
        QuilError::ExecutionUnavailable(format!(
            "execution adoption metadata is busy or poisoned: {name}"
        ))
    })
}

fn take<T>(lock: RwLock<T>) -> Result<T> {
    lock.into_inner()
        .map_err(|_| unavailable("prepared execution metadata poisoned"))
}

impl ExecutionCapture<'_> {
    pub fn database(&self) -> Result<quil_forest::CoordinatedDb> {
        read(&self.source.forest)?
            .db()
            .cloned()
            .ok_or_else(|| unavailable("canonical publication requires a durable forest"))
    }

    /// Wait, for at most `FOREST_READER_PATIENCE`, for a moment without
    /// forest readers. Some read a whole tree under the lock (a sync diff, a
    /// split check, a size count), far past the patience of the adoption's
    /// own locks. This keeps no lock, so nothing but what the capture already
    /// excludes waits with it, and readers keep running. A later reader, or
    /// false, leaves the adoption's own bounded wait to decide.
    pub fn await_forest_readers(&self) -> bool {
        use quil_types::lock_patience::{Patience, FOREST_READER_PATIENCE};
        #[cfg(any(test, feature = "test-utils"))]
        if let Some(hook) = ON_FOREST_WAIT.take() {
            hook();
        }
        Patience::for_duration(FOREST_READER_PATIENCE)
            .write("forest", &self.source.forest)
            .is_some()
    }

    /// Snapshot the completed private CRDT with the same bounds/coherence checks
    /// used for execution capture. The factory constructs only a record wrapper
    /// for that temporary child. Its overlay is closed before this returns;
    /// only bounded in-memory metadata survives preparation.
    pub fn prepare_adoption(
        &self,
        incoming: &HypergraphCrdt,
        incoming_overlay: &Arc<quil_forest::ExecutionOverlay>,
        limits: ExecutionForkLimits,
        store_for_overlay: impl FnOnce(
            Arc<quil_forest::ExecutionOverlay>,
        ) -> Result<Arc<dyn HypergraphStore>>,
    ) -> Result<PreparedCrdtAdoption<'_>> {
        if std::ptr::eq(self.source, incoming)
            || incoming.backing_store_identity() != Some(BackingStoreIdentity::of(incoming_overlay))
            || !incoming_overlay.execution_healthy()
        {
            return Err(unavailable(
                "execution adoption requires its own healthy private CRDT",
            ));
        }
        use crate::committed_rows::KeptRows;
        let rows = match (self.source.committed_rows(), incoming.committed_rows()) {
            (Some(KeptRows::Own(kept)), Some(KeptRows::Branch(branch))) => {
                let rows = branch
                    .publication()
                    .filter(|publication| publication.for_rows(&kept));
                if rows.is_none() {
                    kept.note_unpublished();
                }
                rows
            }
            _ => None,
        };
        let captured = incoming
            .lock_execution_capture()?
            .fork(limits, store_for_overlay)?;
        captured.overlay.close();
        let state = Arc::try_unwrap(captured.crdt)
            .map_err(|_| unavailable("prepared CRDT metadata has another owner"))?;
        let source = self.source;
        let observers = source
            .local_vertex_key_observers
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let changes = state
            .execution_vertex_changes
            .map(|changes| changes.into_inner().unwrap_or_else(|e| e.into_inner()))
            .unwrap_or_default();
        let mut notifications = Vec::new();
        for observer in observers.iter() {
            // A live index may have registered after this branch was captured.
            // Such an index has no complete delta: invalidate once, rather
            // than silently adopting data newer than its bootstrap snapshot.
            let incoming = changes
                .iter()
                .find(|change| Arc::ptr_eq(&change.observer, observer));
            if incoming.is_none()
                && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    !observer.execution_key_domains().is_empty()
                }))
                .unwrap_or(false)
            {
                notifications.push(PreparedVertexNotification {
                    observer: observer.clone(),
                    keys: Vec::new(),
                    overflowed: true,
                });
            }
        }
        notifications.extend(
            changes
                .into_iter()
                .filter(|change| {
                    (change.overflowed || !change.keys.is_empty())
                        && observers
                            .iter()
                            .any(|observer| Arc::ptr_eq(observer, &change.observer))
                })
                .map(|change| PreparedVertexNotification {
                    observer: change.observer,
                    keys: change.keys.into_iter().collect(),
                    overflowed: change.overflowed,
                }),
        );
        let state = Metadata {
            forest_version: state.forest_version.load(Ordering::Acquire),
            unified: state.unified_tree.load(Ordering::Acquire),
            exact: state.exact_sizes.load(Ordering::Acquire),
            roots: take(state.prover_root_by_frame)?,
            world_sizes: take(state.world_size_by_frame)?,
            phase_versions: take(state.phase_versions)?,
            global_versions: take(state.global_versions)?,
            prefixes: take(state.app_shard_prefixes)?,
            bit_paths: take(state.app_shard_bit_paths)?,
            shard_metadata: take(state.shard_metadata)?,
            sizes: take(state.sub_meta)?,
            covered: take(state.covered_prefix)?,
        };
        // Forest readers commonly acquire version/prefix locks afterwards.
        // Acquire this first and use bounded try-locks throughout to avoid
        // inversion: no wait outlasts the deadline.
        let patience = quil_types::lock_patience::Patience::new();
        let forest = write(&patience, &source.forest, "forest")?;
        if !read(&source.pending)?.is_empty()
            || !read(&source.pending_blobs)?.is_empty()
            || !read(&source.pending_records)?.is_empty()
            || !read(&source.layout_rebuilds)?.is_empty()
        {
            return Err(unavailable(
                "canonical source has unfinished CRDT mutations",
            ));
        }
        let roots = write(&patience, &source.prover_root_by_frame, "prover roots")?;
        let world_sizes = write(&patience, &source.world_size_by_frame, "world sizes")?;
        let phase_versions = write(&patience, &source.phase_versions, "phase versions")?;
        let global_versions = write(&patience, &source.global_versions, "global versions")?;
        let prefixes = write(&patience, &source.app_shard_prefixes, "shard prefixes")?;
        let bit_paths = write(&patience, &source.app_shard_bit_paths, "shard bit paths")?;
        let shard_metadata = write(&patience, &source.shard_metadata, "shard metadata")?;
        let sizes = write(&patience, &source.sub_meta, "shard sizes")?;
        let covered = patience
            .read("covered prefix", &source.covered_prefix)
            .ok_or_else(|| {
                unavailable("execution adoption metadata is busy or poisoned: covered prefix")
            })?;
        if *covered != state.covered {
            return Err(unavailable(
                "private execution changed node coverage policy",
            ));
        }
        Ok(PreparedCrdtAdoption {
            source,
            _forest: forest,
            roots,
            world_sizes,
            phase_versions,
            global_versions,
            prefixes,
            bit_paths,
            shard_metadata,
            sizes,
            _covered: covered,
            state: Some(state),
            notifications,
            rows,
            _observers: observers,
        })
    }
}

impl PreparedCrdtAdoption<'_> {
    /// Commit the matching overlay's storage with `write`, once. When the
    /// source keeps prover-shard rows, they take the rows the branch's
    /// commits wrote, as after a commit of the source itself; without this,
    /// the write drops them as a write no commit of the source made.
    pub fn commit_storage<T, E>(
        &mut self,
        write: impl FnOnce() -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        match self.rows.take() {
            Some(rows) => rows.commit(write),
            None => write(),
        }
    }

    /// Call only after the matching overlay has committed, while retaining its
    /// database write barrier. Metadata adoption does no I/O, locking or
    /// allocation. Best-effort observer callbacks obey their nonblocking,
    /// no-I/O, no-CRDT-reentry contract and cannot fail publication.
    pub fn adopt(&mut self) {
        let Some(state) = self.state.take() else {
            return;
        };
        *self.roots = state.roots;
        *self.world_sizes = state.world_sizes;
        *self.phase_versions = state.phase_versions;
        *self.global_versions = state.global_versions;
        *self.prefixes = state.prefixes;
        *self.bit_paths = state.bit_paths;
        *self.shard_metadata = state.shard_metadata;
        *self.sizes = state.sizes;
        self.source
            .forest_version
            .store(state.forest_version, Ordering::Release);
        self.source
            .unified_tree
            .store(state.unified, Ordering::Release);
        self.source
            .exact_sizes
            .store(state.exact, Ordering::Release);
        self.source.sizes_warmed.store(true, Ordering::Release);
        for notification in self.notifications.drain(..) {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if notification.overflowed {
                    notification.observer.invalidated();
                } else {
                    notification.observer.committed_keys(notification.keys);
                }
            }))
            .is_err()
            {
                tracing::warn!("local vertex observer panicked after canonical adoption");
            }
        }
    }
}
